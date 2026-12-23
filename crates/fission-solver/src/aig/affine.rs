use super::expr_ops::const_to_bits;
use super::{AigLit, AigManager, ShiftKind};
use crate::ast::{bitvector_mask, Sort, SymNodeId};
use crate::validate::{sort_bit_width, DagNodeId, DagOp};
use std::collections::{BTreeMap, HashSet};

/// Maximum leaf terms tracked in one [`ModularAffineForm`].
pub(super) const MAX_AFFINE_TERMS: usize = 32;

/// Maximum AST/DAG operations inspected while assembling a [`ModularAffineForm`].
pub(super) const MAX_AFFINE_OPS: usize = 256;

/// Canonical width-preserving modular affine normal form:
/// `(constant + sum_i (coeff_i * term_i)) mod 2^width`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModularAffineForm {
    pub width: u32,
    pub constant: u64,
    pub terms: BTreeMap<DagNodeId, u64>,
}

#[derive(Debug, Clone)]
pub(super) enum ExtractedAffine {
    Constant(u64),
    Term {
        form: ModularAffineForm,
        cancelled_vars: Vec<(SymNodeId, Sort)>,
        simplified: bool,
    },
}

impl AigManager {
    /// Attempt to extract a width-preserving [`ModularAffineForm`] from a
    /// validated `1..=64`-bit `Add`/`Sub`/`Mul` node.
    ///
    /// Returns `None` if the subtree exceeds term/op caps, or contains an
    /// unmodeled shape; never crosses a mixed-width zero-extension boundary.
    pub(super) fn try_extract_modular_affine(&self, root_id: DagNodeId) -> Option<ExtractedAffine> {
        let root_node = &self.expr_dag.node(root_id);
        if !root_node.is_pure_bv {
            return None;
        }
        // Pure means a 1-to-64-bit bitvector (`push_new_canonical_node` asserts it), and
        // every node below a pure node is pure: the walk never meets a sort it
        // has to check again.
        let Sort::BitVector(width) = root_node.sort else {
            return None;
        };
        let mask = bitvector_mask(width);

        let mut work = vec![(root_id, 1u64)];
        let mut constant = 0u64;
        let mut terms: BTreeMap<DagNodeId, u64> = BTreeMap::new();
        let mut dropped_roots: Vec<DagNodeId> = Vec::new();
        let mut ops = 0usize;
        let mut const_hits = 0usize;
        let mut term_hits = 0usize;
        let mut unfolded_mul_const = false;

        while let Some((id, coeff)) = work.pop() {
            ops += 1;
            if ops > MAX_AFFINE_OPS {
                return None;
            }
            let coeff = coeff & mask;
            if coeff == 0 {
                // Only a constant factor scales by zero, so
                // `unfolded_mul_const` already marks the form simplified.
                dropped_roots.push(id);
                continue;
            }

            let node = &self.expr_dag.node(id);
            let node_width = sort_bit_width(&node.sort);
            match &node.op {
                DagOp::Const { val, size } => {
                    let k = (*val & bitvector_mask(*size)) & mask;
                    constant = constant.wrapping_add(k.wrapping_mul(coeff)) & mask;
                    const_hits += 1;
                    continue;
                }
                DagOp::Add(a, b) if node_width == width => {
                    work.push((*b, coeff));
                    work.push((*a, coeff));
                    continue;
                }
                DagOp::Sub(a, b) if node_width == width => {
                    let neg_coeff = (0u64.wrapping_sub(coeff)) & mask;
                    work.push((*b, neg_coeff));
                    work.push((*a, coeff));
                    continue;
                }
                DagOp::Mul(a, b) if node_width == width => {
                    let na = &self.expr_dag.node(*a);
                    let nb = &self.expr_dag.node(*b);
                    match (&na.op, &nb.op) {
                        (DagOp::Const { val, size }, _) => {
                            let k = (*val & bitvector_mask(*size)) & mask;
                            let next_coeff = coeff.wrapping_mul(k) & mask;
                            unfolded_mul_const = true;
                            work.push((*b, next_coeff));
                            continue;
                        }
                        (_, DagOp::Const { val, size }) => {
                            let k = (*val & bitvector_mask(*size)) & mask;
                            let next_coeff = coeff.wrapping_mul(k) & mask;
                            unfolded_mul_const = true;
                            work.push((*a, next_coeff));
                            continue;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }

            if id == root_id {
                return None;
            }
            debug_assert!(id.0 < root_id.0, "affine child must strictly precede root");

            term_hits += 1;
            let prev = terms.get(&id).copied().unwrap_or(0);
            let next = prev.wrapping_add(coeff) & mask;
            if next == 0 {
                terms.remove(&id);
                dropped_roots.push(id);
            } else {
                terms.insert(id, next);
                if terms.len() > MAX_AFFINE_TERMS {
                    return None;
                }
            }
        }

        // Collect every variable in cancelled/zeroed subexpressions so we never
        // drop a variable declaration's sort binding when simplifying to 0.
        let mut cancelled_vars = Vec::new();
        let mut seen = HashSet::new();
        while let Some(drop_id) = dropped_roots.pop() {
            if !seen.insert(drop_id) {
                continue;
            }
            if seen.len() > MAX_AFFINE_OPS {
                return None;
            }
            match &self.expr_dag.node(drop_id).op {
                DagOp::Var {
                    id: var_id, sort, ..
                } => cancelled_vars.push((*var_id, sort.clone())),
                DagOp::Add(a, b) | DagOp::Sub(a, b) | DagOp::Mul(a, b) => {
                    dropped_roots.push(*a);
                    dropped_roots.push(*b);
                }
                _ => {}
            }
        }

        // Every way a form can be smaller than its expression leaves one of
        // these marks: no term (everything cancelled -- a term hit with no
        // term left -- or was scaled by zero, which only a constant factor
        // does), a folded constant, a constant factor, or a repeated term. A
        // lone term with coefficient one is not listed: an `Add`/`Sub` root
        // reaches at least two leaves, and a `Mul` root that did not unfold is
        // itself the term and was declined above.
        let simplified = unfolded_mul_const
            || const_hits >= 2
            || (const_hits == 1 && constant == 0)
            || term_hits > terms.len();

        if terms.is_empty() && cancelled_vars.is_empty() {
            return Some(ExtractedAffine::Constant(constant));
        }

        Some(ExtractedAffine::Term {
            form: ModularAffineForm {
                width,
                constant,
                terms,
            },
            cancelled_vars,
            simplified,
        })
    }

    fn scale_bits_by_const(&mut self, bits: &[AigLit], coeff: u64, width: u32) -> Vec<AigLit> {
        let w = width as usize;
        let mask = bitvector_mask(width);
        let coeff = coeff & mask;
        if self.adaptive_lowering_enabled {
            if coeff > 1 {
                self.stats.constant_multiplications += 1;
                self.stats.adaptive_lowering_hits += 1;
            }
            return self.add_multiplier_by_constant(bits, coeff, w);
        }
        let padded: Vec<AigLit> = (0..w)
            .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
            .collect();
        if coeff == 0 {
            return vec![AigLit::FALSE; w];
        }
        if coeff == 1 {
            return padded;
        }
        if coeff == mask {
            return self.add_neg(&padded);
        }
        if coeff.is_power_of_two() {
            return Self::shift_by_constant(
                &padded,
                u64::from(coeff.trailing_zeros()),
                ShiftKind::Left,
            );
        }

        let mut acc: Option<Vec<AigLit>> = None;
        for shift in 0..width {
            if self.call_budget_exceeded.is_some() {
                return vec![AigLit::FALSE; w];
            }
            if (coeff & (1u64 << shift)) != 0 {
                let shifted = Self::shift_by_constant(&padded, u64::from(shift), ShiftKind::Left);
                acc = Some(match acc {
                    None => shifted,
                    Some(prev) => self.add_ripple_carry_adder(&prev, &shifted, AigLit::FALSE),
                });
            }
        }
        acc.unwrap_or_else(|| vec![AigLit::FALSE; w])
    }

    pub(super) fn lower_modular_affine_form(&mut self, form: &ModularAffineForm) -> Vec<AigLit> {
        let w = form.width as usize;
        let mask = bitvector_mask(form.width);
        let constant = form.constant & mask;

        if form.terms.is_empty() {
            return const_to_bits(constant, form.width);
        }

        let mut acc: Option<Vec<AigLit>> = if constant != 0 {
            Some(const_to_bits(constant, form.width))
        } else {
            None
        };

        for (&term_id, &coeff) in &form.terms {
            if self.call_budget_exceeded.is_some() {
                return vec![AigLit::FALSE; w];
            }
            let raw_bits = self
                .dag_lowered
                .get(&term_id)
                .map(|entry| entry.bits.clone())
                .unwrap_or_default();
            let scaled = self.scale_bits_by_const(&raw_bits, coeff, form.width);
            acc = Some(match acc {
                None => scaled,
                Some(prev) if self.adaptive_lowering_enabled => {
                    self.add_adaptive(&prev, &scaled, None)
                }
                Some(prev) => self.add_ripple_carry_adder(&prev, &scaled, AigLit::FALSE),
            });
        }

        acc.unwrap_or_else(|| vec![AigLit::FALSE; w])
    }
}
