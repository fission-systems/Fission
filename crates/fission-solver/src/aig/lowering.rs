use super::affine::{ExtractedAffine, ModularAffineForm};
use super::expr_ops::const_to_bits;
use super::{
    fp, AigLit, AigManager, LoweredDagEntry, LoweringBudgetKind, ShiftKind, SignedDivision,
};
use crate::ast::{FloatLayout, FpOperation, Sort, SymExpr};
use crate::validate::{sort_bit_width, validate_expr, DagNodeId, DagOp, ValidationError};
use std::collections::HashMap;

impl AigManager {
    pub(super) fn lower_dag_iterative<'a>(
        &mut self,
        root_id: DagNodeId,
        select_exprs: &HashMap<DagNodeId, Vec<&'a SymExpr>>,
    ) -> Vec<AigLit> {
        enum Phase<'a> {
            Enter {
                id: DagNodeId,
            },
            Finish {
                id: DagNodeId,
                prior_unsupported: usize,
            },
            FinishAffine {
                id: DagNodeId,
                prior_unsupported: usize,
                form: ModularAffineForm,
                select_exprs_unused: std::marker::PhantomData<&'a SymExpr>,
            },
        }

        if self.adaptive_lowering_enabled
            && self.expr_dag.node(root_id).is_pure_bv
            && self.expr_dag.node(root_id).has_partial_demand_source
            && !self.dag_lowered.contains_key(&root_id)
        {
            if let Some(bits) = self.lower_dag_demand_iterative(root_id, select_exprs) {
                return bits;
            }
        }

        let mut stack = vec![Phase::Enter { id: root_id }];
        let max_phase2_steps = self.budget.max_unique_nodes.saturating_mul(8).max(4096);
        let mut phase2_steps = 0usize;

        while let Some(frame) = stack.pop() {
            self.charge_walk_step(&mut phase2_steps, max_phase2_steps);
            if self.call_budget_exceeded.is_some() {
                let width = sort_bit_width(&self.expr_dag.node(root_id).sort).clamp(1, 64) as usize;
                return vec![AigLit::FALSE; width];
            }

            match frame {
                Phase::Enter { id } => {
                    if let Some(entry) = self.dag_lowered.get(&id).cloned() {
                        for msg in entry.unsupported {
                            self.note_unsupported(msg);
                        }
                        self.stats.lowered_cache_hits += 1;
                        continue;
                    }

                    let prior_unsupported = self.note_log.len();
                    let node_sort = self.expr_dag.node(id).sort.clone();
                    let is_pure_bv = self.expr_dag.node(id).is_pure_bv;

                    // Top-of-node scalar/width guards matching prior recursive contract.
                    match &node_sort {
                        Sort::Array { range, .. } => {
                            self.note_unsupported("array expression used as a scalar".to_string());
                            let w = match range.as_ref() {
                                Sort::BitVector(width) | Sort::Float(width) => {
                                    (*width).clamp(1, 64)
                                }
                                Sort::Array { .. } => 1,
                            };
                            let bits = self.fresh_bits(w as usize);
                            self.record_dag_entry(id, bits, prior_unsupported);
                            continue;
                        }
                        sort @ (Sort::BitVector(width) | Sort::Float(width))
                            if *width == 0
                                || *width
                                    > match sort {
                                        Sort::BitVector(_) => crate::ast::MAX_BITVECTOR_WIDTH,
                                        Sort::Float(80 | 128) => *width,
                                        _ => 64,
                                    } =>
                        {
                            self.note_unsupported(format!(
                                "scalar width {width} is outside the supported range for {node_sort:?}"
                            ));
                            let bits = self.fresh_bits((*width).clamp(1, 64) as usize);
                            self.record_dag_entry(id, bits, prior_unsupported);
                            continue;
                        }
                        _ => {}
                    }

                    // Width-preserving modular affine normalization pilot (only after validation).
                    let op = self.expr_dag.node(id).op.clone();
                    if self.modular_affine_enabled
                        && is_pure_bv
                        && matches!(op, DagOp::Add(..) | DagOp::Sub(..) | DagOp::Mul(..))
                    {
                        if let Some(extracted) = self.try_extract_modular_affine(id) {
                            match extracted {
                                ExtractedAffine::Constant(val) => {
                                    let w = sort_bit_width(&node_sort);
                                    let bits = const_to_bits(val, w);
                                    self.stats.modular_affine_rewrites += 1;
                                    self.record_dag_entry(id, bits, prior_unsupported);
                                    continue;
                                }
                                ExtractedAffine::Term {
                                    form,
                                    cancelled_vars,
                                    simplified,
                                } => {
                                    if simplified {
                                        let mut conflict = false;
                                        for (vid, vsort) in &cancelled_vars {
                                            if let Some(existing) = self.var_sorts.get(vid) {
                                                if existing != vsort {
                                                    conflict = true;
                                                    break;
                                                }
                                            }
                                        }
                                        if !conflict {
                                            for (vid, vsort) in cancelled_vars {
                                                self.var_sorts.entry(vid).or_insert(vsort);
                                            }
                                            let terms: Vec<DagNodeId> =
                                                form.terms.keys().copied().collect();
                                            stack.push(Phase::FinishAffine {
                                                id,
                                                prior_unsupported,
                                                form,
                                                select_exprs_unused: std::marker::PhantomData,
                                            });
                                            for tid in terms.into_iter().rev() {
                                                stack.push(Phase::Enter { id: tid });
                                            }
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    match op {
                        DagOp::Const { val, size } => {
                            let bits = const_to_bits(val, size);
                            self.record_dag_entry(id, bits, prior_unsupported);
                        }
                        DagOp::Var {
                            id: var_id, sort, ..
                        } => {
                            let bits = self.lower_var_node(var_id, &sort);
                            self.record_dag_entry(id, bits, prior_unsupported);
                        }
                        DagOp::ArraySelect { index, .. } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: index });
                        }
                        DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                            // The amount is lowered even when `finish_dag_node`
                            // will not read its bits (a constant, or a width
                            // it refuses): lowering it costs little and
                            // changes nothing.
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: b });
                            stack.push(Phase::Enter { id: a });
                        }
                        DagOp::FNeg(a)
                        | DagOp::FAbs(a)
                        | DagOp::FSqrt(a)
                        | DagOp::FIsNan(a)
                        | DagOp::FConvert(a, _)
                        | DagOp::FpBitcast(a, _)
                        | DagOp::Extract { expr: a, .. } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: a });
                        }
                        DagOp::Ule(a, b) | DagOp::Sle(a, b) | DagOp::Sgt(a, b) => {
                            // Matches lowering in reversed order `b <_ a` without cloning SymExpr.
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: a });
                            stack.push(Phase::Enter { id: b });
                        }
                        DagOp::Concat(a, b) => {
                            // Concat lowers low bits (b) first, then high bits (a).
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: a });
                            stack.push(Phase::Enter { id: b });
                        }
                        DagOp::And(a, b)
                        | DagOp::Or(a, b)
                        | DagOp::Xor(a, b)
                        | DagOp::Add(a, b)
                        | DagOp::Sub(a, b)
                        | DagOp::Mul(a, b)
                        | DagOp::Udiv(a, b)
                        | DagOp::Urem(a, b)
                        | DagOp::Sdiv(a, b)
                        | DagOp::Srem(a, b)
                        | DagOp::Smod(a, b)
                        | DagOp::Eq(a, b)
                        | DagOp::Neq(a, b)
                        | DagOp::Ult(a, b)
                        | DagOp::Slt(a, b)
                        | DagOp::FAdd(a, b)
                        | DagOp::FSub(a, b)
                        | DagOp::FMul(a, b)
                        | DagOp::FDiv(a, b)
                        | DagOp::FEq(a, b)
                        | DagOp::FNeq(a, b)
                        | DagOp::FLt(a, b)
                        | DagOp::FLe(a, b) => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: b });
                            stack.push(Phase::Enter { id: a });
                        }
                        DagOp::FpEval { mode, a, b, c, .. } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            if let Some(c) = c {
                                stack.push(Phase::Enter { id: c });
                            }
                            if let Some(b) = b {
                                stack.push(Phase::Enter { id: b });
                            }
                            stack.push(Phase::Enter { id: a });
                            stack.push(Phase::Enter { id: mode });
                        }
                        DagOp::Ite { cond, t, f } => {
                            stack.push(Phase::Finish {
                                id,
                                prior_unsupported,
                            });
                            stack.push(Phase::Enter { id: f });
                            stack.push(Phase::Enter { id: t });
                            stack.push(Phase::Enter { id: cond });
                        }
                        DagOp::ArrayStore { .. } => {
                            unreachable!("ArrayStore handled by Array sort guard above")
                        }
                    }
                }
                Phase::FinishAffine {
                    id,
                    prior_unsupported,
                    form,
                    ..
                } => {
                    let mut bits = self.lower_modular_affine_form(&form);
                    self.stats.modular_affine_rewrites += 1;
                    self.apply_adaptive_known_bits(id, &mut bits);
                    self.record_dag_entry(id, bits, prior_unsupported);
                }
                Phase::Finish {
                    id,
                    prior_unsupported,
                } => {
                    if let Some(entry) = self.dag_lowered.get(&id).cloned() {
                        for msg in entry.unsupported {
                            self.note_unsupported(msg);
                        }
                        continue;
                    }
                    let mut bits = self.finish_dag_node(id, select_exprs);
                    self.apply_adaptive_known_bits(id, &mut bits);
                    self.record_dag_entry(id, bits, prior_unsupported);
                }
            }
        }

        // Every finished node is recorded, the root last; only a call that ran
        // out of budget records nothing, and that answer is `Unknown` anyway.
        if let Some(entry) = self.dag_lowered.get(&root_id) {
            return entry.bits.clone();
        }
        let width = sort_bit_width(&self.expr_dag.node(root_id).sort).clamp(1, 64) as usize;
        vec![AigLit::FALSE; width]
    }

    /// Counts one step of the lowering walk against `limit`. The walk finishes
    /// each node once and enters it once per parent edge or affine term; the
    /// bound is a backstop against a walk that does not end, and no test DAG
    /// comes near it.
    pub(super) fn charge_walk_step(&mut self, steps: &mut usize, limit: usize) {
        *steps += 1;
        if *steps > limit {
            self.record_budget_exceeded(LoweringBudgetKind::ExprVisits { limit });
        }
    }

    pub(super) fn lower_var_node(&mut self, var_id: u32, sort: &Sort) -> Vec<AigLit> {
        if let Some(existing) = self.var_sorts.get(&var_id) {
            if existing != sort {
                let existing = existing.clone();
                self.note_unsupported(format!(
                    "variable id {var_id} aliases conflicting sorts: {existing:?} vs {sort:?}"
                ));
                let safe_w = sort_bit_width(sort).clamp(1, 64) as usize;
                return self.fresh_bits(safe_w);
            }
        }
        if let Some(bits) = self.var_map.get(&var_id) {
            bits.clone()
        } else {
            let bits = match sort {
                Sort::BitVector(sz) | Sort::Float(sz) => (*sz).max(1),
                Sort::Array { .. } => {
                    self.note_unsupported(format!(
                        "array variable id {var_id} lowered without scalar projection"
                    ));
                    return self.fresh_bits(1);
                }
            };
            self.var_sorts.insert(var_id, sort.clone());
            self.add_var(var_id, bits)
        }
    }

    pub(super) fn finish_dag_node(
        &mut self,
        id: DagNodeId,
        select_exprs: &HashMap<DagNodeId, Vec<&SymExpr>>,
    ) -> Vec<AigLit> {
        let op = self.expr_dag.node(id).op.clone();
        let bits_of =
            |dag_lowered: &HashMap<DagNodeId, LoweredDagEntry>, child: DagNodeId| -> Vec<AigLit> {
                dag_lowered
                    .get(&child)
                    .map(|entry| entry.bits.clone())
                    .unwrap_or_default()
            };
        let adaptive_enabled = self.adaptive_lowering_enabled && self.expr_dag.node(id).is_pure_bv;
        let adaptive_known = if adaptive_enabled {
            let width = sort_bit_width(&self.expr_dag.node(id).sort);
            self.expr_dag
                .known_bits(id)
                .filter(|known| known.width() == width)
        } else {
            None
        };

        match op {
            DagOp::ArraySelect { array, index } => {
                let select_expr = select_exprs
                    .get(&id)
                    .and_then(|exprs| exprs.first().copied());
                if let Some(sel) = select_expr {
                    let SymExpr::ArraySelect {
                        array: arr_expr,
                        index: idx_expr,
                    } = sel
                    else {
                        unreachable!("select_exprs only holds ArraySelect nodes");
                    };
                    let err: Option<ValidationError> = validate_expr(arr_expr)
                        .err()
                        .or_else(|| validate_expr(idx_expr).err());
                    if let Some(err) = err {
                        self.note_unsupported(err.to_string());
                        return self.fresh_bits(1);
                    }
                }
                let arr_sort = self.expr_dag.node(array).sort.clone();
                let idx_sort = self.expr_dag.node(index).sort.clone();
                match (&arr_sort, &idx_sort) {
                    (Sort::Array { domain, range }, idx_sort) => {
                        if !matches!(domain.as_ref(), Sort::BitVector(w) | Sort::Float(w) if (1..=64).contains(w))
                            || !matches!(range.as_ref(), Sort::BitVector(w) | Sort::Float(w) if (1..=64).contains(w))
                        {
                            self.note_unsupported(
                                format!("ArraySelect over an array of sort {arr_sort:?}; requires 1..=64-bit index and element"),
                            );
                            return self.fresh_bits(1);
                        }

                        if idx_sort != domain.as_ref() {
                            self.note_unsupported(format!(
                                "ArraySelect index sort mismatch: expected {domain:?}, got {idx_sort:?}"
                            ));
                            let w = match range.as_ref() {
                                Sort::BitVector(b) | Sort::Float(b) => (*b).clamp(1, 64),
                                Sort::Array { .. } => 1,
                            };
                            return self.fresh_bits(w as usize);
                        }
                    }
                    (other, _) => {
                        self.note_unsupported(format!(
                            "ArraySelect target is not an array: {other:?}"
                        ));
                        return self.fresh_bits(1);
                    }
                }
                let oracle_backed = matches!(
                    &self.expr_dag.node(array).op,
                    DagOp::Var { name, .. } if name.starts_with("space_")
                );
                if !oracle_backed {
                    let gap = if self.array_axioms_enabled {
                        self.array_axiom_gap_dag(array)
                    } else {
                        Some("ArraySelect over a term without array axioms".to_string())
                    };
                    if let Some(gap) = gap {
                        self.note_unsupported(gap);
                    }
                }
                if let Some(bits) = self.array_select_map.get(&id) {
                    return bits.clone();
                }
                let size = sort_bit_width(&self.expr_dag.node(id).sort).clamp(1, 64);
                let bits = self.fresh_bits(size as usize);
                if self.call_budget_exceeded.is_none() {
                    self.array_select_map.insert(id, bits.clone());
                }
                bits
            }
            DagOp::And(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let len = std::cmp::max(a_bits.len(), b_bits.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    if self.call_budget_exceeded.is_some() {
                        out.resize(len, AigLit::FALSE);
                        return out;
                    }
                    let ax = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    let bx = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    out.push(self.add_and(ax, bx));
                }
                out
            }
            DagOp::Or(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let len = std::cmp::max(a_bits.len(), b_bits.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    if self.call_budget_exceeded.is_some() {
                        out.resize(len, AigLit::FALSE);
                        return out;
                    }
                    let ax = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    let bx = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    out.push(self.add_or(ax, bx));
                }
                out
            }
            DagOp::Xor(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let len = std::cmp::max(a_bits.len(), b_bits.len());
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    if self.call_budget_exceeded.is_some() {
                        out.resize(len, AigLit::FALSE);
                        return out;
                    }
                    let ax = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    let bx = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                    out.push(self.add_xor(ax, bx));
                }
                out
            }
            DagOp::Add(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if adaptive_enabled {
                    self.add_adaptive(&a_bits, &b_bits, adaptive_known.as_ref())
                } else {
                    self.add_ripple_carry_adder(&a_bits, &b_bits, AigLit::FALSE)
                }
            }
            DagOp::Sub(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if adaptive_enabled {
                    self.sub_adaptive(&a_bits, &b_bits, adaptive_known.as_ref())
                } else {
                    // Extend B before complementing it: zero-extending !B would
                    // turn the implicit high one bits of two's complement into zero.
                    let width = a_bits.len().max(b_bits.len());
                    let b_inv: Vec<AigLit> = (0..width)
                        .map(|i| b_bits.get(i).copied().unwrap_or(AigLit::FALSE).not())
                        .collect();
                    // A - B = A + (!B) + 1
                    self.add_ripple_carry_adder(&a_bits, &b_inv, AigLit::TRUE)
                }
            }
            DagOp::Eq(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                vec![self.add_eq(&a_bits, &b_bits)]
            }
            DagOp::Neq(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                vec![self.add_neq(&a_bits, &b_bits)]
            }
            DagOp::Ult(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                let lit = if adaptive_enabled {
                    self.add_ult_adaptive(&a_bits, &b_bits)
                } else {
                    self.add_ult(&a_bits, &b_bits)
                };
                vec![lit]
            }
            DagOp::Ule(a, b) => {
                // a <= b  ≡  !(b < a)
                let b_bits = bits_of(&self.dag_lowered, b);
                let a_bits = bits_of(&self.dag_lowered, a);
                let lit = if adaptive_enabled {
                    self.add_ult_adaptive(&b_bits, &a_bits)
                } else {
                    self.add_ult(&b_bits, &a_bits)
                };
                vec![lit.not()]
            }
            DagOp::Slt(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if a_bits.len() != b_bits.len() {
                    self.note_unsupported(format!(
                        "Slt operands have different widths: {} and {} bits",
                        a_bits.len(),
                        b_bits.len()
                    ));
                    self.fresh_bits(1)
                } else {
                    let lit = if adaptive_enabled {
                        self.add_slt_adaptive(&a_bits, &b_bits)
                    } else {
                        self.add_slt(&a_bits, &b_bits)
                    };
                    vec![lit]
                }
            }
            DagOp::Sle(a, b) => {
                // a <=_s b  ≡  !(b <_s a)
                let b_bits = bits_of(&self.dag_lowered, b);
                let a_bits = bits_of(&self.dag_lowered, a);
                if b_bits.len() != a_bits.len() {
                    self.note_unsupported(format!(
                        "Slt operands have different widths: {} and {} bits",
                        b_bits.len(),
                        a_bits.len()
                    ));
                    let fresh = self.fresh_bits(1);
                    vec![fresh[0].not()]
                } else {
                    let lit = if adaptive_enabled {
                        self.add_slt_adaptive(&b_bits, &a_bits)
                    } else {
                        self.add_slt(&b_bits, &a_bits)
                    };
                    vec![lit.not()]
                }
            }
            DagOp::Sgt(a, b) => {
                // a >_s b  ≡  b <_s a
                let b_bits = bits_of(&self.dag_lowered, b);
                let a_bits = bits_of(&self.dag_lowered, a);
                if b_bits.len() != a_bits.len() {
                    self.note_unsupported(format!(
                        "Slt operands have different widths: {} and {} bits",
                        b_bits.len(),
                        a_bits.len()
                    ));
                    self.fresh_bits(1)
                } else {
                    let lit = if adaptive_enabled {
                        self.add_slt_adaptive(&b_bits, &a_bits)
                    } else {
                        self.add_slt(&b_bits, &a_bits)
                    };
                    vec![lit]
                }
            }
            DagOp::Shl(a, b) | DagOp::Lshr(a, b) | DagOp::Ashr(a, b) => {
                let kind = match op {
                    DagOp::Shl(..) => ShiftKind::Left,
                    DagOp::Lshr(..) => ShiftKind::LogicalRight,
                    _ => ShiftKind::ArithmeticRight,
                };
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_width = sort_bit_width(&self.expr_dag.node(b).sort);
                if a_bits.len() != b_width as usize {
                    self.note_unsupported(format!(
                        "shift amount width {b_width} differs from value width {}",
                        a_bits.len()
                    ));
                    self.fresh_bits(a_bits.len().max(1))
                } else if let DagOp::Const { val, size } = self.expr_dag.node(b).op {
                    let amount = if size >= 64 {
                        val
                    } else {
                        val & ((1u64 << size) - 1)
                    };
                    Self::shift_by_constant(&a_bits, amount, kind)
                } else {
                    let amount = bits_of(&self.dag_lowered, b);
                    self.add_shift(&a_bits, &amount, kind)
                }
            }
            DagOp::Extract {
                expr: inner,
                lsb,
                size,
            } => {
                let bits = bits_of(&self.dag_lowered, inner);
                let Some(end) = lsb.checked_add(size) else {
                    self.note_unsupported("Extract width overflow".to_string());
                    return self.fresh_bits(size.max(1) as usize);
                };
                if size == 0 || end as usize > bits.len() {
                    self.note_unsupported("Extract outside source bit width".to_string());
                    return self.fresh_bits(size.max(1) as usize);
                }
                bits[lsb as usize..end as usize].to_vec()
            }
            DagOp::Concat(a, b) => {
                // Concat(a, b): b is the low bits, a is the high bits
                let mut out = bits_of(&self.dag_lowered, b);
                out.extend(bits_of(&self.dag_lowered, a));
                out
            }
            DagOp::FNeg(a) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let mut out = self.float_operand_bits(a_bits);
                if let Some(sign) = out.last_mut() {
                    *sign = sign.not();
                }
                out
            }
            DagOp::FAbs(a) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let mut out = self.float_operand_bits(a_bits);
                if let Some(sign) = out.last_mut() {
                    *sign = AigLit::FALSE;
                }
                out
            }
            DagOp::FIsNan(a) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let bits = self.float_operand_bits(a_bits);
                vec![self.add_float_is_nan(&bits)]
            }
            DagOp::FEq(a, b) | DagOp::FNeq(a, b) | DagOp::FLt(a, b) | DagOp::FLe(a, b) => {
                let a = self.float_operand_bits(bits_of(&self.dag_lowered, a));
                let b = self.float_operand_bits(bits_of(&self.dag_lowered, b));
                if a.len() != b.len() || FloatLayout::from_width(a.len() as u32).is_none() {
                    self.note_unsupported(
                        "float predicate operand formats differ or are unsupported".into(),
                    );
                    return self.fresh_bits(1);
                }
                let (equal, less) = self.float_compare(&a, &b);
                let result = match op {
                    DagOp::FEq(..) => equal,
                    DagOp::FNeq(..) => equal.not(),
                    DagOp::FLe(..) => self.add_or(less, equal),
                    _ => less,
                };
                vec![result]
            }
            DagOp::FAdd(a, b) | DagOp::FSub(a, b) | DagOp::FMul(a, b) | DagOp::FDiv(a, b) => {
                let a = self.float_operand_bits(bits_of(&self.dag_lowered, a));
                let b = self.float_operand_bits(bits_of(&self.dag_lowered, b));
                let Some(layout) =
                    FloatLayout::from_width(a.len() as u32).filter(|_| a.len() == b.len())
                else {
                    self.note_unsupported("unsupported/mismatched FP arithmetic operands".into());
                    return self.fresh_bits(a.len().max(b.len()).max(1));
                };
                let op = match op {
                    DagOp::FAdd(..) => fp::BinaryOp::Add,
                    DagOp::FSub(..) => fp::BinaryOp::Sub,
                    DagOp::FMul(..) => fp::BinaryOp::Mul,
                    _ => fp::BinaryOp::Div,
                };
                self.fp_binary(layout, &a, &b, op)
            }
            DagOp::FpEval {
                op,
                mode,
                a,
                b,
                c,
                flags,
            } => {
                let mode = bits_of(&self.dag_lowered, mode);
                let aa = bits_of(&self.dag_lowered, a);
                let out_width = if flags {
                    5
                } else {
                    sort_bit_width(&self.expr_dag.node(id).sort).clamp(1, 128) as usize
                };
                if mode.len() != 3
                    || op.operands() != 1 + usize::from(b.is_some()) + usize::from(c.is_some())
                {
                    self.note_unsupported("invalid FpEval mode or arity".into());
                    return self.fresh_bits(out_width);
                }
                let result = match op {
                    FpOperation::Convert(c) => self.fp_convert_mode(&aa, c, &mode),
                    _ => {
                        let Some(layout) = FloatLayout::from_width(aa.len() as u32) else {
                            self.note_unsupported("invalid FpEval width".into());
                            return self.fresh_bits(out_width);
                        };
                        if let (Some(b), Some(c)) = (b, c) {
                            let bb = bits_of(&self.dag_lowered, b);
                            let cc = bits_of(&self.dag_lowered, c);
                            if bb.len() != aa.len() || cc.len() != aa.len() {
                                self.note_unsupported("mismatched FpEval widths".into());
                                return self.fresh_bits(out_width);
                            }
                            self.fp_fma(layout, &aa, &bb, &cc, &mode)
                        } else if let Some(b) = b {
                            let bb = bits_of(&self.dag_lowered, b);
                            if bb.len() != aa.len() {
                                self.note_unsupported("mismatched FpEval widths".into());
                                return self.fresh_bits(out_width);
                            }
                            match op {
                                FpOperation::Rem => self.fp_rem(layout, &aa, &bb),
                                FpOperation::Min | FpOperation::Max => {
                                    self.fp_minmax(layout, &aa, &bb, matches!(op, FpOperation::Max))
                                }
                                _ => {
                                    let binary = match op {
                                        FpOperation::Add => fp::BinaryOp::Add,
                                        FpOperation::Sub => fp::BinaryOp::Sub,
                                        FpOperation::Mul => fp::BinaryOp::Mul,
                                        _ => fp::BinaryOp::Div,
                                    };
                                    self.fp_binary_mode(layout, &aa, &bb, binary, &mode)
                                }
                            }
                        } else if matches!(op, FpOperation::RoundToIntegral) {
                            self.fp_round_to_integral(layout, &aa, &mode)
                        } else {
                            self.fp_sqrt_mode(layout, &aa, &mode)
                        }
                    }
                };
                if flags {
                    result.flags.to_vec()
                } else {
                    result.value
                }
            }
            DagOp::FpBitcast(a, to_float) => {
                let bits = bits_of(&self.dag_lowered, a);
                let valid = match (&self.expr_dag.node(a).sort, to_float) {
                    (Sort::BitVector(w), true) | (Sort::Float(w), false) => {
                        FloatLayout::from_width(*w).is_some()
                    }
                    _ => false,
                };
                if !valid {
                    self.note_unsupported("invalid FP bitcast sort".into());
                    return self.fresh_bits(bits.len().max(1));
                }
                bits
            }
            DagOp::FConvert(a, conversion) => {
                let bits = bits_of(&self.dag_lowered, a);
                self.fp_convert(&bits, conversion)
            }
            DagOp::FSqrt(a) => {
                let bits = self.float_operand_bits(bits_of(&self.dag_lowered, a));
                let Some(layout) = FloatLayout::from_width(bits.len() as u32) else {
                    return self.fresh_bits(bits.len().max(1));
                };
                self.fp_sqrt(layout, &bits)
            }
            DagOp::Mul(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if adaptive_enabled {
                    self.mul_adaptive(&a_bits, &b_bits)
                } else {
                    self.add_multiplier(&a_bits, &b_bits)
                }
            }
            DagOp::Udiv(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                self.add_udiv_urem(&a_bits, &b_bits).0
            }
            DagOp::Urem(a, b) => {
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                self.add_udiv_urem(&a_bits, &b_bits).1
            }
            DagOp::Sdiv(a, b) | DagOp::Srem(a, b) | DagOp::Smod(a, b) => {
                let kind = match op {
                    DagOp::Sdiv(..) => SignedDivision::Quotient,
                    DagOp::Srem(..) => SignedDivision::Remainder,
                    _ => SignedDivision::Modulus,
                };
                let a_bits = bits_of(&self.dag_lowered, a);
                let b_bits = bits_of(&self.dag_lowered, b);
                if a_bits.len() != b_bits.len() {
                    self.note_unsupported(format!(
                        "signed division operands have different widths: {} and {} bits",
                        a_bits.len(),
                        b_bits.len()
                    ));
                    self.fresh_bits(a_bits.len().max(b_bits.len()).max(1))
                } else {
                    self.add_signed_division(&a_bits, &b_bits, kind)
                }
            }
            DagOp::Ite { cond, t, f } => {
                let c_bits = bits_of(&self.dag_lowered, cond);
                let t_bits = bits_of(&self.dag_lowered, t);
                let f_bits = bits_of(&self.dag_lowered, f);
                if c_bits.len() != 1 {
                    self.note_unsupported(format!("Ite with a {}-bit condition", c_bits.len()));
                }
                let c = c_bits.first().copied().unwrap_or(AigLit::FALSE);
                let width = t_bits.len().max(f_bits.len());
                (0..width)
                    .map(|i| {
                        let then_bit = t_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                        let else_bit = f_bits.get(i).copied().unwrap_or(AigLit::FALSE);
                        self.add_ite(c, then_bit, else_bit)
                    })
                    .collect()
            }
            DagOp::Const { .. } | DagOp::Var { .. } | DagOp::ArrayStore { .. } => {
                unreachable!("leaf/short-circuit nodes finish directly in Phase::Enter")
            }
        }
    }
}
