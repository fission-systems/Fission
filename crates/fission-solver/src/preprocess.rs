//! Conservative, opt-in preprocessing of complete scalar BV queries.
//!
//! A direct, asserted equation between a BV variable and an equal-width
//! constant pins that variable. Retain every original pin assertion so
//! models and contradictory pins are preserved; substitute into other pure
//! BV expressions before AIG lowering. FP and array expressions are left
//! untouched, including unspecified FP conversion outcomes and array reads.
//! No assumptions from a previous query are retained.

use std::collections::BTreeMap;

use crate::ast::{Sort, SymExpr, SymNodeId, MAX_BITVECTOR_WIDTH};
use crate::validate::{validate_assertions, ValidationError};

/// A preprocessed query and diagnostic counters.
#[derive(Debug)]
pub struct PreprocessedBvQuery {
    pub assertions: Vec<SymExpr>,
    pub pins: usize,
    pub rewritten_assertions: usize,
    pub substitutions: usize,
}

fn constant_width(expr: &SymExpr) -> Option<u32> {
    match expr {
        SymExpr::Const { size, .. } if (1..=MAX_BITVECTOR_WIDTH).contains(size) => Some(*size),
        SymExpr::Concat(high, low) => constant_width(high)?
            .checked_add(constant_width(low)?)
            .filter(|width| *width <= MAX_BITVECTOR_WIDTH),
        _ => None,
    }
}

fn pin(expr: &SymExpr) -> Option<(SymNodeId, &SymExpr)> {
    let SymExpr::Eq(a, b) = expr else {
        return None;
    };
    fn orient<'a>(variable: &SymExpr, value: &'a SymExpr) -> Option<(SymNodeId, &'a SymExpr)> {
        let SymExpr::Var {
            id,
            sort: Sort::BitVector(width),
            ..
        } = variable
        else {
            return None;
        };
        (constant_width(value) == Some(*width)).then_some((*id, value))
    }
    orient(a, b).or_else(|| orient(b, a))
}

/// Return false if this is not a pure BV assertion or exceeds the substitution
/// budget. The caller discards that speculative clone, retaining the original.
fn substitute(
    root: &mut SymExpr,
    pins: &BTreeMap<SymNodeId, &SymExpr>,
    remaining: usize,
) -> Option<usize> {
    use SymExpr::*;
    let mut count = 0;
    let mut work = vec![root];
    while let Some(expr) = work.pop() {
        match expr {
            Const { .. } => {}
            Var {
                id,
                sort: Sort::BitVector(_),
                ..
            } => {
                if let Some(value) = pins.get(id) {
                    if count == remaining {
                        return None;
                    }
                    *expr = (**value).clone();
                    count += 1;
                }
            }
            Add(a, b)
            | Sub(a, b)
            | Mul(a, b)
            | Udiv(a, b)
            | Urem(a, b)
            | Sdiv(a, b)
            | Srem(a, b)
            | Smod(a, b)
            | And(a, b)
            | Or(a, b)
            | Xor(a, b)
            | Shl(a, b)
            | Lshr(a, b)
            | Ashr(a, b)
            | Eq(a, b)
            | Neq(a, b)
            | Ult(a, b)
            | Ule(a, b)
            | Slt(a, b)
            | Sle(a, b)
            | Sgt(a, b)
            | Concat(a, b) => {
                work.push(a.as_mut());
                work.push(b.as_mut());
            }
            Extract { expr, .. } => work.push(expr.as_mut()),
            Ite { cond, t, f } => {
                work.push(cond.as_mut());
                work.push(t.as_mut());
                work.push(f.as_mut());
            }
            // No transformation of FP, FP bitcasts, arrays or other theories.
            _ => return None,
        }
    }
    Some(count)
}

/// Rewrite a validated, complete query without changing its model projection.
/// Only equal-width constant pins at the assertion root are recognized.
/// Every pin stays asserted; no temporary assumption or invalid expression
/// can be converted to a proof by this pass.
pub fn preprocess_bv_assertions(
    assertions: &[SymExpr],
) -> Result<PreprocessedBvQuery, ValidationError> {
    validate_assertions(assertions)?;
    const MAX_SUBSTITUTIONS: usize = 16_384;
    let mut pins = BTreeMap::new();
    for assertion in assertions {
        if let Some((id, value)) = pin(assertion) {
            pins.entry(id).or_insert(value);
        }
    }
    let mut result = PreprocessedBvQuery {
        assertions: Vec::with_capacity(assertions.len()),
        pins: pins.len(),
        rewritten_assertions: 0,
        substitutions: 0,
    };
    for assertion in assertions {
        let mut rewritten = assertion.clone();
        if !pins.is_empty() && pin(assertion).is_none() {
            if let Some(count) = substitute(
                &mut rewritten,
                &pins,
                MAX_SUBSTITUTIONS - result.substitutions,
            ) {
                if count > 0 {
                    result.rewritten_assertions += 1;
                    result.substitutions += count;
                }
            } else {
                rewritten = assertion.clone();
            }
        }
        result.assertions.push(rewritten);
    }
    // Revalidation also checks resource/structural limits of the rewritten
    // tree; callers can keep the unchanged query if a limit is reached.
    validate_assertions(&result.assertions)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SatResult, Solver};

    #[test]
    fn pinned_multiplication_preserves_model_and_reduces_lowering() {
        let x = SymExpr::new_var("x", 32);
        let y = SymExpr::new_var("y", 32);
        let assertions = vec![
            SymExpr::Eq(Box::new(x.clone()), Box::new(SymExpr::new_const(3, 32))),
            SymExpr::Eq(Box::new(y.clone()), Box::new(SymExpr::new_const(2, 32))),
            SymExpr::Eq(
                Box::new(SymExpr::Mul(Box::new(x.clone()), Box::new(y.clone()))),
                Box::new(SymExpr::new_const(6, 32)),
            ),
        ];
        let prepared = preprocess_bv_assertions(&assertions).unwrap();
        assert_eq!(prepared.pins, 2);
        assert_eq!(prepared.substitutions, 2);
        assert_eq!(prepared.assertions[..2], assertions[..2]);
        let solve = |query: &[SymExpr]| {
            // Isolate the preprocessing pass from the solver's own word-level
            // equation solving, which can already fold the pinned original.
            let mut solver = Solver::with_equation_solving_enabled(false);
            let id = solver.register_node(x.clone());
            for assertion in query {
                solver.assert(assertion.clone());
            }
            assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
            assert_eq!(solver.get_value(id), Some(3));
            solver.bv_theory().aig.node_count()
        };
        assert!(solve(&prepared.assertions) < solve(&assertions));
    }

    #[test]
    fn conflicting_pins_and_non_bv_terms_are_not_eliminated() {
        let x = SymExpr::new_var("x", 8);
        let a = SymExpr::new_eq(x.clone(), SymExpr::new_const(1, 8));
        let b = SymExpr::new_eq(x.clone(), SymExpr::new_const(2, 8));
        let fp = SymExpr::FIsNan(Box::new(SymExpr::FpBitcast {
            expr: Box::new(SymExpr::Concat(
                Box::new(x),
                Box::new(SymExpr::new_const(0, 8)),
            )),
            to_float: true,
        }));
        let assertions = vec![a, b, fp];
        let prepared = preprocess_bv_assertions(&assertions).unwrap();
        assert_eq!(prepared.assertions, assertions);
        let mut solver = Solver::new();
        for assertion in prepared.assertions {
            solver.assert(assertion);
        }
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    }

    #[test]
    fn wide_constant_pins_keep_original_constraints() {
        let x = SymExpr::new_var("wide", 128);
        let value = SymExpr::Concat(
            Box::new(SymExpr::new_const(1, 64)),
            Box::new(SymExpr::new_const(2, 64)),
        );
        let assertions = vec![
            SymExpr::Eq(Box::new(x.clone()), Box::new(value.clone())),
            SymExpr::Eq(
                Box::new(SymExpr::Extract {
                    expr: Box::new(x),
                    lsb: 64,
                    size: 64,
                }),
                Box::new(SymExpr::new_const(1, 64)),
            ),
        ];
        let prepared = preprocess_bv_assertions(&assertions).unwrap();
        assert_eq!(prepared.pins, 1);
        assert_eq!(prepared.substitutions, 1);
        assert_eq!(prepared.assertions[0], assertions[0]);
    }
}
