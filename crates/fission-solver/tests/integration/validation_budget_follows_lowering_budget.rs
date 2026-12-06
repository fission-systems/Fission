//! A caller that raises the lowering budget is not refused by the fixed
//! validation limit that runs before lowering.

use fission_solver::aig::LoweringBudget;
use fission_solver::{SatResult, Solver, SymExpr, UnknownReason, ValidationError};

/// `x + x + ...` doubled 19 times as a *tree* (each level clones the last):
/// 2^20 - 1 nodes, just over the default 1M visit limit, with 20 unique DAG
/// nodes. For an 8-bit `x` it is `x << 19 = 0`, so `e != 0` is unsatisfiable.
fn doubled_tree_neq_zero() -> SymExpr {
    let mut e = SymExpr::new_var("x", 8);
    for _ in 0..19 {
        e = SymExpr::Add(Box::new(e.clone()), Box::new(e));
    }
    SymExpr::new_neq(e, SymExpr::new_const(0, 8))
}

#[test]
fn default_budget_still_refuses_a_tree_past_the_visit_limit() {
    let mut solver = Solver::new();
    solver.assert(doubled_tree_neq_zero());
    assert_eq!(solver.check_sat().expect("query"), SatResult::Unknown);
    assert!(matches!(
        solver.last_unknown(),
        Some(UnknownReason::InvalidExpression(errs))
            if errs.iter().any(|e| matches!(e, ValidationError::VisitBudgetExceeded { .. }))
    ));
}

#[test]
fn raised_lowering_budget_also_raises_the_validation_visit_limit() {
    let mut solver = Solver::new();
    solver.set_lowering_budget(LoweringBudget {
        max_expr_visits: 8_000_000,
        ..LoweringBudget::default()
    });
    solver.assert(doubled_tree_neq_zero());
    assert_eq!(solver.check_sat().expect("query"), SatResult::Unsat);
}

#[test]
fn raised_budget_survives_a_backend_rebuild() {
    let mut solver = Solver::new();
    solver.set_lowering_budget(LoweringBudget {
        max_expr_visits: 8_000_000,
        ..LoweringBudget::default()
    });
    let junk = SymExpr::new_var("junk", 1);
    solver.assert(junk.clone());
    // Clearing assertions rebuilds the backend (identity table included).
    solver.clear_assertions();
    solver.assert(doubled_tree_neq_zero());
    assert_eq!(solver.check_sat().expect("query"), SatResult::Unsat);
}

#[test]
fn a_small_lowering_budget_is_not_loosened_to_the_default() {
    let mut solver = Solver::new();
    solver.set_lowering_budget(LoweringBudget {
        max_expr_visits: 100,
        ..LoweringBudget::default()
    });
    solver.assert(doubled_tree_neq_zero());
    assert_eq!(solver.check_sat().expect("query"), SatResult::Unknown);
}
