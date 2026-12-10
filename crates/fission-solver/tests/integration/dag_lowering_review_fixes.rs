//! Regressions for the review of the bounded DAG lowering (#1277 / PR #1414).

use fission_solver::aig::{AigManager, LoweringBudget};
use fission_solver::{EvalTermination, SatResult, Solver, SymExpr, UnknownReason};

fn opaque_sum(a: &SymExpr, b: &SymExpr) -> SymExpr {
    SymExpr::new_eq(
        SymExpr::FAdd(Box::new(a.clone()), Box::new(b.clone())),
        SymExpr::new_const(0, 32),
    )
}

/// `FAdd(x, y)` and `FAdd(y, x)` are different DAG nodes with the *same*
/// unsupported message. The global note list is deduplicated, so the second
/// node used to be cached with no notes at all; once a query drained the
/// list, reusing it lowered to free bits with nothing marking them, and a
/// later `check_sat` answered `Sat` about a constraint it never encoded.
#[test]
fn cached_node_whose_note_was_deduplicated_still_raises_it() {
    let x = SymExpr::new_float_var("x", 32);
    let y = SymExpr::new_float_var("y", 32);
    let either = SymExpr::Or(Box::new(opaque_sum(&x, &y)), Box::new(opaque_sum(&y, &x)));

    let mut solver = Solver::new();
    let report = solver.eval_detailed(&either, 2);
    assert!(
        matches!(
            report.termination,
            EvalTermination::Unknown(UnknownReason::Unsupported(_))
        ),
        "{:?}",
        report.termination
    );

    solver.assert(opaque_sum(&y, &x));
    solver.assert(SymExpr::Eq(Box::new(x.clone()), Box::new(y.clone())));
    let verdict = solver.check_sat().unwrap();
    assert_eq!(
        verdict,
        SatResult::Unknown,
        "an unencoded float arithmetic must keep the answer Unknown"
    );
    assert!(matches!(
        solver.last_unknown(),
        Some(UnknownReason::Unsupported(_))
    ));
}

/// The same hole through the extra-assumption path, which drains notes with
/// `take_unsupported` after every lowered constraint.
#[test]
fn cached_node_note_survives_extra_assumption_drain() {
    let x = SymExpr::new_float_var("x", 32);
    let y = SymExpr::new_float_var("y", 32);
    let mut solver = Solver::new();

    let first = [opaque_sum(&x, &y), opaque_sum(&y, &x)];
    assert_eq!(
        solver.check_sat_with_oracle(None, &first[..1]).unwrap(),
        SatResult::Unknown
    );
    assert_eq!(
        solver.check_sat_with_oracle(None, &first[1..]).unwrap(),
        SatResult::Unknown,
        "the second comparison shares its message with the first"
    );
    // Hit both from the cache now that the list is empty.
    assert_eq!(
        solver.check_sat_with_oracle(None, &first[1..]).unwrap(),
        SatResult::Unknown
    );
}

fn small_query_budget() -> LoweringBudget {
    LoweringBudget {
        max_unique_nodes: 100,
        max_aig_nodes: 4_000,
        ..LoweringBudget::default()
    }
}

/// Budgets bound one lowering call. A manager that lowers many independent
/// expressions over its lifetime must not run out of a budget that no single
/// expression comes near.
#[test]
fn lowering_budgets_are_per_call_not_per_manager_lifetime() {
    let mut aig = AigManager::new();
    aig.set_lowering_budget(small_query_budget());
    for k in 0..400 {
        let a = SymExpr::new_var(&format!("a{k}"), 8);
        let b = SymExpr::new_var(&format!("b{k}"), 8);
        let q = SymExpr::Ult(Box::new(a), Box::new(b));
        let bits = aig.lower_expr(&q);
        assert_eq!(bits.len(), 1);
        assert!(
            aig.unsupported().is_empty(),
            "query {k} exhausted a per-call budget it is far below: {:?}",
            aig.unsupported()
        );
    }
    assert!(aig.lowering_stats().budget_exceeded.is_none());
    assert!(aig.dag_node_count() > 100 && aig.node_count() > 4_000);
}

/// A single call that does exceed the budget still fails closed.
#[test]
fn a_single_call_over_its_budget_is_still_unsupported() {
    let mut aig = AigManager::new();
    aig.set_lowering_budget(LoweringBudget {
        max_unique_nodes: 4,
        ..LoweringBudget::default()
    });
    let a = SymExpr::new_var("a", 8);
    let b = SymExpr::new_var("b", 8);
    let c = SymExpr::new_var("c", 8);
    let q = SymExpr::Ult(
        Box::new(SymExpr::Xor(Box::new(a), Box::new(b))),
        Box::new(c),
    );
    aig.lower_expr(&q);
    assert!(aig.lowering_stats().budget_exceeded.is_some());
    assert!(!aig.unsupported().is_empty());
}

/// The same through `Solver`: many queries on one solver, the budget set
/// through the solver and kept across a backend rebuild.
#[test]
fn long_lived_solver_does_not_degrade_to_unknown() {
    let mut solver = Solver::new();
    solver.set_lowering_budget(small_query_budget());
    for k in 0..300 {
        let a = SymExpr::new_var(&format!("a{k}"), 8);
        let b = SymExpr::new_var(&format!("b{k}"), 8);
        let lt = SymExpr::Ult(Box::new(a.clone()), Box::new(b.clone()));
        let gt = SymExpr::Ult(Box::new(b), Box::new(a));
        assert_eq!(
            solver
                .check_sat_with_oracle(None, std::slice::from_ref(&lt))
                .unwrap(),
            SatResult::Sat,
            "query {k}: {:?}",
            solver.last_unknown()
        );
        assert_eq!(
            solver.check_sat_with_oracle(None, &[lt, gt]).unwrap(),
            SatResult::Unsat,
            "query {k}: {:?}",
            solver.last_unknown()
        );
        if k == 150 {
            // A rebuild must keep the configured budget.
            solver.assert(SymExpr::new_const(1, 1));
            solver.clear_assertions();
            assert_eq!(solver.lowering_budget(), small_query_budget());
        }
    }
}

/// Many selects over one array, each asserted as its own constraint, under a
/// budget no single assertion approaches.
#[test]
fn many_symbolic_selects_keep_their_verdict() {
    let mut solver = Solver::new();
    solver.set_lowering_budget(LoweringBudget {
        max_unique_nodes: 64,
        max_aig_nodes: 3_000,
        ..LoweringBudget::default()
    });
    let mem = SymExpr::new_array_var("mem", 8, 8);
    for k in 0..120u64 {
        let i = SymExpr::new_var(&format!("i{k}"), 8);
        let sel = SymExpr::ArraySelect {
            array: Box::new(mem.clone()),
            index: Box::new(i),
        };
        solver.assert(SymExpr::Eq(
            Box::new(sel),
            Box::new(SymExpr::new_const(k & 0xff, 8)),
        ));
    }
    assert_eq!(
        solver.check_sat().unwrap(),
        SatResult::Sat,
        "{:?}",
        solver.last_unknown()
    );
}

/// A capped array lemma set must not turn into a verdict: with lemmas
/// withheld a read can differ from a write it aliases.
#[test]
fn array_lemma_cap_makes_the_answer_unknown() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let i = SymExpr::new_var("i", 8);
    let j = SymExpr::new_var("j", 8);
    let v = SymExpr::new_var("v", 8);
    let stored = SymExpr::ArrayStore {
        array: Box::new(mem),
        index: Box::new(i.clone()),
        value: Box::new(v.clone()),
    };
    let read = SymExpr::ArraySelect {
        array: Box::new(stored),
        index: Box::new(j.clone()),
    };

    let mut solver = Solver::new();
    solver.set_max_array_lemmas(0);
    // i == j and v == 42 make read == 42, so `read != 42` is Unsat -- but only
    // through the read-over-write axiom the cap withholds.
    solver.assert(SymExpr::Eq(Box::new(i), Box::new(j)));
    solver.assert(SymExpr::Eq(
        Box::new(v),
        Box::new(SymExpr::new_const(42, 8)),
    ));
    solver.assert(SymExpr::Neq(
        Box::new(read),
        Box::new(SymExpr::new_const(42, 8)),
    ));
    let verdict = solver.check_sat().unwrap();
    assert_ne!(verdict, SatResult::Sat, "capped lemmas must not give Sat");
    assert_eq!(verdict, SatResult::Unknown);
    assert!(matches!(
        solver.last_unknown(),
        Some(UnknownReason::Unsupported(_))
    ));
}

/// Review repro at the default budgets: 500 symbolic selects asserted one by
/// one on a single solver, then a contradiction that needs functional
/// consistency across them (about 125,000 pairwise lemmas). It is `Unsat`;
/// a lifetime-wide budget made it `Unknown`. Slow in the debug profile, so
/// run it with `cargo nextest run --release -p fission-solver --run-ignored all`.
#[test]
#[ignore = "slow in debug: ~125k array lemmas; run with --release"]
fn five_hundred_symbolic_selects_at_default_budgets_stay_unsat() {
    let mut solver = Solver::new();
    let mem = SymExpr::new_array_var("mem", 16, 8);
    let idx: Vec<SymExpr> = (0..500)
        .map(|k| SymExpr::new_var(&format!("i{k}"), 16))
        .collect();
    for (k, i) in idx.iter().enumerate() {
        let sel = SymExpr::ArraySelect {
            array: Box::new(mem.clone()),
            index: Box::new(i.clone()),
        };
        solver.assert(SymExpr::Eq(
            Box::new(sel),
            Box::new(SymExpr::new_const((k % 2) as u64, 8)),
        ));
    }
    // Indices 0 and 2 read 0, index 1 reads 1: pinning i0 == i1 contradicts.
    solver.assert(SymExpr::Eq(
        Box::new(idx[0].clone()),
        Box::new(idx[1].clone()),
    ));
    let verdict = solver.check_sat().unwrap();
    assert_eq!(verdict, SatResult::Unsat, "{:?}", solver.last_unknown());
}
