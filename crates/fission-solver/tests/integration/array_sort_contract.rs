//! What the array theory may assume about the sorts it is handed.
//!
//! `Sort::Array` names an index width and an element width, and nothing
//! stops a caller building a store whose value is wider than the element, or
//! an array the theory writes no axioms for. SMT-LIB has neither term, so a
//! differential against another solver cannot reach them and there is no
//! definition to check a verdict against. What can be checked is that the
//! solver does not invent one: each of these used to come back with a
//! verdict, and each verdict was wrong.

use fission_solver::{SatResult, Solver, SymExpr};

fn select(array: &SymExpr, index: SymExpr) -> SymExpr {
    SymExpr::ArraySelect {
        array: Box::new(array.clone()),
        index: Box::new(index),
    }
}

fn store(array: &SymExpr, index: SymExpr, value: SymExpr) -> SymExpr {
    SymExpr::ArrayStore {
        array: Box::new(array.clone()),
        index: Box::new(index),
        value: Box::new(value),
    }
}

fn eq(a: SymExpr, b: SymExpr) -> SymExpr {
    SymExpr::Eq(Box::new(a), Box::new(b))
}

/// `v == 0x1234`, and some other slot of `store(a, 0, v)` reads zero. The
/// second assertion says nothing about `v`, so the two together have a
/// model whatever a store of sixteen bits into a byte is taken to mean. The
/// store axiom turned it into `v < 0x100` and the answer into UNSAT.
#[test]
fn a_store_wider_than_the_element_does_not_constrain_the_value() {
    let memory = SymExpr::new_array_var("m", 4, 8);
    let value = SymExpr::new_var("v", 16);
    let written = store(&memory, SymExpr::new_const(0, 4), value.clone());

    let mut solver = Solver::new();
    solver.assert(eq(value, SymExpr::new_const(0x1234, 16)));
    solver.assert(eq(
        select(&written, SymExpr::new_const(1, 4)),
        SymExpr::new_const(0, 8),
    ));
    assert_ne!(
        solver.check_sat().expect("check_sat"),
        SatResult::Unsat,
        "nothing here contradicts v == 0x1234"
    );
}

/// The same store with a value that fits is an ordinary read-over-write, and
/// has to stay decided: this is the control for the test above, which would
/// also pass if every array problem came back `Unknown`.
#[test]
fn a_store_of_the_element_width_is_still_decided() {
    let memory = SymExpr::new_array_var("m", 4, 8);
    let value = SymExpr::new_var("v", 8);
    let written = store(&memory, SymExpr::new_const(0, 4), value.clone());

    let mut solver = Solver::new();
    solver.assert(eq(value.clone(), SymExpr::new_const(0x34, 8)));
    solver.assert(eq(
        select(&written, SymExpr::new_const(1, 4)),
        SymExpr::new_const(0, 8),
    ));
    assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Sat);

    // And the read at the written slot is the value: asking for anything
    // else is a contradiction.
    let mut solver = Solver::new();
    solver.assert(eq(value, SymExpr::new_const(0x34, 8)));
    solver.assert(eq(
        select(&written, SymExpr::new_const(0, 4)),
        SymExpr::new_const(0x35, 8),
    ));
    assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Unsat);
}

/// The theory writes axioms only for arrays indexed by at most 64 bits. A
/// read of a wider-indexed array through a narrow index was still lowered as
/// if it had them -- free bits and no record of it -- so two reads at one
/// index could be told apart.
#[test]
fn a_read_of_an_array_the_theory_skips_is_not_a_verdict() {
    let memory = SymExpr::new_array_var("huge", 128, 8);
    let index = SymExpr::new_var("i", 8);
    let mut solver = Solver::new();
    solver.assert(SymExpr::Neq(
        Box::new(select(&memory, index.clone())),
        Box::new(select(
            &memory,
            SymExpr::Add(Box::new(index), Box::new(SymExpr::new_const(0, 8))),
        )),
    ));
    assert_eq!(
        solver.check_sat().expect("check_sat"),
        SatResult::Unknown,
        "a[i] != a[i + 0] has no model, and this solver has no axioms to know it"
    );
}

/// The control: the same question about an array the theory covers is
/// decided, and decided UNSAT.
#[test]
fn the_same_read_of_a_covered_array_is_refuted() {
    let memory = SymExpr::new_array_var("m", 64, 8);
    let index = SymExpr::new_var("i", 64);
    let mut solver = Solver::new();
    solver.assert(SymExpr::Neq(
        Box::new(select(&memory, index.clone())),
        Box::new(select(
            &memory,
            SymExpr::Add(Box::new(index), Box::new(SymExpr::new_const(0, 64))),
        )),
    ));
    assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Unsat);
}

#[test]
fn an_unsupported_array_assumption_does_not_change_later_queries() {
    let memory = SymExpr::new_array_var("m", 4, 8);
    let value = SymExpr::new_var("v", 16);
    let written = store(&memory, SymExpr::new_const(0, 4), value.clone());
    let unsupported = eq(
        select(&written, SymExpr::new_const(1, 4)),
        SymExpr::new_const(0, 8),
    );

    let mut solver = Solver::new();
    solver.assert(eq(value, SymExpr::new_const(0x1234, 16)));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    for _ in 0..2 {
        assert_eq!(
            solver
                .check_sat_with_oracle(None, std::slice::from_ref(&unsupported))
                .unwrap(),
            SatResult::Unknown
        );
        assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    }
    solver.assert(unsupported);
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
}

/// A query that is `Unknown` because of its own extra condition says why,
/// even though that reason is dropped afterwards so it cannot leak into the
/// next query. The control is the next query: decided, with no reason.
#[test]
fn an_unsupported_assumption_is_named_in_last_unknown() {
    use fission_solver::UnknownReason;
    let memory = SymExpr::new_array_var("m", 4, 8);
    let value = SymExpr::new_var("v", 16);
    let written = store(&memory, SymExpr::new_const(0, 4), value.clone());
    let unsupported = eq(
        select(&written, SymExpr::new_const(1, 4)),
        SymExpr::new_const(0, 8),
    );

    let mut solver = Solver::new();
    solver.assert(eq(value, SymExpr::new_const(0x1234, 16)));
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&unsupported))
            .unwrap(),
        SatResult::Unknown
    );
    match solver.last_unknown() {
        Some(UnknownReason::InvalidExpression(errs)) => assert!(
            errs.iter()
                .map(ToString::to_string)
                .any(|w| w.contains("ArrayStore")),
            "the reason names the wide store: {errs:?}"
        ),
        Some(UnknownReason::Unsupported(why)) => assert!(
            why.iter().any(|w| w.contains("ArrayStore")),
            "the reason names the wide store: {why:?}"
        ),
        other => panic!("expected InvalidExpression or Unsupported reason, got {other:?}"),
    }
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.last_unknown(), None);
}

// ── The AIG layer's own gap check ───────────────────────────────────────────
//
// `Solver` validates sorts before lowering, so the tests above are answered
// by validation and never reach `AigManager::array_axiom_gap_dag`. The AIG
// manager is a public entry point of its own, though, and its contract is
// the same: a read its axioms do not describe is recorded as unsupported,
// which is what turns the answer into `Unknown` for any caller that lowers
// through it directly.

fn aig_notes_for(read: &SymExpr) -> Vec<String> {
    let mut aig = fission_solver::aig::AigManager::new();
    aig.set_array_axioms_enabled(true);
    let _ = aig.lower_expr(read);
    aig.unsupported().to_vec()
}

#[test]
fn the_aig_layer_records_a_read_through_a_wide_store() {
    let memory = SymExpr::new_array_var("m", 4, 8);
    let written = store(&memory, SymExpr::new_const(0, 4), SymExpr::new_var("v", 16));
    let notes = aig_notes_for(&select(&written, SymExpr::new_const(1, 4)));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("ArrayStore value sort mismatch")),
        "the wide store is named: {notes:?}"
    );

    // Behind an `ite` the store is found too.
    let chosen = SymExpr::Ite {
        cond: Box::new(eq(SymExpr::new_var("c", 1), SymExpr::new_const(1, 1))),
        t: Box::new(memory.clone()),
        f: Box::new(written),
    };
    let notes = aig_notes_for(&select(&chosen, SymExpr::new_const(1, 4)));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("ArrayStore value sort mismatch")),
        "the store behind the ite is named: {notes:?}"
    );
}

#[test]
fn the_aig_layer_records_a_read_of_an_array_it_has_no_axioms_for() {
    let memory = SymExpr::new_array_var("huge", 128, 8);
    let notes = aig_notes_for(&select(&memory, SymExpr::new_var("i", 128)));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("ArraySelect over an array of sort")),
        "the uncovered array is named: {notes:?}"
    );
}

/// The control for the two tests above: reads the axioms describe, through
/// stores of the element width and through an `ite` of arrays, record
/// nothing -- not even "a term without array axioms", which is what an
/// `ite` the gap check did not look through would be called.
#[test]
fn the_aig_layer_records_nothing_for_a_covered_read() {
    let memory = SymExpr::new_array_var("m", 4, 8);
    let written = store(&memory, SymExpr::new_const(0, 4), SymExpr::new_var("v", 8));
    let other = store(&memory, SymExpr::new_const(2, 4), SymExpr::new_var("w", 8));
    let chosen = SymExpr::Ite {
        cond: Box::new(eq(SymExpr::new_var("c", 1), SymExpr::new_const(1, 1))),
        t: Box::new(written),
        f: Box::new(other),
    };
    let notes = aig_notes_for(&select(&chosen, SymExpr::new_const(1, 4)));
    assert!(notes.is_empty(), "a covered read is not a gap: {notes:?}");
}
