use fission_solver::{SatResult, Solver, SymExpr};

#[test]
fn eval_returns_compound_expression_values() {
    let x = SymExpr::new_var("x", 4);
    let expression = SymExpr::Add(Box::new(x.clone()), Box::new(SymExpr::new_const(1, 4)));

    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(Box::new(x), Box::new(SymExpr::new_const(2, 4))));

    assert_eq!(solver.eval(&expression, 1), vec![3]);
}

#[test]
fn eval_enumerates_distinct_compound_values() {
    let x = SymExpr::new_var("x", 2);
    let expression = SymExpr::Add(Box::new(x), Box::new(SymExpr::new_const(1, 2)));

    let mut solver = Solver::new();
    let values = solver.eval(&expression, 4);

    assert_eq!(values.len(), 4);
    let mut sorted = values;
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 4);
}

#[test]
fn min_and_max_use_the_expression_bit_width() {
    let x = SymExpr::new_var("x", 8);
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(200, 8)),
    ));

    assert_eq!(solver.min(&x), Some(200));

    let x = SymExpr::new_var("x", 8);
    let mut max_solver = Solver::new();
    max_solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(200, 8)),
    ));
    assert_eq!(max_solver.max(&x), Some(200));
}

#[test]
fn unsatisfiable_assumption_probes_do_not_leak_into_later_queries() {
    let x = SymExpr::new_var("x", 4);
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(2, 4)),
    ));

    assert!(!solver.satisfiable(&[SymExpr::Ult(
        Box::new(SymExpr::new_const(3, 4)),
        Box::new(x.clone()),
    )]));
    assert!(solver.satisfiable(&[SymExpr::Ult(
        Box::new(SymExpr::new_const(1, 4)),
        Box::new(x),
    )]));
}

#[test]
fn aig_constant_assumptions_do_not_allocate_cnf_variables() {
    let x = SymExpr::new_var("x", 4);
    // Construct these directly so AST-level constructor folding cannot turn
    // them into literal Const nodes. The AIG layer must discover the constants.
    let tautology = SymExpr::Eq(Box::new(x.clone()), Box::new(x.clone()));
    let contradiction = SymExpr::Neq(Box::new(x.clone()), Box::new(x));

    let mut solver = Solver::new();

    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&tautology))
            .unwrap(),
        SatResult::Sat
    );
    assert_eq!(solver.bv_theory().cnf.get_cnf_var_for_aig(0), 0);

    assert_eq!(
        solver
            .check_sat_with_oracle(None, &[contradiction])
            .unwrap(),
        SatResult::Unsat
    );
    assert_eq!(solver.bv_theory().cnf.get_cnf_var_for_aig(0), 0);

    // Constant model evaluation must keep using the AIG literal itself rather
    // than an unrelated SAT assignment for the reserved constant node. Model
    // evaluation needs a current model, so publish one first.
    assert_eq!(
        solver.check_sat_with_oracle(None, &[tautology]).unwrap(),
        SatResult::Sat
    );
    assert_eq!(
        solver.eval_in_model(&SymExpr::new_const(0, 4)),
        Some(fission_solver::ModelValue::Assigned(0))
    );
    assert_eq!(
        solver.eval_in_model(&SymExpr::new_const(0xf, 4)),
        Some(fission_solver::ModelValue::Assigned(0xf))
    );
}

#[test]
fn eval_zero_requests_no_values() {
    let expression = SymExpr::new_const(7, 8);
    let mut solver = Solver::new();

    assert!(solver.eval(&expression, 0).is_empty());
}

#[test]
fn maximum_includes_the_unsigned_domain_endpoint() {
    for width in [1, 2, 4, 8, 16, 32, 64] {
        let mut solver = Solver::new();
        let id = solver.register_var(format!("endpoint_{width}"), width);
        let value = solver.nodes()[&id].clone();
        let expected = if width == 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        assert_eq!(solver.max(&value), Some(expected), "width {width}");
        assert_eq!(solver.bv_theory().cnf.get_cnf_var_for_aig(0), 0);
    }
}

#[test]
fn extrema_match_every_small_unsigned_interval() {
    for width in 1..=4 {
        let domain_max = (1u64 << width) - 1;
        for lower in 0..=domain_max {
            for upper in lower..=domain_max {
                let mut solver = Solver::new();
                let id = solver.register_var("interval".to_string(), width);
                let value = solver.nodes()[&id].clone();
                solver.assert(SymExpr::Ule(
                    Box::new(SymExpr::new_const(lower, width)),
                    Box::new(value.clone()),
                ));
                solver.assert(SymExpr::Ule(
                    Box::new(value.clone()),
                    Box::new(SymExpr::new_const(upper, width)),
                ));
                assert_eq!(
                    solver.min(&value),
                    Some(lower),
                    "min {width} bits [{lower}, {upper}]"
                );
                assert_eq!(
                    solver.max(&value),
                    Some(upper),
                    "max {width} bits [{lower}, {upper}]"
                );
                assert_eq!(
                    solver.min(&value),
                    Some(lower),
                    "query isolation {width} bits [{lower}, {upper}]"
                );
                assert_eq!(solver.bv_theory().cnf.get_cnf_var_for_aig(0), 0);
            }
        }
    }
}

#[test]
fn extrema_keep_unsat_and_unknown_distinct_from_values() {
    let mut solver = Solver::new();
    let id = solver.register_var("empty".to_string(), 8);
    let value = solver.nodes()[&id].clone();
    solver.assert(SymExpr::new_const(0, 1));
    assert_eq!(solver.max(&value), None);
    assert_eq!(solver.min(&value), None);

    let mut solver = Solver::new();
    let value = SymExpr::Slt(
        Box::new(SymExpr::new_var("narrow", 8)),
        Box::new(SymExpr::new_var("wide", 16)),
    );
    assert_eq!(solver.max(&value), None);
    assert_eq!(solver.min(&value), None);
}

#[test]
fn sat_then_unsat_and_budget_unknown_invalidate_prior_model() {
    use fission_solver::{AbsentModelReason, ModelLookup, ModelValue, UnknownReason};

    let mut solver = Solver::new();
    let id = solver.register_var("x".to_string(), 8);
    let x = solver.nodes()[&id].clone();
    solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(5, 8)),
    ));

    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.get_value(id), Some(5));
    assert_eq!(
        solver.get_model_value(id),
        ModelLookup::Value(ModelValue::Assigned(5))
    );
    let snapshot = solver
        .published_model()
        .expect("SAT query publishes snapshot")
        .clone();
    assert_eq!(snapshot.query_epoch, 1);
    assert_eq!(snapshot.get_value(id), Some(5));

    // SAT -> UNSAT must immediately clear both `get_value` and `solver.model`.
    assert_eq!(
        solver
            .check_sat_with_oracle(
                None,
                &[SymExpr::Neq(
                    Box::new(x.clone()),
                    Box::new(SymExpr::new_const(5, 8))
                )]
            )
            .unwrap(),
        SatResult::Unsat
    );
    assert_eq!(solver.get_value(id), None);
    assert_eq!(
        solver.get_model_value(id),
        ModelLookup::Absent(AbsentModelReason::NoPublishedModel)
    );
    assert!(solver.model().is_empty());
    assert!(solver.published_model().is_none());
    // Immutable snapshot previously retained by caller remains intact.
    assert_eq!(snapshot.get_value(id), Some(5));

    // Re-publish SAT model on fresh context, then hit ConflictBudget Unknown on a
    // non-trivial multiplication formula.
    let mut b_solver = Solver::new();
    let bid = b_solver.register_var("k".to_string(), 6);
    let m = SymExpr::new_var("m", 6);
    let k = b_solver.nodes()[&bid].clone();
    assert_eq!(b_solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(b_solver.get_value(bid), Some(0));

    let non_comm = SymExpr::Neq(
        Box::new(SymExpr::Mul(Box::new(k.clone()), Box::new(m.clone()))),
        Box::new(SymExpr::Mul(Box::new(m), Box::new(k))),
    );
    b_solver.set_conflict_budget(Some(10));
    let verdict = b_solver.check_sat_with_oracle(None, &[non_comm]).unwrap();
    assert_eq!(verdict, SatResult::Unknown);
    assert_eq!(
        b_solver.last_unknown(),
        Some(&UnknownReason::ConflictBudget)
    );
    assert_eq!(b_solver.get_value(bid), None);
    assert!(b_solver.model().is_empty());
    assert!(b_solver.published_model().is_none());
}

#[test]
fn oracle_refinement_exhaustion_publishes_no_candidate_model() {
    use fission_solver::{MemoryOracle, UnknownReason};

    struct AdversarialOracle;
    impl MemoryOracle for AdversarialOracle {
        fn read_concrete(&self, _space_id: u64, addr: u64) -> Option<u8> {
            // Always disagrees with `mem[idx] == idx` on the low byte.
            Some((addr as u8) ^ 1)
        }
    }

    let mut solver = Solver::new();
    let idx_id = solver.register_var("idx".to_string(), 16);
    let idx = solver.nodes()[&idx_id].clone();
    let mem = SymExpr::new_array_var("space_1", 16, 8);
    let sel = SymExpr::ArraySelect {
        array: Box::new(mem),
        index: Box::new(idx.clone()),
    };
    let idx_low = SymExpr::Extract {
        expr: Box::new(idx),
        lsb: 0,
        size: 8,
    };
    solver.assert(SymExpr::Eq(Box::new(sel), Box::new(idx_low)));

    let verdict = solver
        .check_sat_with_oracle(Some(&AdversarialOracle), &[])
        .unwrap();
    assert_eq!(verdict, SatResult::Unknown);
    assert_eq!(
        solver.last_unknown(),
        Some(&UnknownReason::OracleRefinement)
    );
    assert_eq!(solver.get_value(idx_id), None);
    assert!(solver.model().is_empty());
    assert!(solver.published_model().is_none());
}

#[test]
fn assertion_mutations_and_assigned_vs_default_completion_are_explicit() {
    use fission_solver::{ast::Sort, AbsentModelReason, ModelLookup, ModelValue};

    let mut solver = Solver::new();
    let c_id = solver.register_var("constrained".to_string(), 8);
    let f_id = solver.register_var("free".to_string(), 8);
    let mut nested = SymExpr::new_array_var("nested", 64, 8);
    if let SymExpr::Var { sort, .. } = &mut nested {
        *sort = Sort::Array {
            domain: Box::new(Sort::BitVector(64)),
            range: Box::new(Sort::Array {
                domain: Box::new(Sort::BitVector(32)),
                range: Box::new(Sort::BitVector(8)),
            }),
        };
    }
    let n_id = solver.register_node(nested);

    let c = solver.nodes()[&c_id].clone();
    solver.assert(SymExpr::Eq(
        Box::new(c.clone()),
        Box::new(SymExpr::new_const(9, 8)),
    ));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

    assert_eq!(
        solver.get_model_value(c_id),
        ModelLookup::Value(ModelValue::Assigned(9))
    );
    assert_eq!(solver.get_assigned_value(c_id), Some(9));
    assert_eq!(
        solver.get_model_value(f_id),
        ModelLookup::Value(ModelValue::DefaultCompleted(0))
    );
    assert_eq!(solver.get_assigned_value(f_id), None);
    assert_eq!(solver.get_value(f_id), Some(0));
    assert_eq!(
        solver.get_model_value(n_id),
        ModelLookup::Absent(AbsentModelReason::UnextractableSortOrWidth)
    );
    assert_eq!(
        solver.get_model_value(u32::MAX - 1),
        ModelLookup::Absent(AbsentModelReason::UnregisteredNode)
    );

    // Any change to the assertion list invalidates stale readers.
    solver.assert(SymExpr::Eq(
        Box::new(c.clone()),
        Box::new(SymExpr::new_const(1, 8)),
    ));
    assert_eq!(solver.get_value(c_id), None);
    assert_eq!(
        solver.get_model_value(c_id),
        ModelLookup::Absent(AbsentModelReason::AssertionsModified)
    );
    assert!(solver.published_model().is_none());

    // Solving now refutes the contradiction cleanly.
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    assert!(solver.model().is_empty());

    // Calling `assert` directly also clears any active model immediately.
    let mut solver2 = Solver::new();
    let v_id = solver2.register_var("v".to_string(), 8);
    let v = solver2.nodes()[&v_id].clone();
    solver2.assert(SymExpr::Eq(
        Box::new(v.clone()),
        Box::new(SymExpr::new_const(3, 8)),
    ));
    assert_eq!(solver2.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver2.get_value(v_id), Some(3));
    solver2.assert(SymExpr::Eq(Box::new(v), Box::new(SymExpr::new_const(4, 8))));
    assert_eq!(solver2.get_value(v_id), None);
    assert!(solver2.model().is_empty());
}

#[test]
fn temporary_unsupported_eval_does_not_poison_subsequent_supported_queries() {
    use fission_solver::EvalTermination;

    let mut solver = Solver::new();
    let x_id = solver.register_var("x".to_string(), 8);
    let x = solver.nodes()[&x_id].clone();
    solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(42, 8)),
    ));

    // 1. Temporary unsupported float expression in `eval`.
    let temp_fp = SymExpr::FAdd(
        Box::new(SymExpr::new_float_var("a", 32)),
        Box::new(SymExpr::new_float_var("b", 32)),
    );
    let report_fp = solver.eval_detailed(&temp_fp, 1);
    assert!(report_fp.values.is_empty());
    assert!(!report_fp.base_satisfiable);
    assert!(matches!(report_fp.termination, EvalTermination::Unknown(_)));
    assert!(solver.bv_theory().unsupported().is_empty());

    // 2. Temporary unsupported wide (>64-bit) variable in `eval` and `min`/`max`.
    let temp_wide = SymExpr::new_var("temp_wide", 128);
    assert!(solver.eval(&temp_wide, 1).is_empty());
    assert_eq!(solver.min(&temp_wide), None);
    assert_eq!(solver.max(&temp_wide), None);
    assert!(solver.bv_theory().unsupported().is_empty());

    // 3. Subsequent supported queries remain completely unaffected.
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.get_value(x_id), Some(42));
    let ok = solver.eval_detailed(&x, 2);
    assert_eq!(ok.values, vec![42]);
    assert_eq!(ok.termination, EvalTermination::Exhausted);
    assert!(ok.base_satisfiable);

    // 4. Persistent unsupported assertion STILL taints all subsequent queries.
    solver.assert(SymExpr::Eq(Box::new(temp_fp.clone()), Box::new(temp_fp)));
    assert!(!solver.bv_theory().unsupported().is_empty());
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
    assert!(solver.eval(&x, 1).is_empty());
}

#[test]
fn eval_detailed_distinguishes_zero_limit_exhausted_and_budget_unknown() {
    use fission_solver::{EvalTermination, UnknownReason};

    let mut solver = Solver::new();
    let x_id = solver.register_var("x".to_string(), 2);
    let x = solver.nodes()[&x_id].clone();

    let zero = solver.eval_detailed(&x, 0);
    assert!(zero.values.is_empty());
    assert_eq!(zero.termination, EvalTermination::ZeroRequested);
    assert!(!zero.base_satisfiable);

    let limited = solver.eval_detailed(&x, 2);
    assert_eq!(limited.values.len(), 2);
    assert_eq!(limited.termination, EvalTermination::LimitReached);
    assert!(limited.base_satisfiable);
    assert_eq!(limited.witnesses.len(), 2);
    // On an unconstrained variable, the first probe has `cnf_var == 0`
    // (default-completed 0), whereas adding `x != 0` forces CNF assignment on
    // subsequent probes (`exact == true`).
    assert!(!limited.witnesses[0].exact);
    assert!(limited.witnesses[1].exact);
    assert_ne!(
        limited.witnesses[0].query_epoch,
        limited.witnesses[1].query_epoch
    );

    let full = solver.eval_detailed(&x, 8);
    assert_eq!(full.values.len(), 4);
    assert_eq!(full.termination, EvalTermination::Exhausted);
    assert!(full.base_satisfiable);
    // Enumeration ended via refuted exclusion (`Unsat`), so no stale probe
    // model may remain published afterward.
    assert_eq!(solver.get_value(x_id), None);
    assert!(solver.model().is_empty());

    // When `y` is constrained before enumeration, iteration 0 itself is exact.
    let mut c_solver = Solver::new();
    let y_id = c_solver.register_var("y".to_string(), 4);
    let y = c_solver.nodes()[&y_id].clone();
    c_solver.assert(SymExpr::Eq(
        Box::new(y.clone()),
        Box::new(SymExpr::new_const(3, 4)),
    ));
    let exact_report = c_solver.eval_detailed(&y, 2);
    assert_eq!(exact_report.values, vec![3]);
    assert_eq!(exact_report.termination, EvalTermination::Exhausted);
    assert_eq!(exact_report.witnesses.len(), 1);
    assert!(exact_report.witnesses[0].exact);

    // Incomplete enumeration on Unknown (conflict budget exhausted) must report
    // `Unknown(ConflictBudget)` rather than `Exhausted`.
    let mut b_solver = Solver::new();
    let k = SymExpr::new_var("k", 6);
    let m = SymExpr::new_var("m", 6);
    b_solver.assert(SymExpr::Neq(
        Box::new(SymExpr::Mul(Box::new(k.clone()), Box::new(m.clone()))),
        Box::new(SymExpr::Mul(Box::new(m), Box::new(k.clone()))),
    ));
    b_solver.set_conflict_budget(Some(10));
    let timed = b_solver.eval_detailed(&k, 4);
    assert_eq!(
        timed.termination,
        EvalTermination::Unknown(UnknownReason::ConflictBudget)
    );
    assert!(!timed.base_satisfiable);

    // Genuine UNSAT context reports `Exhausted` with `base_satisfiable: false`.
    solver.assert(SymExpr::new_const(0, 1));
    let unsat = solver.eval_detailed(&x, 4);
    assert!(unsat.values.is_empty());
    assert_eq!(unsat.termination, EvalTermination::Exhausted);
    assert!(!unsat.base_satisfiable);
}

#[test]
fn partially_unsupported_sat_does_not_publish_candidate_model() {
    use fission_solver::UnknownReason;

    let mut solver = Solver::new();
    let x_id = solver.register_var("x".to_string(), 8);
    let x = solver.nodes()[&x_id].clone();
    solver.assert(SymExpr::Eq(Box::new(x), Box::new(SymExpr::new_const(5, 8))));

    // Combining a satisfiable constraint with an unsupported float operation
    // makes `bv_theory.unsupported()` non-empty even when the SAT core runs.
    let fp = SymExpr::FAdd(
        Box::new(SymExpr::new_float_var("a", 32)),
        Box::new(SymExpr::new_float_var("b", 32)),
    );
    solver.assert(SymExpr::Eq(Box::new(fp.clone()), Box::new(fp)));

    assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
    assert!(matches!(
        solver.last_unknown(),
        Some(UnknownReason::Unsupported(_))
    ));
    assert_eq!(solver.get_value(x_id), None);
    assert!(solver.model().is_empty());
    assert!(solver.published_model().is_none());
}

/// A model read of something lowering cannot encode is no value at all, and
/// the note it raised belongs to that read only: the problem itself stays
/// decided, and other reads still answer.
#[test]
fn an_unencodable_model_read_answers_nothing_and_leaves_nothing_behind() {
    use fission_solver::ModelValue;
    let x = SymExpr::new_var("x", 8);
    let f = SymExpr::new_float_var("f", 32);
    let g = SymExpr::new_float_var("g", 32);
    let sum = SymExpr::FAdd(Box::new(f), Box::new(g));

    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(7, 8)),
    ));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    for _ in 0..2 {
        assert_eq!(solver.eval_in_model(&sum), None, "symbolic float sum");
        assert_eq!(solver.eval_in_model(&x), Some(ModelValue::Assigned(7)));
        let report = solver.eval_detailed(&sum, 2);
        assert!(report.values.is_empty(), "{report:?}");
        assert_eq!(solver.eval(&x, 2), vec![7]);
        assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
        assert_eq!(solver.last_unknown(), None);
    }
}

/// A registered array read is part of the model, like a variable: after `Sat`
/// its value is the one the assertions forced.
#[test]
fn a_registered_array_read_has_its_value_in_the_model() {
    use fission_solver::solver::{ModelLookup, ModelValue};
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let index = SymExpr::new_var("i", 8);
    let read = SymExpr::ArraySelect {
        array: Box::new(mem),
        index: Box::new(index.clone()),
    };
    let mut solver = Solver::new();
    let read_id = solver.register_node(read.clone());
    solver.assert(SymExpr::new_eq(index, SymExpr::new_const(3, 8)));
    solver.assert(SymExpr::new_eq(read, SymExpr::new_const(0x5a, 8)));
    assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Sat);
    assert_eq!(
        solver.get_model_value(read_id),
        ModelLookup::Value(ModelValue::Assigned(0x5a))
    );
}

/// An extract may end exactly at the source's top bit, and may be the whole
/// source; one past it is refused.
#[test]
fn an_extract_reaches_up_to_the_top_bit_and_no_further() {
    let x = SymExpr::new_var("x", 8);
    let mut solver = Solver::new();
    solver.assert(SymExpr::new_eq(x.clone(), SymExpr::new_const(0xA5, 8)));
    let extract = |lsb, size| SymExpr::Extract {
        expr: Box::new(x.clone()),
        lsb,
        size,
    };
    assert_eq!(solver.eval(&extract(4, 4), 2), [0xA]);
    assert_eq!(solver.eval(&extract(0, 8), 2), [0xA5]);
    assert_eq!(solver.eval(&extract(7, 1), 2), [1]);
    assert_eq!(solver.eval(&extract(0, 4), 2), [0x5]);
    assert!(
        solver.eval(&extract(5, 4), 2).is_empty(),
        "bits 5..9 of an 8-bit value"
    );
}

fn select(array: SymExpr, index: SymExpr) -> SymExpr {
    SymExpr::ArraySelect {
        array: Box::new(array),
        index: Box::new(index),
    }
}

fn store(array: SymExpr, index: SymExpr, value: SymExpr) -> SymExpr {
    SymExpr::ArrayStore {
        array: Box::new(array),
        index: Box::new(index),
        value: Box::new(value),
    }
}

/// After `Sat`, every view of the model agrees on a forced value.
#[test]
fn every_view_of_a_model_reports_the_forced_value() {
    use fission_solver::sat::LBool;
    use fission_solver::solver::{ModelLookup, ModelValue};
    let x = SymExpr::new_var("x", 8);
    let mut solver = Solver::new();
    let id = solver.register_node(x.clone());
    solver.assert(SymExpr::new_eq(x.clone(), SymExpr::new_const(0x5a, 8)));
    assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Sat);
    assert_eq!(
        solver.get_model_value(id),
        ModelLookup::Value(ModelValue::Assigned(0x5a))
    );
    assert_eq!(solver.model().get(&id), Some(&0x5a));
    let published = solver.published_model().expect("a model after Sat");
    assert_eq!(
        published.get_model_value(id),
        Some(ModelValue::Assigned(0x5a))
    );
    assert!(ModelValue::Assigned(0).is_assigned());
    assert!(!ModelValue::DefaultCompleted(0x5a).is_assigned());
    assert!(
        (1..=64).any(|v| solver.sat().get_var_value(v) != LBool::Undef),
        "the SAT core the solver exposes is the one it solved with"
    );
}

/// Array reads in a query's own assumptions get their axioms too.
#[test]
fn array_axioms_hold_for_query_assumptions_and_evaluation() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let i = SymExpr::new_var("i", 8);
    let v = SymExpr::new_var("v", 8);
    let read = select(store(mem.clone(), i.clone(), v.clone()), i.clone());
    let mut solver = Solver::new();
    solver.assert(SymExpr::new_eq(v.clone(), SymExpr::new_const(7, 8)));
    let same = SymExpr::Eq(Box::new(read.clone()), Box::new(v.clone()));
    let differs = SymExpr::Neq(Box::new(read.clone()), Box::new(v.clone()));
    assert_eq!(
        solver.check_sat_with_oracle(None, &[same]).unwrap(),
        SatResult::Sat
    );
    assert_eq!(
        solver.check_sat_with_oracle(None, &[differs]).unwrap(),
        SatResult::Unsat
    );
    assert_eq!(solver.eval(&read, 2), [7]);
    assert!(solver.array_theory().select_terms().count() > 0);
}

/// A read through an `ite` of arrays reads the chosen array.
#[test]
fn a_read_through_an_array_ite_reads_the_chosen_branch() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let i = SymExpr::new_var("i", 8);
    let c = SymExpr::new_var("c", 1);
    let chosen = SymExpr::Ite {
        cond: Box::new(c.clone()),
        t: Box::new(store(mem.clone(), i.clone(), SymExpr::new_const(1, 8))),
        f: Box::new(store(mem, i.clone(), SymExpr::new_const(2, 8))),
    };
    let read = select(chosen, i);
    for (value, want) in [
        (1, SatResult::Sat),
        (2, SatResult::Sat),
        (3, SatResult::Unsat),
    ] {
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_eq(read.clone(), SymExpr::new_const(value, 8)));
        assert_eq!(solver.check_sat().unwrap(), want, "read == {value}");
    }
    let mut solver = Solver::new();
    solver.assert(SymExpr::new_eq(c, SymExpr::new_const(1, 1)));
    solver.assert(SymExpr::new_eq(read, SymExpr::new_const(2, 8)));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
}

/// The array lemma cap survives the backend rebuild an edit causes.
#[test]
fn the_array_lemma_cap_survives_a_rebuild() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let (i, v) = (SymExpr::new_var("i", 8), SymExpr::new_var("v", 8));
    let differs = SymExpr::Neq(
        Box::new(select(store(mem, i.clone(), v.clone()), i)),
        Box::new(v),
    );
    let mut solver = Solver::new();
    solver.set_max_array_lemmas(0);
    solver.assert(differs.clone());
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
    solver.replace_assertion(0, differs);
    assert_eq!(
        solver.check_sat().unwrap(),
        SatResult::Unknown,
        "after a rebuild"
    );
}

/// An array is not a value: evaluating one is refused as ill-formed.
#[test]
fn evaluating_an_array_is_an_invalid_expression() {
    use fission_solver::solver::UnknownReason;
    let mut solver = Solver::new();
    solver.assert(SymExpr::new_eq(
        SymExpr::new_var("x", 8),
        SymExpr::new_const(1, 8),
    ));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert!(solver
        .eval(&SymExpr::new_array_var("mem", 8, 8), 2)
        .is_empty());
    assert!(
        matches!(
            solver.last_unknown(),
            Some(UnknownReason::InvalidExpression(_))
        ),
        "{:?}",
        solver.last_unknown()
    );
}

#[test]
fn queries_are_validated_with_the_assertions() {
    let mut solver = Solver::new();
    let x8 = SymExpr::Var {
        id: 7_200_001,
        name: "x".into(),
        sort: fission_solver::Sort::BitVector(8),
    };
    let x4 = SymExpr::Var {
        id: 7_200_001,
        name: "x".into(),
        sort: fission_solver::Sort::BitVector(4),
    };
    solver.assert(SymExpr::new_eq(x8.clone(), SymExpr::new_const(1, 8)));
    let summary = solver.validate_assertions().expect("well formed");
    assert_eq!(summary.vars.len(), 1);
    assert!(!summary.has_arrays);
    let clash = SymExpr::new_eq(x4, SymExpr::new_const(1, 4));
    assert!(solver.validate_query(&[clash]).is_err());
    let fine = SymExpr::new_eq(x8, SymExpr::new_const(2, 8));
    assert_eq!(
        solver
            .validate_query(&[fine])
            .expect("well formed")
            .vars
            .len(),
        1
    );
}

/// A registered value wider than the u64 model cannot be read back; the
/// reason names its width, and the rest of the model is unaffected.
#[test]
fn a_registered_value_wider_than_64_bits_is_reported_not_read() {
    use fission_solver::solver::{AbsentModelReason, ModelLookup};
    let wide = SymExpr::new_var("wide", 100);
    let x = SymExpr::new_var("x", 8);
    let mut solver = Solver::new();
    let wide_id = solver.register_node(wide);
    let x_id = solver.register_node(x.clone());
    solver.assert(SymExpr::new_eq(x, SymExpr::new_const(3, 8)));
    let result = solver.check_sat().expect("check_sat");
    let notes = solver.bv_theory().unsupported().to_vec();
    assert!(
        notes
            .iter()
            .any(|n| n == "cannot extract a 100-bit value into the u64 model"),
        "{result:?} {notes:?}"
    );
    if result == SatResult::Sat {
        assert_eq!(solver.get_assigned_value(x_id), Some(3));
        assert!(matches!(
            solver.get_model_value(wide_id),
            ModelLookup::Absent(AbsentModelReason::UnextractableSortOrWidth)
        ));
    }
}

/// Once the assertions are refuted, loading more clauses fails at once. The
/// second enumeration below loads the gates the first one lowered, meets that
/// refutation before any search, and must still report a complete, empty
/// enumeration rather than `Unknown`.
#[test]
fn eval_detailed_after_a_refuted_load_is_exhausted() {
    use fission_solver::EvalTermination;
    let x = SymExpr::new_var("x", 1);
    let y = SymExpr::new_var("y", 1);
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(1, 1)),
    ));
    solver.assert(SymExpr::Eq(
        Box::new(x.clone()),
        Box::new(SymExpr::new_const(0, 1)),
    ));
    let gates = SymExpr::Xor(
        Box::new(SymExpr::And(Box::new(x.clone()), Box::new(y.clone()))),
        Box::new(y),
    );
    for round in 0..3 {
        let report = solver.eval_detailed(&gates, 4);
        assert!(report.values.is_empty(), "round {round}");
        assert_eq!(
            report.termination,
            EvalTermination::Exhausted,
            "round {round}"
        );
        assert!(!report.base_satisfiable, "round {round}");
        assert!(solver.last_unknown().is_none(), "round {round}");
    }
}

/// An expression that reads an array brings its read-over-write lemmas in,
/// and the values it enumerates follow them.
#[test]
fn eval_detailed_enumerates_an_array_read() {
    use fission_solver::EvalTermination;
    let a = SymExpr::new_array_var("a", 8, 8);
    let i = SymExpr::new_var("i", 8);
    let store = SymExpr::ArrayStore {
        array: Box::new(a.clone()),
        index: Box::new(SymExpr::new_const(3, 8)),
        value: Box::new(SymExpr::new_const(42, 8)),
    };
    let read = SymExpr::ArraySelect {
        array: Box::new(store),
        index: Box::new(i.clone()),
    };
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(Box::new(i), Box::new(SymExpr::new_const(3, 8))));
    let report = solver.eval_detailed(&read, 4);
    assert_eq!(report.values, vec![42]);
    assert_eq!(report.termination, EvalTermination::Exhausted);
    assert!(report.base_satisfiable);
}
