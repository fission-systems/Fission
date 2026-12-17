//! Path-SAT Unsat prune quality: contradictory constraints → unsat stash.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::sym::SimulationManager;
use fission_emulator::sym::state::SimState;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_solver::SymExpr;

fn mini_emu() -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/linux_x64_hello_sys.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("fe")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emu");
    emu.apply_linux_image(info).expect("image");
    emu
}

/// Direct solver: Const false is UNSAT.
#[test]
fn path_sat_const_false_is_unsat() {
    let mut emu = mini_emu();
    let false_c = SymExpr::Const { val: 0, size: 1 };
    // Assert false as a path constraint via solver.assert then check_sat
    emu.solver.assert(false_c.clone());
    let sat = emu.solver.satisfiable(&[]);
    // After asserting false, should be unsat (or at least not proven sat for free)
    // Note: empty extra with false in assertions
    assert!(!sat, "asserting false must be unsat");
}

/// Manager path_sat: contradictory Eq(1,0) style constraint is unsat.
#[test]
fn path_sat_contradiction_via_manager() {
    let emu = mini_emu();
    // Build a constraint that is constantly false: Eq(Const(1), Const(0)) folded?
    let one = SymExpr::new_const(1, 1);
    let zero = SymExpr::new_const(0, 1);
    let bad = SymExpr::new_eq(one, zero);
    // new_eq on consts should fold to Const 0
    assert_eq!(bad, SymExpr::Const { val: 0, size: 1 });

    let ms = emu.state.clone();
    let mut mgr = SimulationManager::new(emu);
    let ok = mgr
        .emu
        .solver
        .satisfiable_with_oracle(std::slice::from_ref(&bad), Some(&ms));
    assert!(!ok, "Const 0 constraint must be unsat");

    // Also: true constraint is sat
    let good = SymExpr::Const { val: 1, size: 1 };
    let ok2 = mgr.emu.solver.satisfiable_with_oracle(&[good], Some(&ms));
    assert!(ok2, "Const 1 constraint must be sat");
}

/// Two forks with opposite concrete constants: one sat one unsat if constraints are const.
#[test]
fn path_sat_prune_keeps_sat_drops_const_false() {
    let emu = mini_emu();
    let ms = emu.state.clone();
    let mut mgr = SimulationManager::new(emu);

    let sat_c = SymExpr::Const { val: 1, size: 1 };
    let unsat_c = SymExpr::Const { val: 0, size: 1 };

    let base = SimState::new(0, 0x400000, ms.clone());
    let s_ok = base.with_constraint(sat_c, 1, 0x400010, ms.clone());
    let s_bad = base.with_constraint(unsat_c, 1, 0x400020, ms);

    let ok = mgr
        .emu
        .solver
        .satisfiable_with_oracle(&s_ok.history.constraints, Some(&s_ok.machine_state));
    let bad = mgr
        .emu
        .solver
        .satisfiable_with_oracle(&s_bad.history.constraints, Some(&s_bad.machine_state));
    assert!(ok);
    assert!(!bad);

    // Simulate prune classification
    let mut active = 0;
    let mut unsat = 0;
    for st in [s_ok, s_bad] {
        if mgr
            .emu
            .solver
            .satisfiable_with_oracle(&st.history.constraints, Some(&st.machine_state))
        {
            active += 1;
        } else {
            unsat += 1;
        }
    }
    assert_eq!(active, 1);
    assert_eq!(unsat, 1);
}

/// Free vars without contradictory constraints remain SAT (both forks kept).
#[test]
fn path_sat_free_vars_both_sat() {
    let mut emu = mini_emu();
    let x = SymExpr::new_var("x", 8);
    let zero = SymExpr::new_const(0, 8);
    // x == 0 is sat; x != 0 is also sat
    let eq0 = SymExpr::new_eq(x.clone(), zero.clone());
    let ne0 = SymExpr::new_neq(x, zero);
    let ms = emu.state.clone();
    assert!(emu.solver.satisfiable_with_oracle(&[eq0], Some(&ms)));
    assert!(emu.solver.satisfiable_with_oracle(&[ne0], Some(&ms)));
}

/// Symbolic `Eq(var, const)` is SAT and can be used as a path constraint.
#[test]
fn path_sat_eq_var_const_sat() {
    let mut emu = mini_emu();
    let x = SymExpr::new_var("path_x", 8);
    let five = SymExpr::new_const(5, 8);
    let eq = SymExpr::new_eq(x, five);
    // Must not fold to a const (x is symbolic).
    assert!(
        matches!(eq, SymExpr::Eq(_, _)),
        "expected symbolic Eq, got {eq:?}"
    );
    assert!(
        emu.solver.satisfiable(std::slice::from_ref(&eq)),
        "Eq(x, 5) must be SAT"
    );
}

/// Bit-blast AND of boolean constraints via AIG (path-condition conjunction).
fn aig_and_sat(constraints: &[SymExpr]) -> bool {
    use fission_solver::aig::AigManager;
    use fission_solver::cnf::CnfBuilder;
    use fission_solver::sat::SatSolver;

    if constraints.is_empty() {
        return true;
    }
    let mut aig = AigManager::new();
    let mut acc = aig.lower_expr(&constraints[0]);
    assert_eq!(acc.len(), 1, "constraint must be boolean");
    for c in constraints.iter().skip(1) {
        let b = aig.lower_expr(c);
        assert_eq!(b.len(), 1);
        acc = vec![aig.add_and(acc[0], b[0])];
    }
    let mut cnf = CnfBuilder::new();
    aig.to_cnf(&mut cnf);
    cnf.assert_lit(acc[0]);
    let mut sat = SatSolver::new();
    for clause in &cnf.clauses {
        if !sat.add_clause(clause.0.clone()) {
            return false;
        }
    }
    sat.solve()
}

/// `Eq(x, 5) ∧ Neq(x, 5)` is UNSAT (structural And(eq, !eq) → FALSE).
#[test]
fn path_sat_eq_and_neq_same_const_unsat() {
    let x = SymExpr::new_var("path_z", 8);
    let five = SymExpr::new_const(5, 8);
    let eq = SymExpr::new_eq(x.clone(), five.clone());
    let ne = SymExpr::new_neq(x, five);
    assert!(
        !aig_and_sat(&[eq, ne]),
        "Eq(x,5) ∧ Neq(x,5) must be UNSAT under AIG bit-blast"
    );
}

/// Two different path constraints on the same symbolic byte: sat vs unsat fork shape.
#[test]
fn path_sat_prune_eq_var_const_forks() {
    let x = SymExpr::new_var("fork_x", 8);
    let five = SymExpr::new_const(5, 8);
    let c_eq5 = SymExpr::new_eq(x.clone(), five.clone());
    let c_ne5 = SymExpr::new_neq(x, five);
    assert!(
        aig_and_sat(std::slice::from_ref(&c_eq5)),
        "x==5 path must be SAT"
    );
    assert!(
        !aig_and_sat(&[c_eq5, c_ne5]),
        "x==5 ∧ x!=5 path must be UNSAT (structural)"
    );
}

/// Solver high-level API: single Eq(var,const) SAT.
#[test]
fn path_sat_solver_eq_var_const_sat_api() {
    let mut emu = mini_emu();
    let x = SymExpr::new_var("api_x", 8);
    let five = SymExpr::new_const(5, 8);
    let eq = SymExpr::new_eq(x, five);
    assert!(matches!(eq, SymExpr::Eq(_, _)));
    assert!(emu.solver.satisfiable(&[eq]));
}

/// Multi-equality contradiction via CDCL BCP (watch polarity fixed in sat.rs).
#[test]
fn path_sat_eq_var_two_consts_contradiction() {
    let x = SymExpr::new_var("path_y", 8);
    let c1 = SymExpr::new_eq(x.clone(), SymExpr::new_const(5, 8));
    let c2 = SymExpr::new_eq(x, SymExpr::new_const(6, 8));
    assert!(!aig_and_sat(&[c1, c2]), "Eq(x,5) ∧ Eq(x,6) must be UNSAT");
}

/// A path the solver cannot decide is `Undecided`, not `Infeasible`.
///
/// `w == 5` beyond the supported bitvector width is satisfiable, but the
/// solver rejects that width and answers `Unknown`. The manager used to read the
/// boolean `satisfiable_with_oracle`, which is `false` for `Unknown`, and
/// filed this reachable path under `unsat`.
#[test]
fn path_feasibility_keeps_an_undecided_path_out_of_unsat() {
    use fission_emulator::sym::PathFeasibility;

    let emu = mini_emu();
    let ms = emu.state.clone();
    let mut mgr = SimulationManager::new(emu);
    let base = SimState::new(0, 0x400000, ms.clone());

    let unsupported = fission_solver::ast::MAX_BITVECTOR_WIDTH + 1;
    let wide = SymExpr::new_eq(
        SymExpr::new_var("w", unsupported),
        SymExpr::new_const(5, 64),
    );
    let undecided = base.with_constraint(wide, 1, 0x400010, ms.clone());
    // The boolean convenience cannot tell this apart from a proof.
    assert!(!mgr.emu.solver.satisfiable_with_oracle(
        &undecided.history.constraints,
        Some(&undecided.machine_state)
    ));
    match mgr.path_feasibility(&undecided) {
        PathFeasibility::Undecided(reason) => {
            assert!(
                reason.contains(&unsupported.to_string()),
                "reason names the width: {reason}"
            )
        }
        other => {
            panic!("a constraint outside the supported width must be undecided, got {other:?}")
        }
    }

    // A previously unsupported, now supported 128-bit value is feasible.
    let supported = base.with_constraint(
        SymExpr::new_eq(
            SymExpr::new_var("supported", 128),
            SymExpr::new_const(5, 64),
        ),
        1,
        0x400018,
        ms.clone(),
    );
    assert_eq!(mgr.path_feasibility(&supported), PathFeasibility::Feasible);
    // Controls: the same entry point still proves and refutes.
    let feasible =
        base.with_constraint(SymExpr::Const { val: 1, size: 1 }, 1, 0x400020, ms.clone());
    assert_eq!(mgr.path_feasibility(&feasible), PathFeasibility::Feasible);
    let infeasible = base.with_constraint(SymExpr::Const { val: 0, size: 1 }, 1, 0x400030, ms);
    assert_eq!(
        mgr.path_feasibility(&infeasible),
        PathFeasibility::Infeasible
    );
}

/// A spent conflict budget is `Undecided`, and the same query without a
/// budget is proved infeasible -- so the budget, not the formula, made it
/// undecided.
#[test]
fn path_feasibility_reports_a_spent_conflict_budget_as_undecided() {
    use fission_emulator::sym::PathFeasibility;

    let emu = mini_emu();
    let ms = emu.state.clone();
    let mut mgr = SimulationManager::new(emu);

    // 32749 is prime, so no x, y > 1 multiply to it in 16 bits... unless the
    // product wraps; bound both factors below 256 so it cannot. The prime
    // must stay below 255 * 255 = 65025: above it (65521, say) the factor
    // bounds alone refute the product, and bound propagation proves the
    // query infeasible without a single conflict, so no budget is spent.
    let x = SymExpr::new_var("x", 16);
    let y = SymExpr::new_var("y", 16);
    let constraints = [
        SymExpr::new_eq(
            SymExpr::Mul(Box::new(x.clone()), Box::new(y.clone())),
            SymExpr::new_const(32749, 16),
        ),
        SymExpr::new_ult(SymExpr::new_const(1, 16), x.clone()),
        SymExpr::new_ult(SymExpr::new_const(1, 16), y.clone()),
        SymExpr::new_ult(x, SymExpr::new_const(256, 16)),
        SymExpr::new_ult(y, SymExpr::new_const(256, 16)),
    ];
    let mut state = SimState::new(0, 0x400000, ms.clone());
    for constraint in constraints {
        state = state.with_constraint(constraint, 1, 0x400000, ms.clone());
    }

    mgr.emu.solver.set_conflict_budget(Some(1));
    match mgr.path_feasibility(&state) {
        PathFeasibility::Undecided(reason) => {
            assert!(reason.contains("ConflictBudget"), "reason: {reason}")
        }
        other => panic!("a spent budget must be undecided, got {other:?}"),
    }
    mgr.emu.solver.set_conflict_budget(None);
    assert_eq!(mgr.path_feasibility(&state), PathFeasibility::Infeasible);
}
