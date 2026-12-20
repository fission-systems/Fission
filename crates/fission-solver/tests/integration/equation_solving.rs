//! Word-level modular linear equation solving in the public solver API.

use fission_solver::equations::{solve_linear_equation, EquationOutcome};
use fission_solver::{ModelValue, SatResult, Solver, SymExpr};

fn b(expr: SymExpr) -> Box<SymExpr> {
    Box::new(expr)
}

fn c(value: u64, width: u32) -> SymExpr {
    SymExpr::new_const(value, width)
}

fn expected_result(sat: bool) -> SatResult {
    if sat {
        SatResult::Sat
    } else {
        SatResult::Unsat
    }
}

fn assert_satisfies(solver: &mut Solver, assertions: &[SymExpr]) {
    for assertion in assertions {
        assert_eq!(
            solver
                .eval_in_model(assertion)
                .unwrap_or_else(|| panic!("model does not evaluate {assertion:?}"))
                .raw_value(),
            1,
            "published model does not satisfy original assertion {assertion:?}"
        );
    }
}

#[test]
fn odd_inverse_and_gcd_solve_before_aig_lowering() {
    let x = SymExpr::new_var("eq_odd_x", 32);
    let equation = SymExpr::Eq(b(SymExpr::Mul(b(c(3, 32)), b(x.clone()))), b(c(15, 32)));
    let mut enabled = Solver::new();
    enabled.assert(equation.clone());
    assert_eq!(enabled.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(enabled.eval_in_model(&x), Some(ModelValue::Assigned(5)));
    assert_satisfies(&mut enabled, std::slice::from_ref(&equation));
    assert!(enabled.equation_stats().equations_normalized >= 1);
    assert!(enabled.equation_stats().solved_variables >= 1);
    let enabled_nodes = enabled.bv_theory().aig.node_count();

    let mut disabled = Solver::with_equation_solving_enabled(false);
    disabled.assert(equation);
    assert_eq!(disabled.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(disabled.equation_stats().equations_normalized, 0);
    assert!(enabled_nodes < disabled.bv_theory().aig.node_count());

    let impossible = SymExpr::Eq(b(SymExpr::Mul(b(c(6, 32)), b(x))), b(c(15, 32)));
    let mut contradiction = Solver::new();
    contradiction.assert(impossible.clone());
    assert_eq!(contradiction.check_sat().unwrap(), SatResult::Unsat);
    assert_eq!(contradiction.bv_theory().aig.node_count(), 0);
    assert!(contradiction.equation_stats().contradictions >= 1);
    let mut plain = Solver::with_equation_solving_enabled(false);
    plain.assert(impossible);
    assert_eq!(plain.check_sat().unwrap(), SatResult::Unsat);
    assert_eq!(plain.equation_stats().contradictions, 0);
}

#[test]
fn even_coefficient_low_bit_solutions_preserve_models() {
    let x = SymExpr::new_var("eq_even_x", 32);
    let equation = SymExpr::Eq(b(SymExpr::Mul(b(c(2, 32)), b(x.clone()))), b(c(6, 32)));
    let mut solver = Solver::new();
    solver.assert(equation.clone());
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    let value = solver.eval_in_model(&x).unwrap().raw_value();
    assert_eq!(value & ((1u64 << 31) - 1), 3);
    assert_satisfies(&mut solver, std::slice::from_ref(&equation));
    assert!(solver.equation_stats().equations_normalized >= 1);

    assert_eq!(
        solver
            .check_sat_with_oracle(None, &[SymExpr::Eq(b(x.clone()), b(c(0x8000_0003, 32)))],)
            .unwrap(),
        SatResult::Sat
    );
    assert_eq!(
        solver
            .check_sat_with_oracle(None, &[SymExpr::Eq(b(x), b(c(2, 32)))])
            .unwrap(),
        SatResult::Unsat
    );
    assert_eq!(
        solver.check_sat_with_oracle(None, &[]).unwrap(),
        SatResult::Sat
    );
}

#[test]
fn multi_variable_system_eliminates_and_reconstructs_models() {
    let x = SymExpr::new_var("eq_sys_x", 32);
    let y = SymExpr::new_var("eq_sys_y", 32);
    let assertions = vec![
        SymExpr::Eq(b(SymExpr::Add(b(x.clone()), b(y.clone()))), b(c(7, 32))),
        SymExpr::Eq(
            b(SymExpr::Add(
                b(SymExpr::Mul(b(c(2, 32)), b(x.clone()))),
                b(y.clone()),
            )),
            b(c(9, 32)),
        ),
    ];
    let mut enabled = Solver::new();
    for assertion in &assertions {
        enabled.assert(assertion.clone());
    }
    assert_eq!(enabled.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(enabled.eval_in_model(&x).unwrap().raw_value(), 2);
    assert_eq!(enabled.eval_in_model(&y).unwrap().raw_value(), 5);
    assert_satisfies(&mut enabled, &assertions);
    assert!(enabled.equation_stats().solved_variables >= 2);
    let enabled_nodes = enabled.bv_theory().aig.node_count();

    let mut disabled = Solver::with_equation_solving_enabled(false);
    for assertion in &assertions {
        disabled.assert(assertion.clone());
    }
    assert_eq!(disabled.check_sat().unwrap(), SatResult::Sat);
    assert!(enabled_nodes < disabled.bv_theory().aig.node_count());

    let contradictory = vec![
        SymExpr::Eq(b(SymExpr::Add(b(x.clone()), b(y.clone()))), b(c(1, 32))),
        SymExpr::Eq(b(SymExpr::Add(b(x), b(y))), b(c(2, 32))),
    ];
    let mut solver = Solver::new();
    for assertion in &contradictory {
        solver.assert(assertion.clone());
    }
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    assert!(solver.equation_stats().contradictions >= 1);
}

#[test]
fn scoped_equation_propagation_does_not_leak() {
    let x = SymExpr::new_var("eq_scope_x", 32);
    let y = SymExpr::new_var("eq_scope_y", 32);
    let persistent = SymExpr::Eq(b(SymExpr::Add(b(x.clone()), b(y.clone()))), b(c(7, 32)));
    let mut solver = Solver::new();
    solver.assert(persistent.clone());
    let assumption = SymExpr::Eq(
        b(SymExpr::Add(
            b(SymExpr::Mul(b(c(2, 32)), b(x.clone()))),
            b(y.clone()),
        )),
        b(c(9, 32)),
    );
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
    assert_eq!(solver.eval_in_model(&x).unwrap().raw_value(), 2);
    assert_eq!(solver.eval_in_model(&y).unwrap().raw_value(), 5);
    assert_satisfies(&mut solver, &[persistent.clone(), assumption]);
    assert_eq!(
        solver
            .check_sat_with_oracle(
                None,
                &[SymExpr::Eq(
                    b(SymExpr::Add(b(x.clone()), b(y))),
                    b(c(10, 32))
                )]
            )
            .unwrap(),
        SatResult::Unsat
    );
    assert_eq!(
        solver.check_sat_with_oracle(None, &[]).unwrap(),
        SatResult::Sat
    );
    assert_satisfies(&mut solver, std::slice::from_ref(&persistent));

    // Local assumption definitions disappear after the query and assertion
    // edits rebuild the persistent equation scope.
    solver.clear_assertions();
    solver.assert(SymExpr::Ult(b(x.clone()), b(c(4, 32))));
    assert_eq!(
        solver
            .check_sat_with_oracle(
                None,
                &[SymExpr::Eq(
                    b(SymExpr::Mul(b(c(3, 32)), b(x.clone()))),
                    b(c(15, 32))
                )]
            )
            .unwrap(),
        SatResult::Unsat
    );
    assert_eq!(
        solver
            .check_sat_with_oracle(
                None,
                &[SymExpr::Eq(
                    b(SymExpr::Mul(b(c(3, 32)), b(x.clone()))),
                    b(c(9, 32))
                )]
            )
            .unwrap(),
        SatResult::Sat
    );
    assert_eq!(solver.eval_in_model(&x).unwrap().raw_value(), 3);
}

#[test]
fn nonlinear_equation_specialization_preserves_models() {
    let x = SymExpr::new_var("eq_nl_x", 16);
    let y = SymExpr::new_var("eq_nl_y", 16);
    let original = SymExpr::Eq(
        b(SymExpr::Mul(
            b(SymExpr::Mul(b(x.clone()), b(y.clone()))),
            b(c(3, 16)),
        )),
        b(c(15, 16)),
    );
    let mut solver = Solver::new();
    solver.assert(original.clone());
    solver.assert(SymExpr::Eq(b(x.clone()), b(c(5, 16))));
    solver.assert(SymExpr::Eq(b(y.clone()), b(c(1, 16))));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.eval_in_model(&x).unwrap().raw_value(), 5);
    assert_eq!(solver.eval_in_model(&y).unwrap().raw_value(), 1);
    assert_satisfies(&mut solver, std::slice::from_ref(&original));
    assert!(solver.equation_stats().solved_relations >= 1);

    let even = SymExpr::Eq(
        b(SymExpr::Mul(
            b(SymExpr::Mul(b(x.clone()), b(y.clone()))),
            b(c(4, 16)),
        )),
        b(c(12, 16)),
    );
    let mut solver = Solver::new();
    solver.assert(even.clone());
    solver.assert(SymExpr::Eq(b(x.clone()), b(c(1, 16))));
    solver.assert(SymExpr::Eq(b(y.clone()), b(c(3, 16))));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_satisfies(&mut solver, std::slice::from_ref(&even));
}

#[test]
fn single_variable_equations_match_concrete_solvability_for_small_widths() {
    for width in 1..=3u32 {
        let limit = 1u64 << width;
        let x = SymExpr::new_var(&format!("eq_small_{width}"), width);
        for coefficient in 0..limit {
            for rhs in 0..limit {
                let equation = SymExpr::Eq(
                    b(SymExpr::Mul(b(c(coefficient, width)), b(x.clone()))),
                    b(c(rhs, width)),
                );
                let expected_sat = if coefficient == 0 {
                    rhs == 0
                } else {
                    let gcd = 1u64 << coefficient.trailing_zeros().min(width);
                    rhs % gcd == 0
                };
                for enabled in [true, false] {
                    let mut solver = Solver::with_equation_solving_enabled(enabled);
                    solver.assert(equation.clone());
                    let result = solver.check_sat().unwrap();
                    assert_eq!(
                        result,
                        expected_result(expected_sat),
                        "width={width} coeff={coefficient} rhs={rhs} enabled={enabled}"
                    );
                    if expected_sat {
                        assert_satisfies(&mut solver, std::slice::from_ref(&equation));
                    }
                }
            }
        }
    }
}

#[test]
fn conjunction_equations_solve_with_scoped_definitions() {
    let x = SymExpr::new_var("eq_and_x", 32);
    let conjunction = SymExpr::And(
        b(SymExpr::Eq(
            b(SymExpr::Mul(b(c(3, 32)), b(x.clone()))),
            b(c(15, 32)),
        )),
        b(SymExpr::Eq(b(x.clone()), b(c(5, 32)))),
    );
    let mut solver = Solver::new();
    solver.assert(conjunction);
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.eval_in_model(&x).unwrap().raw_value(), 5);

    let conflict = SymExpr::And(
        b(SymExpr::Eq(
            b(SymExpr::Mul(b(c(3, 32)), b(x.clone()))),
            b(c(15, 32)),
        )),
        b(SymExpr::Eq(b(x), b(c(6, 32)))),
    );
    let mut solver = Solver::new();
    solver.assert(conflict);
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
}

#[test]
fn small_solution_sets_match_concrete_enumeration_with_equation_solving_on_off() {
    type Predicate = Box<dyn Fn(u64, u64) -> bool>;
    let width = 3u32;
    let limit = 1u64 << width;
    let x = SymExpr::new_var("eq_enum_x", width);
    let y = SymExpr::new_var("eq_enum_y", width);
    let systems: Vec<(Vec<SymExpr>, Predicate)> = vec![
        (
            vec![SymExpr::Eq(
                b(SymExpr::Add(
                    b(SymExpr::Mul(b(c(3, width)), b(x.clone()))),
                    b(y.clone()),
                )),
                b(c(7, width)),
            )],
            Box::new(|x, y| (3 * x + y) & 7 == 7),
        ),
        (
            vec![SymExpr::Eq(
                b(SymExpr::Add(
                    b(SymExpr::Mul(b(c(2, width)), b(x.clone()))),
                    b(SymExpr::Mul(b(c(4, width)), b(y.clone()))),
                )),
                b(c(6, width)),
            )],
            Box::new(|x, y| (2 * x + 4 * y) & 7 == 6),
        ),
        (
            vec![SymExpr::Eq(
                b(SymExpr::Mul(
                    b(c(3, width)),
                    b(SymExpr::Mul(b(x.clone()), b(y.clone()))),
                )),
                b(c(7, width)),
            )],
            Box::new(|x, y| (3 * x * y) & 7 == 7),
        ),
        (
            vec![
                SymExpr::Eq(b(SymExpr::Add(b(x.clone()), b(y.clone()))), b(c(7, width))),
                SymExpr::Eq(
                    b(SymExpr::Add(
                        b(SymExpr::Mul(b(c(2, width)), b(x.clone()))),
                        b(y.clone()),
                    )),
                    b(c(5, width)),
                ),
            ],
            Box::new(|x, y| ((x + y) & 7 == 7) && ((2 * x + y) & 7 == 5)),
        ),
    ];
    for (system, predicate) in &systems {
        for xv in 0..limit {
            for yv in 0..limit {
                let expected = predicate(xv, yv);
                let pins = [
                    SymExpr::Eq(b(x.clone()), b(c(xv, width))),
                    SymExpr::Eq(b(y.clone()), b(c(yv, width))),
                ];
                for enabled in [true, false] {
                    let mut solver = Solver::with_equation_solving_enabled(enabled);
                    for assertion in system {
                        solver.assert(assertion.clone());
                    }
                    for pin in &pins {
                        solver.assert(pin.clone());
                    }
                    assert_eq!(
                        solver.check_sat().unwrap(),
                        expected_result(expected),
                        "x={xv} y={yv} enabled={enabled} system={system:?}"
                    );
                    if expected && enabled {
                        assert_satisfies(&mut solver, system);
                    }
                }
            }
        }
    }
}

fn check_solution_class(x: &SymExpr, width: u32, a: u64, rhs: u64) {
    let equation = SymExpr::Eq(
        b(SymExpr::Mul(b(c(a, width)), b(x.clone()))),
        b(c(rhs, width)),
    );
    let result = solve_linear_equation(&equation);
    let limit = 1u64 << width;
    let solutions: Vec<_> = (0..limit).filter(|v| a * v % limit == rhs).collect();
    if solutions.is_empty() || solutions.len() == limit as usize {
        assert_eq!(result, EquationOutcome::Trivial(!solutions.is_empty()));
        return;
    }
    let EquationOutcome::Solved(solution) = result else {
        panic!("expected a proper solution class for {equation:?}, got {result:?}");
    };
    let n = solution.normalized_width;
    assert!((1..=width).contains(&n));
    assert_eq!(solution.substitution().is_some(), n == width);
    let lhs = if n == width {
        x.clone()
    } else {
        SymExpr::Extract {
            expr: b(x.clone()),
            lsb: 0,
            size: n,
        }
    };
    assert_eq!(solution.lhs, lhs);
    assert_eq!(solution.rhs, c(solutions[0], n));
    // The constructor masks to n bits. A narrower class could otherwise
    // omit representatives below the first concrete solution in this test.
    assert!(solutions[0] < (1u64 << n), "{equation:?}");
    let class: Vec<_> = (solutions[0]..limit).step_by(1usize << n).collect();
    assert_eq!(class, solutions, "{equation:?}");
}

#[test]
fn every_small_solution_class_matches_direct_enumeration() {
    for width in 1..=5 {
        let x = SymExpr::new_var("eq_class", width);
        let limit = 1u64 << width;
        for (a, rhs) in (0..limit).flat_map(|a| (0..limit).map(move |rhs| (a, rhs))) {
            check_solution_class(&x, width, a, rhs);
        }
    }
}
