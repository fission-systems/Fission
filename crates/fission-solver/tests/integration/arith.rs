//! `Int` and free `Real` variables: linear arithmetic decided by the simplex
//! and branch-and-bound of [`fission_solver::arith`], with the Boolean
//! structure around it decided by the SAT core.
//!
//! The always-run tests pin verdicts, models (each is substituted back into
//! the script, exactly), the integer reasoning (tightening, branching,
//! `div`/`mod`/`to_int`), push/pop, and what is refused or `unknown`. The
//! ignored tests compare verdicts with z3 on random scripts and check our
//! models with z3 (`FISSION_Z3`).
use fission_solver::smtlib::run_script;

fn run(body: &str) -> Vec<String> {
    run_script(body).unwrap_or_else(|e| panic!("{e}\n{body}"))
}

fn verdict(body: &str) -> String {
    run(&format!("{body}\n(check-sat)")).remove(0)
}

fn refused(body: &str) -> String {
    run_script(&format!("{body}\n(check-sat)"))
        .expect_err(body)
        .message
}

const INT_XY: &str = "(declare-const x Int)(declare-const y Int)";
const REAL_XY: &str = "(declare-const x Real)(declare-const y Real)";

#[test]
fn real_bounds_are_exact_about_strictness() {
    let cases = [
        ("(assert (< x y))(assert (< y x))", "unsat"),
        ("(assert (<= x y))(assert (<= y x))", "sat"),
        (
            "(assert (<= x y))(assert (<= y x))(assert (distinct x y))",
            "unsat",
        ),
        ("(assert (< 0.0 x))(assert (< x 1.0))", "sat"),
        ("(assert (< 0.0 x))(assert (<= x 0.0))", "unsat"),
        (
            "(assert (<= 0.0 x))(assert (<= x 0.0))(assert (= x 0.0))",
            "sat",
        ),
        (
            "(assert (= (* 2 x) 1))(assert (= y (/ x 2)))(assert (> y 0.3))",
            "unsat",
        ),
        (
            "(assert (= (* 2 x) 1))(assert (= y (/ x 2)))(assert (> y 0.2))",
            "sat",
        ),
        (
            "(assert (> (+ x y) 10.0))(assert (< x 3.0))(assert (< y 7.0))",
            "unsat",
        ),
        (
            "(assert (>= (+ x y) 10.0))(assert (<= x 3.0))(assert (<= y 7.0))",
            "sat",
        ),
        (
            "(assert (= (+ x y) 1.0))(assert (= (- x y) 3.0))(assert (> x y))",
            "sat",
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(verdict(&format!("{REAL_XY}{body}")), expected, "{body}");
    }
}

#[test]
fn integer_reasoning_tightens_and_branches() {
    let cases = [
        // 2x + 2y = 1 has no integer solution (parity).
        ("(assert (= (+ (* 2 x) (* 2 y)) 1))", "unsat"),
        // 0 < x < 1 has none over Int, and plenty over Real.
        ("(assert (> x 0))(assert (< x 1))", "unsat"),
        // 3x + 5y = 1 has solutions, (2, -1).
        ("(assert (= (+ (* 3 x) (* 5 y)) 1))", "sat"),
        // Needs a branch: the relaxation's vertex is fractional.
        ("(assert (= (+ (* 3 x) (* 2 y)) 7))(assert (>= x 0))(assert (>= y 0))", "sat"),
        ("(assert (= (+ (* 3 x) (* 6 y)) 7))(assert (>= x 0))(assert (>= y 0))", "unsat"),
        ("(assert (>= (* 2 x) 3))(assert (<= (* 2 x) 3))", "unsat"),
        ("(assert (>= (* 2 x) 4))(assert (<= (* 2 x) 4))", "sat"),
        ("(assert (> x y))(assert (> y x))", "unsat"),
        ("(assert (> x y))(assert (< x (+ y 2)))", "sat"),
        ("(assert (> x y))(assert (< x (+ y 1)))", "unsat"),
        ("(assert (distinct x y 3))(assert (<= 3 x))(assert (<= x 4))(assert (<= 3 y))(assert (<= y 4))", "unsat"),
    ];
    for (body, expected) in cases {
        assert_eq!(verdict(&format!("{INT_XY}{body}")), expected, "{body}");
    }
}

#[test]
fn a_triangle_without_integer_points_needs_branching() {
    // Each is feasible over the reals and has no integer point; no single
    // constraint can be tightened to show it, so the search has to branch.
    let triangles = [
        "(<= (+ (* (- 5) x) (* 6 y)) 2) (<= (+ (* 3 x) (* 2 y)) (- 6)) (<= (- y) 1)",
        "(<= (+ (* 4 x) (- y)) 4) (<= (+ (* 3 x) (* 5 y)) (- 4)) (<= (+ (* (- 2) x) (- y)) 0)",
        "(<= (+ (* (- 5) x) (* 2 y)) 6) (<= (- x (* 5 y)) 3) (<= (+ (* 5 x) y) (- 7))",
    ];
    for triangle in triangles {
        let body = triangle
            .replace(") (<=", "))(assert (<=")
            .replacen("(<=", "(assert (<=", 1);
        assert_eq!(verdict(&format!("{REAL_XY}{body})")), "sat", "{triangle}");
        assert_eq!(verdict(&format!("{INT_XY}{body})")), "unsat", "{triangle}");
    }
}

/// Integer equations whose coefficients are none of them ±1 cannot be solved
/// for a variable; the Omega test's step turns them into a parametrisation by
/// new integers. Without it these scripts never end (the branching drifts
/// along an unbounded set): both were found by comparing with z3.
#[test]
fn equations_without_a_unit_coefficient_are_solved_exactly() {
    // No integer point: the two equations leave a lattice the strips miss.
    let unsat = "(declare-const x0 Int)(declare-const x1 Int)(declare-const x2 Int)
        (assert (= (+ (* (- 6) x0) (* (- 11) x1) (* (- 3) x2)) (- 31)))
        (assert (= (+ (* (- 10) x0) (* (- 3) x1) (* (- 3) x2)) (- 20)))
        (assert (>= (+ (* 6 x0) (* (- 4) x1) (* (- 8) x2)) (- 39)))
        (assert (<= (+ (* 6 x0) (* (- 6) x1) (* 6 x2)) 18))";
    assert_eq!(verdict(unsat), "unsat");
    let sat =
        "(declare-const x0 Int)(declare-const x1 Int)(declare-const x2 Int)(declare-const x3 Int)
        (assert (= (+ (* (- 12) x0) (* 12 x1) (* 11 x2) (* (- 12) x3)) (- 18)))
        (assert (= (+ (* (- 9) x0) (* (- 6) x1) (* (- 5) x2) (* (- 10) x3)) (- 5)))
        (assert (>= (+ (* (- 9) x0) (* 12 x1) (* (- 7) x2) (* 12 x3)) 36))
        (assert (>= (+ (* (- 6) x0) (* 11 x1) (* 7 x2) (* (- 10) x3)) (- 18)))
        (assert (<= (+ (* (- 12) x0) (* 9 x1) (* (- 9) x2) (* 8 x3)) 18))";
    assert_eq!(verdict(sat), "sat");
    // Two equations whose integer solutions form a line that the strips
    // miss; only the parametrisation shows it.
    for script in [
        "(declare-const x0 Int)(declare-const x1 Int)(declare-const x2 Int)
        (assert (= (+ (* (- 7) x0) (* (- 6) x1) (* 7 x2)) 33))
        (assert (= (+ (* 3 x0) (* (- 4) x1) (* (- 5) x2)) (- 8)))
        (assert (>= (+ (* (- 6) x0) (* 6 x1) (* 11 x2)) (- 34)))
        (assert (>= (+ (* 9 x0) (* 0 x1) (* 10 x2)) 4))",
        "(declare-const x0 Int)(declare-const x1 Int)(declare-const x2 Int)
        (assert (= (+ (* 2 x0) (* (- 9) x1) (* 6 x2)) 28))
        (assert (= (+ (* (- 7) x0) (* 9 x1) (* 6 x2)) 2))
        (assert (>= (+ (* (- 4) x0) (* 4 x1) (* 2 x2)) (- 37)))
        (assert (<= (+ (* 7 x0) (* 12 x1) (* (- 1) x2)) (- 18)))",
    ] {
        assert_eq!(verdict(script), "unsat", "{script}");
    }
}

/// A split on a new integer of the Omega step holds only where the equation
/// that introduced it does. Here the conjunction's equation has no unit
/// coefficient, so the Omega step introduces `σ = (-x + y + 1) / 3` and the
/// relaxation branches on it; the conjunction has no integer point. The
/// other disjunct is the point (4, -1, 1), where the equation is false and
/// σ = -4/3 lies between the two sides of the split. Asserted without the
/// equation's atoms, the split excluded that point too and the answer was
/// `unsat`.
#[test]
fn a_split_on_an_omega_integer_does_not_outlive_its_equation() {
    let script = "(declare-const x Int)(declare-const y Int)(declare-const z Int)
        (assert (and (<= (- 8) x) (<= x 8)))
        (assert (and (<= (- 8) y) (<= y 8)))
        (assert (and (<= (- 8) z) (<= z 8)))
        (assert (or (and (= (+ (* (- 2) x) (* 5 y) (* 9 z)) 4)
                         (<= (+ (* 2 x) y z) (- 1))
                         (<= (+ x y (* (- 1) z)) (- 6))
                         (<= (+ (* (- 2) x) (* 2 y) z) (- 6)))
                    (and (= x 4) (= y (- 1)) (= z 1))))";
    assert_eq!(verdict(script), "sat");
    // Positive control: without the point the conjunction alone is unsat
    // (no integer point in the box; checked by enumeration).
    let alone = "(declare-const x Int)(declare-const y Int)(declare-const z Int)
        (assert (and (<= (- 8) x) (<= x 8)))
        (assert (and (<= (- 8) y) (<= y 8)))
        (assert (and (<= (- 8) z) (<= z 8)))
        (assert (= (+ (* (- 2) x) (* 5 y) (* 9 z)) 4))
        (assert (<= (+ (* 2 x) y z) (- 1)))
        (assert (<= (+ x y (* (- 1) z)) (- 6)))
        (assert (<= (+ (* (- 2) x) (* 2 y) z) (- 6)))";
    assert_eq!(verdict(alone), "unsat");
}

/// A region of the integer lattice that is unbounded in a direction the
/// branching walks along: each split moves the fractional point by a
/// constant and none ever ends. Gomory cuts, taken from the tableau at a
/// vertex, close it.
#[test]
fn unbounded_regions_are_closed_by_cuts() {
    let script = "(declare-const x0 Int)(declare-const x1 Int)(declare-const x2 Int)
        (assert (>= (+ (* (- 1) x0) (* (- 12) x1) (* (- 1) x2)) (- 37)))
        (assert (>= (+ (* 9 x0) (* (- 9) x1) (* 10 x2)) 40))
        (assert (<= (+ (* (- 5) x0) (* 11 x1) (* 9 x2)) 19))
        (assert (<= (+ (* 7 x0) (* 11 x1) (* 0 x2)) (- 32)))
        (assert (<= (+ (* (- 4) x0) (* 12 x1) (* (- 9) x2)) (- 3)))
        (assert (<= (+ (* 9 x0) (* (- 9) x1) (* 12 x2)) 27))";
    assert_eq!(verdict(script), "sat");
    let five = "(declare-const x0 Int)(declare-const x1 Int)(declare-const x2 Int)(declare-const x3 Int)(declare-const x4 Int)
        (assert (<= (+ (* 2 x0) (* (- 2) x1) (* (- 5) x2) (* (- 11) x3) x4) 14))
        (assert (>= (+ (* (- 3) x0) (* (- 6) x1) (* (- 10) x2) (* 6 x3) (* (- 9) x4)) 34))
        (assert (<= (+ (* (- 3) x0) (* 5 x1) (* 2 x2) x3) 28))
        (assert (<= (+ (* (- 8) x0) (* 3 x1) (* 7 x2) (* 12 x3)) 14))
        (assert (<= (+ (* (- 4) x0) x1 (* 9 x2) (* 10 x3) (* (- 11) x4)) 1))
        (assert (<= (+ (* (- 12) x0) (* 9 x1) (* 12 x2) (* (- 11) x3) (* 4 x4)) (- 40)))
        (assert (<= (+ (* (- 5) x0) (* 8 x1) (* 11 x2) (* 2 x3) (* (- 1) x4)) (- 21)))
        (assert (>= (+ (* 4 x0) (* (- 10) x1) (* 12 x2) (* (- 9) x3) (* 10 x4)) (- 31)))";
    assert_eq!(verdict(five), "sat");
}

/// `n` distinct integers in a range of `n - 1`: every order of them is a
/// separate conflict. The arithmetic is checked while the search runs, so a
/// conflict is learned from at once instead of one complete assignment at a
/// time.
#[test]
fn pigeonholes_over_integers_are_refuted() {
    for n in [4, 5, 6, 7] {
        let mut script = String::new();
        for i in 0..n {
            script += &format!(
                "(declare-const x{i} Int)(assert (and (>= x{i} 0) (<= x{i} {})))",
                n - 2
            );
        }
        script += &format!(
            "(assert (distinct {}))",
            (0..n)
                .map(|i| format!("x{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(verdict(&script), "unsat", "{n} in {}", n - 1);
        // One more value and they fit.
        let roomy = script.replace(&format!("(<= x0 {})", n - 2), &format!("(<= x0 {})", n - 1));
        assert_eq!(verdict(&roomy), "sat", "{n} in {n}");
    }
}

#[test]
fn mixed_int_and_real() {
    let cases = [
        // x Int, y Real: y = x + 0.5 is fine, y = x is also fine, but
        // x < y < x + 1 forces y fractional.
        ("(declare-const x Int)(declare-const y Real)(assert (< x y))(assert (< y (+ x 1)))(assert (not (is_int y)))", "sat"),
        ("(declare-const x Int)(declare-const y Real)(assert (< x y))(assert (< y (+ x 1)))(assert (is_int y))", "unsat"),
        ("(declare-const x Int)(declare-const y Real)(assert (= y (to_real x)))(assert (= y 2.5))", "unsat"),
        ("(declare-const x Int)(declare-const y Real)(assert (= y (/ x 2)))(assert (= y 2.5))", "sat"),
        ("(declare-const y Real)(assert (= (to_int y) 3))(assert (< y 3.0))", "unsat"),
        ("(declare-const y Real)(assert (= (to_int y) 3))(assert (< y 4.0))(assert (>= y 3.0))", "sat"),
        ("(declare-const y Real)(assert (= (to_int y) (- 3)))(assert (= y (- 2.5)))", "sat"),
        ("(declare-const y Real)(assert (= (to_int y) (- 2)))(assert (= y (- 2.5)))", "unsat"),
    ];
    for (body, expected) in cases {
        assert_eq!(verdict(body), expected, "{body}");
    }
}

#[test]
fn division_modulus_and_absolute_value() {
    let cases = [
        (
            "(assert (= (div x 3) 2))(assert (= (mod x 3) 1))(assert (= x 7))",
            "sat",
        ),
        (
            "(assert (= (div x 3) 2))(assert (= (mod x 3) 1))(assert (= x 8))",
            "unsat",
        ),
        // SMT-LIB: the remainder is never negative.
        (
            "(assert (= x (- 7)))(assert (= (div x 2) (- 4)))(assert (= (mod x 2) 1))",
            "sat",
        ),
        (
            "(assert (= x (- 7)))(assert (= (div x (- 2)) 4))(assert (= (mod x (- 2)) 1))",
            "sat",
        ),
        ("(assert (= (mod x 4) 5))", "unsat"),
        (
            "(assert (= (mod x 4) 3))(assert (= (mod x 6) 5))(assert (> x 0))(assert (< x 12))",
            "sat",
        ),
        ("(assert (= (mod x 4) 3))(assert (= (mod x 6) 2))", "unsat"),
        (
            "(assert (= (abs x) 5))(assert (> x 0))(assert (= y (- x)))",
            "sat",
        ),
        ("(assert (< (abs x) 0))", "unsat"),
        ("(assert (= (abs x) (- 1)))", "unsat"),
        ("(assert (= (abs x) y))(assert (< y 0))", "unsat"),
        (
            "(assert (> (ite (> x 0) x (- x)) 3))(assert (< x 4))(assert (> x (- 4)))",
            "unsat",
        ),
        (
            "(assert (> (ite (> x 0) x (- x)) 3))(assert (< x 5))(assert (> x (- 5)))",
            "sat",
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(verdict(&format!("{INT_XY}{body}")), expected, "{body}");
    }
}

#[test]
fn booleans_and_arithmetic_mix() {
    let body = "(declare-const p Bool)(declare-const x Int)\
        (assert (=> p (> x 5)))(assert (=> (not p) (< x (- 5))))\
        (assert (> x (- 5)))(assert (< x 8))";
    assert_eq!(verdict(body), "sat");
    assert_eq!(
        verdict(&format!("{body}(assert (< x 6))(assert (not p))")),
        "unsat"
    );
    assert_eq!(verdict(&format!("{body}(assert p)")), "sat");
}

#[test]
fn models_are_printed_and_valid() {
    let out = run(&format!(
        "(set-option :produce-models true){INT_XY}\
         (declare-const r Real)\
         (assert (= (+ (* 3 x) (* 5 y)) 1))(assert (> x 0))\
         (assert (= r (/ (to_real x) 3)))\
         (check-sat)(get-model)(get-value (x (+ x y) r (* 2 r)))"
    ));
    assert_eq!(out[0], "sat");
    assert!(out[1].contains("(define-fun x () Int"), "{}", out[1]);
    assert!(out[1].contains("(define-fun y () Int"), "{}", out[1]);
    assert!(out[1].contains("(define-fun r () Real"), "{}", out[1]);
    assert!(!out[1].contains("arith!"), "{}", out[1]);
}

#[test]
fn push_pop_scopes_arithmetic_variables_and_assertions() {
    let out = run(
        "(declare-const x Int)(assert (> x 0))(push 1)(assert (< x 1))(check-sat)(pop 1)\
         (check-sat)(get-value (x))\
         (declare-const y Real)(push 1)(declare-const z Real)(assert (> z y))(pop 1)\
         (declare-const z Int)(assert (= x 7))(check-sat)(get-value (z))",
    );
    assert_eq!(&out[..3], ["unsat", "sat", "((x 1))"]);
    assert_eq!(out[3], "sat");
    assert!(out[4].starts_with("((z "), "{out:?}");
}

#[test]
fn get_value_of_terms_that_need_helper_variables() {
    let out = run("(declare-const x Int)(assert (= x 7))(check-sat)\
         (get-value ((div x 3) (mod x 3) (ite (> x 0) x (- x)) (< x 5) (/ x 3) (to_real x) (- x)\
                     (/ (- x) 3) (to_int (/ x 2.0)) (abs (- x)) 2 (/ 1 3)))");
    assert_eq!(out[0], "sat");
    assert_eq!(
        out[1],
        "(((div x 3) 2)\n ((mod x 3) 1)\n ((ite (> x 0) x (- x)) 7)\n ((< x 5) false)\n \
         ((/ x 3) (/ 7.0 3.0))\n ((to_real x) 7.0)\n ((- x) (- 7))\n \
         ((/ (- x) 3) (- (/ 7.0 3.0)))\n ((to_int (/ x 2.0)) 3)\n ((abs (- x)) 7)\n \
         (2 2)\n ((/ 1 3) (/ 1.0 3.0)))"
    );
}

#[test]
fn what_is_not_linear_is_refused_and_not_approximated() {
    let cases = [
        ("(declare-const x Int)(declare-const y Int)(assert (> (* x y) 1))", "product of two non-constant"),
        ("(declare-const x Int)(declare-const y Int)(assert (> (/ x y) 1))", "division by a non-constant"),
        ("(declare-const x Int)(assert (> (/ x 0) 1))", "division by zero"),
        ("(declare-const x Int)(declare-const y Int)(assert (> (div x y) 1))", "constant Int divisor"),
        ("(declare-const x Real)(assert (= (div x 2) 1))", "needs an Int"),
        (
            "(declare-const x Int)(declare-const a (_ FloatingPoint 8 24))(assert (< (fp.to_real a) x))",
            "fp.to_real",
        ),
    ];
    for (body, expected) in cases {
        let message = refused(body);
        assert!(message.contains(expected), "{body}: {message}");
    }
}

#[test]
fn what_exceeds_the_numbers_is_unknown_with_a_reason() {
    let big = "100000000000000000000000000000";
    let out = run(&format!(
        "(declare-const x Int)(declare-const y Int)\
         (assert (> (+ (* {big} x) y) (* {big} y)))(assert (< (+ (* {big} y) x) 7))\
         (assert (> (+ (* 100000000000000000000000000001 y) (* 3 x)) 0))\
         (check-sat)(get-info :reason-unknown)"
    ));
    assert_eq!(out[0], "unknown");
    assert!(out[1].contains("128-bit"), "{}", out[1]);
}

#[test]
fn unsat_cores_work_over_arithmetic() {
    let out = run(
        "(set-option :produce-unsat-cores true)(declare-const x Int)\
         (assert (! (> x 5) :named a))(assert (! (< x 3) :named b))(assert (! (> x 0) :named c))\
         (check-sat)(get-unsat-core)",
    );
    assert_eq!(out, ["unsat", "(a b)"]);
}

#[test]
fn repeated_arithmetic_checks_reuse_the_atom_nodes() {
    use fission_solver::arith::check_sat;
    use fission_solver::smtlib::parse_script;
    use fission_solver::{SatResult, Solver};
    let script = parse_script(
        "(declare-const x Int)(declare-const y Int)(assert (= x 5))(assert (>= y x))(check-sat)",
    )
    .unwrap();
    let mut solver = Solver::new();
    for var in script.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    let first = check_sat(&mut solver, &script.arith, &[]);
    assert_eq!(first.result, SatResult::Sat);
    let nodes = solver.nodes().len();
    for _ in 0..20 {
        let outcome = check_sat(&mut solver, &script.arith, &[]);
        assert_eq!(outcome.result, SatResult::Sat);
        assert_eq!(
            solver.nodes().len(),
            nodes,
            "a repeated arithmetic check must not register its atoms again"
        );
    }
}

#[test]
fn a_script_read_without_the_runner_is_decided_with_the_arith_checker() {
    use fission_solver::arith::check_sat;
    use fission_solver::smtlib::parse_script;
    use fission_solver::{SatResult, Solver};
    let script = parse_script(
        "(declare-const x Int)(declare-const p Bool)(assert (=> p (> x 3)))(assert p)\
         (assert (< x 5))(check-sat)",
    )
    .unwrap();
    assert!(!script.arith.is_empty());
    let mut solver = Solver::new();
    for var in script.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    let outcome = check_sat(&mut solver, &script.arith, &[]);
    assert_eq!(outcome.result, SatResult::Sat);
    let model = outcome.model.expect("a model");
    assert_eq!(model.values.len(), 1);
    assert_eq!(model.values[0].to_string(), "4");
}

#[test]
fn a_printed_model_satisfies_the_script_it_came_from() {
    // Strict bounds are met by a concrete positive delta, not by an
    // infinitesimal: the printed values must hold exactly.
    let body = "(declare-const x Real)(declare-const y Real)(declare-const n Int)\
        (assert (< 0.0 x))(assert (< x y))(assert (< y 1.0))\
        (assert (> (+ x y) 0.9))(assert (< (to_real n) (* 3 x)))(assert (> n 1))";
    let out = run(&format!("{body}(check-sat)(get-model)"));
    assert_eq!(out[0], "sat");
    let mut pinned = body.to_owned();
    for line in out[1].lines() {
        let Some(rest) = line.trim().strip_prefix("(define-fun ") else {
            continue;
        };
        let (name, rest) = rest.split_once(" () ").unwrap();
        let (_, value) = rest.split_once(' ').unwrap();
        pinned.push_str(&format!(
            "(assert (= {name} {}))",
            value.strip_suffix(')').unwrap()
        ));
    }
    assert_eq!(verdict(&pinned), "sat", "{}", out[1]);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn number(rng: &mut Rng, real: bool) -> String {
    let n = rng.below(9) as i64 - 4;
    let text = if real && rng.below(3) == 0 {
        format!("{}.{}", n.abs(), [0, 5, 25, 75][rng.below(4) as usize])
    } else {
        n.abs().to_string()
    };
    if n < 0 {
        format!("(- {text})")
    } else {
        text
    }
}

/// A linear term over x, y, z.
fn term(rng: &mut Rng, real: bool, depth: u32) -> String {
    let var = ["x", "y", "z"][rng.below(3) as usize];
    if depth == 0 {
        return if rng.below(3) == 0 {
            number(rng, real)
        } else {
            var.to_owned()
        };
    }
    match rng.below(if real { 11 } else { 11 }) {
        0 | 1 => format!(
            "(+ {} {})",
            term(rng, real, depth - 1),
            term(rng, real, depth - 1)
        ),
        2 => format!(
            "(- {} {})",
            term(rng, real, depth - 1),
            term(rng, real, depth - 1)
        ),
        3 | 4 => format!("(* {} {})", number(rng, real), term(rng, real, depth - 1)),
        5 => format!("(- {})", term(rng, real, depth - 1)),
        6 => format!(
            "(ite {} {} {})",
            formula(rng, real, 0),
            term(rng, real, depth - 1),
            term(rng, real, depth - 1)
        ),
        7 => format!("(abs {})", term(rng, real, depth - 1)),
        8 if real => format!(
            "(/ {} {})",
            term(rng, real, depth - 1),
            [2, 3, 4][rng.below(3) as usize]
        ),
        8 => format!("(* {} {})", number(rng, real), var),
        9 if real => format!("(to_int {})", term(rng, real, depth - 1)),
        10 if real => format!("(to_real (to_int {}))", term(rng, real, depth - 1)),
        9 => format!(
            "(div {} {})",
            term(rng, real, depth - 1),
            ["2", "3", "(- 2)", "5"][rng.below(4) as usize]
        ),
        _ => format!(
            "(mod {} {})",
            term(rng, real, depth - 1),
            [2, 3, 4, 5][rng.below(4) as usize]
        ),
    }
}

fn atom(rng: &mut Rng, real: bool, depth: u32) -> String {
    let op = ["<", "<=", ">", ">=", "=", "distinct"][rng.below(6) as usize];
    if real && rng.below(8) == 0 {
        return format!("(is_int {})", term(rng, real, depth));
    }
    format!(
        "({op} {} {})",
        term(rng, real, depth),
        term(rng, real, depth)
    )
}

fn formula(rng: &mut Rng, real: bool, depth: u32) -> String {
    if depth == 0 {
        return atom(rng, real, 1);
    }
    match rng.below(6) {
        0 => format!(
            "(and {} {})",
            formula(rng, real, depth - 1),
            formula(rng, real, depth - 1)
        ),
        1 | 2 => format!(
            "(or {} {})",
            formula(rng, real, depth - 1),
            formula(rng, real, depth - 1)
        ),
        3 => format!("(not {})", formula(rng, real, depth - 1)),
        4 => format!(
            "(=> {} {})",
            formula(rng, real, depth - 1),
            formula(rng, real, depth - 1)
        ),
        _ => atom(rng, real, 1),
    }
}

fn z3_answer(z3: &str, text: &str) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(z3)
        .args(["-smt2", "-in", "-T:10"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn z3");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    String::from_utf8(child.wait_with_output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned()
}

/// `(define-fun name () Sort value)` lines of a printed model.
fn model_values(model: &str) -> Vec<(String, String)> {
    model
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("(define-fun ")?;
            let (name, rest) = rest.split_once(" () ")?;
            let (sort, value) = rest.split_once(' ')?;
            if !matches!(sort, "Int" | "Real") {
                return None;
            }
            Some((name.to_owned(), value.strip_suffix(')')?.to_owned()))
        })
        .collect()
}

fn agree_with_z3(real: bool, mixed: bool, seed: u64, cases: usize) -> (usize, usize, usize) {
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let sort = if real { "Real" } else { "Int" };
    // `ARITH_CASES` scales the run (and `ARITH_SEED` moves it) for a longer sweep.
    let cases = std::env::var("ARITH_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(cases);
    let seed = std::env::var("ARITH_SEED")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(seed);
    let mut rng = Rng(seed);
    let (mut sat, mut unsat, mut unknown) = (0, 0, 0);
    for _ in 0..cases {
        // Mixed: x and y are Int, z is Real.
        let x_sort = if mixed { "Int" } else { sort };
        let mut body =
            format!("(declare-const x {x_sort})(declare-const y {x_sort})(declare-const z {sort})");
        if rng.below(2) == 0 {
            // A box, so that the integer search has an end.
            for var in ["x", "y", "z"] {
                body.push_str(&format!("(assert (<= (- 6) {var}))(assert (<= {var} 6))"));
            }
        }
        for _ in 0..2 + rng.below(4) {
            let depth = rng.below(3) as u32;
            body.push_str(&format!("(assert {})", formula(&mut rng, real, depth)));
        }
        let text = format!("{body}\n(check-sat)\n(get-model)\n");
        let ours = run_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let theirs = z3_answer(&z3, &format!("{body}\n(check-sat)\n"));
        match (theirs.as_str(), ours[0].as_str()) {
            ("sat", "sat") => {
                sat += 1;
                // Our model, asserted into z3, must still be satisfiable.
                let mut pinned = body.clone();
                for (name, value) in model_values(&ours[1]) {
                    pinned.push_str(&format!("(assert (= {name} {value}))"));
                }
                assert_eq!(
                    z3_answer(&z3, &format!("{pinned}\n(check-sat)\n")),
                    "sat",
                    "our model does not satisfy the script\n{text}\n{}",
                    ours[1]
                );
            }
            ("unsat", "unsat") => unsat += 1,
            ("sat" | "unsat", "unknown") => unknown += 1,
            ("sat" | "unsat", ours_verdict) => {
                panic!("z3 says {theirs}, we say {ours_verdict}\n{text}")
            }
            _ => {}
        }
    }
    (sat, unsat, unknown)
}

#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn integer_formulas_agree_with_z3() {
    let (sat, unsat, unknown) = agree_with_z3(false, false, 0x9e3779b97f4a7c15, 500);
    println!("QF_LIA: {sat} sat, {unsat} unsat agree with z3 ({unknown} unknown)");
    assert!(sat > 100 && unsat > 60, "{sat} sat, {unsat} unsat");
    assert!(unknown * 10 < sat + unsat, "{unknown} unknown");
}

#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn real_formulas_agree_with_z3() {
    let (sat, unsat, unknown) = agree_with_z3(true, false, 0xd1b54a32d192ed03, 500);
    println!("QF_LRA: {sat} sat, {unsat} unsat agree with z3 ({unknown} unknown)");
    assert!(sat > 100 && unsat > 60, "{sat} sat, {unsat} unsat");
    assert!(unknown * 10 < sat + unsat, "{unknown} unknown");
}

#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn mixed_formulas_agree_with_z3() {
    let (sat, unsat, unknown) = agree_with_z3(true, true, 0x2545f4914f6cdd1d, 500);
    println!("QF_LIRA: {sat} sat, {unsat} unsat agree with z3 ({unknown} unknown)");
    assert!(sat > 100 && unsat > 60, "{sat} sat, {unsat} unsat");
    assert!(unknown * 10 < sat + unsat, "{unknown} unknown");
}

fn signed(n: i64) -> String {
    if n < 0 {
        format!("(- {})", -n)
    } else {
        n.to_string()
    }
}

/// A random linear form over `vars` whose coefficients are not all 0 or ±1.
fn linear_form(rng: &mut Rng, vars: &[String], reach: i64) -> String {
    let mut coefficients: Vec<i64> = vars
        .iter()
        .map(|_| rng.below(2 * reach as u64 + 1) as i64 - reach)
        .collect();
    if coefficients.iter().all(|c| c.abs() <= 1) {
        coefficients[0] = 7;
    }
    let terms: Vec<String> = coefficients
        .iter()
        .zip(vars)
        .map(|(c, v)| format!("(* {} {v})", signed(*c)))
        .collect();
    format!("(+ {})", terms.join(" "))
}

/// Systems of integer equations and inequalities with coefficients up to 12:
/// the shape that needs the parametrisation of equations, cuts at a vertex,
/// and arithmetic conflicts met during the search. Every `sat`/`unsat` must
/// match z3's; our models are checked in z3.
#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn integer_systems_agree_with_z3() {
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let cases: usize = std::env::var("ARITH_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(300);
    let seed: u64 = std::env::var("ARITH_SEED")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0x51ed_270b_9b2c_f1a3);
    let mut rng = Rng(seed);
    let (mut sat, mut unsat, mut unknown) = (0, 0, 0);
    for _ in 0..cases {
        let count = 2 + rng.below(4) as usize;
        let vars: Vec<String> = (0..count).map(|i| format!("x{i}")).collect();
        let mut body: String = vars
            .iter()
            .map(|v| format!("(declare-const {v} Int)"))
            .collect();
        for _ in 0..rng.below(3) {
            let rhs = rng.below(81) as i64 - 40;
            body.push_str(&format!(
                "(assert (= {} {}))",
                linear_form(&mut rng, &vars, 9),
                signed(rhs)
            ));
        }
        for _ in 0..2 + rng.below(5) {
            let rhs = rng.below(81) as i64 - 40;
            let relation = if rng.below(2) == 0 { "<=" } else { ">=" };
            body.push_str(&format!(
                "(assert ({relation} {} {}))",
                linear_form(&mut rng, &vars, 12),
                signed(rhs)
            ));
        }
        let text = format!("{body}\n(check-sat)\n(get-model)\n");
        let ours = run_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let theirs = z3_answer(&z3, &format!("{body}\n(check-sat)\n"));
        match (theirs.as_str(), ours[0].as_str()) {
            ("sat", "sat") => {
                sat += 1;
                let mut pinned = body.clone();
                for (name, value) in model_values(&ours[1]) {
                    pinned.push_str(&format!("(assert (= {name} {value}))"));
                }
                assert_eq!(
                    z3_answer(&z3, &format!("{pinned}\n(check-sat)\n")),
                    "sat",
                    "our model does not satisfy the script\n{text}\n{}",
                    ours[1]
                );
            }
            ("unsat", "unsat") => unsat += 1,
            ("sat" | "unsat", "unknown") => unknown += 1,
            ("sat" | "unsat", ours_verdict) => {
                panic!("z3 says {theirs}, we say {ours_verdict}\n{text}")
            }
            _ => {}
        }
    }
    println!("integer systems: {sat} sat, {unsat} unsat agree with z3 ({unknown} unknown)");
    assert!(
        sat > cases / 5 && unsat > cases / 5,
        "{sat} sat, {unsat} unsat"
    );
    assert_eq!(
        unknown, 0,
        "every system here is decidable by cuts and branching"
    );
}
