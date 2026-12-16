//! `fp.rem` read from SMT-LIB and solved.
//!
//! The circuit is compared with the host (`fmod`-derived IEEE remainder,
//! always run) and with z3 (ignored, needs a process) in `src/aig/fp.rs`.
//! These tests pin what only a whole query shows: the identities that tie
//! `fp.rem` to other operations, the special values, and that a width whose
//! circuit does not fit the lowering budget answers `Unknown`, never a verdict.
use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver, UnknownReason};

fn run(body: &str) -> (SatResult, Option<UnknownReason>) {
    let text = format!("(set-logic QF_FP)\n{body}\n(check-sat)\n");
    let script = parse_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut solver = Solver::new();
    for var in script.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    let verdict = solver.check_sat().expect("check_sat");
    (verdict, solver.last_unknown().cloned())
}

fn verdict(body: &str) -> SatResult {
    run(body).0
}

const H: &str = "(_ FloatingPoint 5 11)";

/// `(fp.rem a b) == want`, for finite literals given as `to_fp` Reals.
fn rem_is(a: &str, b: &str, want: &str) -> bool {
    let lit = |r: &str| format!("((_ to_fp 5 11) RNE {r})");
    verdict(&format!(
        "(assert (distinct (fp.rem {} {}) {}))",
        lit(a),
        lit(b),
        lit(want)
    )) == SatResult::Unsat
}

#[test]
fn the_quotient_is_the_nearest_integer_with_ties_to_even() {
    assert!(rem_is("5.0", "3.0", "(- 1.0)")); // 5/3 -> 2, 5 - 6
    assert!(rem_is("7.0", "3.0", "1.0")); // 7/3 -> 2, 7 - 6
    assert!(rem_is("2.5", "1.0", "0.5")); // 2.5 -> 2 (even)
    assert!(rem_is("3.5", "1.0", "(- 0.5)")); // 3.5 -> 4 (even)
    assert!(rem_is("(- 2.5)", "1.0", "(- 0.5)"));
    assert!(rem_is("1.5", "1.0", "(- 0.5)")); // 1.5 -> 2
    assert!(rem_is("0.5", "1.0", "0.5")); // 0.5 -> 0
    assert!(rem_is("5.0", "(- 3.0)", "(- 1.0)")); // the divisor's sign is irrelevant
    assert!(rem_is("0.125", "1024.0", "0.125")); // far below half the divisor
}

#[test]
fn rem_by_one_is_the_distance_to_the_nearest_integer() {
    // For every finite binary16 x: x - roundToIntegral(RNE, x), both exact.
    // A zero result differs in sign (rem keeps x's, the difference of equal
    // values is +0), so the two are compared as numbers.
    let numeric = "(declare-const x (_ FloatingPoint 5 11))\
         (assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))\
         (assert (not (fp.eq (fp.rem x ((_ to_fp 5 11) RNE 1.0)) \
                             (fp.sub RNE x (fp.roundToIntegral RNE x)))))";
    assert_eq!(verdict(numeric), SatResult::Unsat);
}

#[test]
fn specials_follow_ieee() {
    // One operand symbolic and the other pinned: the whole-width proofs over
    // two free binary16 operands are slow and add nothing to a special value.
    let x = format!("(declare-const x {H})");
    let one = "((_ to_fp 5 11) RNE 1.0)";
    let three = "((_ to_fp 5 11) RNE 3.0)";
    let nan = "(_ NaN 5 11)";
    let inf = "(_ +oo 5 11)";
    let zero = "(_ +zero 5 11)";
    // a NaN, an infinite dividend or a zero divisor gives NaN
    for (cond, call) in [
        ("(fp.isNaN x)", format!("(fp.rem x {three})")),
        ("(fp.isNaN x)", format!("(fp.rem {three} x)")),
        ("(fp.isInfinite x)", format!("(fp.rem x {three})")),
        ("(fp.isZero x)", format!("(fp.rem {three} x)")),
        ("true", format!("(fp.rem {inf} x)")),
        ("true", format!("(fp.rem {nan} {three})")),
        ("true", format!("(fp.rem {three} {zero})")),
    ] {
        let q = format!("{x}(assert {cond})(assert (not (fp.isNaN {call})))");
        assert_eq!(verdict(&q), SatResult::Unsat, "{q}");
    }
    // an infinite divisor leaves a finite dividend alone
    assert_eq!(
        verdict(&format!(
            "{x}(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))\
             (assert (distinct (fp.rem x {inf}) x))"
        )),
        SatResult::Unsat
    );
    // a zero dividend stays itself, sign included
    for z in ["(_ +zero 5 11)", "(_ -zero 5 11)"] {
        assert_eq!(
            verdict(&format!("{x}(assert (distinct (fp.rem {z} {three}) {z}))")),
            SatResult::Unsat
        );
    }
    // a zero remainder keeps the dividend's sign: -3 rem 1 is -0, 3 rem 1 is +0
    assert_eq!(
        verdict(&format!(
            "{x}(assert (distinct (fp.rem (fp.neg {three}) {one}) (_ -zero 5 11)))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{x}(assert (distinct (fp.rem {three} {one}) (_ +zero 5 11)))"
        )),
        SatResult::Unsat
    );
}

#[test]
fn a_remainder_is_at_most_half_the_divisor_for_a_concrete_divisor() {
    let (x, three) = (
        "(declare-const x (_ FloatingPoint 5 11))",
        "((_ to_fp 5 11) RNE 3.0)",
    );
    let half = "((_ to_fp 5 11) RNE 1.5)";
    let finite = "(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))";
    // |x rem 3| <= 3/2 for all finite x ...
    assert_eq!(
        verdict(&format!(
            "{x}{finite}(assert (fp.gt (fp.abs (fp.rem x {three})) {half}))"
        )),
        SatResult::Unsat
    );
    // ... and the bound is reached.
    assert_eq!(
        verdict(&format!(
            "{x}{finite}(assert (fp.eq (fp.abs (fp.rem x {three})) {half}))"
        )),
        SatResult::Sat
    );
}

fn run_with_budget(body: &str, nodes: usize) -> SatResult {
    let text = format!("(set-logic QF_FP)\n{body}\n(check-sat)\n");
    let script = parse_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut solver = Solver::new();
    solver.set_lowering_budget(fission_solver::aig::LoweringBudget {
        max_aig_nodes: nodes,
        ..Default::default()
    });
    for var in script.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    solver.check_sat().expect("check_sat")
}

#[test]
fn binary128_works_on_concrete_operands_which_z3_cannot_do_symbolically() {
    // Constants fold, so only the arithmetic remains.
    let lit = |r: &str| format!("((_ to_fp 15 113) RNE {r})");
    let q = |a: &str, b: &str, want: &str| {
        format!(
            "(assert (distinct (fp.rem {} {}) {}))",
            lit(a),
            lit(b),
            lit(want)
        )
    };
    assert_eq!(run(&q("7.5", "2.0", "(- 0.5)")).0, SatResult::Unsat);
    assert_eq!(run(&q("9.0", "2.0", "1.0")).0, SatResult::Unsat);
    assert_eq!(run(&q("2.5", "1.0", "0.5")).0, SatResult::Unsat);
    assert_eq!(run(&q("3.5", "1.0", "(- 0.5)")).0, SatResult::Unsat);
    // 2^112 rem 3 = 1 (4^56 = 1 mod 3), a dividend 113 bits wide.
    assert_eq!(
        run(&q("5192296858534827628530496329220096", "3.0", "1.0")).0,
        SatResult::Unsat
    );
}

#[test]
fn a_binary128_remainder_with_a_constant_divisor_is_solved() {
    // x rem 3 = -1 for a binary128 x.
    let one = "((_ to_fp 15 113) RNE (- 1.0))";
    let three = "((_ to_fp 15 113) RNE 3.0)";
    let fixed = format!(
        "(declare-const x (_ FloatingPoint 15 113))\
         (assert (fp.eq (fp.rem x {three}) {one}))"
    );
    assert_eq!(run(&fixed).0, SatResult::Sat);
}

/// Both operands free: about 1.9M AIG nodes, just under the default budget
/// (it was 4.7M, over it, before the exponent's top bits became a one-hot
/// word and the squarings got a squarer), about half a minute to solve.
#[test]
#[ignore = "about 35 s: a 1.9M-node circuit"]
fn a_symbolic_binary128_remainder_is_solved() {
    let one = "((_ to_fp 15 113) RNE (- 1.0))";
    let three = "((_ to_fp 15 113) RNE 3.0)";
    let free = format!(
        "(declare-const x (_ FloatingPoint 15 113))(declare-const y (_ FloatingPoint 15 113))\
         (assert (fp.eq y {three}))(assert (fp.eq (fp.rem x y) {one}))"
    );
    assert_eq!(run(&free).0, SatResult::Sat);
}

/// A budget under the circuit's size answers `Unknown`, never a verdict:
/// the free binary128 remainder is about 1.9M nodes.
#[test]
fn a_binary128_remainder_over_the_budget_is_unknown() {
    let free =
        "(declare-const x (_ FloatingPoint 15 113))(declare-const y (_ FloatingPoint 15 113))\
                (declare-const z (_ FloatingPoint 15 113))(assert (fp.gt (fp.rem x y) z))";
    assert_eq!(run_with_budget(free, 1_500_000), SatResult::Unknown);
}
