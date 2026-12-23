//! `fp.min`, `fp.max` and `fp.roundToIntegral` read from SMT-LIB and solved.
//!
//! The circuits are compared with z3 in `src/aig/fp.rs` (ignored tests that
//! need a z3 process) and with the host's own rounding (always run). These
//! tests pin what only a whole query can show: that the values SMT-LIB leaves
//! open stay open, and that they stay one function of the operands.
use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver};

fn verdict(body: &str) -> SatResult {
    let text = format!("(set-logic QF_FP)\n{body}\n(check-sat)\n");
    let script = parse_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut solver = Solver::new();
    for var in script.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    solver.check_sat().expect("check_sat")
}

const PZ: &str = "(_ +zero 5 11)";
const NZ: &str = "(_ -zero 5 11)";
// The same zeros built another way, so nothing can be shared by node identity.
const PZ_BITS: &str = "(fp #b0 #b00000 #b0000000000)";
const NZ_BITS: &str = "(fp #b1 #b00000 #b0000000000)";

#[test]
fn min_and_max_of_ordinary_values_are_the_numeric_extremes() {
    let decl = "(declare-const x (_ FloatingPoint 5 11))(declare-const y (_ FloatingPoint 5 11))";
    // not NaN, so min <= both and equals one of them
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (fp.isNaN x)))(assert (not (fp.isNaN y)))\
             (assert (or (not (fp.leq (fp.min x y) x)) (not (fp.leq (fp.min x y) y))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (fp.isNaN x)))(assert (not (fp.isNaN y)))\
             (assert (or (not (fp.geq (fp.max x y) x)) (not (fp.geq (fp.max x y) y))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (fp.isNaN x)))(assert (not (fp.isNaN y)))\
             (assert (not (or (= (fp.min x y) x) (= (fp.min x y) y))))"
        )),
        SatResult::Unsat
    );
}

#[test]
fn a_nan_operand_yields_the_other_one() {
    let decl = "(declare-const x (_ FloatingPoint 5 11))(declare-const y (_ FloatingPoint 5 11))";
    for op in ["fp.min", "fp.max"] {
        assert_eq!(
            verdict(&format!(
                "{decl}(assert (fp.isNaN x))(assert (not (fp.isNaN y)))\
                 (assert (distinct ({op} x y) y))"
            )),
            SatResult::Unsat,
            "{op} NaN first"
        );
        assert_eq!(
            verdict(&format!(
                "{decl}(assert (fp.isNaN y))(assert (not (fp.isNaN x)))\
                 (assert (distinct ({op} x y) x))"
            )),
            SatResult::Unsat,
            "{op} NaN second"
        );
        assert_eq!(
            verdict(&format!(
                "{decl}(assert (fp.isNaN x))(assert (fp.isNaN y))\
                 (assert (not (fp.isNaN ({op} x y))))"
            )),
            SatResult::Unsat,
            "{op} both NaN"
        );
    }
}

#[test]
fn opposite_zeros_are_open_but_a_function_of_the_operands() {
    for op in ["fp.min", "fp.max"] {
        // either zero is a legal answer ...
        for want in [PZ, NZ] {
            assert_eq!(
                verdict(&format!("(assert (= ({op} {PZ} {NZ}) {want}))")),
                SatResult::Sat,
                "{op} (+0,-0) = {want}"
            );
            assert_eq!(
                verdict(&format!("(assert (= ({op} {NZ} {PZ}) {want}))")),
                SatResult::Sat,
                "{op} (-0,+0) = {want}"
            );
        }
        // ... the two operand orders may differ ...
        assert_eq!(
            verdict(&format!(
                "(assert (distinct ({op} {PZ} {NZ}) ({op} {NZ} {PZ})))"
            )),
            SatResult::Sat,
            "{op} orders independent"
        );
        // ... but one pair of operands has one answer, however it was written.
        assert_eq!(
            verdict(&format!(
                "(assert (= ({op} {PZ} {NZ}) {PZ}))(assert (= ({op} {PZ_BITS} {NZ_BITS}) {NZ}))"
            )),
            SatResult::Unsat,
            "{op} must agree with itself on equal operands"
        );
        // A variable pinned to a zero is a different node from the literal,
        // so only one shared choice (not node identity) keeps them equal.
        assert_eq!(
            verdict(&format!(
                "(declare-const x (_ FloatingPoint 5 11))(declare-const y (_ FloatingPoint 5 11))\
                 (assert (= x {PZ}))(assert (= y {NZ}))\
                 (assert (= ({op} x y) {PZ}))(assert (= ({op} {PZ} {NZ}) {NZ}))"
            )),
            SatResult::Unsat,
            "{op} must agree with itself across different nodes"
        );
        assert_eq!(
            verdict(&format!(
                "(declare-const x (_ FloatingPoint 5 11))(declare-const y (_ FloatingPoint 5 11))\
                 (assert (= x {PZ}))(assert (= y {NZ}))\
                 (assert (= ({op} x y) {PZ}))(assert (= ({op} {PZ} {NZ}) {PZ}))"
            )),
            SatResult::Sat,
            "{op} the shared choice can be either zero"
        );
        // Same zeros agree on either operand: nothing is open there.
        assert_eq!(
            verdict(&format!("(assert (distinct ({op} {PZ} {PZ_BITS}) {PZ}))")),
            SatResult::Unsat,
            "{op} (+0,+0)"
        );
    }
}

#[test]
fn round_to_integral_is_idempotent_and_never_moves_an_integral_value() {
    let decl = "(declare-const x (_ FloatingPoint 5 11))(declare-const rm RoundingMode)";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct (fp.roundToIntegral rm (fp.roundToIntegral rm x)) \
             (fp.roundToIntegral rm x)))"
        )),
        SatResult::Unsat
    );
    // the result is always integral: rounding it again changes nothing, and
    // it is within one unit of x
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))\
             (assert (fp.gt (fp.abs (fp.sub RNE x (fp.roundToIntegral rm x))) \
             ((_ to_fp 5 11) #x3c00)))"
        )),
        SatResult::Unsat
    );
}

/// binary16 bit patterns, as `((_ to_fp 5 11) #x....)`.
fn h(raw: u16) -> String {
    format!("((_ to_fp 5 11) #x{raw:04x})")
}

#[test]
fn round_to_integral_modes_have_their_textbook_results() {
    // (mode, input, expected) as binary16 patterns; -0.75 is 0xba00.
    let cases: [(&str, u16, Option<u16>); 8] = [
        ("RNE", 0x4100, Some(0x4000)), // 2.5 -> 2
        ("RNA", 0x4100, Some(0x4200)), // 2.5 -> 3
        ("RTP", 0x4033, Some(0x4200)), // 2.1 -> 3
        ("RTN", 0xc033, Some(0xc200)), // -2.1 -> -3
        ("RTZ", 0xc1cd, Some(0xc000)), // -2.9 -> -2
        ("RNE", 0xb400, None),         // -0.25 -> -0
        ("RTP", 0xba00, None),         // -0.75 -> -0
        ("RTN", 0x3400, Some(0x0000)), // 0.25 -> +0
    ];
    for (mode, input, output) in cases {
        let expected = output.map_or(NZ.to_string(), |raw| h(raw));
        let query = format!(
            "(assert (distinct (fp.roundToIntegral {mode} {}) {expected}))",
            h(input)
        );
        assert_eq!(verdict(&query), SatResult::Unsat, "{mode} {input:#06x}");
        let wrong_sign = if output.is_none() { PZ } else { NZ };
        if output.is_none() || output == Some(0) {
            let query = format!(
                "(assert (= (fp.roundToIntegral {mode} {}) {wrong_sign}))",
                h(input)
            );
            assert_eq!(
                verdict(&query),
                SatResult::Unsat,
                "{mode} {input:#06x} zero sign"
            );
        }
    }
}

// --- fp.fma -------------------------------------------------------------

const F16: &str =
    "(declare-const x (_ FloatingPoint 5 11))(declare-const y (_ FloatingPoint 5 11))\
                   (declare-const z (_ FloatingPoint 5 11))(declare-const rm RoundingMode)";
const ONE16: &str = "((_ to_fp 5 11) #x3c00)";

#[test]
fn fma_by_one_is_an_addition_and_a_zero_addend_is_a_multiplication() {
    // x * 1 is exact, so the single rounding is the addition's
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (distinct (fp.fma rm x {ONE16} z) (fp.add rm x z)))"
        )),
        SatResult::Unsat
    );
    // x * y + (-0) is the multiplication, except that +0 + -0 is -0 under
    // RTN while the product itself stays +0
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (= z {NZ}))(assert (distinct rm RTN))\
             (assert (distinct (fp.fma rm x y z) (fp.mul rm x y)))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (= z {NZ}))(assert (= rm RTN))\
             (assert (distinct (fp.fma rm x y z) (fp.mul rm x y)))"
        )),
        SatResult::Sat
    );
}

#[test]
fn fma_rounds_once_where_multiply_then_add_rounds_twice() {
    // (1 + 2^-10)^2 = 1 + 2^-9 + 2^-20. Rounded alone the product is
    // 1 + 2^-9 (0x3c02); adding -(1 + 2^-9) then gives 0, while the fused
    // operation keeps the 2^-20.
    let (x, minus) = ("((_ to_fp 5 11) #x3c01)", "((_ to_fp 5 11) #xbc02)");
    let fused = format!("(fp.fma RNE {x} {x} {minus})");
    let unfused = format!("(fp.add RNE (fp.mul RNE {x} {x}) {minus})");
    assert_eq!(
        verdict(&format!("(assert (= {unfused} {PZ}))")),
        SatResult::Sat
    );
    assert_eq!(
        verdict(&format!("(assert (distinct {fused} {unfused}))")),
        SatResult::Sat
    );
    // 2^-20 is 16 units of the smallest binary16 subnormal (2^-24): 0x0010
    assert_eq!(
        verdict(&format!(
            "(assert (distinct {fused} ((_ to_fp 5 11) #x0010)))"
        )),
        SatResult::Unsat
    );
    // with an exact product (3 * 5 = 15) there is one rounding either way,
    // for every addend and every mode
    let (three, five) = ("((_ to_fp 5 11) #x4200)", "((_ to_fp 5 11) #x4500)");
    assert_eq!(
        verdict(&format!(
            "(declare-const z (_ FloatingPoint 5 11))(declare-const rm RoundingMode)\
             (assert (distinct (fp.fma rm {three} {five} z) \
                               (fp.add rm (fp.mul rm {three} {five}) z)))"
        )),
        SatResult::Unsat
    );
    // and some operands do separate the two
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (distinct (fp.fma rm x y z) (fp.add rm (fp.mul rm x y) z)))"
        )),
        SatResult::Sat
    );
}

#[test]
fn fma_special_values() {
    // inf * 0 + z, and a NaN operand, are NaN
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (fp.isInfinite x))(assert (fp.isZero y))\
             (assert (not (fp.isNaN (fp.fma rm x y z))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (fp.isNaN z))(assert (not (fp.isNaN (fp.fma rm x y z))))"
        )),
        SatResult::Unsat
    );
    // an infinite addend wins over a finite product
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (fp.isInfinite z))(assert (not (fp.isInfinite x)))\
             (assert (not (fp.isInfinite y)))(assert (not (fp.isNaN x)))(assert (not (fp.isNaN y)))\
             (assert (distinct (fp.fma rm x y z) z))"
        )),
        SatResult::Unsat
    );
    // +inf plus -inf is NaN, same signs keep the infinity
    let inf = "(_ +oo 5 11)";
    let ninf = "(_ -oo 5 11)";
    let two = "((_ to_fp 5 11) #x4000)";
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (not (fp.isNaN (fp.fma RNE {inf} {two} {ninf}))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{F16}(assert (distinct (fp.fma RNE {inf} {two} {inf}) {inf}))"
        )),
        SatResult::Unsat
    );
}

#[test]
fn fma_exact_cancellation_takes_its_zero_sign_from_the_mode() {
    // 2 * 3 + (-6) is an exact zero: +0, but -0 under RTN
    let (two, three, minus_six) = (
        "((_ to_fp 5 11) #x4000)",
        "((_ to_fp 5 11) #x4200)",
        "((_ to_fp 5 11) #xc600)",
    );
    for (rm, zero) in [
        ("RNE", PZ),
        ("RNA", PZ),
        ("RTP", PZ),
        ("RTZ", PZ),
        ("RTN", NZ),
    ] {
        assert_eq!(
            verdict(&format!(
                "(assert (distinct (fp.fma {rm} {two} {three} {minus_six}) {zero}))"
            )),
            SatResult::Unsat,
            "{rm}"
        );
    }
}
