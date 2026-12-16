//! Real terms: arithmetic over constants, `fp.to_real`, and the comparisons
//! that decide them exactly.
//!
//! A Real is a constant, or linear in one `fp.to_real`, or an `ite` of such;
//! a comparison against it is a float comparison against the constant rounded
//! the way the relation needs, for a finite float, and, for an infinity or a
//! NaN (whose `fp.to_real` SMT-LIB leaves unspecified, a free Real per class),
//! the order a real number has against the constants it is compared with.
//! These tests pin the finite case against an exact host computation, the
//! unspecified case's consistency, what is refused, and (ignored, needs z3)
//! verdicts against z3 on random scripts (`FISSION_Z3`).
use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver};

use SatResult::{Sat, Unsat};

fn verdict(body: &str) -> SatResult {
    let text = format!("(set-logic QF_FPLRA)\n{body}\n(check-sat)\n");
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

fn refused(body: &str) -> String {
    parse_script(&format!("(set-logic QF_FPLRA)\n{body}\n(check-sat)\n"))
        .expect_err(body)
        .message
}

const F16: &str = "(_ FloatingPoint 5 11)";
const F32: &str = "(_ FloatingPoint 8 24)";

#[test]
fn constant_arithmetic_is_exact() {
    for (formula, truth) in [
        ("(< (+ 1.5 2.0) 4.0)", true),
        ("(= (+ 1.5 2.0) 3.5)", true),
        ("(= (* 0.1 3.0) 0.3)", true),
        ("(= (+ 0.1 0.2) 0.3)", true),
        ("(= (/ 1.0 3.0) 0.3333333333333333)", false),
        ("(= (* 3.0 (/ 1.0 3.0)) 1.0)", true),
        ("(= (- 5.0) (- 0.0 5.0))", true),
        ("(= (- 5.0 2.0 1.0) 2.0)", true),
        ("(< 1.0 2.0 3.0)", true),
        ("(< 1.0 3.0 2.0)", false),
        ("(<= 2.0 2.0 2.0)", true),
        ("(> (- 1.0) (- 2.0))", true),
        ("(distinct 1.0 2.0 1.0)", false),
        ("(= (ite (< 1.0 2.0) 7.0 8.0) 7.0)", true),
        ("(= (- 0.0) 0.0)", true),
    ] {
        let sat = verdict(&format!("(assert {formula})"));
        assert_eq!(sat, if truth { Sat } else { Unsat }, "{formula}");
        let negated = verdict(&format!("(assert (not {formula}))"));
        assert_eq!(negated, if truth { Unsat } else { Sat }, "(not {formula})");
    }
}

#[test]
fn a_real_expression_converts_to_a_float() {
    // 0.1 + 0.2 is exactly 0.3 as a Real, so it rounds to the float of 0.3,
    // not to the float sum (0.30000000000000004).
    let to = "((_ to_fp 11 53) RNE (+ 0.1 0.2))";
    assert_eq!(
        verdict(&format!(
            "(assert (distinct {to} ((_ to_fp 11 53) #x3FD3333333333333)))"
        )),
        Unsat
    );
    let branch = "((_ to_fp 8 24) RNE (ite (< 1.0 2.0) 0.5 0.25))";
    assert_eq!(
        verdict(&format!(
            "(assert (distinct {branch} ((_ to_fp 8 24) #x3F000000)))"
        )),
        Unsat
    );
}

/// Exact host check of the finite case: every binary16 value against a set
/// of bounds and all relations. `x` is a constant, so the solver folds the
/// float side and what is tested is the rounding of the bound.
#[test]
fn a_finite_float_compares_with_a_real_exactly() {
    // binary16 value as an exact rational n / 2^k.
    fn value(bits: u16) -> Option<(i128, u32)> {
        let (sign, exp, frac) = (
            bits >> 15,
            i32::from(bits >> 10 & 31),
            i128::from(bits & 1023),
        );
        if exp == 31 {
            return None;
        }
        let (mantissa, exponent) = if exp == 0 {
            (frac, -24)
        } else {
            (frac | 1024, exp - 25)
        };
        let mantissa = if sign == 1 { -mantissa } else { mantissa };
        // n / 2^k with k >= 0
        Some(if exponent >= 0 {
            (mantissa << exponent, 0)
        } else {
            (mantissa, (-exponent) as u32)
        })
    }
    // bounds as (text, numerator, denominator)
    let bounds: [(&str, i128, i128); 12] = [
        ("0.0", 0, 1),
        ("1.0", 1, 1),
        ("(- 1.0)", -1, 1),
        ("0.1", 1, 10),
        ("(- 0.1)", -1, 10),
        ("65504.0", 65504, 1),
        ("65519.99", 6551999, 100),
        ("65520.0", 65520, 1),
        ("(- 65520.0)", -65520, 1),
        ("0.00000001", 1, 100_000_000),
        ("(/ 1.0 3.0)", 1, 3),
        ("(- 5.5)", -11, 2),
    ];
    let samples: Vec<u16> = (0..=0xffffu32)
        .step_by(97)
        .map(|b| b as u16)
        .chain([
            0, 0x8000, 1, 0x8001, 0x3c00, 0xbc00, 0x7bff, 0xfbff, 0x2e66, 0x2e67, 0x2e65,
        ])
        .collect();
    let mut checked = 0;
    for bits in samples {
        let Some((n, k)) = value(bits) else { continue };
        for (text, bn, bd) in bounds {
            // compare n / 2^k with bn / bd by cross-multiplication
            let order = (n * bd).cmp(&(bn << k));
            for (op, want) in [
                ("<", order.is_lt()),
                ("<=", order.is_le()),
                (">", order.is_gt()),
                (">=", order.is_ge()),
                ("=", order.is_eq()),
            ] {
                let x = format!("((_ to_fp 5 11) #x{bits:04x})");
                let got = verdict(&format!("(assert ({op} (fp.to_real {x}) {text}))")) == Sat;
                assert_eq!(got, want, "to_real(#x{bits:04x}) {op} {text}");
                checked += 1;
            }
        }
    }
    assert!(checked > 10_000, "{checked}");
}

#[test]
fn a_symbolic_float_is_found_between_its_neighbours() {
    // Only two binary16 values lie within (1, 1.001): 1 + 2^-10 and nothing
    // below it, so exactly one float is strictly between 1.0 and 1.001.
    let x = format!("(declare-const x {F16})");
    let finite = "(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))";
    assert_eq!(
        verdict(&format!(
            "{x}{finite}(assert (> (fp.to_real x) 1.0))(assert (< (fp.to_real x) 1.001))\
             (assert (not (fp.eq x ((_ to_fp 5 11) #x3c01))))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{x}{finite}(assert (> (fp.to_real x) 1.0))(assert (< (fp.to_real x) 1.0009))"
        )),
        Unsat
    );
    // ... and an infinity or a NaN, whose real is free, is between them.
    assert_eq!(
        verdict(&format!(
            "{x}(assert (> (fp.to_real x) 1.0))(assert (< (fp.to_real x) 1.0009))"
        )),
        Sat
    );
    // linear: 2x + 1 = 3 only for x = 1
    assert_eq!(
        verdict(&format!(
            "{x}(assert (= (+ (* 2.0 (fp.to_real x)) 1.0) 3.0))\
             (assert (not (fp.eq x ((_ to_fp 5 11) #x3c00))))\
             (assert (not (fp.isInfinite x)))(assert (not (fp.isNaN x)))"
        )),
        Unsat
    );
    // a negative coefficient flips the relation
    assert_eq!(
        verdict(&format!(
            "{x}(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))\
             (assert (< (* (- 2.0) (fp.to_real x)) (- 6.0)))(assert (< (fp.to_real x) 3.0))"
        )),
        Unsat
    );
    // -0 and +0 are both the Real 0
    assert_eq!(
        verdict(&format!(
            "{x}(assert (fp.isNegative x))(assert (fp.isZero x))(assert (distinct (fp.to_real x) 0.0))"
        )),
        Unsat
    );
}

#[test]
fn an_unspecified_value_is_one_real_per_class_and_never_inconsistent() {
    let decl = format!("(declare-const x {F32})(declare-const y {F32})");
    // The same NaN cannot be above 5 and below 3.
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN x))(assert (> (fp.to_real x) 5.0))(assert (< (fp.to_real x) 3.0))"
        )),
        Unsat
    );
    // It can be above 5 and unequal to 7, and anything an ordering allows.
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN x))(assert (> (fp.to_real x) 5.0))(assert (distinct (fp.to_real x) 7.0))\
             (assert (< (fp.to_real x) 7.5))"
        )),
        Sat
    );
    // A strict gap between two constants is nonempty, a point one is not.
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN x))(assert (> (fp.to_real x) 1.0))(assert (< (fp.to_real x) 1.0000001))"
        )),
        Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN x))(assert (>= (fp.to_real x) 1.0))(assert (<= (fp.to_real x) 1.0))\
             (assert (distinct (fp.to_real x) 1.0))"
        )),
        Unsat
    );
    // A NaN and an infinity are separate classes: one above 5, the other below 3.
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN x))(assert (fp.isInfinite y))\
             (assert (> (fp.to_real x) 5.0))(assert (< (fp.to_real y) 3.0))"
        )),
        Sat
    );
    // Two NaNs are the same value, so they have the same real.
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN x))(assert (fp.isNaN y))\
             (assert (> (fp.to_real x) 5.0))(assert (< (fp.to_real y) 3.0))"
        )),
        Unsat
    );
    // An unspecified real is also free to be huge or negative: no float
    // satisfies `to_real x > 1e300`, an infinity can.
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (> (fp.to_real x) 1000000000000000000000000000000000000000000.0))"
        )),
        Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))\
             (assert (> (fp.to_real x) 1000000000000000000000000000000000000000000.0))"
        )),
        Unsat
    );
}

#[test]
fn reals_flow_through_let_and_define_fun() {
    let x = format!(
        "(declare-const x {F16})(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))"
    );
    // `r` is a macro for a Real term; `twice` takes a Real argument.
    let defs = "(define-fun r () Real (fp.to_real x))(define-fun twice ((a Real)) Real (* 2.0 a))";
    assert_eq!(
        verdict(&format!(
            "{x}{defs}(assert (= (twice r) 5.0))(assert (distinct x ((_ to_fp 5 11) #x4100)))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{x}(assert (let ((t (fp.to_real x))) (and (> t 1.0) (< t 1.5) (distinct t 1.25))))\
             (assert (fp.eq x ((_ to_fp 5 11) #x3d00)))"
        )),
        Unsat
    );
    // Passing an `fp.to_real` term to a function still mixes the float-real
    // model with the linear-arithmetic one, so it is refused; functions over
    // arithmetic `Int`/`Real` variables are supported (see `arith`).
    assert!(refused(&format!(
        "{x}{defs}(declare-fun f (Real) Bool)(assert (f (fp.to_real x)))"
    ))
    .contains("fp.to_real"));
    assert!(parse_script(
        "(set-logic QF_FPLRA)(declare-fun g () Real)(declare-fun f (Int) Real)(check-sat)"
    )
    .is_ok());
}

#[test]
fn what_cannot_be_decided_exactly_is_refused() {
    let decl = format!("(declare-const x {F32})(declare-const y {F32})");
    for (body, expected) in [
        (
            format!("{decl}(assert (< (+ (fp.to_real x) (fp.to_real y)) 1.0))"),
            "two different fp.to_real",
        ),
        (
            format!("{decl}(assert (< (* (fp.to_real x) (fp.to_real x)) 1.0))"),
            "non-constant Reals",
        ),
        (
            format!("{decl}(assert (< (/ 1.0 (fp.to_real x)) 1.0))"),
            "non-constant Real",
        ),
        (
            format!("{decl}(assert (< (/ (fp.to_real x) 0.0) 1.0))"),
            "division by zero",
        ),
        (
            format!("{decl}(declare-const r Real)(assert (< (+ r (fp.to_real x)) 1.0))"),
            "fp.to_real",
        ),
        (
            format!("{decl}(assert (fp.eq ((_ to_fp 8 24) RNE (fp.to_real y)) x))"),
            "to_fp of a Real",
        ),
    ] {
        let message = refused(&body);
        assert!(message.contains(expected), "{body}: {message}");
    }
    // the same float twice is one term
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))\
             (assert (= (+ (fp.to_real x) (fp.to_real x)) (* 2.0 (fp.to_real x))))"
        )),
        Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (< (- (fp.to_real x) (fp.to_real x)) (- 0.5)))"
        )),
        Unsat
    );
}

// --- z3 as the oracle -------------------------------------------------

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn pick<'a>(seed: &mut u64, items: &[&'a str]) -> &'a str {
    items[(next(seed) % items.len() as u64) as usize]
}

fn atom(seed: &mut u64, sorts: &[&str]) -> String {
    let var = pick(seed, &["x", "y"]);
    let bounds = [
        "0.0",
        "1.0",
        "(- 2.5)",
        "0.1",
        "65504.0",
        "65520.0",
        "0.00006103515625",
        "1000000.0",
        "(/ 1.0 3.0)",
        "(- 0.0000001)",
        "100000000000000000000000000000000000000000000.0",
    ];
    let coeffs = ["2.0", "(- 3.0)", "(/ 1.0 2.0)", "(/ 3.0 7.0)", "0.25"];
    let offsets = ["1.0", "(- 0.5)", "0.1", "100.0", "0.0"];
    let relation = pick(seed, &["<", "<=", ">", ">=", "="]);
    let term = format!("(fp.to_real {var})");
    let side = match next(seed) % 4 {
        0 => term,
        1 => format!(
            "(+ (* {} {term}) {})",
            pick(seed, &coeffs),
            pick(seed, &offsets)
        ),
        2 => format!("(ite {} {term} {})", guard(seed), pick(seed, &offsets)),
        _ => format!("(- {} {term})", pick(seed, &offsets)),
    };
    let _ = sorts;
    format!("({relation} {side} {})", pick(seed, &bounds))
}

fn guard(seed: &mut u64) -> String {
    let var = pick(seed, &["x", "y"]);
    match next(seed) % 6 {
        0 => format!("(fp.isNaN {var})"),
        1 => format!("(fp.isInfinite {var})"),
        2 => format!("(fp.isNegative {var})"),
        3 => format!("(fp.lt x y)"),
        4 => format!("(fp.isZero {var})"),
        _ => format!("(fp.isSubnormal {var})"),
    }
}

fn formula(seed: &mut u64) -> String {
    let leaf = |seed: &mut u64| {
        let a = if next(seed) % 4 == 0 {
            guard(seed)
        } else {
            atom(seed, &[])
        };
        if next(seed) % 3 == 0 {
            format!("(not {a})")
        } else {
            a
        }
    };
    let count = 1 + next(seed) % 4;
    let mut parts = Vec::new();
    for _ in 0..count {
        parts.push(leaf(seed));
    }
    let op = pick(seed, &["and", "or"]);
    if parts.len() == 1 {
        parts.pop().unwrap()
    } else {
        format!("({op} {})", parts.join(" "))
    }
}

#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn real_formulas_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut seed = 0xd1b54a32d192ed03u64;
    let (mut sat, mut unsat, mut skipped) = (0, 0, 0);
    for case in 0..600 {
        let sort = if case % 3 == 0 { F32 } else { F16 };
        let mut body = format!("(declare-const x {sort})(declare-const y {sort})");
        // Several assertions, so that a class is compared with many constants.
        for _ in 0..1 + next(&mut seed) % 4 {
            body.push_str(&format!("(assert {})", formula(&mut seed)));
        }
        let text = format!("(set-logic QF_FPLRA)\n{body}\n(check-sat)\n");
        let ours = match parse_script(&text) {
            Ok(script) => {
                let mut solver = Solver::new();
                for var in script.declarations.values() {
                    solver.register_node(var.clone());
                }
                for assertion in &script.assertions {
                    solver.assert(assertion.clone());
                }
                solver.check_sat().expect("check_sat")
            }
            Err(e) => panic!("{e}\n{text}"),
        };
        let mut child = Command::new(&z3)
            .args(["-smt2", "-in", "-T:5"])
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
        let output = child.wait_with_output().unwrap();
        let theirs = String::from_utf8(output.stdout).unwrap();
        let theirs = theirs.trim();
        match (theirs, ours) {
            ("sat", Sat) => sat += 1,
            ("unsat", Unsat) => unsat += 1,
            ("sat" | "unsat", ours) => panic!("z3 says {theirs}, we say {ours:?}\n{text}"),
            _ => skipped += 1,
        }
    }
    println!("{sat} sat, {unsat} unsat agree with z3 ({skipped} skipped)");
    assert!(sat > 100 && unsat > 100, "{sat} sat, {unsat} unsat");
}
