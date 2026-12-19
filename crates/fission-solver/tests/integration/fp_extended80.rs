//! x87 extended precision as SMT-LIB's `(_ FloatingPoint 15 64)`.
//!
//! The sort has 79 interchange bits with an implicit leading significand bit;
//! the solver stores x87's 80 bits, whose integer bit is explicit. What these
//! tests pin is the boundary: literals, `fp`, `to_fp` from 79 bits, variables
//! that range over the sort's values only, and functions over it. The circuits
//! are compared with z3 in `src/aig/fp.rs`; the ignored test here compares
//! whole expressions read through the reader with z3's `simplify`.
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

const X: &str = "(_ FloatingPoint 15 64)";
const ZERO_FRAC: &str = "#b000000000000000000000000000000000000000000000000000000000000000";

fn lit(real: &str) -> String {
    format!("((_ to_fp 15 64) RNE {real})")
}

/// Is `expr` the value `want` (both terms)?
fn is(expr: &str, want: &str) -> bool {
    verdict(&format!("(assert (distinct {expr} {want}))")) == SatResult::Unsat
}

#[test]
fn literals_have_the_interchange_encoding() {
    // 1.0: biased exponent 0x3fff, zero fraction
    assert!(is(
        &lit("1.0"),
        &format!("(fp #b0 #b011111111111111 {ZERO_FRAC})")
    ));
    // -2.0
    assert!(is(
        &lit("(- 2.0)"),
        &format!("(fp #b1 #b100000000000000 {ZERO_FRAC})")
    ));
    // 1.5: the top fraction bit
    let half = format!("#b1{}", &ZERO_FRAC[3..]);
    assert!(is(
        &lit("1.5"),
        &format!("(fp #b0 #b011111111111111 {half})")
    ));
    // the other way round: the same patterns are not other values
    assert!(!is(
        &lit("1.5"),
        &format!("(fp #b0 #b011111111111111 {ZERO_FRAC})")
    ));
    // the smallest subnormal: exponent field zero, fraction 1
    let tiny = format!("(fp #b0 #b000000000000000 #b{}1)", "0".repeat(62));
    assert_eq!(
        verdict(&format!("(assert (not (fp.isSubnormal {tiny})))")),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!("(assert (fp.isNormal {tiny}))")),
        SatResult::Unsat
    );
    // zeros, infinities and NaN are the classes the literals name
    for (term, predicate) in [
        ("(_ +zero 15 64)", "fp.isZero"),
        ("(_ -zero 15 64)", "fp.isZero"),
        ("(_ +oo 15 64)", "fp.isInfinite"),
        ("(_ -oo 15 64)", "fp.isInfinite"),
        ("(_ NaN 15 64)", "fp.isNaN"),
    ] {
        assert_eq!(
            verdict(&format!("(assert (not ({predicate} {term})))")),
            SatResult::Unsat,
            "{term}"
        );
    }
    assert!(is(
        "(fp #b0 #b111111111111111 #b000000000000000000000000000000000000000000000000000000000000000)",
        "(_ +oo 15 64)"
    ));
    assert!(!is("(_ +zero 15 64)", "(_ -zero 15 64)"));
}

#[test]
fn to_fp_reads_the_79_interchange_bits() {
    let bits = format!("(concat #b0 (concat #b011111111111111 {ZERO_FRAC}))");
    assert!(is(&format!("((_ to_fp 15 64) {bits})"), &lit("1.0")));
    // a subnormal pattern keeps a zero integer bit: it is not a normal number
    let sub = format!(
        "((_ to_fp 15 64) (concat #b0 (concat #b000000000000000 #b{}1)))",
        "0".repeat(62)
    );
    assert_eq!(
        verdict(&format!("(assert (fp.isNormal {sub}))")),
        SatResult::Unsat
    );
    // 80 bits are not an interchange width
    let text = format!("(assert (= ((_ to_fp 15 64) (concat #b0 {bits})) (_ +zero 15 64)))");
    let error = parse_script(&text).unwrap_err().to_string();
    assert!(error.contains("width mismatch"), "{error}");
}

#[test]
fn variables_range_over_the_values_of_the_sort_only() {
    // A pseudo-denormal or an unnormal is neither of these classes, so
    // without the encoding constraint this would be satisfiable.
    let none = format!(
        "(declare-const x {X})\
         (assert (not (fp.isNaN x)))(assert (not (fp.isInfinite x)))(assert (not (fp.isZero x)))\
         (assert (not (fp.isNormal x)))(assert (not (fp.isSubnormal x)))"
    );
    assert_eq!(verdict(&none), SatResult::Unsat);
    // and equal values are equal patterns: `=` cannot tell apart two
    // encodings of one number, because there is only one
    let same = format!(
        "(declare-const x {X})(declare-const y {X})\
         (assert (not (fp.isNaN x)))(assert (fp.eq x y))(assert (not (fp.isZero x)))(assert (distinct x y))"
    );
    assert_eq!(verdict(&same), SatResult::Unsat);
}

#[test]
fn arithmetic_reads_and_rounds_in_the_extended_format() {
    // 64 significand bits: 2^63 + 1 is exact here and not in binary64
    let big = "9223372036854775809.0";
    assert!(!is(&lit(big), &lit("9223372036854775808.0")));
    assert!(is(
        &format!("((_ to_fp 11 53) RNE {big})"),
        "((_ to_fp 11 53) RNE 9223372036854775808.0)"
    ));
    // 1/3 rounded once to 64 bits, then widened back exactly from binary64
    // is not the same value as rounding straight to 64 bits
    assert!(!is(
        &lit("(/ 1 3)"),
        "((_ to_fp 15 64) RNE ((_ to_fp 11 53) RNE (/ 1 3)))"
    ));
    // widening is exact
    assert!(is(
        "((_ to_fp 15 64) RNE ((_ to_fp 11 53) RNE 0.1))",
        &lit("0.1000000000000000055511151231257827021181583404541015625")
    ));
    assert!(is(
        &format!("(fp.add RNE {} {})", lit("0.5"), lit("0.25")),
        &lit("0.75")
    ));
    assert!(is(
        &format!("(fp.rem {} {})", lit("7.5"), lit("2.0")),
        &lit("(- 0.5)")
    ));
    assert!(is(&format!("(fp.sqrt RNE {})", lit("16.0")), &lit("4.0")));
    assert!(is(
        &format!("(fp.fma RNE {} {} {})", lit("2.0"), lit("3.0"), lit("1.0")),
        &lit("7.0")
    ));
}

#[test]
fn a_symbolic_extended_remainder_is_solved() {
    // x rem 3 = -1 for an extended-precision x; the circuit is ~1.5M AIG
    // nodes, inside the default budget.
    let query = format!(
        "(declare-const x {X})(assert (fp.eq (fp.rem x {}) {}))",
        lit("3.0"),
        lit("(- 1.0)")
    );
    assert_eq!(verdict(&query), SatResult::Sat);
}

#[test]
fn functions_over_the_extended_sort_are_congruent_on_nan_and_value() {
    let decl =
        format!("(declare-fun f ({X}) (_ BitVec 8))(declare-const a {X})(declare-const b {X})");
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN a))(assert (fp.isNaN b))(assert (distinct (f a) (f b)))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (distinct (f a) (f b)))"
        )),
        SatResult::Unsat
    );
    // an extended-precision result is a value of the sort, so it is never a
    // value outside it
    let result = format!("(declare-fun r ((_ BitVec 8)) {X})(declare-const x (_ BitVec 8))");
    assert_eq!(
        verdict(&format!(
            "{result}(assert (not (fp.isNaN (r x))))(assert (not (fp.isInfinite (r x))))\
             (assert (not (fp.isZero (r x))))(assert (not (fp.isNormal (r x))))\
             (assert (not (fp.isSubnormal (r x))))"
        )),
        SatResult::Unsat
    );
}

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// Random expressions over the sort, built from literals the reader can
/// round (numerals, decimals, fractions).
fn expression(seed: &mut u64, depth: u32) -> String {
    const POOL: [&str; 10] = [
        "0.0",
        "1.0",
        "0.1",
        "3.0",
        "7.5",
        "(- 2.5)",
        "(/ 1 3)",
        "100000000000000000000.0",
        "0.00000000000000000001",
        "18446744073709551617.0",
    ];
    const MODES: [&str; 5] = ["RNE", "RNA", "RTP", "RTN", "RTZ"];
    let mode = |seed: &mut u64| MODES[(next(seed) % 5) as usize];
    if depth == 0 || next(seed) % 5 == 0 {
        return match next(seed) % 16 {
            0 => "(_ +oo 15 64)".into(),
            1 => "(_ -zero 15 64)".into(),
            2 => "(_ NaN 15 64)".into(),
            _ => format!(
                "((_ to_fp 15 64) {} {})",
                mode(seed),
                POOL[(next(seed) % POOL.len() as u64) as usize]
            ),
        };
    }
    let a = expression(seed, depth - 1);
    let b = expression(seed, depth - 1);
    match next(seed) % 11 {
        0 => format!("(fp.add {} {a} {b})", mode(seed)),
        1 => format!("(fp.sub {} {a} {b})", mode(seed)),
        2 => format!("(fp.mul {} {a} {b})", mode(seed)),
        3 => format!("(fp.div {} {a} {b})", mode(seed)),
        4 => format!("(fp.sqrt {} {a})", mode(seed)),
        5 => format!("(fp.rem {a} {b})"),
        6 => format!("(fp.roundToIntegral {} {a})", mode(seed)),
        7 => format!("(fp.neg {a})"),
        8 => format!("(fp.abs {a})"),
        9 => format!(
            "(fp.fma {} {a} {b} {})",
            mode(seed),
            expression(seed, depth - 1)
        ),
        _ => format!(
            "((_ to_fp 15 64) {} ((_ to_fp 11 53) {} {a}))",
            mode(seed),
            mode(seed)
        ),
    }
}

/// z3's `simplify` evaluates each expression; the same expression through the
/// reader must be that value.
#[test]
#[ignore = "requires Z3 process"]
fn random_extended_expressions_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut seed = 0x80_80_5eed_u64;
    let expressions: Vec<String> = (0..600).map(|_| expression(&mut seed, 3)).collect();
    let script: String = expressions
        .iter()
        .map(|e| format!("(simplify {e})\n"))
        .collect();
    let mut child = Command::new(&z3)
        .args(["-smt2", "-in", "-T:120"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(script.as_bytes()).unwrap());
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    // z3 prints a value over several lines; split on the top-level form
    let mut values = Vec::new();
    let (mut depth, mut current) = (0i32, String::new());
    for c in text.chars() {
        if c == '(' {
            depth += 1;
        }
        if depth > 0 {
            current.push(c);
        }
        if c == ')' {
            depth -= 1;
            if depth == 0 {
                values.push(std::mem::take(&mut current));
            }
        }
    }
    assert_eq!(values.len(), expressions.len(), "{text}");
    // Most results must be ordinary numbers, or this compares NaN with NaN.
    let finite = values
        .iter()
        .filter(|v| !v.contains("NaN") && !v.contains("oo") && !v.contains("zero"))
        .count();
    assert!(finite >= 250, "only {finite} finite results");
    let mut checked = 0;
    for (expr, value) in expressions.iter().zip(&values) {
        let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            verdict(&format!("(assert (distinct {expr} {value}))")),
            SatResult::Unsat,
            "{expr}\nz3: {value}"
        );
        checked += 1;
    }
    println!("{checked} extended expressions, {finite} finite");
}
