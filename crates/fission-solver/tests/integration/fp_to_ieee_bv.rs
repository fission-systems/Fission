//! `fp.to_ieee_bv` (the IEEE interchange bits of a float; a z3 extension).
//!
//! SMT-LIB's sorts have one NaN, so the bits of a NaN are not determined by
//! the value: they are one unspecified NaN pattern per sort, as z3 has them
//! (sign and payload free, the same for every NaN of the sort, independent
//! between sorts). Every other value has exactly its IEEE bits; extended
//! precision (`(_ FloatingPoint 15 64)`) has 79, without the integer bit.
//! The ignored test compares verdicts with z3 on random scripts (`FISSION_Z3`).
use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver};

use SatResult::{Sat, Unsat};

fn verdict(body: &str) -> SatResult {
    let text = format!("(set-logic QF_FPBV)\n{body}\n(check-sat)\n");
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

#[test]
fn the_bits_of_a_number_are_its_ieee_bits() {
    for (value, bits) in [
        ("((_ to_fp 8 24) RNE 1.0)", "#x3f800000"),
        ("((_ to_fp 8 24) RNE (- 2.5))", "#xc0200000"),
        ("(_ +zero 8 24)", "#x00000000"),
        ("(_ -zero 8 24)", "#x80000000"),
        ("(_ +oo 8 24)", "#x7f800000"),
        ("(_ -oo 8 24)", "#xff800000"),
        ("((_ to_fp 5 11) RNE 1.0)", "#x3c00"),
        ("((_ to_fp 11 53) RNE 0.1)", "#x3fb999999999999a"),
        ("(fp #b0 #x00 #b00000000000000000000001)", "#x00000001"),
    ] {
        assert_eq!(
            verdict(&format!(
                "(assert (distinct (fp.to_ieee_bv {value}) {bits}))"
            )),
            Unsat,
            "{value}"
        );
    }
    // extended precision: sign, 15 exponent bits, 63 fraction bits
    assert_eq!(
        verdict(
            "(assert (distinct (fp.to_ieee_bv ((_ to_fp 15 64) RNE 1.0)) \
             (concat #b0 (concat #b011111111111111 #b000000000000000000000000000000000000000000000000000000000000000))))"
        ),
        Unsat
    );
}

#[test]
fn a_float_is_read_back_from_its_bits() {
    for sort in [
        "Float16",
        "Float32",
        "Float64",
        "Float128",
        "(_ FloatingPoint 15 64)",
    ] {
        let (eb_sb, to) = match sort {
            "Float16" => ("5 11", "(_ to_fp 5 11)"),
            "Float32" => ("8 24", "(_ to_fp 8 24)"),
            "Float64" => ("11 53", "(_ to_fp 11 53)"),
            "Float128" => ("15 113", "(_ to_fp 15 113)"),
            _ => ("15 64", "(_ to_fp 15 64)"),
        };
        let _ = eb_sb;
        let decl = format!("(declare-const x {sort})");
        assert_eq!(
            verdict(&format!(
                "{decl}(assert (not (fp.isNaN x)))\
                 (assert (not (fp.eq x ({to} (fp.to_ieee_bv x)))))"
            )),
            Unsat,
            "{sort}"
        );
        // and the bits of a read-back pattern are the pattern (not a NaN one)
        assert_eq!(
            verdict(&format!(
                "(declare-const b (_ BitVec {}))(assert (not (fp.isNaN ({to} b))))\
                 (assert (distinct (fp.to_ieee_bv ({to} b)) b))",
                match sort {
                    "Float16" => 16,
                    "Float32" => 32,
                    "Float64" => 64,
                    "Float128" => 128,
                    _ => 79,
                }
            )),
            Unsat,
            "{sort}"
        );
    }
}

#[test]
fn every_nan_of_a_sort_has_one_nan_pattern() {
    let decl = "(declare-const x Float32)(declare-const y Float32)(declare-const h Float16)\
                (assert (fp.isNaN x))(assert (fp.isNaN y))(assert (fp.isNaN h))";
    // any NaN pattern, either sign
    for pattern in [
        "#x7fc00000",
        "#x7f800001",
        "#xffc00000",
        "#x7fffffff",
        "#xff800001",
    ] {
        assert_eq!(
            verdict(&format!("{decl}(assert (= (fp.to_ieee_bv x) {pattern}))")),
            Sat,
            "{pattern}"
        );
    }
    // but a NaN pattern: not a number's bits, not an infinity's
    for pattern in ["#x3f800000", "#x00000000", "#x7f800000", "#xff800000"] {
        assert_eq!(
            verdict(&format!("{decl}(assert (= (fp.to_ieee_bv x) {pattern}))")),
            Unsat,
            "{pattern}"
        );
    }
    // one value for all NaNs of the sort, including a computed one
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct (fp.to_ieee_bv x) (fp.to_ieee_bv y)))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct (fp.to_ieee_bv x) (fp.to_ieee_bv (fp.add RNE x y))))"
        )),
        Unsat
    );
    // the value is free, though
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (fp.to_ieee_bv x) #x7f800001))(assert (= (fp.to_ieee_bv y) #x7f800001))"
        )),
        Sat
    );
    // sorts are independent
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (fp.to_ieee_bv x) #x7fc00000))(assert (= (fp.to_ieee_bv h) #x7e01))"
        )),
        Sat
    );
    // extended precision: 79 bits, exponent all ones, fraction nonzero
    let x87 = "(declare-const e (_ FloatingPoint 15 64))(assert (fp.isNaN e))";
    assert_eq!(
        verdict(&format!(
            "{x87}(assert (distinct ((_ extract 77 63) (fp.to_ieee_bv e)) #b111111111111111))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{x87}(assert (= ((_ extract 62 0) (fp.to_ieee_bv e)) \
             #b000000000000000000000000000000000000000000000000000000000000000))"
        )),
        Unsat
    );
}

// --- z3 as the oracle -------------------------------------------------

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
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

/// A float term of the sort, over `x` and `y`.
fn float(rng: &mut Rng) -> String {
    match rng.below(5) {
        0 => rng.pick(&["x", "y"]).to_owned(),
        1 => "(fp.add RNE x y)".to_owned(),
        2 => "(fp.neg x)".to_owned(),
        3 => "(fp.sub RNE x y)".to_owned(),
        _ => "(fp.mul RTZ x x)".to_owned(),
    }
}

fn bits_constant(rng: &mut Rng, width: u32) -> String {
    // edge patterns: zero, ones, the exponent field alone, a NaN, a one
    let (eb, frac) = match width {
        16 => (5, 10),
        32 => (8, 23),
        _ => (15, 63),
    };
    let total = 1 + eb + frac;
    let ones = |n: u32| (1u128 << n) - 1;
    let value: u128 = match rng.below(8) {
        0 => 0,
        1 => ones(total),
        2 => ones(eb) << frac,
        3 => (ones(eb) << frac) | (1 << (frac - 1)),
        4 => (ones(eb) << frac) | 1,
        5 => (u128::from(rng.next() as u64) << 1) & ones(total),
        6 => ones(eb - 1) << frac,
        _ => 1 << (total - 1),
    };
    format!("(_ bv{value} {total})")
}

#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn bits_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut sat, mut unsat, mut skipped) = (0, 0, 0);
    for case in 0..240 {
        let (sort, width, to) = match case % 3 {
            0 => ("Float16", 16, "(_ to_fp 5 11)"),
            1 => ("Float32", 32, "(_ to_fp 8 24)"),
            _ => ("(_ FloatingPoint 15 64)", 80, "(_ to_fp 15 64)"),
        };
        let mut body = format!("(declare-const x {sort})(declare-const y {sort})");
        for _ in 0..1 + rng.below(4) {
            let (a, b) = (float(&mut rng), float(&mut rng));
            let c = bits_constant(&mut rng, width);
            let atom = match rng.below(7) {
                0 => format!("(= (fp.to_ieee_bv {a}) {c})"),
                1 => format!("(bvult (fp.to_ieee_bv {a}) (fp.to_ieee_bv {b}))"),
                2 => format!("(distinct (fp.to_ieee_bv {a}) (fp.to_ieee_bv {b}))"),
                3 => format!("(fp.eq {a} ({to} (fp.to_ieee_bv {b})))"),
                4 => format!("(fp.isNaN {a})"),
                5 => format!("(bvugt (fp.to_ieee_bv {a}) {c})"),
                _ => format!("(= (fp.to_ieee_bv {a}) (fp.to_ieee_bv {b}))"),
            };
            let atom = if rng.below(3) == 0 {
                format!("(not {atom})")
            } else {
                atom
            };
            body.push_str(&format!("(assert {atom})"));
        }
        let text = format!("(set-logic QF_FPBV)\n{body}\n(check-sat)\n");
        let ours = verdict(&body);
        let mut child = Command::new(&z3)
            .args(["-smt2", "-in", "-T:3"])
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
        let theirs = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
        match (theirs.trim(), ours) {
            ("sat", Sat) => sat += 1,
            ("unsat", Unsat) => unsat += 1,
            ("sat" | "unsat", ours) => panic!("z3 says {}, we say {ours:?}\n{text}", theirs.trim()),
            _ => skipped += 1,
        }
    }
    println!("{sat} sat, {unsat} unsat agree with z3 ({skipped} skipped)");
    assert!(sat > 100 && unsat > 50, "{sat} sat, {unsat} unsat");
}
