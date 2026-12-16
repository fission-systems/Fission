//! Real literals in `to_fp`: `((_ to_fp 8 24) RNE 0.1)`, `(/ 1 3)`, `(- 2.5)`.
//!
//! The value is the exact rational rounded once under the mode. The always-run
//! tests use the host's correctly rounded parser as the oracle for nearest-even
//! and pin the directed modes by bracketing; the ignored test asks z3
//! (`FISSION_Z3`) for the same value in all five modes and four formats.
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

/// Is `((_ to_fp e s) rm lit)` equal to the pattern `hex` (a BV literal)?
fn equals(e: u32, s: u32, rm: &str, lit: &str, hex: &str) -> bool {
    verdict(&format!(
        "(assert (distinct ((_ to_fp {e} {s}) {rm} {lit}) ((_ to_fp {e} {s}) {hex})))"
    )) == SatResult::Unsat
}

#[test]
fn decimals_and_fractions_round_like_the_host_in_nearest_even() {
    let cases = [
        ("0.5", "0.5"),
        ("0.1", "0.1"),
        ("2.5", "2.5"),
        ("(- 2.5)", "-2.5"),
        ("(/ 1 3)", "0.333333333333333333333333333333333333333333"),
        (
            "(/ 1.0 3.0)",
            "0.333333333333333333333333333333333333333333",
        ),
        ("(- (/ 7 10))", "-0.7"),
        ("16777217", "16777217"),
        ("100000000000000000000000000000000000000000", "1e41"),
        ("0.00000000000000000000000000000000000000000000001", "1e-47"),
    ];
    for (lit, host) in cases {
        let f32_bits = host.parse::<f32>().unwrap().to_bits();
        let f64_bits = host.parse::<f64>().unwrap().to_bits();
        assert!(
            equals(8, 24, "RNE", lit, &format!("#x{f32_bits:08x}")),
            "binary32 {lit}"
        );
        assert!(
            equals(11, 53, "RNE", lit, &format!("#x{f64_bits:016x}")),
            "binary64 {lit}"
        );
    }
}

#[test]
fn the_rounding_mode_picks_the_neighbour() {
    // 0.1 lies between binary32 0x3dcccccc and 0x3dcccccd; the nearer is ...cd.
    let lit = "0.1";
    for (rm, hex) in [
        ("RNE", "#x3dcccccd"),
        ("RNA", "#x3dcccccd"),
        ("RTP", "#x3dcccccd"),
        ("RTN", "#x3dcccccc"),
        ("RTZ", "#x3dcccccc"),
    ] {
        assert!(equals(8, 24, rm, lit, hex), "{rm} 0.1");
    }
    // the mirror image for -0.1
    for (rm, hex) in [
        ("RNE", "#xbdcccccd"),
        ("RTP", "#xbdcccccc"),
        ("RTN", "#xbdcccccd"),
        ("RTZ", "#xbdcccccc"),
    ] {
        assert!(equals(8, 24, rm, "(- 0.1)", hex), "{rm} -0.1");
    }
    // an exact value does not care about the mode
    for rm in ["RNE", "RNA", "RTP", "RTN", "RTZ"] {
        assert!(equals(8, 24, rm, "0.5", "#x3f000000"), "{rm} 0.5");
    }
}

#[test]
fn a_symbolic_mode_selects_among_the_five_results() {
    let decl = "(declare-const rm RoundingMode)";
    for (rm, hex) in [
        ("RNE", "#x3dcccccd"),
        ("RNA", "#x3dcccccd"),
        ("RTP", "#x3dcccccd"),
        ("RTN", "#x3dcccccc"),
        ("RTZ", "#x3dcccccc"),
    ] {
        // under this mode the symbolic form equals the pattern ...
        assert_eq!(
            verdict(&format!(
                "{decl}(assert (= rm {rm}))\
                 (assert (distinct ((_ to_fp 8 24) rm 0.1) ((_ to_fp 8 24) {hex})))"
            )),
            SatResult::Unsat,
            "{rm}"
        );
    }
    // ... and both neighbours are reachable, nothing else is
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (or (= ((_ to_fp 8 24) rm 0.1) ((_ to_fp 8 24) #x3dcccccc)) \
             (= ((_ to_fp 8 24) rm 0.1) ((_ to_fp 8 24) #x3dcccccd)))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= ((_ to_fp 8 24) rm 0.1) ((_ to_fp 8 24) #x3dcccccc)))"
        )),
        SatResult::Sat
    );
}

#[test]
fn overflow_underflow_and_zero_follow_the_mode() {
    // 2^128 is past the largest binary32
    let big = "340282366920938463463374607431768211456";
    assert!(equals(8, 24, "RNE", big, "#x7f800000"));
    assert!(equals(8, 24, "RTZ", big, "#x7f7fffff"));
    assert!(equals(8, 24, "RTP", big, "#x7f800000"));
    assert!(equals(8, 24, "RTN", big, "#x7f7fffff"));
    // a literal far below the smallest subnormal: 0 or the smallest, by mode
    let tiny = "0.00000000000000000000000000000000000000000000001";
    assert!(equals(8, 24, "RNE", tiny, "#x00000000"));
    assert!(equals(8, 24, "RTP", tiny, "#x00000001"));
    assert!(equals(8, 24, "RTN", tiny, "#x00000000"));
    // Real has no negative zero: 0.0 is +0, a negative that underflows is -0
    assert!(equals(8, 24, "RTN", "0.0", "#x00000000"));
    assert!(equals(8, 24, "RTZ", "(- 0.0)", "#x00000000"));
    assert!(equals(8, 24, "RTZ", &format!("(- {tiny})"), "#x80000000"));
}

#[test]
fn a_literal_is_a_real_literal_only_where_the_grammar_says() {
    for (text, expected) in [
        (
            "(assert (= ((_ to_fp 8 24) RNE (/ 1 0)) ((_ to_fp 8 24) #x00000000)))",
            "division by zero",
        ),
        (
            "(assert (= ((_ to_fp 8 24) RNE 1.) ((_ to_fp 8 24) #x00000000)))",
            "malformed",
        ),
        (
            "(declare-const x (_ FloatingPoint 8 24))(assert (fp.eq x 1.5))",
            "undeclared symbol 1.5",
        ),
    ] {
        let err = parse_script(text).expect_err(text);
        assert!(err.message.contains(expected), "{text}: {err}");
    }
    // far too large to be a literal this reader will build
    let long = "9".repeat(1300);
    let text = format!("(assert (= ((_ to_fp 8 24) RNE {long}) ((_ to_fp 8 24) #x00000000)))");
    let err = parse_script(&text).expect_err("too large");
    assert!(err.message.contains("too large"), "{err}");
}

// --- z3 as the oracle -------------------------------------------------

/// 2^-k as a decimal string: it is 5^k / 10^k.
fn pow2_neg(k: u32) -> String {
    let mut digits = vec![1u8]; // little-endian decimal digits of 5^k
    for _ in 0..k {
        let mut carry = 0u8;
        for d in &mut digits {
            let v = *d * 5 + carry;
            *d = v % 10;
            carry = v / 10;
        }
        while carry != 0 {
            digits.push(carry % 10);
            carry /= 10;
        }
    }
    let mut text: String = digits.iter().rev().map(|d| (b'0' + d) as char).collect();
    while text.len() < k as usize {
        text.insert(0, '0');
    }
    format!("0.{text}")
}

fn literals(e: u32, s: u32, seed: &mut u64) -> Vec<String> {
    let mut next = || {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    };
    let mut out: Vec<String> = [
        "0", "0.0", "1", "0.5", "1.5", "2.5", "0.1", "(/ 1 3)", "(/ 2 3)",
    ]
    .map(String::from)
    .to_vec();
    for _ in 0..24 {
        let digits = 1 + next() % 40;
        let point = next() % (digits + 1);
        let mut text: String = (0..digits)
            .map(|_| (b'0' + (next() % 10) as u8) as char)
            .collect();
        if point > 0 && point < digits {
            text.insert(point as usize, '.');
        } else if point == 0 {
            text = format!("0.{text}");
        }
        if text.contains('.') && text.ends_with('.') {
            text.push('0');
        }
        out.push(text);
    }
    for _ in 0..8 {
        out.push(format!(
            "(/ {} {})",
            1 + next() % 1_000_000,
            1 + next() % 997
        ));
    }
    // around the smallest subnormal: below, at, and between its multiples
    let bias = (1i64 << (e - 1)) - 1;
    let min_subnormal = (1 - bias) - (i64::from(s) - 1);
    let k = (-min_subnormal) as u32;
    if k <= 1100 {
        let ms = pow2_neg(k);
        let half = pow2_neg(k + 1);
        out.push(half.clone());
        out.push(format!("{half}0000000000000000000001"));
        out.push(ms.clone());
        out.push(format!("{ms}000000000001"));
        out.push(pow2_neg(k + 2));
    }
    let negated: Vec<String> = out.iter().map(|l| format!("(- {l})")).collect();
    out.extend(negated);
    out
}

#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn real_literals_match_z3_in_every_mode_and_format() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut checked = 0;
    for (e, s) in [(5u32, 11u32), (8, 24), (11, 53), (15, 113)] {
        let width = e + s;
        let mut lits = literals(e, s, &mut seed);
        // the neighbourhood of the largest finite value and of its overflow edge
        match width {
            16 => lits.extend(["65504", "65519.99999", "65520", "65520.00001"].map(String::from)),
            32 => lits.extend(
                [
                    "340282346638528859811704183484516925440",
                    "340282356779733661637539395458142568447",
                    "340282356779733661637539395458142568448",
                    "340282356779733661637539395458142568449",
                ]
                .map(String::from),
            ),
            _ => {}
        }
        for rm in ["RNE", "RNA", "RTP", "RTN", "RTZ"] {
            let script: String = lits
                .iter()
                .map(|l| format!("(simplify (fp.to_ieee_bv ((_ to_fp {e} {s}) {rm} {l})))\n"))
                .collect();
            let mut child = Command::new(&z3)
                .args(["-smt2", "-in", "-T:120"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn z3");
            let mut stdin = child.stdin.take().unwrap();
            let input = script.clone();
            let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()).unwrap());
            let output = child.wait_with_output().unwrap();
            writer.join().unwrap();
            let text = String::from_utf8(output.stdout).unwrap();
            let rows: Vec<_> = text.lines().collect();
            assert_eq!(rows.len(), lits.len(), "{text}");
            for (lit, row) in lits.iter().zip(rows) {
                let hex = if let Some(h) = row.strip_prefix("#x") {
                    format!("#x{h}")
                } else {
                    row.to_string() // "#b..."
                };
                assert!(
                    equals(e, s, rm, lit, &hex),
                    "to_fp {e} {s} {rm} {lit}: z3 says {row}"
                );
                checked += 1;
            }
        }
    }
    println!("{checked} real-literal conversions agree with z3");
}
