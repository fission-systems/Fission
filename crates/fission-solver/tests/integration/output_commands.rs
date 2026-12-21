//! `get-model`, `get-value`, `get-info`, `echo`, `reset` and
//! `reset-assertions`, as `smtlib::run_script` answers them.
//!
//! A model is checked against another solver, not against itself: every value
//! printed is pinned in the script and z3 must call the script satisfiable,
//! and a printed `get-value` must be the only value z3 allows for its term
//! once the model's constants are pinned. The ignored tests run z3
//! (`FISSION_Z3`).
use fission_solver::smtlib::{parse_script, run_script};

fn run(text: &str) -> Vec<String> {
    run_script(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

#[test]
fn a_model_and_values_print_in_the_standard_forms() {
    let out = run(
        "(declare-const x (_ BitVec 8))(declare-const y (_ BitVec 3))
         (declare-const p Bool)(declare-const f Float32)(declare-const r RoundingMode)
         (assert (= x #xab))(assert (= y #b101))(assert p)
         (assert (= f ((_ to_fp 8 24) RNE 1.5)))(assert (= r RTZ))
         (check-sat)(get-model)
         (get-value (x y p f r (bvadd x #x01) (= y #b101)))",
    );
    assert_eq!(out[0], "sat");
    assert_eq!(
        out[1],
        "(\n  (define-fun f () Float32 (fp #b0 #b01111111 #b10000000000000000000000))\n  (define-fun p () Bool true)\n  (define-fun r () RoundingMode roundTowardZero)\n  (define-fun x () (_ BitVec 8) #xab)\n  (define-fun y () (_ BitVec 3) #b101)\n)"
    );
    assert!(out[2].starts_with("((x #xab)\n (y #b101)\n (p true)\n (f (fp #b0 #b01111111 #b1000"));
    assert!(out[2].contains("\n ((bvadd x #x01) #xac)\n"), "{}", out[2]);
    assert!(out[2].ends_with("((= y #b101) true))"), "{}", out[2]);
}

#[test]
fn special_floats_and_wide_values() {
    let out = run(
        "(declare-const a Float16)(declare-const b Float64)(declare-const c Float128)
         (declare-const d (_ FloatingPoint 15 64))(declare-const w (_ BitVec 100))
         (assert (fp.isNaN a))(assert (fp.isInfinite b))(assert (fp.isNegative b))
         (assert (fp.isZero c))(assert (fp.isNegative c))
         (assert (fp.isInfinite d))(assert (fp.isPositive d))
         (assert (= w (bvshl #x000000000000000000000000f ((_ zero_extend 92) #xc8))))
         (check-sat)(get-model)(get-value ((fp.neg c) (bvadd w w)))",
    );
    assert_eq!(out[0], "sat");
    assert!(
        out[1].contains("(define-fun a () Float16 (_ NaN 5 11))"),
        "{}",
        out[1]
    );
    assert!(out[1].contains("(define-fun b () Float64 (_ -oo 11 53))"));
    assert!(out[1].contains("(define-fun c () Float128 (_ -zero 15 113))"));
    assert!(out[1].contains("(define-fun d () (_ FloatingPoint 15 64) (_ +oo 15 64))"));
    // 0xf shifted by 200 is out of 100 bits: zero
    assert!(
        out[1].contains("(define-fun w () (_ BitVec 100) #x0000000000000000000000000)"),
        "{}",
        out[1]
    );
    assert!(
        out[2].contains("((fp.neg c) (_ +zero 15 113))"),
        "{}",
        out[2]
    );
}

#[test]
fn the_model_is_not_available_when_it_is_not_a_model() {
    let na = "(error \"model is not available\")";
    // before a check, after unsat, after unknown-making changes
    assert_eq!(
        run("(declare-const x Bool)(get-model)(get-value (x))"),
        [na, na]
    );
    assert_eq!(
        run("(declare-const x Bool)(assert false)(check-sat)(get-model)(get-value (x))"),
        ["unsat", na, na]
    );
    // `pop` alone takes the model: the check was made inside the scope
    assert_eq!(
        run("(declare-const x Bool)(push)(assert x)(check-sat)(get-value (x))(pop)(get-value (x))"),
        ["sat", "((x true))", na]
    );
    // a declaration keeps the model, a change of the assertion stack takes it
    let out = run("(declare-const x Bool)(assert x)(check-sat)
         (declare-const y Bool)(get-value (x))
         (assert y)(get-value (x))(get-model)
         (check-sat)(push)(get-value (x))(pop)(get-value (x))
         (check-sat)(reset)(declare-const x Bool)(get-value (x))
         (check-sat)(reset-assertions)(get-model)");
    assert_eq!(
        out,
        [
            "sat",
            "((x true))",
            na,
            na,
            "sat",
            na,
            na,
            "sat",
            na,
            "sat",
            na
        ]
    );
}

#[test]
fn echo_and_get_info() {
    let out = run(
        "(echo \"hello, \"\"world\"\"\")(get-info :name)(get-info :error-behavior)
         (declare-const x Bool)(assert x)(check-sat)(get-info :reason-unknown)(echo \"\")",
    );
    assert_eq!(out[0], "\"hello, \"\"world\"\"\"");
    assert_eq!(out[1], "(:name \"fission-solver\")");
    assert_eq!(out[2], "(:error-behavior immediate-exit)");
    assert_eq!(out[3], "sat");
    assert_eq!(out[4], "(:reason-unknown \"\")");
    assert_eq!(out[5], "\"\"");
    let version = run("(get-info :version)");
    assert!(version[0].starts_with("(:version \""));
}

#[test]
fn reset_forgets_everything_and_reset_assertions_keeps_level_zero_declarations() {
    // reset: names, definitions, sorts, scopes and assertions
    let out = run(
        "(declare-const x Bool)(define-fun d () Bool x)(push)(assert (not x))
         (reset)
         (declare-const x (_ BitVec 2))(assert (= x #b01))(check-sat)(get-value (x))",
    );
    assert_eq!(out, ["sat", "((x #b01))"]);
    assert!(run_script("(declare-const x Bool)(reset)(assert x)").is_err());
    assert!(run_script("(declare-sort S 0)(reset)(declare-const x S)").is_err());
    assert!(run_script("(push)(reset)(pop)").is_err());
    // reset-assertions: every assertion goes; declarations and scopes stay
    let out = run(
        "(declare-const x Bool)(assert (not x))(push)(declare-const y Bool)(assert y)
         (reset-assertions)(check-sat)(assert x)(check-sat)",
    );
    assert_eq!(out, ["sat", "sat"]);
    assert!(run_script("(declare-const x Bool)(reset-assertions)(declare-const x Bool)").is_err());
    assert!(
        run_script("(push)(declare-const y Bool)(reset-assertions)(declare-const y Bool)").is_err()
    );
    // the scopes stay: a pop is still allowed, and takes the scope's names
    assert_eq!(
        run("(push)(assert false)(reset-assertions)(check-sat)(pop)(declare-const y Bool)(check-sat)"),
        ["sat", "sat"]
    );
    assert!(run_script("(push)(reset-assertions)(pop)(pop)").is_err());
    // a range a declaration makes of its symbol is not an assertion
    let out = run(
        "(declare-const r RoundingMode)(assert (= r RNE))(reset-assertions)
         (assert (not (or (= r RNE) (= r RNA) (= r RTP) (= r RTN) (= r RTZ))))(check-sat)",
    );
    assert_eq!(out, ["unsat"]);
}

#[test]
fn a_non_incremental_script_does_not_read_them() {
    for text in [
        "(get-model)",
        "(get-value (true))",
        "(echo \"x\")",
        "(get-info :name)",
        "(reset)",
        "(reset-assertions)",
    ] {
        let err = parse_script(text).unwrap_err().to_string();
        assert!(err.contains("unsupported command"), "{text}: {err}");
    }
}

#[test]
fn values_of_arrays_and_ill_formed_requests_are_errors() {
    for text in [
        "(declare-const m (Array (_ BitVec 2) (_ BitVec 2)))(get-value (m))",
        "(get-value ())",
        "(get-value (nope))",
        "(get-model 1)",
        "(get-info name)",
        "(echo x)",
        "(declare-const x Bool)(get-value x)",
    ] {
        assert!(run_script(text).is_err(), "{text}");
    }
}

#[test]
fn functions_and_arrays_are_named_not_hidden() {
    let out = run(
        "(declare-fun f ((_ BitVec 8)) (_ BitVec 8))(declare-const x (_ BitVec 8))
         (declare-const m (Array (_ BitVec 2) (_ BitVec 2)))
         (assert (= (f x) #x01))(check-sat)(get-model)(get-value ((f x)))",
    );
    assert!(
        out[1].contains("(define-fun x () (_ BitVec 8)"),
        "{}",
        out[1]
    );
    assert!(
        out[1].contains("functions and arrays are not printed: f m")
            || out[1].contains("functions and arrays are not printed: m f"),
        "{}",
        out[1]
    );
    assert_eq!(out[2], "(((f x) #x01))");
}

#[test]
fn elements_of_a_sort_get_stable_names_across_a_check() {
    let out = run("(declare-sort S 0)(declare-fun f (S) S)
         (declare-const a S)(declare-const b S)(declare-const c S)
         (assert (distinct a b))(assert (= c a))(check-sat)(get-model)(get-value (a b c (f a) (f c)))");
    let model = &out[1];
    let name = |sym: &str| -> String {
        let at = model.find(&format!("(define-fun {sym} () S ")).unwrap();
        let rest = &model[at + format!("(define-fun {sym} () S ").len()..];
        rest[..rest.find(')').unwrap()].to_owned()
    };
    assert_eq!(name("a"), name("c"));
    assert_ne!(name("a"), name("b"));
    // get-value agrees with the model, and congruent terms agree
    assert!(out[2].contains(&format!("(a {})", name("a"))), "{}", out[2]);
    assert!(out[2].contains(&format!("(b {})", name("b"))));
    let lines: Vec<&str> = out[2].lines().collect();
    let value = |line: &str| {
        line.rsplit(' ')
            .next()
            .unwrap()
            .trim_end_matches(')')
            .to_owned()
    };
    assert_eq!(value(lines[3]), value(lines[4]));
}

// ---------------------------------------------------------------------------
// Against z3

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 11) as usize % n
    }
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

const DECLS: &str = "(declare-sort S 0)
(declare-const a (_ BitVec 8))(declare-const b (_ BitVec 8))(declare-const w (_ BitVec 70))
(declare-const p Bool)(declare-const q Bool)(declare-const r RoundingMode)
(declare-const f Float32)(declare-const g Float32)(declare-const d Float64)
(declare-const e (_ FloatingPoint 15 64))(declare-const h Float16)(declare-const k Float128)
(declare-const s S)(declare-const t S)
";
/// Declared symbols and the sort text a model prints for each.
const SYMBOLS: [(&str, &str); 15] = [
    ("a", "(_ BitVec 8)"),
    ("b", "(_ BitVec 8)"),
    ("w", "(_ BitVec 70)"),
    ("p", "Bool"),
    ("q", "Bool"),
    ("r", "RoundingMode"),
    ("f", "Float32"),
    ("g", "Float32"),
    ("d", "Float64"),
    ("e", "(_ FloatingPoint 15 64)"),
    ("h", "Float16"),
    ("k", "Float128"),
    ("s", "S"),
    ("t", "S"),
    ("zz", ""),
];

fn bv8(rng: &mut Rng, depth: u32) -> String {
    match rng.below(if depth == 0 { 3 } else { 8 }) {
        0 => rng.pick(&["a", "b"]).to_owned(),
        1 => format!("#x{:02x}", rng.below(256)),
        2 => "((_ extract 7 0) w)".to_owned(),
        3 => format!("(bvadd {} {})", bv8(rng, depth - 1), bv8(rng, depth - 1)),
        4 => format!("(bvxor {} {})", bv8(rng, depth - 1), bv8(rng, depth - 1)),
        5 => format!(
            "(ite {} {} {})",
            boolean(rng, depth - 1),
            bv8(rng, depth - 1),
            bv8(rng, depth - 1)
        ),
        // (no fp.to_sbv: its value is unspecified out of range, so a model
        // is free to differ from z3's without being wrong)
        6 => format!("(bvsub {} {})", bv8(rng, depth - 1), bv8(rng, depth - 1)),
        _ => format!("(bvmul {} {})", bv8(rng, depth - 1), bv8(rng, depth - 1)),
    }
}

fn rm(rng: &mut Rng) -> &'static str {
    rng.pick(&["RNE", "RNA", "RTP", "RTN", "RTZ", "r"])
}

fn fp32(rng: &mut Rng, depth: u32) -> String {
    match rng.below(if depth == 0 { 2 } else { 7 }) {
        0 => rng.pick(&["f", "g"]).to_owned(),
        1 => "((_ to_fp 8 24) RNE 0.75)".to_owned(),
        2 => format!(
            "(fp.add {} {} {})",
            rm(rng),
            fp32(rng, depth - 1),
            fp32(rng, depth - 1)
        ),
        3 => format!(
            "(fp.mul {} {} {})",
            rm(rng),
            fp32(rng, depth - 1),
            fp32(rng, depth - 1)
        ),
        4 => format!("((_ to_fp 8 24) {} {})", rm(rng), bv8(rng, depth - 1)),
        5 => format!("((_ to_fp 8 24) {} d)", rm(rng)),
        _ => format!("(fp.neg {})", fp32(rng, depth - 1)),
    }
}

fn boolean(rng: &mut Rng, depth: u32) -> String {
    match rng.below(if depth == 0 { 2 } else { 9 }) {
        0 => rng.pick(&["p", "q"]).to_owned(),
        1 => "(= s t)".to_owned(),
        2 => format!("(bvult {} {})", bv8(rng, depth - 1), bv8(rng, depth - 1)),
        3 => format!("(= {} {})", bv8(rng, depth - 1), bv8(rng, depth - 1)),
        4 => format!("(fp.lt {} {})", fp32(rng, depth - 1), fp32(rng, depth - 1)),
        5 => format!("(fp.isNaN {})", fp32(rng, depth - 1)),
        6 => format!("(not {})", boolean(rng, depth - 1)),
        7 => "(fp.isNormal e)".to_owned(),
        _ => format!(
            "(and {} {})",
            boolean(rng, depth - 1),
            boolean(rng, depth - 1)
        ),
    }
}

/// A term of any printable sort.
fn any_term(rng: &mut Rng) -> String {
    match rng.below(9) {
        0 => bv8(rng, 2),
        1 => boolean(rng, 2),
        2 => fp32(rng, 2),
        3 => format!("(bvmul w ((_ zero_extend 62) {}))", bv8(rng, 1)),
        4 => format!("((_ to_fp 15 64) {} {})", rm(rng), fp32(rng, 1)),
        5 => format!("(fp.add {} d d)", rm(rng)),
        6 => format!("(fp.sub {} k k)", rm(rng)),
        7 => "(fp.div RNE h h)".to_owned(),
        _ => rm(rng).to_owned(),
    }
}

fn random_script(rng: &mut Rng) -> (String, Vec<String>) {
    let mut text = DECLS.to_owned();
    for _ in 0..(1 + rng.below(4)) {
        let atom = boolean(rng, 2);
        text.push_str(&format!("(assert {atom})\n"));
    }
    text.push_str("(check-sat)\n");
    let terms: Vec<String> = (0..4).map(|_| any_term(rng)).collect();
    (text, terms)
}

fn z3_lines(z3: &str, text: &str) -> Vec<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(z3)
        .args(["-smt2", "-in", "-T:30"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn random_scripts_read_and_run() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut sat = 0;
    for _ in 0..40 {
        let (text, terms) = random_script(&mut rng);
        let full = format!("{text}(get-model)(get-value ({}))", terms.join(" "));
        let out = run(&full);
        assert_eq!(out.len(), 3, "{full}");
        sat += usize::from(out[0] == "sat");
    }
    assert!(sat > 10, "{sat}");
}

#[test]
#[ignore = "requires Z3 process"]
fn models_and_values_are_what_z3_allows() {
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut rng = Rng(0x2545f4914f6cdd1d);
    let (mut checked, mut unsat) = (0, 0);
    for case in 0..300 {
        let (text, terms) = random_script(&mut rng);
        let full = format!("{text}(get-model)(get-value ({}))", terms.join(" "));
        let out = run(&full);
        let expected = z3_lines(&z3, &format!("{text}"));
        assert_eq!(out[0], expected[0], "case {case}:\n{full}");
        if out[0] != "sat" {
            unsat += 1;
            continue;
        }
        // the model of the constants, pinned
        let mut pins = String::new();
        let mut s_names = Vec::new();
        for (name, sort) in &SYMBOLS[..14] {
            let prefix = format!("  (define-fun {name} () {sort} ");
            let line = out[1]
                .lines()
                .find(|l| l.starts_with(&prefix))
                .unwrap_or_else(|| panic!("{name} missing in {}\ncase {case}\n{full}", out[1]));
            let value = &line[prefix.len()..line.len() - 1];
            if *sort == "S" {
                s_names.push((name.to_string(), value.to_owned()));
            } else {
                pins.push_str(&format!("(assert (= {name} {value}))\n"));
            }
        }
        // elements of S: equal where printed equal, distinct where not
        let relation = if s_names[0].1 == s_names[1].1 {
            "="
        } else {
            "distinct"
        };
        pins.push_str(&format!("(assert ({relation} s t))\n"));
        // the model satisfies the script
        let lines = z3_lines(&z3, &format!("{text}{pins}(check-sat)"));
        assert_eq!(
            lines.last().unwrap(),
            "sat",
            "model invalid, case {case}:\n{full}\n{}",
            out[1]
        );
        // each value is the only one its term can have under the model
        let body = &out[2][1..out[2].len() - 1];
        let pairs: Vec<&str> = body.split("\n ").collect();
        assert_eq!(pairs.len(), terms.len(), "{}", out[2]);
        for (term, pair) in terms.iter().zip(&pairs) {
            let pair = &pair[1..pair.len() - 1];
            let value = pair
                .strip_prefix(&format!("{term} "))
                .unwrap_or_else(|| panic!("{pair} vs {term}"));
            let wrong = z3_lines(
                &z3,
                &format!("{text}{pins}(assert (distinct {term} {value}))(check-sat)"),
            );
            assert_eq!(
                wrong.last().unwrap(),
                "unsat",
                "value of {term} is {value}, case {case}:\n{full}\n{}",
                out[1]
            );
            checked += 1;
        }
    }
    println!("{checked} values checked, {unsat} unsat scripts");
    assert!(checked > 400);
}

#[test]
#[ignore = "requires Z3 process"]
fn reset_commands_agree_with_z3() {
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    // (script, whether z3 reports an error) pairs: the check-sat answers must
    // match and an error must appear on both sides or neither
    let scripts = [
        "(declare-const x Bool)(assert x)(push)(assert (not x))(check-sat)(reset-assertions)(check-sat)",
        "(declare-const x Bool)(push)(assert x)(push)(assert (not x))(reset-assertions)(pop)(assert (not x))(check-sat)(pop)(assert x)(check-sat)",
        "(declare-const x Bool)(push)(declare-const y Bool)(assert y)(reset-assertions)(assert (not y))(check-sat)(pop)(check-sat)",
        "(declare-const x Bool)(assert x)(reset)(declare-const x (_ BitVec 2))(assert (= x #b10))(check-sat)(reset)(assert true)",
        "(declare-const r RoundingMode)(assert (= r RNE))(reset-assertions)(assert (= r RTZ))(check-sat)",
        "(declare-sort S 0)(declare-const a S)(declare-const b S)(assert (distinct a b))(reset-assertions)(assert (= a b))(check-sat)",
        "(declare-const x Bool)(push)(reset-assertions)(pop)(pop)",
        "(declare-const x Bool)(reset-assertions)(declare-const x Bool)",
    ];
    for text in scripts {
        let expected = z3_lines(&z3, text);
        let got = match run_script(text) {
            Ok(lines) => lines,
            Err(_) => vec!["(error".to_owned()],
        };
        let expected_verdicts: Vec<&str> = expected
            .iter()
            .map(String::as_str)
            .filter(|l| matches!(*l, "sat" | "unsat"))
            .collect();
        let has_error = expected.iter().any(|l| l.starts_with("(error"));
        if has_error {
            // the reader refuses what z3 reports an error on
            assert_eq!(got, ["(error"], "{text}\n{expected:?}");
        } else {
            assert_eq!(got, expected_verdicts, "{text}");
        }
    }
}
