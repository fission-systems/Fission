//! `declare-fun` with arguments: uninterpreted functions.
//!
//! A function is one array variable indexed by its concatenated arguments, so
//! what these tests pin is functional congruence (equal arguments, equal
//! results) in every sort an argument or a result can have, and that nothing
//! more than congruence is assumed. The ignored test compares verdicts with
//! z3 on random scripts (`FISSION_Z3`).
use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver};

fn verdict(body: &str) -> SatResult {
    let text = format!("(set-logic QF_UFBVFP)\n{body}\n(check-sat)\n");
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

const BV8: &str = "(_ BitVec 8)";

#[test]
fn equal_arguments_give_equal_results() {
    let decl =
        format!("(declare-fun f ({BV8}) {BV8})(declare-const x {BV8})(declare-const y {BV8})");
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= x y))(assert (distinct (f x) (f y)))"
        )),
        SatResult::Unsat
    );
    // different arguments may differ, and may agree
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct x y))(assert (distinct (f x) (f y)))"
        )),
        SatResult::Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct x y))(assert (= (f x) (f y)))"
        )),
        SatResult::Sat
    );
    // nothing is assumed about the value itself
    assert_eq!(
        verdict(&format!("{decl}(assert (= (f x) #x01))")),
        SatResult::Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (f x) #x01))(assert (= (f x) #x02))"
        )),
        SatResult::Unsat
    );
}

#[test]
fn f_cubed_and_f_fifth_being_the_identity_make_f_the_identity() {
    // The classic congruence-closure example, over bitvectors.
    let decl = format!("(declare-fun f ({BV8}) {BV8})(declare-const x {BV8})");
    let f3 = "(f (f (f x)))";
    let f5 = "(f (f (f (f (f x)))))";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= {f3} x))(assert (= {f5} x))(assert (distinct (f x) x))"
        )),
        SatResult::Unsat
    );
    // with only one of the two it does not follow
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= {f3} x))(assert (distinct (f x) x))"
        )),
        SatResult::Sat
    );
}

#[test]
fn several_arguments_and_mixed_sorts() {
    let decl = format!(
        "(declare-fun g ({BV8} Bool {BV8}) Bool)\
         (declare-const a {BV8})(declare-const b {BV8})(declare-const p Bool)(declare-const q Bool)\
         (declare-const c {BV8})(declare-const d {BV8})"
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (= p q))(assert (= c d))\
             (assert (g a p c))(assert (not (g b q d)))"
        )),
        SatResult::Unsat
    );
    // one argument differs: the results are free
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (distinct p q))(assert (= c d))\
             (assert (g a p c))(assert (not (g b q d)))"
        )),
        SatResult::Sat
    );
}

#[test]
fn a_wide_domain_still_congruent() {
    let decl = "(declare-fun h ((_ BitVec 64) (_ BitVec 64)) (_ BitVec 64))\
        (declare-const a (_ BitVec 64))(declare-const b (_ BitVec 64))\
        (declare-const c (_ BitVec 64))(declare-const d (_ BitVec 64))";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a c))(assert (= b d))(assert (distinct (h a b) (h c d)))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a c))(assert (distinct b d))(assert (distinct (h a b) (h c d)))"
        )),
        SatResult::Sat
    );
}

#[test]
fn a_binary128_result_and_a_wide_argument_list_work_without_the_array_theory() {
    // The array theory holds 64-bit indices and elements; these are wider.
    let decl = "(declare-fun q (Float128 (_ BitVec 32)) Float128)\
        (declare-const a Float128)(declare-const b Float128)\
        (declare-const m (_ BitVec 32))(declare-const n (_ BitVec 32))";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (= m n))(assert (not (= (q a m) (q b n))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (fp.isNaN a))(assert (fp.isNaN b))(assert (= m n))\
             (assert (not (= (q a m) (q b n))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (distinct m n))(assert (not (= (q a m) (q b n))))"
        )),
        SatResult::Sat
    );
    // an application nested in another, three of them, one function
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (= m n))\
             (assert (not (= (q (q a m) m) (q (q b n) n))))"
        )),
        SatResult::Unsat
    );
}

#[test]
fn applications_in_a_discarded_definition_check_leave_no_axioms() {
    // `define-fun` is type-checked when defined; the placeholder applications
    // it makes must not stay behind as congruence axioms or variables.
    let text = "(declare-fun q ((_ BitVec 80)) (_ BitVec 80))\
        (define-fun r ((v (_ BitVec 80))) (_ BitVec 80) (bvadd (q v) (q (q v))))\
        (check-sat)";
    let script = parse_script(text).unwrap();
    assert!(script.assertions.is_empty(), "{:?}", script.assertions);
}

#[test]
fn floating_point_arguments_follow_smtlib_equality() {
    let decl = format!(
        "(declare-fun f (Float32) {BV8})(declare-const a Float32)(declare-const b Float32)"
    );
    // SMT-LIB `=` equates every NaN, so f cannot tell two NaNs apart,
    // whatever their payloads.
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
    // but `+0` and `-0` are different values for `=`, so f may separate them
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a (_ +zero 8 24)))(assert (= b (_ -zero 8 24)))\
             (assert (distinct (f a) (f b)))"
        )),
        SatResult::Sat
    );
    // an FP result is a value of the sort, congruent in its arguments
    let result =
        format!("(declare-fun r ({BV8}) Float32)(declare-const x {BV8})(declare-const y {BV8})");
    assert_eq!(
        verdict(&format!(
            "{result}(assert (= x y))(assert (not (= (r x) (r y))))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{result}(assert (fp.isNaN (r x)))(assert (fp.isInfinite (r y)))"
        )),
        SatResult::Sat
    );
}

#[test]
fn rounding_mode_arguments() {
    let decl = format!(
        "(declare-fun f (RoundingMode) {BV8})(declare-const r RoundingMode)(declare-const s RoundingMode)"
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= r s))(assert (distinct (f r) (f s)))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= r RNE))(assert (= s RTZ))(assert (distinct (f r) (f s)))"
        )),
        SatResult::Sat
    );
}

#[test]
fn applications_inside_definitions_and_ite() {
    let decl =
        format!("(declare-fun f ({BV8}) {BV8})(declare-const x {BV8})(declare-const y {BV8})");
    assert_eq!(
        verdict(&format!(
            "{decl}(define-fun twice ((v {BV8})) {BV8} (f (f v)))\
             (assert (= x y))(assert (distinct (twice x) (twice y)))"
        )),
        SatResult::Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= x y))(assert (distinct (f (ite (bvult x #x80) x y)) (f x)))"
        )),
        SatResult::Unsat
    );
}

#[test]
fn misuse_is_an_error_naming_the_problem() {
    let reads = |text: &str| parse_script(text).map(|_| ()).map_err(|e| e.to_string());
    for (text, message) in [
        (
            "(declare-fun f ((_ BitVec 8)) (_ BitVec 8))(assert (= (f #x01 #x02) #x00))",
            "argument count",
        ),
        (
            "(declare-fun f ((_ BitVec 8)) (_ BitVec 8))(assert (= (f #b1) #x00))",
            "argument sort",
        ),
        (
            "(declare-fun f ((_ BitVec 8)) (_ BitVec 8))(declare-fun f (Bool) Bool)",
            "declared twice",
        ),
        (
            "(declare-const f Bool)(declare-fun f (Bool) Bool)",
            "declared twice",
        ),
        // arrays and RoundingMode results are functions too (see
        // `uninterpreted_array_functions`), within what the array theory holds
        (
            "(declare-fun f ((Array (_ BitVec 70) (_ BitVec 8))) Bool)",
            "1..=64-bit",
        ),
        (
            "(declare-fun f (Bool) (Array (_ BitVec 8) (_ BitVec 70)))",
            "1..=64-bit",
        ),
        (
            "(declare-fun f ((_ BitVec 400) (_ BitVec 400)) Bool)",
            "wider than 512",
        ),
        ("(declare-fun f (Nope) Bool)", "unsupported sort"),
    ] {
        let error = reads(text).expect_err(text);
        assert!(error.contains(message), "{text}: {error}");
    }
}

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// Operand widths of a random script: 3 bits keeps every function in the
/// array theory, 40 bits makes the binary function's index 80 bits wide, so
/// it goes through the pairwise (Ackermann) path instead.
#[derive(Clone, Copy)]
struct Shape {
    width: u32,
}

impl Shape {
    fn constant(self, seed: &mut u64) -> String {
        let value = [0u64, 5, 1][(next(seed) % 3) as usize];
        format!("(_ bv{value} {})", self.width)
    }
}

/// A random term over `x y z`, `f`, `g`, `p` of the given depth.
fn term(seed: &mut u64, depth: u32, shape: Shape) -> String {
    term_swapping(seed, depth, shape, false)
}

/// The same random term with `x` read as `y` when `swap` is set, by
/// generating from the same seed.
fn term_swapping(seed: &mut u64, depth: u32, shape: Shape, swap: bool) -> String {
    if depth == 0 || next(seed) % 4 == 0 {
        return match next(seed) % 5 {
            0 if swap => "y".to_owned(),
            0 => "x".to_owned(),
            1 => "y".to_owned(),
            2 => "z".to_owned(),
            _ => shape.constant(seed),
        };
    }
    let sub = |seed: &mut u64| term_swapping(seed, depth - 1, shape, swap);
    match next(seed) % 4 {
        0 => format!("(f {})", sub(seed)),
        1 => format!("(g {} {})", sub(seed), sub(seed)),
        2 => format!("(bvadd {} {})", sub(seed), sub(seed)),
        _ => format!("(ite (p {}) {} {})", sub(seed), sub(seed), sub(seed)),
    }
}

fn atom(seed: &mut u64, shape: Shape) -> String {
    let (a, b) = (term(seed, 2, shape), term(seed, 2, shape));
    let atom = if next(seed) % 6 == 0 {
        format!("(bvult {a} {b})")
    } else {
        format!("(= {a} {b})")
    };
    if next(seed) % 3 == 0 {
        format!("(not {atom})")
    } else {
        atom
    }
}

fn random_script(seed: &mut u64, shape: Shape) -> String {
    let w = shape.width;
    let mut text = format!(
        "(set-logic QF_UFBV)\n(declare-fun f ((_ BitVec {w})) (_ BitVec {w}))\n\
         (declare-fun g ((_ BitVec {w}) (_ BitVec {w})) (_ BitVec {w}))\n\
         (declare-fun p ((_ BitVec {w})) Bool)\n\
         (declare-const x (_ BitVec {w}))(declare-const y (_ BitVec {w}))\
         (declare-const z (_ BitVec {w}))\n"
    );
    // Half the scripts also say `x = y` and deny that a term over `x`
    // equals the same term over `y`: unsatisfiable by congruence alone, so
    // the comparison with z3 is not only about satisfiable scripts.
    if next(seed) % 2 == 0 {
        text.push_str("(assert (= x y))\n");
        let before = *seed;
        let t = term_swapping(seed, 3, shape, false);
        *seed = before;
        let t2 = term_swapping(seed, 3, shape, true);
        let relation = if next(seed) % 2 == 0 { "=" } else { "bvult" };
        let denied = format!("(not ({relation} {t} {t2}))");
        let clause = if relation == "=" {
            denied
        } else {
            // equal terms are never strictly ordered
            format!("({relation} {t} {t2})")
        };
        text.push_str(&format!("(assert {clause})\n"));
    }
    for _ in 0..1 + next(seed) % 4 {
        let clause = if next(seed) % 4 == 0 {
            format!("(or {} {})", atom(seed, shape), atom(seed, shape))
        } else {
            atom(seed, shape)
        };
        text.push_str(&format!("(assert {clause})\n"));
    }
    text.push_str("(check-sat)\n");
    text
}

fn solve(text: &str) -> &'static str {
    let script = parse_script(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut solver = Solver::new();
    for var in script.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    match solver.check_sat().expect("check_sat") {
        SatResult::Sat => "sat",
        SatResult::Unsat => "unsat",
        SatResult::Unknown => "unknown",
    }
}

/// Always run: a script this solver calls `sat` and a script it calls
/// `unsat` both occur, so the ignored z3 comparison below is not vacuous.
#[test]
fn random_scripts_reach_both_verdicts() {
    let mut seed = 0x5eed_cafe_f00d_1234u64;
    for width in [3, 40] {
        let shape = Shape { width };
        let verdicts: Vec<_> = (0..120)
            .map(|_| solve(&random_script(&mut seed, shape)))
            .collect();
        assert!(verdicts.contains(&"sat"), "{width}");
        assert!(verdicts.contains(&"unsat"), "{width}");
        assert!(!verdicts.contains(&"unknown"), "{width}: {verdicts:?}");
    }
}

#[test]
#[ignore = "requires Z3 process"]
fn random_uf_scripts_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut seed = 0x1badb002_u64 << 8 | 0x7;
    let (mut sat, mut unsat) = (0, 0);
    for case in 0..800 {
        let text = random_script(
            &mut seed,
            Shape {
                width: [3, 40][case % 2],
            },
        );
        let mut child = Command::new(&z3)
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
        let expected = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let got = solve(&text);
        assert_eq!(got, expected, "case {case}:\n{text}");
        if got == "sat" {
            sat += 1;
        } else {
            unsat += 1;
        }
    }
    println!("{sat} sat, {unsat} unsat");
}
