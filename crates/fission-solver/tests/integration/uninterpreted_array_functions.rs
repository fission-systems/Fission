//! `declare-fun` with an array argument or result, and with a RoundingMode
//! result.
//!
//! Such an application is a fresh term, and every pair of applications of one
//! function gets a congruence axiom whose premises are the argument
//! equalities, an array argument by the array equality (the extensionality
//! machinery of the array theory), and whose conclusion is the result
//! equality. The ignored test compares verdicts with z3 on random scripts
//! (`FISSION_Z3`).
use fission_solver::smtlib::{parse_incremental_script, parse_script};
use fission_solver::{SatResult, Solver};

fn verdict(body: &str) -> SatResult {
    let text = format!("(set-logic ALL)\n{body}\n(check-sat)\n");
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
    parse_script(&format!("(set-logic ALL)\n{body}\n(check-sat)\n"))
        .expect_err(body)
        .message
}

use SatResult::{Sat, Unsat};

const ARR: &str = "(Array (_ BitVec 2) (_ BitVec 4))";

#[test]
fn a_function_of_an_array_is_congruent_to_array_equality() {
    let decl = format!(
        "(declare-fun f ({ARR}) (_ BitVec 8))(declare-const a {ARR})(declare-const b {ARR})"
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (distinct (f a) (f b)))"
        )),
        Unsat
    );
    // different arrays may map to different values, or to the same one
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct a b))(assert (distinct (f a) (f b)))"
        )),
        Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct a b))(assert (= (f a) (f b)))"
        )),
        Sat
    );
    // equal as arrays by extensionality, not by being the same term
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a (store b #b01 (select b #b01))))(assert (distinct (f a) (f b)))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (select a #b00) (select b #b00)))(assert (= (select a #b01) (select b #b01)))
             (assert (= (select a #b10) (select b #b10)))(assert (= (select a #b11) (select b #b11)))
             (assert (distinct (f a) (f b)))"
        )),
        Unsat
    );
    // nothing is assumed about the value
    assert_eq!(verdict(&format!("{decl}(assert (= (f a) #x01))")), Sat);
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (f a) #x01))(assert (= (f a) #x02))"
        )),
        Unsat
    );
}

#[test]
fn a_function_returning_an_array_is_congruent_in_its_arguments() {
    let decl = format!("(declare-fun g ((_ BitVec 8)) {ARR})(declare-const x (_ BitVec 8))(declare-const y (_ BitVec 8))");
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= x y))(assert (distinct (select (g x) #b01) (select (g y) #b01)))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= x y))(assert (not (= (g x) (g y))))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct x y))(assert (not (= (g x) (g y))))"
        )),
        Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct x y))(assert (= (g x) (g y)))"
        )),
        Sat
    );
    // what is stored in the result can be read back
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (g x) (store (g y) #b00 #xa)))(assert (distinct (select (g x) #b00) #xa))"
        )),
        Unsat
    );
}

#[test]
fn array_and_scalar_arguments_mix() {
    let decl = format!(
        "(declare-fun h ({ARR} (_ BitVec 3) Bool) {ARR})(declare-const a {ARR})(declare-const b {ARR})
         (declare-const k (_ BitVec 3))(declare-const p Bool)"
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (not (= (h a k p) (h b k p))))"
        )),
        Unsat
    );
    // one differing argument is enough for the results to differ
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (not p))(assert (not (= (h a k p) (h b k true))))"
        )),
        Sat
    );
    // an array-valued function can take an array-valued function's value
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a (h b k p)))(assert (distinct (select a #b01) (select (h b k p) #b01)))"
        )),
        Unsat
    );
}

#[test]
fn a_rounding_mode_result_is_a_rounding_mode() {
    let decl =
        "(declare-fun m ((_ BitVec 8)) RoundingMode)(declare-fun n (RoundingMode) RoundingMode)
         (declare-const x (_ BitVec 8))(declare-const y (_ BitVec 8))";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= x y))(assert (distinct (m x) (m y)))"
        )),
        Unsat
    );
    // its value is one of the five modes, never a reserved code
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (or (= (m x) RNE) (= (m x) RNA) (= (m x) RTP) (= (m x) RTN) (= (m x) RTZ))))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not (or (= (n RTZ) RNE) (= (n RTZ) RNA) (= (n RTZ) RTP) (= (n RTZ) RTN) (= (n RTZ) RTZ))))"
        )),
        Unsat
    );
    // and each of the five is possible
    for mode in ["RNE", "RNA", "RTP", "RTN", "RTZ"] {
        assert_eq!(verdict(&format!("{decl}(assert (= (m x) {mode}))")), Sat);
    }
    // used as an operand
    assert_eq!(
        verdict(&format!(
            "{decl}(declare-const f Float32)(assert (= (m x) RTZ))
             (assert (= (fp.add (m x) f f) (fp.add RTZ f f)))"
        )),
        Sat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(declare-const f Float32)(assert (= (m x) RTZ))
             (assert (not (= (fp.add (m x) f f) (fp.add RTZ f f))))"
        )),
        Unsat
    );
}

#[test]
fn the_budgets_fail_closed() {
    // Nine applications over arrays are 36 pairs, past 32 array equalities.
    let mut body = format!("(declare-fun f ({ARR}) Bool)");
    for i in 0..9 {
        body.push_str(&format!("(declare-const a{i} {ARR})(assert (f a{i}))"));
    }
    assert!(
        refused(&body).contains("array equality budget"),
        "{}",
        refused(&body)
    );
    // eight are 28 pairs
    let mut body = format!("(declare-fun f ({ARR}) Bool)");
    for i in 0..8 {
        body.push_str(&format!("(declare-const a{i} {ARR})(assert (f a{i}))"));
    }
    assert_eq!(verdict(&body), Sat);
    // a 70-bit array is outside the array theory
    assert!(
        refused("(declare-fun f ((Array (_ BitVec 70) (_ BitVec 8))) Bool)").contains("1..=64")
    );
}

#[test]
fn applications_in_a_popped_scope_leave_no_axioms() {
    let script = parse_incremental_script(&format!(
        "(declare-fun f ({ARR}) (_ BitVec 8))(declare-const a {ARR})(declare-const b {ARR})
         (check-sat)
         (push)(assert (distinct (f a) (f b)))(check-sat)(pop)
         (check-sat)"
    ))
    .unwrap();
    let sizes: Vec<usize> = script.checks.iter().map(|c| c.assertions.len()).collect();
    assert_eq!(sizes[0], sizes[2], "{sizes:?}");
    assert!(sizes[1] > sizes[0]);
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
}

const A: &str = "(Array (_ BitVec 1) (_ BitVec 2))";

/// Scripts over small arrays, functions of and into them, a rounding-mode
/// valued function, and the equalities between those terms.
fn random_script(rng: &mut Rng) -> String {
    let mut out = String::from("(set-logic ALL)\n");
    out.push_str(&format!(
        "(declare-fun f ({A}) (_ BitVec 2))(declare-fun g ((_ BitVec 2)) {A})(declare-fun h ({A} (_ BitVec 2)) {A})(declare-fun m ({A}) RoundingMode)\n"
    ));
    for name in ["a", "b", "c"] {
        out.push_str(&format!("(declare-const {name} {A})"));
    }
    for name in ["x", "y"] {
        out.push_str(&format!("(declare-const {name} (_ BitVec 2))"));
    }
    out.push('\n');
    fn array(rng: &mut Rng, depth: usize) -> String {
        match rng.below(if depth == 0 { 1 } else { 5 }) {
            0 => ["a", "b", "c"][rng.below(3)].to_owned(),
            1 => format!("(g {})", bv(rng, depth - 1)),
            2 => format!("(h {} {})", array(rng, depth - 1), bv(rng, depth - 1)),
            3 => format!(
                "(store {} #b{} {})",
                array(rng, depth - 1),
                rng.below(2),
                bv(rng, depth - 1)
            ),
            _ => format!(
                "(ite {} {} {})",
                atom(rng, depth - 1),
                array(rng, depth - 1),
                array(rng, depth - 1)
            ),
        }
    }
    fn bv(rng: &mut Rng, depth: usize) -> String {
        match rng.below(if depth == 0 { 2 } else { 4 }) {
            0 => ["x", "y"][rng.below(2)].to_owned(),
            1 => format!("#b{}{}", rng.below(2), rng.below(2)),
            2 => format!("(f {})", array(rng, depth - 1)),
            _ => format!("(select {} #b{})", array(rng, depth - 1), rng.below(2)),
        }
    }
    fn atom(rng: &mut Rng, depth: usize) -> String {
        match rng.below(5) {
            0 | 1 => format!("(= {} {})", array(rng, depth), array(rng, depth)),
            2 => format!("(= {} {})", bv(rng, depth), bv(rng, depth)),
            3 => format!("(distinct {} {})", array(rng, depth), array(rng, depth)),
            _ => format!(
                "(= (m {}) {})",
                array(rng, depth),
                ["RNE", "RNA", "RTP", "RTN", "RTZ"][rng.below(5)]
            ),
        }
    }
    for _ in 0..(2 + rng.below(5)) {
        let a = atom(rng, 2);
        let a = if rng.below(3) == 0 {
            format!("(not {a})")
        } else {
            a
        };
        out.push_str(&format!("(assert {a})\n"));
    }
    // now and then, a congruence that a function must satisfy, denied
    if rng.below(5) < 3 {
        let (premise, denial) = [
            ("(= a b)", "(distinct (f a) (f b))"),
            ("(= x y)", "(not (= (g x) (g y)))"),
            (
                "(= x y)",
                "(distinct (select (g x) #b1) (select (g y) #b1))",
            ),
            ("(= a b)", "(distinct (m a) (m b))"),
            ("(= a b)", "(distinct (h a x) (h b x))"),
            (
                "(= a (store b #b0 (select b #b0)))",
                "(distinct (f a) (f b))",
            ),
        ][rng.below(6)];
        out.push_str(&format!("(assert {premise})(assert {denial})\n"));
    }
    out.push_str("(check-sat)\n");
    out
}

#[test]
fn random_scripts_read() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut refused_by_budget = 0;
    for _ in 0..100 {
        match parse_script(&random_script(&mut rng)) {
            Ok(_) => {}
            Err(e) => {
                assert!(e.message.contains("budget"), "{e}");
                refused_by_budget += 1;
            }
        }
    }
    assert!(refused_by_budget < 50, "{refused_by_budget}");
}

#[test]
#[ignore = "requires Z3 process"]
fn random_array_function_scripts_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut rng = Rng(0x2545f4914f6cdd1d);
    let (mut sat, mut unsat, mut skipped) = (0, 0, 0);
    for case in 0..300 {
        let text = random_script(&mut rng);
        let script = match parse_script(&text) {
            Ok(script) => script,
            Err(e) => {
                // a script past a budget is refused, not answered
                assert!(e.message.contains("budget"), "{e}\n{text}");
                skipped += 1;
                continue;
            }
        };
        let mut child = Command::new(&z3)
            .args(["-smt2", "-in", "-T:3"])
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
        if expected != "sat" && expected != "unsat" {
            // z3 gave up (its timeout is 3 s): nothing to compare with
            skipped += 1;
            continue;
        }
        let mut solver = Solver::new();
        for var in script.declarations.values() {
            solver.register_node(var.clone());
        }
        for assertion in &script.assertions {
            solver.assert(assertion.clone());
        }
        let got = match solver.check_sat().unwrap() {
            Sat => "sat".to_owned(),
            Unsat => "unsat".to_owned(),
            other => format!("{other:?}"),
        };
        assert_eq!(got, expected, "case {case}:\n{text}");
        if got == "sat" {
            sat += 1;
        } else {
            unsat += 1;
        }
    }
    println!("{sat} sat, {unsat} unsat, {skipped} skipped (past a budget or z3 timed out)");
    assert!(sat > 60 && unsat > 60, "{sat} {unsat}");
}
