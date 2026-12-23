//! `push`, `pop`, several `check-sat` and `check-sat-assuming`.
//!
//! A check carries the whole problem it asks about, so these tests answer
//! each with a fresh solver and compare the verdict sequence with what the
//! script means. What a `pop` has to take back is the point: assertions,
//! declarations, definitions, sorts, and the facts the reader generates
//! about them. The ignored test compares verdicts with z3 on random
//! incremental scripts (`FISSION_Z3`).
use fission_solver::smtlib::{parse_incremental_script, parse_script, run_script};
use fission_solver::{SatResult, Solver};

fn solve(check: &fission_solver::smtlib::Check) -> SatResult {
    let mut solver = Solver::new();
    for var in check.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &check.assertions {
        solver.assert(assertion.clone());
    }
    solver
        .check_sat_with_oracle(None, &check.assumptions)
        .expect("check")
}

fn verdicts(body: &str) -> Vec<SatResult> {
    let text = format!("(set-logic ALL)\n{body}\n");
    let script = parse_incremental_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    script.checks.iter().map(solve).collect()
}

fn refused(body: &str) -> String {
    parse_incremental_script(&format!("(set-logic ALL)\n{body}\n"))
        .expect_err(body)
        .message
}

use SatResult::{Sat, Unsat};

#[test]
fn a_pop_takes_back_the_assertions_of_its_scope() {
    assert_eq!(
        verdicts(
            "(declare-const x (_ BitVec 8))
             (assert (bvult x #x10))
             (check-sat)
             (push 1)
             (assert (bvugt x #x20))
             (check-sat)
             (pop 1)
             (check-sat)"
        ),
        [Sat, Unsat, Sat]
    );
}

#[test]
fn scopes_nest_and_pop_by_count() {
    let body = "(declare-const x (_ BitVec 8))
         (push)
         (assert (= x #x01))
         (push)
         (assert (= x #x02))
         (check-sat)
         (push 2)
         (check-sat)
         (pop 2)
         (pop)
         (check-sat)
         (pop)
         (assert (= x #x03))
         (check-sat)";
    assert_eq!(verdicts(body), [Unsat, Unsat, Sat, Sat]);
    // `(pop 0)` and `(push 0)` change nothing
    assert_eq!(
        verdicts(
            "(declare-const x (_ BitVec 8))(push 0)(assert (= x #x01))(pop 0)(assert (= x #x02))(check-sat)"
        ),
        [Unsat]
    );
}

#[test]
fn a_pop_frees_the_names_of_its_scope() {
    // The same name again, with another sort.
    assert_eq!(
        verdicts(
            "(push)
             (declare-const x (_ BitVec 8))
             (assert (= x #x01))
             (check-sat)
             (pop)
             (declare-const x (_ BitVec 16))
             (assert (= x #x0100))
             (check-sat)"
        ),
        [Sat, Sat]
    );
    // A name popped is unknown, not the earlier declaration.
    assert!(
        parse_incremental_script("(push)(declare-const y Bool)(pop)(assert y)(check-sat)").is_err()
    );
    // A name that survives is still taken.
    assert_eq!(
        refused("(declare-const x Bool)(push)(declare-const x Bool)"),
        "x is declared twice"
    );
    // Definitions and sorts go the same way.
    assert!(parse_incremental_script(
        "(push)(define-fun d () Bool true)(pop)(assert d)(check-sat)"
    )
    .is_err());
    assert!(parse_incremental_script(
        "(push)(define-fun d ((a Bool)) Bool a)(pop)(assert (d true))(check-sat)"
    )
    .is_err());
    assert!(parse_incremental_script(
        "(push)(define-sort S () (_ BitVec 4))(pop)(declare-const x S)(check-sat)"
    )
    .is_err());
    assert_eq!(
        verdicts(
            "(push)(define-sort S () (_ BitVec 4))(declare-const x S)(pop)
             (define-sort S () (_ BitVec 8))(declare-const x S)
             (assert (= x #xff))(check-sat)"
        ),
        [Sat]
    );
    // A definition made at level 0 is not touched by a pop.
    assert_eq!(
        verdicts("(define-fun d () Bool false)(push)(pop)(assert d)(check-sat)"),
        [Unsat]
    );
}

#[test]
fn a_declaration_range_is_scoped_with_its_declaration() {
    // A RoundingMode symbol is limited to its five codes; x87 symbols to the
    // canonical encodings. Both limits are assertions the declaration made.
    assert_eq!(
        verdicts(
            "(push)
             (declare-const r RoundingMode)
             (assert (not (or (= r RNE) (= r RNA) (= r RTP) (= r RTN) (= r RTZ))))
             (check-sat)
             (pop)
             (declare-const r (_ BitVec 3))
             (assert (= r #b111))
             (check-sat)"
        ),
        [Unsat, Sat]
    );
}

#[test]
fn uninterpreted_functions_are_scoped() {
    // narrow: an array variable
    assert_eq!(
        verdicts(
            "(declare-fun f ((_ BitVec 8)) (_ BitVec 8))
             (declare-const x (_ BitVec 8))
             (declare-const y (_ BitVec 8))
             (assert (= x y))
             (push)
             (assert (distinct (f x) (f y)))
             (check-sat)
             (pop)
             (check-sat)"
        ),
        [Unsat, Sat]
    );
    // wide: a fresh variable per application and pairwise congruence. An
    // application in a popped scope is not a constraint on the next check.
    let wide = "(declare-fun g ((_ BitVec 80)) (_ BitVec 80))
         (declare-const x (_ BitVec 80))
         (declare-const y (_ BitVec 80))";
    assert_eq!(
        verdicts(&format!(
            "{wide}
             (push)
             (assert (= x y))
             (assert (distinct (g x) (g y)))
             (check-sat)
             (pop)
             (push)
             (assert (distinct x y))
             (assert (distinct (g x) (g y)))
             (check-sat)
             (pop)
             (assert (= (g x) #x{}))
             (assert (= (g y) #x{}))
             (assert (= x y))
             (check-sat)",
            "0".repeat(20),
            "0".repeat(20)
        )),
        [Unsat, Sat, Sat]
    );
    // a function declared in a scope goes with it, and can be declared again
    assert_eq!(
        verdicts(
            "(push)(declare-fun h ((_ BitVec 8)) Bool)(assert (h #x01))(check-sat)(pop)
             (declare-fun h ((_ BitVec 4) (_ BitVec 4)) (_ BitVec 8))
             (assert (= (h #x1 #x2) #x03))(check-sat)"
        ),
        [Sat, Sat]
    );
    assert!(parse_incremental_script(
        "(push)(declare-fun h ((_ BitVec 8)) Bool)(pop)(assert (h #x01))(check-sat)"
    )
    .is_err());
}

#[test]
fn array_extensionality_follows_the_assertions_in_force() {
    // With one-bit indices both are observed, so `a != b` together with
    // equal elements at both is refuted by the extensionality axioms. They
    // are made for this check from the assertions in force at it.
    let arrays = "(declare-const a (Array (_ BitVec 1) (_ BitVec 8)))
         (declare-const b (Array (_ BitVec 1) (_ BitVec 8)))";
    assert_eq!(
        verdicts(&format!(
            "{arrays}
             (assert (= (select a #b0) (select b #b0)))
             (assert (= (select a #b1) (select b #b1)))
             (check-sat)
             (push)
             (assert (not (= a b)))
             (check-sat)
             (pop)
             (push)
             (assert (= a b))
             (assert (distinct (select a #b1) (select b #b1)))
             (check-sat)
             (pop)
             (check-sat)"
        )),
        [Sat, Unsat, Unsat, Sat]
    );
}

#[test]
fn an_array_equality_made_in_a_check_sat_assuming_is_that_checks_alone() {
    let body = "(declare-const a (Array (_ BitVec 1) (_ BitVec 8)))
         (declare-const b (Array (_ BitVec 1) (_ BitVec 8)))
         (assert (= (select a #b0) (select b #b0)))
         (assert (= (select a #b1) (select b #b1)))
         (check-sat-assuming ((not (= a b))))
         (check-sat)";
    assert_eq!(verdicts(body), [Unsat, Sat]);
}

#[test]
fn fp_conversion_congruence_is_made_for_the_terms_in_force() {
    // The same unspecified conversion of equal inputs gives equal outputs.
    let decl = "(declare-const x (_ FloatingPoint 5 11))
         (declare-const y (_ FloatingPoint 5 11))";
    assert_eq!(
        verdicts(&format!(
            "{decl}
             (assert (= x y))
             (push)
             (assert (distinct ((_ fp.to_ubv 8) RNE x) ((_ fp.to_ubv 8) RNE y)))
             (check-sat)
             (pop)
             (check-sat)"
        )),
        [Unsat, Sat]
    );
}

#[test]
fn check_sat_assuming_holds_for_its_check_only() {
    assert_eq!(
        verdicts(
            "(declare-const p Bool)(declare-const q Bool)
             (assert (or p q))
             (check-sat-assuming (p (not p)))
             (check-sat-assuming ((not p) (not q)))
             (check-sat-assuming ((not p)))
             (check-sat)"
        ),
        [Unsat, Unsat, Sat, Sat]
    );
    // the literals are checked, and are terms of the scope at the check
    assert!(
        parse_incremental_script("(declare-const x (_ BitVec 8))(check-sat-assuming (x))").is_err()
    );
    assert!(parse_incremental_script("(check-sat-assuming (nope))").is_err());
    assert!(parse_incremental_script("(check-sat-assuming)").is_err());
}

#[test]
fn repeated_and_extended_checks_keep_their_verdicts_when_the_solver_is_reused() {
    let out = run_script(
        "(declare-const x (_ BitVec 8))
         (assert (bvult x #x10))
         (check-sat)
         (check-sat-assuming ((bvult x #x04)))
         (check-sat)
         (push)
         (assert (bvugt x #x20))
         (check-sat)
         (pop)
         (check-sat)
         (assert (= x #x05))
         (check-sat)
         (check-sat)",
    )
    .unwrap();
    assert_eq!(out, ["sat", "sat", "sat", "unsat", "sat", "sat", "sat"]);
}

#[test]
fn reused_checks_isolate_assumptions_and_keep_models_current() {
    let out = run_script(
        "(declare-const x (_ BitVec 8))
         (assert (bvult x #x10))
         (check-sat)
         (check-sat-assuming ((bvugt x #x20)))
         (check-sat)
         (push)
         (declare-const y (_ BitVec 8))
         (assert (= x y))
         (assert (= y #x05))
         (check-sat)
         (get-value (x y))
         (pop)
         (assert (bvugt x #x00))
         (declare-const y (_ BitVec 8))
         (assert (= x y))
         (assert (= y #x07))
         (check-sat)
         (get-value (x y))",
    )
    .unwrap();
    assert_eq!(out[0], "sat");
    assert_eq!(out[1], "unsat");
    assert_eq!(out[2], "sat");
    assert_eq!(out[3], "sat");
    assert_eq!(out[4], "((x #x05)\n (y #x05))");
    assert_eq!(out[5], "sat");
    assert_eq!(out[6], "((x #x07)\n (y #x07))");
}

#[test]
fn what_is_refused_is_refused_with_a_reason() {
    assert_eq!(refused("(pop)"), "pop below the base level");
    assert_eq!(refused("(push)(pop 2)"), "pop below the base level");
    assert_eq!(refused("(push 5000)"), "push nesting limit exceeded");
    assert_eq!(refused("(push 4096)(push)"), "push nesting limit exceeded");
    assert!(parse_incremental_script("(push 99999999999999999999)").is_err());
    assert!(parse_incremental_script("(push x)").is_err());
    assert!(parse_incremental_script("(push 1 2)").is_err());
    assert!(parse_incremental_script("(pop -1)").is_err());
    assert_eq!(
        refused("(set-option :global-declarations true)"),
        "global declarations are not supported"
    );
    assert!(parse_incremental_script("(set-option :global-declarations false)(check-sat)").is_ok());
    assert!(parse_incremental_script("(check-sat 1)").is_err());
    assert!(parse_incremental_script("(check-sat)(exit)(check-sat)").is_err());
    // commands outside the fragment say so
    assert!(refused("(minimize 0)").starts_with("unsupported command"));
}

#[test]
fn a_non_incremental_script_is_still_one_query() {
    for text in [
        "(push)(check-sat)",
        "(declare-const x Bool)(pop)(check-sat)",
        "(check-sat)(check-sat)",
        "(check-sat)(assert true)",
        "(check-sat-assuming ())",
    ] {
        assert!(parse_script(text).is_err(), "{text}");
    }
    let message = parse_script("(push)").unwrap_err().message;
    assert_eq!(message, "unsupported command push");
}

#[test]
fn an_incremental_script_without_scopes_reads_like_a_plain_one() {
    let body = "(declare-fun f ((_ BitVec 8)) (_ BitVec 8))
         (declare-const x (_ BitVec 8))
         (declare-const a (Array (_ BitVec 1) (_ BitVec 8)))
         (assert (distinct (f x) #x00))
         (assert (= (select a #b0) x))
         (check-sat)";
    let plain = parse_script(&format!("(set-logic ALL){body}")).unwrap();
    let incremental = parse_incremental_script(&format!("(set-logic ALL){body}")).unwrap();
    assert_eq!(incremental.checks.len(), 1);
    assert_eq!(
        incremental.checks[0].assertions.len(),
        plain.assertions.len()
    );
    assert_eq!(
        incremental.checks[0].declarations.len(),
        plain.declarations.len()
    );
}

#[test]
fn the_declarations_of_a_check_are_those_in_scope_at_it() {
    let script = parse_incremental_script(
        "(declare-const a Bool)(check-sat)
         (push)(declare-const b (_ BitVec 4))(declare-const r RoundingMode)(check-sat)
         (pop)(check-sat)",
    )
    .unwrap();
    let names = |i: usize| -> Vec<&str> {
        script.checks[i]
            .declarations
            .keys()
            .map(String::as_str)
            .collect()
    };
    assert_eq!(names(0), ["a"]);
    assert_eq!(names(1), ["a", "b", "r"]);
    assert_eq!(names(2), ["a"]);
    assert_eq!(script.checks[1].bool_symbols, ["a"]);
    assert_eq!(script.checks[1].rounding_symbols, ["r"]);
    assert!(script.checks[2].rounding_symbols.is_empty());
}

#[test]
fn many_pushes_and_pops_stay_linear() {
    let mut text = String::from("(declare-const x (_ BitVec 8))");
    for i in 0..300 {
        text.push_str(&format!(
            "(push)(assert (= x #x{:02x}))(check-sat)(pop)",
            i % 256
        ));
    }
    let script = parse_incremental_script(&text).unwrap();
    assert_eq!(script.checks.len(), 300);
    // each check holds what is in force at it and nothing a pop removed
    assert!(script.checks.iter().all(|c| c.assertions.len() == 1));
}

#[test]
fn what_a_scope_recorded_about_its_terms_goes_with_it() {
    // Each scope applies a wide function (a fresh variable per application,
    // pairwise congruence) and a conversion with no definition. If the
    // records outlived the scope, the n-th check would carry n times the
    // axioms of the first.
    let mut text = String::from(
        "(declare-fun g ((_ BitVec 80)) (_ BitVec 80))
         (declare-const x (_ BitVec 80))
         (declare-const r (_ FloatingPoint 5 11))
         (declare-const m (Array (_ BitVec 1) (_ BitVec 8)))
         (declare-const n (Array (_ BitVec 1) (_ BitVec 8)))",
    );
    for _ in 0..40 {
        text.push_str(
            "(push)
             (assert (= (g x) (g (bvadd x #x00000000000000000001))))
             (assert (= ((_ fp.to_ubv 8) RNE r) #x01))
             (assert (not (= m n)))
             (check-sat)
             (pop)",
        );
    }
    let script = parse_incremental_script(&text).unwrap();
    let sizes: Vec<usize> = script.checks.iter().map(|c| c.assertions.len()).collect();
    assert_eq!(sizes.len(), 40);
    assert!(sizes.iter().all(|n| *n == sizes[0]), "{sizes:?}");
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

/// A random script of declarations, assertions, scopes and checks over
/// bitvector variables, two functions (one narrow, one wide) and an array.
fn random_script(rng: &mut Rng) -> String {
    // names in scope per level: (name, width)
    let mut levels: Vec<Vec<(String, u32)>> = vec![vec![]];
    let mut out = String::from("(set-logic QF_AUFBV)\n");
    out.push_str("(declare-fun f ((_ BitVec 8)) (_ BitVec 8))\n");
    out.push_str("(declare-fun w ((_ BitVec 40)) (_ BitVec 40))\n");
    out.push_str("(declare-const m (Array (_ BitVec 1) (_ BitVec 8)))\n");
    out.push_str("(declare-const n (Array (_ BitVec 1) (_ BitVec 8)))\n");
    for name in ["x", "y"] {
        out.push_str(&format!("(declare-const {name} (_ BitVec 8))\n"));
        levels[0].push((name.to_owned(), 8));
    }
    let pool = ["a", "b", "c", "d", "e"];
    let mut checks = 0;
    for _ in 0..28 {
        let live: Vec<(String, u32)> = levels.iter().flatten().cloned().collect();
        match rng.below(20) {
            0..=2 if levels.len() < 4 => {
                out.push_str("(push)\n");
                levels.push(vec![]);
            }
            3..=5 if levels.len() > 1 => {
                out.push_str("(pop)\n");
                levels.pop();
            }
            6..=8 => {
                let name = pool[rng.below(pool.len())];
                if live.iter().all(|(n, _)| n != name) {
                    let width = [8, 8, 12][rng.below(3)];
                    out.push_str(&format!("(declare-const {name} (_ BitVec {width}))\n"));
                    levels.last_mut().unwrap().push((name.to_owned(), width));
                }
            }
            9..=11 => {
                out.push_str(&format!("(assert {})\n", atom(rng, &live)));
            }
            12 => {
                let literals: Vec<String> =
                    (0..1 + rng.below(2)).map(|_| atom(rng, &live)).collect();
                out.push_str(&format!("(check-sat-assuming ({}))\n", literals.join(" ")));
                checks += 1;
            }
            _ => {
                out.push_str("(check-sat)\n");
                checks += 1;
            }
        }
    }
    if checks == 0 {
        out.push_str("(check-sat)\n");
    }
    out
}

fn term8(rng: &mut Rng, live: &[(String, u32)], depth: u32) -> String {
    let vars: Vec<&str> = live
        .iter()
        .filter(|(_, w)| *w == 8)
        .map(|(n, _)| n.as_str())
        .collect();
    match rng.below(if depth == 0 { 3 } else { 7 }) {
        0 => format!("#x{:02x}", rng.below(4)),
        1 | 2 => vars[rng.below(vars.len())].to_owned(),
        3 => format!("(f {})", term8(rng, live, depth - 1)),
        4 => format!(
            "(bvadd {} {})",
            term8(rng, live, depth - 1),
            term8(rng, live, depth - 1)
        ),
        5 => format!("((_ extract 7 0) (w {}))", term40(rng, live, depth - 1)),
        _ => format!("(select {} #b{})", ["m", "n"][rng.below(2)], rng.below(2)),
    }
}

fn term40(rng: &mut Rng, live: &[(String, u32)], depth: u32) -> String {
    let mut term = term8(rng, live, depth.saturating_sub(1));
    for _ in 0..4 {
        term = format!(
            "(concat {term} {})",
            term8(rng, live, depth.saturating_sub(1))
        );
    }
    term
}

fn atom(rng: &mut Rng, live: &[(String, u32)]) -> String {
    let wide: Vec<&str> = live
        .iter()
        .filter(|(_, w)| *w == 12)
        .map(|(n, _)| n.as_str())
        .collect();
    let body = match rng.below(8) {
        0 | 1 => format!("(= {} {})", term8(rng, live, 2), term8(rng, live, 2)),
        2 | 3 => format!("(distinct {} {})", term8(rng, live, 2), term8(rng, live, 2)),
        4 => format!("(bvult {} {})", term8(rng, live, 1), term8(rng, live, 1)),
        5 => format!("(= {} {})", term40(rng, live, 1), term40(rng, live, 1)),
        6 => "(= m n)".to_owned(),
        _ if wide.len() >= 2 => format!("(= {} {})", wide[0], wide[1]),
        _ => format!(
            "(= (w {}) (w {}))",
            term40(rng, live, 1),
            term40(rng, live, 1)
        ),
    };
    if rng.below(5) == 0 {
        format!("(not {body})")
    } else {
        body
    }
}

#[test]
fn random_scripts_have_the_expected_commands() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let (mut pushes, mut pops, mut checks, mut assuming) = (0, 0, 0, 0);
    for _ in 0..200 {
        let text = random_script(&mut rng);
        let script = parse_incremental_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        pushes += text.matches("(push)").count();
        pops += text.matches("(pop)").count();
        assuming += text.matches("(check-sat-assuming").count();
        checks += script.checks.len();
    }
    assert!(
        pushes > 100 && pops > 50 && assuming > 20 && checks > 400,
        "{pushes} {pops} {assuming} {checks}"
    );
}

#[test]
#[ignore = "requires Z3 process"]
fn random_incremental_scripts_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut rng = Rng(0x2545f4914f6cdd1d);
    let (mut sat, mut unsat) = (0, 0);
    for case in 0..500 {
        let text = random_script(&mut rng);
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
        let expected: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let script = parse_incremental_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let got: Vec<String> = script
            .checks
            .iter()
            .map(|check| match solve(check) {
                Sat => "sat".to_owned(),
                Unsat => "unsat".to_owned(),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(got, expected, "case {case}:\n{text}");
        // The public runner may reuse a Solver between extending checks; it
        // must answer the same sequence as one fresh Solver per check.
        let reused = run_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert_eq!(reused, got, "reused case {case}:\n{text}");
        sat += got.iter().filter(|v| *v == "sat").count();
        unsat += got.iter().filter(|v| *v == "unsat").count();
    }
    println!("{sat} sat, {unsat} unsat");
    assert!(sat > 100 && unsat > 100);
}
