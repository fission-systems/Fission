//! `get-assignment`, `get-option`, `eval`, `simplify` and the remaining
//! `get-info` answers, as `smtlib::run_script` answers them.
use fission_solver::smtlib::{parse_script, run_script};

fn run(text: &str) -> Vec<String> {
    run_script(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

#[test]
fn options_default_and_report_what_was_set() {
    let out = run(
        "(get-option :produce-models)(get-option :produce-unsat-cores)
         (get-option :produce-unsat-assumptions)(get-option :produce-assignments)
         (get-option :produce-proofs)(get-option :global-declarations)
         (get-option :print-success)(get-option :verbosity)(get-option :random-seed)
         (get-option :timeout)(get-option :nonesuch)",
    );
    assert_eq!(
        out,
        [
            "true",
            "false",
            "false",
            "false",
            "false",
            "false",
            "false",
            "0",
            "0",
            "4294967295",
            "unsupported",
        ]
    );
    let out = run(
        "(set-option :random-seed 7)(set-option :verbosity 2)(set-option :custom 3)
         (get-option :random-seed)(push 1)(pop 1)(get-option :verbosity)
         (get-option :custom)(reset)(get-option :random-seed)(get-option :produce-models)",
    );
    assert_eq!(out, ["7", "2", "3", "0", "true"]);
}

#[test]
fn turning_models_off_refuses_every_model_query() {
    let na = "(error \"model is not available\")";
    let out = run(
        "(set-option :produce-models false)(declare-const x (_ BitVec 4))
         (assert (= x #x1))(check-sat)(get-model)(get-value (x))(eval x)
         (get-assignment)(set-option :produce-models true)(get-value (x))",
    );
    assert_eq!(out, ["sat", na, na, na, na, "((x #x1))"]);
}

#[test]
fn get_assignment_reports_every_named_boolean_term() {
    let out = run("(declare-const p Bool)(declare-const q Bool)
         (assert (! (or p q) :named a1))
         (assert (! (and (! p :named pn) (! q :named qn)) :named a2))
         (check-sat)(get-assignment)");
    assert_eq!(out, ["sat", "((a1 true) (a2 true) (pn true) (qn true))"]);
    assert_eq!(
        run("(declare-const x Bool)(check-sat)(get-assignment)"),
        ["sat", "()"]
    );
    // A named symbol is a term of the scope and has the model's value.
    let out = run("(declare-const p Bool)(assert (! p :named p1))(check-sat)(get-value (p1))");
    assert_eq!(out, ["sat", "((p1 true))"]);
}

#[test]
fn get_assignment_is_scoped_and_needs_a_model() {
    let na = "(error \"model is not available\")";
    let out = run(
        "(declare-const p Bool)(assert (! p :named p1))(check-sat)(get-assignment)
         (push)(assert (! (not p) :named p2))(check-sat)(get-assignment)
         (pop)(check-sat)(get-assignment)",
    );
    assert_eq!(
        out,
        ["sat", "((p1 true))", "unsat", na, "sat", "((p1 true))",]
    );
    assert_eq!(run("(declare-const p Bool)(get-assignment)"), [na]);
}

#[test]
fn eval_reads_the_checked_model() {
    let out = run("(declare-const x (_ BitVec 4))(declare-const p Bool)
         (declare-const n Int)(declare-const r Real)
         (assert (= x #x3))(assert p)(assert (= n 5))(assert (= r (/ 1 3)))
         (check-sat)(eval x)(eval (bvadd x #x1))(eval p)(eval (not p))
         (eval (= x #x3))(eval (+ 1 2))(eval n)(eval (< n 6))(eval (+ n 2))
         (eval r)");
    assert_eq!(
        out,
        [
            "sat",
            "#x3",
            "#x4",
            "true",
            "false",
            "true",
            "3",
            "5",
            "true",
            "7",
            "(/ 1.0 3.0)",
        ]
    );
    let na = "(error \"model is not available\")";
    assert_eq!(run("(declare-const x Bool)(eval x)"), [na]);
    assert_eq!(
        run("(declare-const x Bool)(assert false)(check-sat)(eval x)"),
        ["unsat", na]
    );
}

#[test]
fn check_sat_using_accepts_a_tactic_and_solves() {
    assert_eq!(
        run("(declare-const p Bool)(assert p)(check-sat-using smt)"),
        ["sat"]
    );
    assert_eq!(
        run(
            "(declare-const p Bool)(assert p)(assert (not p))(check-sat-using (then simplify smt))"
        ),
        ["unsat"]
    );
    assert!(run_script("(check-sat-using)").is_err());
    assert!(run_script("(check-sat-using ())").is_err());
    assert!(parse_script("(check-sat-using smt)").is_ok());
}

#[test]
fn simplify_validates_and_returns_the_term() {
    let out = run("(declare-const x (_ BitVec 4))(simplify (bvadd x #x1))
         (simplify (and true (= #x1 #x1)))");
    assert_eq!(out, ["(bvadd x #x1)", "(and true (= #x1 #x1))"]);
    assert!(run_script("(simplify (bvadd y #x1))").is_err());
    assert!(parse_script("(simplify true)").is_err());
}

#[test]
#[ignore = "requires Z3 process"]
fn eval_and_option_answers_match_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let text = "(get-option :produce-models)(get-option :produce-unsat-cores)
        (get-option :timeout)(declare-const x (_ BitVec 4))(declare-const p Bool)
        (declare-const n Int)(declare-const r Real)
        (assert (= x #x3))(assert p)(assert (= n 5))(assert (= r (/ 1 3)))
        (check-sat)(eval x)(eval (bvadd x #x1))(eval p)(eval (not p))
        (eval (= x #x3))(eval (+ 1 2))(eval n)(eval (+ n 2))(eval r)
        (set-option :produce-models false)(eval x)
        (set-option :produce-models true)(eval x)";
    let mut child = Command::new(z3)
        .args(["-smt2", "-in"])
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
        .map(|line| {
            if line.starts_with("(error") {
                "(error model is not available)".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect();
    let got: Vec<String> = run(text)
        .into_iter()
        .map(|line| {
            if line.starts_with("(error") {
                "(error model is not available)".to_owned()
            } else {
                line
            }
        })
        .collect();
    assert_eq!(got, expected, "{text}");
}

#[test]
fn get_info_reports_the_script_context() {
    let out = run("(get-info :status)(set-info :status sat)(get-info :status)
         (get-info :authors)(get-info :error-behavior)
         (get-info :assertion-stack-levels)(push 2)
         (get-info :assertion-stack-levels)(pop 1)(get-info :assertion-stack-levels)");
    assert_eq!(
        out,
        [
            "(:status unknown)",
            "(:status sat)",
            "(:authors \"fission-solver contributors\")",
            "(:error-behavior immediate-exit)",
            "(:assertion-stack-levels 0)",
            "(:assertion-stack-levels 2)",
            "(:assertion-stack-levels 1)",
        ]
    );
}
