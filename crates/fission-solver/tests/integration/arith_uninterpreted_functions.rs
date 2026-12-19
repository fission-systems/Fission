//! `declare-fun` over `Int` and `Real`: uninterpreted functions whose
//! arguments or results are arithmetic terms.
use fission_solver::smtlib::run_script;

fn run(text: &str) -> Vec<String> {
    run_script(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

fn verdict(body: &str) -> String {
    run(&format!("(set-logic ALL)\n{body}\n(check-sat)")).remove(0)
}

#[test]
fn arithmetic_functions_are_congruent() {
    assert_eq!(
        verdict(
            "(declare-fun f (Int) Int)(declare-const x Int)(declare-const y Int)
             (assert (= x y))(assert (distinct (f x) (f y)))"
        ),
        "unsat"
    );
    assert_eq!(
        verdict(
            "(declare-fun f (Int) Int)(declare-const x Int)(declare-const y Int)
             (assert (distinct x y))(assert (distinct (f x) (f y)))"
        ),
        "sat"
    );
    assert_eq!(
        verdict(
            "(declare-fun g (Int Real) Real)(declare-const x Int)(declare-const y Int)
             (declare-const r Real)(declare-const s Real)
             (assert (= x y))(assert (= r s))
             (assert (distinct (g x r) (g y s)))"
        ),
        "unsat"
    );
    assert_eq!(
        verdict(
            "(declare-fun p (Int) Bool)(declare-const x Int)(declare-const y Int)
             (assert (= x y))(assert (p x))(assert (not (p y)))"
        ),
        "unsat"
    );
    // Arithmetic arguments with a Boolean/BitVec result, and vice versa.
    assert_eq!(
        verdict(
            "(declare-fun k (Bool (_ BitVec 4)) Int)
             (declare-const a (_ BitVec 4))(declare-const b (_ BitVec 4))
             (assert (= a b))(assert (distinct (k true a) (k true b)))"
        ),
        "unsat"
    );
    assert_eq!(
        verdict(
            "(declare-fun f (Int Int) Int)(declare-const x Int)(declare-const y Int)
             (assert (= (f x y) 7))(assert (= (+ (f x y) 1) 8))"
        ),
        "sat"
    );
    assert_eq!(
        verdict(
            "(declare-fun f (Int Int) Int)(declare-const x Int)(declare-const y Int)
             (assert (= (f x y) 7))(assert (> (f x y) 8))"
        ),
        "unsat"
    );
}

#[test]
fn arithmetic_function_results_are_model_values() {
    let out = run("(set-logic ALL)(declare-fun f (Int Real) Real)
         (declare-const x Int)(declare-const r Real)
         (assert (= x 2))(assert (= r (/ 1 2)))
         (assert (= (f x r) (/ 3 2)))
         (check-sat)(get-model)(get-value ((f x r)))");
    assert_eq!(out[0], "sat");
    assert!(out[1].contains("(define-fun x () Int 2)"), "{}", out[1]);
    assert!(
        out[1].contains("functions and arrays are not printed: f"),
        "{}",
        out[1]
    );
    assert!(!out[1].contains("arith!"), "{}", out[1]);
    assert_eq!(out[2], "(((f x r) (/ 3.0 2.0)))");
}

#[test]
fn arithmetic_arguments_mix_with_arrays() {
    assert_eq!(
        verdict(
            "(declare-fun h ((Array (_ BitVec 2) (_ BitVec 2)) Int) Int)
             (declare-const a (Array (_ BitVec 2) (_ BitVec 2)))
             (declare-const b (Array (_ BitVec 2) (_ BitVec 2)))
             (assert (= a b))(assert (distinct (h a 1) (h b 1)))"
        ),
        "unsat"
    );
}

#[test]
#[ignore = "requires Z3 process"]
fn random_arithmetic_function_scripts_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let int_terms = ["x", "y", "z", "(+ x 1)", "(- y 2)", "(f x y)", "(f y x)"];
    let real_terms = [
        "r",
        "s",
        "(/ 1 2)",
        "(+ r (/ 1 3))",
        "(to_real x)",
        "(h r s)",
    ];
    let (mut sat, mut unsat) = (0, 0);
    for case in 0..200 {
        let mut text = String::from(
            "(set-logic ALL)
             (declare-fun f (Int Int) Int)
             (declare-fun g (Int Real) Bool)
             (declare-fun p (Int Bool) Bool)
             (declare-fun h (Real Real) Real)
             (declare-const x Int)(declare-const y Int)(declare-const z Int)
             (declare-const r Real)(declare-const s Real)
             (declare-const b Bool)\n",
        );
        for _ in 0..(2 + next() % 4) {
            let atom = match next() % 7 {
                0 => format!(
                    "(= {} {})",
                    int_terms[next() as usize % int_terms.len()],
                    int_terms[next() as usize % int_terms.len()]
                ),
                1 => format!(
                    "(distinct {} {} {})",
                    int_terms[next() as usize % int_terms.len()],
                    int_terms[next() as usize % int_terms.len()],
                    int_terms[next() as usize % int_terms.len()]
                ),
                2 => format!(
                    "(= {} {})",
                    real_terms[next() as usize % real_terms.len()],
                    real_terms[next() as usize % real_terms.len()]
                ),
                3 => format!(
                    "(g {} {})",
                    int_terms[next() as usize % int_terms.len()],
                    real_terms[next() as usize % real_terms.len()]
                ),
                4 => format!(
                    "(p {} {})",
                    int_terms[next() as usize % int_terms.len()],
                    ["true", "false", "b"][next() as usize % 3]
                ),
                5 => format!(
                    "(= {} {})",
                    ["true", "false", "b"][next() as usize % 3],
                    ["true", "false", "b"][next() as usize % 3]
                ),
                _ => format!(
                    "(< {} {})",
                    int_terms[next() as usize % int_terms.len()],
                    int_terms[next() as usize % int_terms.len()]
                ),
            };
            if next() % 4 == 0 {
                text.push_str(&format!("(assert (not {atom}))\n"));
            } else {
                text.push_str(&format!("(assert {atom})\n"));
            }
        }
        text.push_str("(check-sat)\n");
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
        let got = run(&text).remove(0);
        assert_eq!(got, expected, "case {case}:\n{text}");
        if got == "sat" {
            sat += 1;
        } else {
            unsat += 1;
        }
    }
    println!("arithmetic functions: {sat} sat, {unsat} unsat");
    assert!(sat > 30 && unsat > 30);
}
