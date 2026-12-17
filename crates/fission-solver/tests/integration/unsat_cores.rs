//! `get-assertions`, `get-unsat-core`, `get-unsat-assumptions` and
//! `get-proof`, as `smtlib::run_script` answers them.
//!
//! A core must be a subset of the named assertions that is `unsat` with the
//! unnamed ones, and irreducible: dropping any member makes it `sat`. The
//! ignored test checks both on random scripts with z3 (`FISSION_Z3`), which
//! is not asked for its own core (any irreducible one is right).
use fission_solver::smtlib::run_script;

fn run(text: &str) -> Vec<String> {
    run_script(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

const DECL: &str = "(set-option :produce-unsat-cores true)\
    (declare-const x (_ BitVec 8))(declare-const y (_ BitVec 8))";

#[test]
fn assertions_print_as_written_and_follow_the_stack() {
    let out = run(&format!(
        "{DECL}(get-assertions)
         (assert (bvult x #x05))(push)(assert (! (bvugt y x) :named a))
         (get-assertions)(pop)(get-assertions)
         (assert (= x y))(reset-assertions)(get-assertions)"
    ));
    assert_eq!(out[0], "()");
    assert_eq!(out[1], "(\n  (bvult x #x05)\n  (! (bvugt y x) :named a)\n)");
    assert_eq!(out[2], "(\n  (bvult x #x05)\n)");
    assert_eq!(out[3], "()");
}

#[test]
fn a_core_is_the_named_assertions_the_contradiction_needs() {
    let out = run(&format!(
        "{DECL}(assert (! (bvugt x #x05) :named a))(assert (! (= y #x01) :named b))
         (assert (! (bvult x #x03) :named c))(assert (! (bvugt y #x00) :named d))
         (check-sat)(get-unsat-core)"
    ));
    assert_eq!(out[0], "unsat");
    assert_eq!(out[1], "(a c)");
}

#[test]
fn a_core_can_be_empty_and_unnamed_assertions_stay() {
    let out = run(&format!(
        "{DECL}(assert (bvugt x #x05))(assert (bvult x #x03))
         (assert (! (= y #x01) :named b))(check-sat)(get-unsat-core)"
    ));
    assert_eq!(out[0], "unsat");
    assert_eq!(out[1], "()");
    // an unnamed assertion is part of the problem but never of the core
    let out = run(&format!(
        "{DECL}(assert (bvugt x #x05))(assert (! (bvult x #x03) :named c))
         (assert (! (= y #x01) :named b))(check-sat)(get-unsat-core)"
    ));
    assert_eq!(out[1], "(c)");
}

#[test]
fn a_name_stands_for_its_term_and_is_scoped() {
    let out = run(&format!(
        "{DECL}(assert (! (bvugt x #x05) :named a))(assert (not a))(check-sat)(get-unsat-core)
         (push)(assert (! (= y x) :named b))(pop)(assert (! (= y #x01) :named b))(check-sat)"
    ));
    assert_eq!(out[0], "unsat");
    assert_eq!(out[1], "(a)");
    assert_eq!(out[2], "unsat"); // the `a` contradiction is still in force
    assert!(run_script(&format!(
        "{DECL}(assert (! true :named a))(assert (! true :named a))"
    ))
    .is_err());
}

#[test]
fn a_core_is_refused_where_there_is_none() {
    let not_enabled = run(
        "(declare-const x (_ BitVec 8))(assert (! (= x #x00) :named a))
                           (assert (! (= x #x01) :named b))(check-sat)(get-unsat-core)",
    );
    assert!(not_enabled[1].starts_with("(error"), "{not_enabled:?}");
    assert!(not_enabled[1].contains("not enabled"));
    let sat = run(&format!(
        "{DECL}(assert (! (= x #x00) :named a))(check-sat)(get-unsat-core)"
    ));
    assert_eq!(sat[0], "sat");
    assert!(sat[1].starts_with("(error"), "{sat:?}");
    let stale = run(&format!(
        "{DECL}(assert (! (= x #x00) :named a))(assert (! (= x #x01) :named b))
         (check-sat)(pop-free-dummy)"
    )
    .replace("(pop-free-dummy)", "(assert true)(get-unsat-core)"));
    assert!(stale[1].starts_with("(error"), "{stale:?}");
}

#[test]
fn unsat_assumptions_and_proofs() {
    let out = run(&format!(
        "{DECL}(declare-const p Bool)(declare-const q Bool)(declare-const r Bool)
         (set-option :produce-unsat-assumptions true)
         (assert (=> p (bvult x #x03)))(assert (=> q (bvugt x #x05)))
         (check-sat-assuming (p q r))(get-unsat-assumptions)
         (check-sat-assuming (p r))(get-unsat-assumptions)
         (get-proof)"
    ));
    assert_eq!(out[0], "unsat");
    assert_eq!(out[1], "(p q)");
    assert_eq!(out[2], "sat");
    assert!(out[3].starts_with("(error"), "{out:?}");
    assert!(
        out[4].starts_with("(error") && out[4].contains("proof"),
        "{out:?}"
    );
    let off = run(
        "(declare-const p Bool)(assert p)(check-sat-assuming ((not p)))(get-unsat-assumptions)",
    );
    assert!(off[1].contains("not enabled"), "{off:?}");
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
}

fn constraint(rng: &mut Rng) -> String {
    let var = ["x", "y", "z"][rng.below(3) as usize];
    let other = ["x", "y", "z"][rng.below(3) as usize];
    let k = format!("#x{:01x}", rng.below(16));
    match rng.below(7) {
        0 => format!("(bvult {var} {k})"),
        1 => format!("(bvugt {var} {k})"),
        2 => format!("(= {var} {k})"),
        3 => format!("(distinct {var} {other})"),
        4 => format!("(= (bvadd {var} {other}) {k})"),
        5 => format!("(bvule {var} {other})"),
        _ => format!("(= (bvand {var} {k}) {k})"),
    }
}

fn z3_verdict(z3: &str, text: &str) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(z3)
        .args(["-smt2", "-in", "-T:20"])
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
    String::from_utf8(child.wait_with_output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
#[ignore = "requires a z3 process (FISSION_Z3)"]
fn cores_are_unsat_and_irreducible_according_to_z3() {
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let (mut cores, mut sizes) = (0, 0);
    for case in 0..250 {
        let decls = "(declare-const x (_ BitVec 4))(declare-const y (_ BitVec 4))(declare-const z (_ BitVec 4))";
        let mut named = Vec::new();
        let mut unnamed = Vec::new();
        for i in 0..2 + rng.below(6) {
            let c = constraint(&mut rng);
            if rng.below(5) == 0 {
                unnamed.push(c);
            } else {
                named.push((format!("n{i}"), c));
            }
        }
        let mut script = format!("(set-option :produce-unsat-cores true){decls}");
        for c in &unnamed {
            script.push_str(&format!("(assert {c})"));
        }
        for (name, c) in &named {
            script.push_str(&format!("(assert (! {c} :named {name}))"));
        }
        script.push_str("(check-sat)(get-unsat-core)");
        let out = run(&script);
        let z3_all = z3_verdict(
            &z3,
            &format!(
                "{decls}{}(check-sat)",
                script_asserts(&named, &unnamed, None)
            ),
        );
        if out[0] != "unsat" {
            assert_eq!(out[0], "sat", "case {case}: {script}");
            assert_eq!(z3_all, "sat", "case {case}: {script}");
            continue;
        }
        assert_eq!(z3_all, "unsat", "case {case}: {script}");
        let core: Vec<&str> = out[1]
            .trim_matches(|c| c == '(' || c == ')')
            .split_whitespace()
            .collect();
        // unsat with the unnamed assertions and the core alone
        let only: Vec<_> = named
            .iter()
            .filter(|(n, _)| core.contains(&n.as_str()))
            .cloned()
            .collect();
        let verdict = z3_verdict(
            &z3,
            &format!(
                "{decls}{}(check-sat)",
                script_asserts(&only, &unnamed, None)
            ),
        );
        assert_eq!(verdict, "unsat", "core {core:?} is not unsat: {script}");
        // and sat when any one member is left out
        for (i, _) in only.iter().enumerate() {
            let verdict = z3_verdict(
                &z3,
                &format!(
                    "{decls}{}(check-sat)",
                    script_asserts(&only, &unnamed, Some(i))
                ),
            );
            assert_eq!(
                verdict, "sat",
                "core {core:?} is reducible at {i}: {script}"
            );
        }
        cores += 1;
        sizes += core.len();
    }
    println!("{cores} cores, {sizes} members");
    assert!(cores > 60, "{cores}");
}

fn script_asserts(named: &[(String, String)], unnamed: &[String], skip: Option<usize>) -> String {
    let mut text = String::new();
    for c in unnamed {
        text.push_str(&format!("(assert {c})"));
    }
    for (i, (_, c)) in named.iter().enumerate() {
        if Some(i) != skip {
            text.push_str(&format!("(assert {c})"));
        }
    }
    text
}
