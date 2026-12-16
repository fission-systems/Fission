//! `declare-sort`: uninterpreted sorts.
//!
//! A quantifier-free formula over an uninterpreted sort is satisfiable iff it
//! is over a domain with one element per distinct ground term of the sort in
//! it, so the reader stands a bitvector wide enough for that many terms in for
//! the sort. What these tests pin is that the width is enough (a formula that
//! needs many distinct elements is `Sat`, with constants and with function
//! applications), that nothing else is assumed (no cardinality bound, no
//! order, no arithmetic on elements), and that sorts stay apart. The ignored
//! test compares verdicts with z3 on random scripts (`FISSION_Z3`).
use fission_solver::smtlib::{parse_incremental_script, parse_script};
use fission_solver::{SatResult, Solver};

fn verdict(body: &str) -> SatResult {
    let text = format!("(set-logic QF_UF)\n{body}\n(check-sat)\n");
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
    parse_script(&format!("(set-logic QF_UF)\n{body}\n(check-sat)\n"))
        .expect_err(body)
        .message
}

use SatResult::{Sat, Unsat};

#[test]
fn equality_is_transitive_and_nothing_more() {
    let decl = "(declare-sort S 0)(declare-const a S)(declare-const b S)(declare-const c S)";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (= b c))(assert (distinct a c))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!("{decl}(assert (= a b))(assert (distinct b c))")),
        Sat
    );
    assert_eq!(verdict(&format!("{decl}(assert (distinct a b c))")), Sat);
    // `=` chains
    assert_eq!(
        verdict(&format!("{decl}(assert (= a b c))(assert (distinct a c))")),
        Unsat
    );
}

#[test]
fn a_sort_has_no_cardinality_bound() {
    // Forty pairwise distinct constants: a formula that is satisfiable only
    // in a domain of forty elements or more.
    let mut body = String::from("(declare-sort S 0)");
    let names: Vec<String> = (0..40).map(|i| format!("c{i}")).collect();
    for name in &names {
        body.push_str(&format!("(declare-const {name} S)"));
    }
    body.push_str(&format!("(assert (distinct {}))", names[..32].join(" ")));
    for i in 32..40 {
        for j in 0..i {
            body.push_str(&format!("(assert (distinct {} {}))", names[i], names[j]));
        }
    }
    assert_eq!(verdict(&body), Sat);
}

#[test]
fn applications_are_terms_that_need_room_too() {
    // One constant, and a chain of applications: five distinct elements.
    let body = "(declare-sort S 0)(declare-fun f (S) S)(declare-const a S)
         (assert (distinct a (f a) (f (f a)) (f (f (f a))) (f (f (f (f a))))))";
    assert_eq!(verdict(body), Sat);
    // and a function of two arguments over several constants
    let mut body = String::from("(declare-sort S 0)(declare-fun g (S S) S)");
    for i in 0..4 {
        body.push_str(&format!("(declare-const c{i} S)"));
    }
    body.push_str("(assert (distinct c0 c1 c2 c3))");
    let mut terms = Vec::new();
    for i in 0..4 {
        for j in 0..4 {
            terms.push(format!("(g c{i} c{j})"));
        }
    }
    body.push_str(&format!(
        "(assert (distinct c0 c1 c2 c3 {}))",
        terms.join(" ")
    ));
    assert_eq!(verdict(&body), Sat);
}

#[test]
fn functions_are_congruent() {
    let decl = "(declare-sort S 0)(declare-fun f (S) S)(declare-const a S)(declare-const b S)";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (distinct (f a) (f b)))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct a b))(assert (= (f a) (f b)))"
        )),
        Sat
    );
    // f^3 a = a and f^5 a = a force f a = a
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (f (f (f a))) a))(assert (= (f (f (f (f (f a))))) a))(assert (distinct (f a) a))"
        )),
        Unsat
    );
}

#[test]
fn sorts_mix_with_the_other_sorts_through_functions() {
    let decl = "(declare-sort S 0)(declare-sort T 0)
         (declare-fun p (S) Bool)
         (declare-fun h (S T) (_ BitVec 8))
         (declare-fun k ((_ BitVec 8)) T)
         (declare-const a S)(declare-const b S)(declare-const t T)";
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (p a))(assert (not (p b)))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= a b))(assert (distinct (h a t) (h b t)))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (= (k #x01) (k #x02)))(assert (distinct (h a (k #x01)) (h a (k #x02))))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (distinct (k #x01) (k #x02)))(assert (= (h a (k #x01)) #x07))"
        )),
        Sat
    );
    // a function of a sort can be wider than the array theory holds
    assert_eq!(
        verdict(
            "(declare-sort S 0)(declare-fun w (S S (_ BitVec 64) (_ BitVec 64)) S)
             (declare-const a S)(declare-const b S)(declare-const x (_ BitVec 64))
             (assert (distinct (w a b x x) (w a b x x)))"
        ),
        Unsat
    );
}

#[test]
fn ite_and_define_fun_work_on_elements() {
    let decl = "(declare-sort S 0)(declare-const a S)(declare-const b S)(declare-const p Bool)
         (define-fun pick ((x S) (y S)) S (ite p x y))";
    assert_eq!(
        verdict(&format!("{decl}(assert p)(assert (distinct (pick a b) a))")),
        Unsat
    );
    assert_eq!(
        verdict(&format!(
            "{decl}(assert (not p))(assert (distinct (ite p a b) b))"
        )),
        Unsat
    );
    assert_eq!(
        verdict(&format!("{decl}(assert (distinct (pick a b) a))")),
        Sat
    );
    // define-sort over a declared sort
    assert_eq!(
        verdict("(declare-sort S 0)(define-sort E () S)(declare-const a E)(declare-const b S)(assert (distinct a b))"),
        Sat
    );
}

#[test]
fn sorts_stay_apart() {
    let decl = "(declare-sort S 0)(declare-sort T 0)(declare-const a S)(declare-const t T)
         (declare-const x (_ BitVec 8))";
    for (body, message) in [
        ("(assert (= a t))", "= of different sorts"),
        ("(assert (= a x))", "= of different sorts"),
        ("(assert (= (bvadd a a) x))", "bitvector"),
        ("(assert (bvult a a))", "bitvector"),
        ("(assert (= ((_ extract 0 0) a) #b0))", "bitvector"),
        ("(assert (= (ite true a t) a))", "ite of different sorts"),
        ("(assert a)", "must be Bool"),
    ] {
        let got = refused(&format!("{decl}{body}"));
        assert!(got.contains(message), "{body}: {got}");
    }
    // an element cannot be passed where another sort is expected
    assert!(
        refused(&format!("{decl}(declare-fun f (T) T)(assert (= (f a) t))"))
            .contains("argument sort mismatch")
    );
    // an array indexed or filled by a declared sort is refused
    assert!(refused("(declare-sort S 0)(declare-const m (Array S S))")
        .contains("must each be Bool, BitVec"));
}

#[test]
fn declarations_are_checked() {
    assert!(refused("(declare-sort S 1)(declare-const a S)").contains("takes 1 arguments"));
    assert!(
        refused("(declare-sort S 1)(declare-const a (S Bool Bool))").contains("takes 1 arguments")
    );
    assert!(refused("(declare-sort S 0)(declare-sort S 0)").contains("duplicate or builtin sort"));
    assert!(refused("(declare-sort Bool 0)").contains("duplicate or builtin sort"));
    assert!(
        refused("(declare-sort S 0)(declare-const S Bool)(declare-const a U)")
            .contains("unsupported sort")
    );
    // the arity may be left out
    assert_eq!(
        verdict("(declare-sort S)(declare-const a S)(assert (= a a))"),
        Sat
    );
    // a sort with no terms
    assert_eq!(verdict("(declare-sort S 0)(assert true)"), Sat);
    // declared symbols of a sort are listed apart
    let script =
        parse_script("(declare-sort S 0)(declare-const a S)(declare-const b Bool)(check-sat)")
            .unwrap();
    assert_eq!(script.opaque_symbols, ["a"]);
    assert_eq!(script.bool_symbols, ["b"]);
}

#[test]
fn a_thousand_constants_still_solve() {
    let mut body = String::from("(declare-sort S 0)(declare-const a S)");
    for i in 0..1100 {
        body.push_str(&format!("(declare-const c{i} S)"));
    }
    assert_eq!(verdict(&format!("{body}(assert (= a c0))")), Sat);
}

#[test]
fn scopes_take_their_sorts_with_them() {
    let script = parse_incremental_script(
        "(declare-sort S 0)(declare-const a S)
         (push)
         (declare-sort T 0)
         (declare-const t T)
         (declare-fun f (S) T)
         (assert (distinct (f a) t))
         (check-sat)
         (pop)
         (declare-sort T 0)
         (declare-const t T)
         (assert (= t t))
         (check-sat)",
    )
    .unwrap();
    assert_eq!(script.checks.len(), 2);
    assert_eq!(script.checks[0].opaque_symbols, ["a", "t"]);
    assert_eq!(script.checks[1].opaque_symbols, ["a", "t"]);
    // T is gone after the pop, so a use of it there is an error
    assert!(parse_incremental_script(
        "(push)(declare-sort T 0)(pop)(declare-const t T)(check-sat)"
    )
    .is_err());
    // each check is solved with the widths of the script
    let solve = |check: &fission_solver::smtlib::Check| {
        let mut solver = Solver::new();
        for assertion in &check.assertions {
            solver.assert(assertion.clone());
        }
        solver.check_sat().unwrap()
    };
    assert_eq!(solve(&script.checks[0]), Sat);
    assert_eq!(solve(&script.checks[1]), Sat);
}

#[test]
fn parametric_sorts_are_interned_by_resolved_arguments() {
    let decl = "(declare-sort T 1)(declare-const a (T Bool))(declare-const b (T Bool))
                (declare-const c (T (_ BitVec 4)))";
    assert_eq!(verdict(&format!("{decl}(assert (= a b))")), Sat);
    assert_eq!(verdict(&format!("{decl}(assert (distinct a b))")), Sat);
    assert_eq!(
        verdict(&format!("{decl}(assert (= a b))(assert (distinct a b))")),
        Unsat
    );
    let message = refused(&format!("{decl}(assert (= a c))"));
    assert!(message.contains("different sorts"), "{message}");
    // Congruence holds per instantiation.
    assert_eq!(
        verdict(
            "(declare-sort T 1)(declare-fun f ((T Bool)) (T Bool))
             (declare-const a (T Bool))(declare-const b (T Bool))
             (assert (= a b))(assert (distinct (f a) (f b)))"
        ),
        Unsat
    );
    // Nested and multiple parameters resolve before interning.
    assert_eq!(
        verdict(
            "(declare-sort P 2)(declare-sort Q 1)
             (declare-const a (P Bool (Q (_ BitVec 3))))
             (declare-const b (P Bool (Q (_ BitVec 3))))
             (assert (distinct a b))"
        ),
        Sat
    );
}

#[test]
fn parametric_sort_models_print_their_arguments() {
    let out = fission_solver::smtlib::run_script(
        "(declare-sort T 1)(declare-const a (T Bool))(check-sat)(get-model)(get-value (a))",
    )
    .unwrap();
    assert_eq!(out[0], "sat");
    assert!(
        out[1].contains("(define-fun a () (T Bool) T!val!0)"),
        "{}",
        out[1]
    );
    assert_eq!(out[2], "((a T!val!0))");
}

#[test]
fn parametric_sort_instances_are_scoped() {
    let script = parse_incremental_script(
        "(push 1)(declare-sort T 1)(declare-const a (T Bool))
         (assert (distinct a a))(check-sat)(pop 1)
         (declare-sort T 1)(declare-const a (T Bool))
         (assert (= a a))(check-sat)",
    )
    .unwrap();
    let solve = |check: &fission_solver::smtlib::Check| {
        let mut solver = Solver::new();
        for var in check.declarations.values() {
            solver.register_node(var.clone());
        }
        for assertion in &check.assertions {
            solver.assert(assertion.clone());
        }
        solver.check_sat().unwrap()
    };
    assert_eq!(solve(&script.checks[0]), Unsat);
    assert_eq!(solve(&script.checks[1]), Sat);
    assert!(parse_incremental_script(
        "(push)(declare-sort T 1)(declare-const a (T Bool))(pop)(assert (= a a))"
    )
    .is_err());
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

/// A random script over two sorts: constants, functions between the sorts and
/// Bool, and equalities, disequalities and `distinct` among their terms.
fn random_script(rng: &mut Rng) -> String {
    let mut out = String::from("(set-logic QF_UF)(declare-sort S 0)(declare-sort T 0)\n");
    out.push_str("(declare-fun f (S) S)(declare-fun g (S S) T)(declare-fun h (T) S)(declare-fun p (S) Bool)(declare-fun q (S T) Bool)\n");
    let s_consts = 2 + rng.below(4);
    let t_consts = 1 + rng.below(3);
    for i in 0..s_consts {
        out.push_str(&format!("(declare-const s{i} S)"));
    }
    for i in 0..t_consts {
        out.push_str(&format!("(declare-const t{i} T)"));
    }
    out.push('\n');
    fn s_term(rng: &mut Rng, n: usize, depth: usize) -> String {
        match rng.below(if depth == 0 { 1 } else { 4 }) {
            0 => format!("s{}", rng.below(n)),
            1 => format!("(f {})", s_term(rng, n, depth - 1)),
            2 => format!("(h {})", t_term(rng, n, 1, depth - 1)),
            _ => format!(
                "(ite {} {} {})",
                atom(rng, n, 1, depth - 1),
                s_term(rng, n, depth - 1),
                s_term(rng, n, depth - 1)
            ),
        }
    }
    fn t_term(rng: &mut Rng, sn: usize, tn: usize, depth: usize) -> String {
        match rng.below(if depth == 0 { 1 } else { 2 }) {
            0 => format!("t{}", rng.below(tn)),
            _ => format!(
                "(g {} {})",
                s_term(rng, sn, depth - 1),
                s_term(rng, sn, depth - 1)
            ),
        }
    }
    fn atom(rng: &mut Rng, sn: usize, tn: usize, depth: usize) -> String {
        match rng.below(6) {
            0 | 1 => format!("(= {} {})", s_term(rng, sn, depth), s_term(rng, sn, depth)),
            2 => format!(
                "(distinct {} {} {})",
                s_term(rng, sn, depth),
                s_term(rng, sn, depth),
                s_term(rng, sn, depth)
            ),
            3 => format!(
                "(= {} {})",
                t_term(rng, sn, tn, depth),
                t_term(rng, sn, tn, depth)
            ),
            4 => format!("(p {})", s_term(rng, sn, depth)),
            _ => format!(
                "(q {} {})",
                s_term(rng, sn, depth),
                t_term(rng, sn, tn, depth)
            ),
        }
    }
    for _ in 0..(3 + rng.below(8)) {
        let a = atom(rng, s_consts, t_consts, 2);
        let a = if rng.below(3) == 0 {
            format!("(not {a})")
        } else {
            a
        };
        out.push_str(&format!("(assert {a})\n"));
    }
    // a pigeonhole-flavoured constraint now and then: the sorts are unbounded
    if rng.below(3) == 0 {
        let all: Vec<String> = (0..s_consts).map(|i| format!("s{i}")).collect();
        out.push_str(&format!("(assert (distinct {}))\n", all.join(" ")));
    }
    out.push_str("(check-sat)\n");
    out
}

#[test]
fn random_scripts_read() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..200 {
        let text = random_script(&mut rng);
        parse_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    }
}

/// A random script over two instantiations of one parametric sort and a
/// separate nullary sort: constants, functions between the instantiations
/// and Bool, and equalities/disequalities among their terms.
fn random_parametric_script(rng: &mut Rng) -> String {
    let mut out = String::from(
        "(set-logic ALL)(declare-sort P 1)(declare-sort U 0)
         (declare-fun f ((P Bool)) (P Bool))
         (declare-fun k ((P (_ BitVec 2))) (P (_ BitVec 2)))
         (declare-fun q ((P (_ BitVec 2))) Bool)
         (declare-fun r (U) (P Bool))\n",
    );
    let a_n = 2 + rng.below(3);
    let b_n = 1 + rng.below(3);
    for i in 0..a_n {
        out.push_str(&format!("(declare-const a{i} (P Bool))"));
    }
    for i in 0..b_n {
        out.push_str(&format!("(declare-const b{i} (P (_ BitVec 2)))"));
    }
    out.push_str("(declare-const u U)\n");
    fn a_term(rng: &mut Rng, n: usize, depth: usize) -> String {
        if depth > 0 && rng.below(3) == 0 {
            format!("(f {})", a_term(rng, n, depth - 1))
        } else if depth > 0 && rng.below(8) == 0 {
            "(r u)".to_owned()
        } else {
            format!("a{}", rng.below(n))
        }
    }
    fn b_term(rng: &mut Rng, n: usize, depth: usize) -> String {
        if depth > 0 && rng.below(2) == 0 {
            format!("(k {})", b_term(rng, n, depth - 1))
        } else {
            format!("b{}", rng.below(n))
        }
    }
    fn atom(rng: &mut Rng, an: usize, bn: usize, depth: usize) -> String {
        match rng.below(6) {
            0 | 1 => format!("(= {} {})", a_term(rng, an, depth), a_term(rng, an, depth)),
            2 => format!(
                "(distinct {} {} {})",
                a_term(rng, an, depth),
                a_term(rng, an, depth),
                a_term(rng, an, depth)
            ),
            3 | 4 => format!("(= {} {})", b_term(rng, bn, depth), b_term(rng, bn, depth)),
            _ => format!("(q {})", b_term(rng, bn, depth)),
        }
    }
    for _ in 0..(3 + rng.below(6)) {
        let a = atom(rng, a_n, b_n, 2);
        if rng.below(3) == 0 {
            out.push_str(&format!("(assert (not {a}))\n"));
        } else {
            out.push_str(&format!("(assert {a})\n"));
        }
    }
    out.push_str("(check-sat)\n");
    out
}

#[test]
#[ignore = "requires Z3 process"]
fn random_sort_scripts_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut rng = Rng(0x2545f4914f6cdd1d);
    let (mut sat, mut unsat) = (0, 0);
    for case in 0..800 {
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
        let expected = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let script = parse_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let mut solver = Solver::new();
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
    println!("{sat} sat, {unsat} unsat");
    assert!(sat > 150 && unsat > 150);
}

#[test]
#[ignore = "requires Z3 process"]
fn random_parametric_sort_scripts_agree_with_z3() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut rng = Rng(0x6a09_e667_f3bc_c909);
    let (mut sat, mut unsat) = (0, 0);
    for case in 0..200 {
        let text = random_parametric_script(&mut rng);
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
        let script = parse_script(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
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
    println!("parametric sorts: {sat} sat, {unsat} unsat");
    assert!(sat > 30 && unsat > 30);
}
