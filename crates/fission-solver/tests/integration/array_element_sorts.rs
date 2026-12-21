//! Arrays whose index or element is `Bool` or a `FloatingPoint` sort.
//!
//! The array theory holds bit patterns; `Bool` is one bit and a float is its
//! IEEE bits, so these arrays are the same theory with a note of how to read
//! the bits back. What would make that inexact is refused instead: a float
//! has one value (NaN) in many patterns, so an index reads and writes through
//! one canonical NaN, and equality of arrays (extensionality over patterns),
//! and functions over such arrays (congruence by array equality) are errors.
//! Nested arrays, `Int`/`Real` elements, `RoundingMode`, declared sorts and
//! x87 extended precision are refused too. The ignored test compares verdicts
//! with z3 on random scripts (`FISSION_Z3`).
use fission_solver::smtlib::{parse_script, run_script};

fn verdict(body: &str) -> String {
    run_script(&format!("{body}\n(check-sat)"))
        .unwrap_or_else(|e| panic!("{e}\n{body}"))
        .remove(0)
}

fn refused(body: &str) -> String {
    run_script(&format!("{body}\n(check-sat)"))
        .expect_err(body)
        .message
}

#[test]
fn bool_arrays_follow_the_read_over_write_axioms() {
    let a = "(declare-const a (Array Bool Bool))(declare-const i Bool)(declare-const j Bool)";
    let cases = [
        ("(assert (not (select (store a i true) i)))", "unsat"),
        ("(assert (select (store a i false) i))", "unsat"),
        ("(assert (distinct i j))(assert (not (= (select (store a i true) j) (select a j))))", "unsat"),
        ("(assert (= i j))(assert (not (= (select (store a i true) j) (select a j))))", "sat"),
        // Two arrays over a Bool index are equal iff they agree at both indices.
        (
            "(declare-const b (Array Bool Bool))(assert (distinct a b))\
             (assert (= (select a true) (select b true)))(assert (= (select a false) (select b false)))",
            "unsat",
        ),
        (
            "(declare-const b (Array Bool Bool))(assert (distinct a b))(assert (= (select a true) (select b true)))",
            "sat",
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(verdict(&format!("{a}{body}")), expected, "{body}");
    }
}

#[test]
fn bool_and_bitvector_sorts_mix_as_index_and_element() {
    let cases = [
        (
            "(declare-const a (Array (_ BitVec 3) Bool))(declare-const i (_ BitVec 3))\
             (assert (select (store a i false) i))",
            "unsat",
        ),
        (
            "(declare-const a (Array Bool (_ BitVec 8)))(assert (= (select a true) #x01))\
             (assert (= (select a false) #x02))(assert (= a (store (store a true #x01) false #x02)))",
            "sat",
        ),
        (
            "(declare-const a (Array Bool (_ BitVec 8)))(assert (= (select a true) #x01))\
             (assert (= a (store a true #x02)))",
            "unsat",
        ),
        // The element is a Bool: it is a Bool term.
        (
            "(declare-const a (Array (_ BitVec 2) Bool))(assert (and (select a #b00) (not (select a #b00))))",
            "unsat",
        ),
        // define-fun with an array parameter of the new sort.
        (
            "(define-fun f ((m (Array Bool Bool))) Bool (select m true))\
             (declare-const a (Array Bool Bool))(assert (f (store a true false)))",
            "unsat",
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(verdict(body), expected, "{body}");
    }
}

#[test]
fn float_indices_and_elements_read_and_write_by_value() {
    let f = "(declare-const a (Array Float32 Float32))(declare-const x Float32)";
    let cases = [
        // Every NaN is one index.
        (
            "(assert (not (= (select (store a (_ NaN 8 24) x) (fp.div RNE (_ +zero 8 24) (_ +zero 8 24))) x)))",
            "unsat",
        ),
        // +0 and -0 are two values, hence two entries.
        (
            "(assert (not (= (select (store a (_ +zero 8 24) x) (_ -zero 8 24)) (select a (_ -zero 8 24)))))",
            "unsat",
        ),
        (
            "(assert (not (= (select (store a (_ +zero 8 24) x) (_ +zero 8 24)) (select a (_ -zero 8 24)))))",
            "sat",
        ),
        // A float element comes back as a float.
        ("(assert (fp.isNaN x))(assert (not (fp.isNaN (select (store a (_ +zero 8 24) x) (_ +zero 8 24)))))", "unsat"),
        (
            "(declare-const i Float32)(assert (= i (fp #b0 #x7f #b00000000000000000000000)))\
             (assert (fp.lt (select (store a i (fp #b0 #x80 #b00000000000000000000000)) i) (fp #b0 #x7f #b00000000000000000000000)))",
            "unsat",
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(verdict(&format!("{f}{body}")), expected, "{body}");
    }
}

#[test]
fn what_would_be_inexact_is_refused() {
    let cases = [
        (
            "(declare-const a (Array Float32 Bool))(declare-const b (Array Float32 Bool))(assert (= a b))",
            "equality of arrays with FloatingPoint",
        ),
        (
            "(declare-const a (Array Bool Float16))(declare-const b (Array Bool Float16))(assert (distinct a b))",
            "equality of arrays with FloatingPoint",
        ),
        ("(declare-fun f ((Array Float32 Bool)) Bool)", "function over arrays with FloatingPoint"),
        ("(declare-const a (Array Bool (Array Bool Bool)))", "must each be Bool, BitVec"),
        ("(declare-const a (Array Int Bool))", "must each be Bool, BitVec"),
        ("(declare-const a (Array Bool RoundingMode))", "must each be Bool, BitVec"),
        ("(declare-const a (Array Bool (_ FloatingPoint 15 64)))", "must each be Bool, BitVec"),
        (
            "(declare-const a (Array Bool Bool))(declare-const x (_ BitVec 1))(assert (select a x))",
            "not of the array's sort",
        ),
        (
            "(declare-const a (Array Bool Bool))(assert (= (select a #b1) true))",
            "not of the array's sort",
        ),
        (
            "(declare-const a (Array Bool (_ BitVec 8)))(assert (select a true))",
            "must be Bool",
        ),
    ];
    for (body, expected) in cases {
        let message = refused(body);
        assert!(message.contains(expected), "{body}: {message}");
    }
}

#[test]
fn functions_over_bool_arrays_are_congruent() {
    let body = "(declare-fun f ((Array Bool Bool)) Bool)(declare-const a (Array Bool Bool))\
        (declare-const b (Array Bool Bool))(assert (= a b))(assert (not (= (f a) (f b))))";
    assert_eq!(verdict(body), "unsat");
    let body = "(declare-fun f ((Array Bool Bool)) Bool)(declare-const a (Array Bool Bool))\
        (declare-const b (Array Bool Bool))(assert (distinct a b))(assert (not (= (f a) (f b))))";
    assert_eq!(verdict(body), "sat");
}

#[test]
fn push_pop_keeps_the_sorts_of_arrays() {
    let out = run_script(
        "(declare-const a (Array Bool Bool))(assert (select a true))(push 1)\
         (assert (not (select a true)))(check-sat)(pop 1)(check-sat)",
    )
    .unwrap();
    assert_eq!(out, ["unsat", "sat"]);
}

#[test]
fn a_script_with_float_arrays_reads_without_the_runner() {
    let script = parse_script(
        "(declare-const a (Array Float16 Bool))(assert (select a (_ +zero 5 11)))(check-sat)",
    )
    .unwrap();
    assert_eq!(script.assertions.len(), 1);
}

mod z3 {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    const FLOATS: [&str; 6] = [
        "(_ +zero 5 11)",
        "(_ -zero 5 11)",
        "(_ NaN 5 11)",
        "(_ +oo 5 11)",
        "((_ to_fp 5 11) RNE 1.5)",
        "(fp.div RNE (_ +zero 5 11) (_ +zero 5 11))",
    ];

    /// An index of the array `kind` (0: Bool, 1: BitVec 2, 2: Float16).
    fn index(rng: &mut Rng, kind: u64, depth: u32) -> String {
        match kind {
            0 => ["true", "false", "p", "q"][rng.below(4) as usize].to_owned(),
            1 => ["#b00", "#b01", "#b10", "#b11", "u", "v"][rng.below(6) as usize].to_owned(),
            _ => {
                if depth > 0 && rng.below(2) == 0 {
                    "(fp.add RNE fx fy)".to_owned()
                } else {
                    [FLOATS[rng.below(6) as usize], "fx", "fy"][rng.below(3) as usize].to_owned()
                }
            }
        }
    }

    fn array(rng: &mut Rng, kind: u64, depth: u32) -> String {
        if depth == 0 || rng.below(3) == 0 {
            return ["a", "b"][rng.below(2) as usize].to_owned();
        }
        let value = if rng.below(2) == 0 {
            ["true", "false", "p", "(not q)"][rng.below(4) as usize].to_owned()
        } else {
            "(fp.isNaN fx)".to_owned()
        };
        format!(
            "(store {} {} {value})",
            array(rng, kind, depth - 1),
            index(rng, kind, depth)
        )
    }

    fn atom(rng: &mut Rng, kind: u64) -> String {
        let a = array(rng, kind, 2);
        let i = index(rng, kind, 1);
        match rng.below(4) {
            0 => format!("(select {a} {i})"),
            1 => format!("(not (select {a} {i}))"),
            2 => format!(
                "(= (select {a} {i}) (select {} {}))",
                array(rng, kind, 1),
                index(rng, kind, 1)
            ),
            _ if kind != 2 => format!("(= {a} {})", array(rng, kind, 1)),
            _ => format!("(select {a} {i})"),
        }
    }

    #[test]
    #[ignore = "requires a z3 process (FISSION_Z3)"]
    fn random_scripts_agree_with_z3() {
        let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
        let mut rng = Rng(0x9e3779b97f4a7c15);
        let (mut sat, mut unsat, mut skipped) = (0, 0, 0);
        for _ in 0..600 {
            let kind = rng.below(3);
            let sort = ["Bool", "(_ BitVec 2)", "(_ FloatingPoint 5 11)"][kind as usize];
            let mut body = format!(
                "(declare-const a (Array {sort} Bool))(declare-const b (Array {sort} Bool))\
                 (declare-const p Bool)(declare-const q Bool)\
                 (declare-const u (_ BitVec 2))(declare-const v (_ BitVec 2))\
                 (declare-const fx (_ FloatingPoint 5 11))(declare-const fy (_ FloatingPoint 5 11))"
            );
            for _ in 0..3 + rng.below(6) {
                body.push_str(&format!("(assert {})", atom(&mut rng, kind)));
            }
            let text = format!("{body}\n(check-sat)\n");
            let ours = match run_script(&text) {
                Ok(lines) => lines[0].clone(),
                Err(e) => panic!("{e}\n{text}"),
            };
            let mut child = Command::new(&z3)
                .args(["-smt2", "-in", "-T:5"])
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
            match (theirs.trim(), ours.as_str()) {
                ("sat", "sat") => sat += 1,
                ("unsat", "unsat") => unsat += 1,
                ("sat" | "unsat", ours) => {
                    panic!("z3 says {}, we say {ours}\n{text}", theirs.trim())
                }
                _ => skipped += 1,
            }
        }
        println!("{sat} sat, {unsat} unsat agree with z3 ({skipped} skipped)");
        assert!(sat > 100 && unsat > 60, "{sat} sat, {unsat} unsat");
    }
}
