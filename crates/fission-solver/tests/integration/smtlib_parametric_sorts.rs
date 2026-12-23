//! Parametric `define-sort` at query level: the expanded sort must be the
//! sort the solver reasons in, not only one the reader accepts.
use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver};

fn verdict(text: &str) -> SatResult {
    let script = parse_script(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    let mut solver = Solver::new();
    for var in script.declarations.values() {
        solver.register_node(var.clone());
    }
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    solver.check_sat().expect("check_sat")
}

#[test]
fn a_parametric_array_sort_stores_and_selects_at_the_chosen_element_sort() {
    // Memory 16 -> X: reading back what was stored is a theorem, so reading
    // back any other value is unsatisfiable; an untouched index is free.
    let head = "(set-logic QF_ABV)\n\
        (define-sort Mem (X) (Array (_ BitVec 16) X))\n\
        (declare-const m (Mem (_ BitVec 8)))\n\
        (declare-const i (_ BitVec 16))\n";
    let theorem =
        format!("{head}(assert (distinct (select (store m i #x2a) i) #x2a))\n(check-sat)\n");
    assert_eq!(verdict(&theorem), SatResult::Unsat);
    let wrong_value = format!("{head}(assert (= (select (store m i #x2a) i) #x2b))\n(check-sat)\n");
    assert_eq!(verdict(&wrong_value), SatResult::Unsat);
    let other_index = format!(
        "{head}(declare-const j (_ BitVec 16))\n\
         (assert (distinct i j))\n\
         (assert (= (select (store m i #x2a) j) (select m j)))\n(check-sat)\n"
    );
    assert_eq!(verdict(&other_index), SatResult::Sat);
}

#[test]
fn the_same_parametric_sort_at_two_arguments_gives_two_different_sorts() {
    // Id at BitVec 8 and at Float16 are different sorts; mixing them is a
    // sort error, not a silent coercion.
    let ok = "(define-sort Id (X) X)\n\
        (declare-const a (Id (_ BitVec 8)))\n\
        (declare-const b (Id (_ BitVec 8)))\n\
        (assert (distinct (bvadd a b) (bvadd b a)))\n(check-sat)\n";
    assert_eq!(verdict(ok), SatResult::Unsat);
    let mixed = "(define-sort Id (X) X)\n\
        (declare-const a (Id (_ BitVec 8)))\n\
        (declare-const f (Id Float16))\n\
        (assert (= a f))\n(check-sat)\n";
    assert!(parse_script(mixed).is_err());
}
