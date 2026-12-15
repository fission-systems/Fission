//! `FISSION_SOLVER_RECORD` writes every query a solver answers, and each
//! file solves again to the verdict it records.
//!
//! A binary of its own: the variable is read once per process, so it must be
//! set before any other test in the binary asks a query.

use fission_solver::record::{RECORD_ENV, RECORD_FORMAT};
use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver, SymExpr};

fn header_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|line| line.strip_prefix("; "))
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(": "))
}

#[test]
fn every_query_is_recorded_and_solves_again_to_its_verdict() {
    let dir = std::env::temp_dir().join(format!("fission-record-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::env::set_var(RECORD_ENV, &dir);
    assert!(fission_solver::record::enabled());

    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let mut solver = Solver::new();
    solver.assert(SymExpr::new_ult(x.clone(), SymExpr::new_const(10, 8)));
    // 1: the assertions alone.
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    // 2: with a contradicting query condition.
    let contradiction = SymExpr::new_ult(SymExpr::new_const(20, 8), x.clone());
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&contradiction))
            .unwrap(),
        SatResult::Unsat
    );
    // 3: `is_true` asks one query (the negation).
    assert!(solver.is_true(&SymExpr::new_ult(x.clone(), SymExpr::new_const(11, 8))));
    // 4: float arithmetic has no circuit and no SMT-LIB term here.
    let f = SymExpr::new_float_var("f", 24);
    let float = SymExpr::new_eq(
        SymExpr::FAdd(Box::new(f.clone()), Box::new(f)),
        SymExpr::new_const(0, 24),
    );
    assert_eq!(
        solver.check_sat_with_oracle(None, &[float]).unwrap(),
        SatResult::Unknown
    );
    // 5: mixed widths and a multiplication, decided.
    let product = SymExpr::Mul(Box::new(x), Box::new(y));
    assert_eq!(
        solver
            .check_sat_with_oracle(None, &[SymExpr::new_eq(product, SymExpr::new_const(77, 8))])
            .unwrap(),
        SatResult::Sat
    );

    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("recorded")
        .map(|entry| entry.expect("entry").path())
        .collect();
    files.sort();
    let names: Vec<_> = files
        .iter()
        .map(|p| p.extension().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        ["smt2", "smt2", "smt2", "unsupported", "smt2"],
        "{files:?}"
    );

    for path in &files {
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.starts_with(&format!("; {RECORD_FORMAT}\n")), "{text}");
        let recorded = header_value(&text, "verdict").expect("verdict");
        if path.extension().unwrap() == "unsupported" {
            assert_eq!(recorded, "unknown");
            assert!(header_value(&text, "unsupported").is_some(), "{text}");
            continue;
        }
        let script = parse_script(&text).unwrap_or_else(|err| panic!("{err}\n{text}"));
        assert_eq!(script.info("status"), Some(recorded), "{text}");
        let mut fresh = Solver::new();
        for assertion in &script.assertions {
            fresh.assert(assertion.clone());
        }
        let again = match fresh.check_sat().unwrap() {
            SatResult::Sat => "sat",
            SatResult::Unsat => "unsat",
            SatResult::Unknown => "unknown",
        };
        assert_eq!(again, recorded, "{}\n{text}", path.display());
    }
    let _ = std::fs::remove_dir_all(&dir);
}
