use fission_solver::smtlib::{circuit_script, parse_script};
use fission_solver::{SatResult, Solver};

#[test]
fn corpus_verdicts() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/smtlib_compat");
    for logic in ["QF_BV", "QF_FP", "QF_FPBV", "QF_ABV"] {
        for entry in std::fs::read_dir(root.join(logic)).unwrap() {
            let path = entry.unwrap().path();
            let script = parse_script(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let expected = match script.info("status").unwrap() {
                "sat" => SatResult::Sat,
                "unsat" => SatResult::Unsat,
                _ => panic!("missing verdict"),
            };
            let mut solver = Solver::new();
            for a in script.assertions {
                solver.assert(a);
            }
            assert_eq!(solver.check_sat().unwrap(), expected, "{}", path.display());
        }
    }
}

#[test]
fn circuit_export_round_trip() {
    for text in [
        "(declare-const r RoundingMode)(assert (= (fp.add r ((_ to_fp 5 11) #x3c00) ((_ to_fp 5 11) #x1000)) ((_ to_fp 5 11) #x3c01)))",
        "(assert (not (= ((_ to_fp 5 11) RTZ #x01) ((_ to_fp 5 11) #x3c00))))",
        "(declare-const r RoundingMode)(assert (= ((_ fp.to_sbv 8) r ((_ to_fp 5 11) #x3e00)) #x02))",
    ] {
        let input=parse_script(text).unwrap();
        let emitted=circuit_script(&input.assertions).unwrap();
        let output=parse_script(&emitted).unwrap();
        let solve=|assertions:Vec<_>| {
            let mut solver=Solver::new();
            for a in assertions {solver.assert(a);}
            solver.check_sat().unwrap()
        };
        assert_eq!(solve(input.assertions),solve(output.assertions));
        // Optional independent validation, without making Z3 a build dependency.
        if let Ok(z3)=std::env::var("Z3_BIN") {
            use std::io::Write;
            use std::process::{Command,Stdio};
            let run=|text:&str| {
                let mut child=Command::new(&z3).arg("-in").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
                child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
                let result=child.wait_with_output().unwrap();
                assert!(result.status.success());
                String::from_utf8(result.stdout).unwrap().trim().to_owned()
            };
            assert_eq!(run(&format!("{text}(check-sat)")),run(&emitted));
        }
    }
}

#[test]
fn unsupported_constructs_fail_closed() {
    for text in [
        "(declare-const x (_ FloatingPoint 15 64))",
        "(assert (fp.eq (_ +zero 5 11) (_ +zero 8 24)))",
        "(assert (fp.eq (fp.rem (_ +zero 5 11) (_ +zero 5 11)) (_ +zero 5 11)))",
        "(check-sat)(assert false)",
        "(declare-const x (_ BitVec 513))",
        "(assert (= ((_ repeat 513) #b1) #b1))",
    ] {
        assert!(parse_script(text).is_err(), "{text}");
    }
}
