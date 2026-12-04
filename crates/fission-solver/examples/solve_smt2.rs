//! Solve SMT-LIB files from scratch and print one JSON line per file.
//!
//! ```text
//! cargo run --release -p fission-solver --example solve_smt2 -- [--conflicts N] FILE...
//! ```
//!
//! Each file gets a fresh `Solver`: every assertion is lowered and the
//! problem searched within this call, so the time is comparable with an
//! external solver run on the same file. The fields are `file`, `status`
//! (the file's `:status`, if any), `verdict` (`sat`, `unsat`, `unknown`,
//! `read-error` or `error`), `solve_us` (asserting and searching),
//! `read_us`, `conflicts`, `aig_nodes`, `assertions` and `reason` for
//! anything that is not a verdict. `--conflicts N` bounds each search
//! (`unknown` past it); without it the search is unbounded.

use std::time::Instant;

use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver};

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut budget = None;
    let mut files = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--conflicts" {
            let value = args.next().expect("--conflicts takes a number");
            budget = Some(value.parse::<u64>().expect("--conflicts takes a number"));
        } else {
            files.push(arg);
        }
    }

    for file in files {
        let mut fields = vec![format!("\"file\":{}", json_string(&file))];
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(error) => {
                fields.push("\"verdict\":\"error\"".to_string());
                fields.push(format!("\"reason\":{}", json_string(&error.to_string())));
                println!("{{{}}}", fields.join(","));
                continue;
            }
        };
        let started = Instant::now();
        let script = parse_script(&text);
        let read_us = started.elapsed().as_micros();
        fields.push(format!("\"read_us\":{read_us}"));
        let script = match script {
            Ok(script) => script,
            Err(error) => {
                fields.push("\"verdict\":\"read-error\"".to_string());
                fields.push(format!("\"reason\":{}", json_string(&error.to_string())));
                println!("{{{}}}", fields.join(","));
                continue;
            }
        };
        if let Some(status) = script.info("status") {
            fields.push(format!("\"status\":{}", json_string(status)));
        }
        fields.push(format!("\"assertions\":{}", script.assertions.len()));

        let started = Instant::now();
        let mut solver = Solver::new();
        solver.set_conflict_budget(budget);
        for assertion in script.assertions {
            solver.assert(assertion);
        }
        let result = solver.check_sat();
        let solve_us = started.elapsed().as_micros();
        let verdict = match &result {
            Ok(SatResult::Sat) => "sat",
            Ok(SatResult::Unsat) => "unsat",
            Ok(SatResult::Unknown) => "unknown",
            Err(_) => "error",
        };
        fields.push(format!("\"verdict\":\"{verdict}\""));
        fields.push(format!("\"solve_us\":{solve_us}"));
        fields.push(format!("\"conflicts\":{}", solver.sat().total_conflicts()));
        fields.push(format!(
            "\"aig_nodes\":{}",
            solver.bv_theory().aig.node_count()
        ));
        match (&result, solver.last_unknown()) {
            (Err(error), _) => {
                fields.push(format!("\"reason\":{}", json_string(&format!("{error:#}"))))
            }
            (Ok(SatResult::Unknown), Some(reason)) => fields.push(format!(
                "\"reason\":{}",
                json_string(&format!("{reason:?}"))
            )),
            _ => {}
        }
        println!("{{{}}}", fields.join(","));
    }
}
