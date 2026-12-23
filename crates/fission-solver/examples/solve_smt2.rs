//! Solve SMT-LIB files from scratch and print one JSON line per file.
//!
//! ```text
//! cargo run --release -p fission-solver --example solve_smt2 -- [--conflicts N] [--preprocess-bv] FILE...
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
//!
//! With `--incremental` the files may use `push`, `pop` and several
//! `check-sat` / `check-sat-assuming`; each check prints one line with the
//! fields `file`, `check` (its index), `verdict` and `solve_us`, and is
//! answered by a fresh `Solver` from the problem the check carries.

use std::time::Instant;

use fission_solver::ast::{Sort, SymExpr};
use fission_solver::smtlib::{parse_incremental_script, parse_script};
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

/// One line per check of an incremental script.
fn solve_incremental(file: &str, text: &str, budget: Option<u64>) {
    let script = match parse_incremental_script(text) {
        Ok(script) => script,
        Err(error) => {
            println!(
                "{{\"file\":{},\"verdict\":\"read-error\",\"reason\":{}}}",
                json_string(file),
                json_string(&error.to_string())
            );
            return;
        }
    };
    for (index, check) in script.checks.iter().enumerate() {
        let started = Instant::now();
        let mut solver = Solver::new();
        solver.set_conflict_budget(budget);
        for var in check.declarations.values() {
            solver.register_node(var.clone());
        }
        for assertion in &check.assertions {
            solver.assert(assertion.clone());
        }
        let verdict = match solver.check_sat_with_oracle(None, &check.assumptions) {
            Ok(SatResult::Sat) => "sat",
            Ok(SatResult::Unsat) => "unsat",
            Ok(SatResult::Unknown) => "unknown",
            Err(_) => "error",
        };
        println!(
            "{{\"file\":{},\"check\":{index},\"verdict\":\"{verdict}\",\"solve_us\":{}}}",
            json_string(file),
            started.elapsed().as_micros()
        );
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut budget = None;
    let mut files = Vec::new();
    let mut preprocess = false;
    let mut incremental = false;
    while let Some(arg) = args.next() {
        if arg == "--conflicts" {
            let value = args.next().expect("--conflicts takes a number");
            budget = Some(value.parse::<u64>().expect("--conflicts takes a number"));
        } else if arg == "--preprocess-bv" {
            preprocess = true;
        } else if arg == "--incremental" {
            incremental = true;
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
        if incremental {
            solve_incremental(&file, &text, budget);
            continue;
        }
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
        let prepared = if preprocess {
            let before = Instant::now();
            let result = fission_solver::preprocess::preprocess_bv_assertions(&script.assertions);
            fields.push(format!(
                "\"preprocess_us\":{}",
                before.elapsed().as_micros()
            ));
            match result {
                Ok(query) => {
                    fields.push(format!("\"preprocess_pins\":{}", query.pins));
                    fields.push(format!(
                        "\"preprocess_substitutions\":{}",
                        query.substitutions
                    ));
                    fields.push(format!(
                        "\"preprocess_rewritten_assertions\":{}",
                        query.rewritten_assertions
                    ));
                    Some(query)
                }
                Err(error) => {
                    fields.push(format!(
                        "\"preprocess_error\":{}",
                        json_string(&error.to_string())
                    ));
                    None
                }
            }
        } else {
            None
        };
        let mut solver = Solver::new();
        solver.set_conflict_budget(budget);
        solver.set_analysis_profiling(true);
        let registered: std::collections::BTreeMap<_, _> = script
            .declarations
            .iter()
            .map(|(name, var)| (name.clone(), solver.register_node(var.clone())))
            .collect();
        let assertions = prepared
            .as_ref()
            .map_or(script.assertions.as_slice(), |query| {
                query.assertions.as_slice()
            });
        for assertion in assertions {
            solver.assert(assertion.clone());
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
        // Validate a witness by pinning its declared scalars in an independent
        // solver. Array models are deliberately not represented here.
        if matches!(result, Ok(SatResult::Sat)) {
            let mut pins = Vec::new();
            let mut complete = true;
            for (name, var) in &script.declarations {
                let SymExpr::Var { sort, .. } = var else {
                    complete = false;
                    continue;
                };
                // An element of an uninterpreted sort has no literal.
                if script.opaque_symbols.contains(name) {
                    complete = false;
                    continue;
                }
                if matches!(sort, Sort::Array { .. }) {
                    complete = false;
                    continue;
                }
                let width = match sort {
                    Sort::BitVector(w) | Sort::Float(w) => *w,
                    _ => unreachable!(),
                };
                let bytes = if width <= 64 {
                    let Some(value) = solver.get_value(registered[name]) else {
                        complete = false;
                        continue;
                    };
                    value.to_le_bytes().to_vec()
                } else {
                    let Some(value) = solver.get_wide_model_value(registered[name]) else {
                        complete = false;
                        continue;
                    };
                    value.le_bytes.clone()
                };
                let bits = (0..width)
                    .rev()
                    .map(|i| {
                        if (bytes[(i / 8) as usize] >> (i % 8)) & 1 == 1 {
                            '1'
                        } else {
                            '0'
                        }
                    })
                    .collect::<String>();
                let raw = format!("#b{bits}");
                let value = if script.bool_symbols.contains(name) {
                    if bits == "1" {
                        "true".into()
                    } else {
                        "false".into()
                    }
                } else if script.rounding_symbols.contains(name) {
                    match bits.as_str() {
                        "000" => "RNE",
                        "001" => "RNA",
                        "010" => "RTP",
                        "011" => "RTN",
                        "100" => "RTZ",
                        _ => {
                            complete = false;
                            continue;
                        }
                    }
                    .into()
                } else if let Sort::Float(w) = sort {
                    let (e, m) = match w {
                        16 => (5, 11),
                        32 => (8, 24),
                        64 => (11, 53),
                        128 => (15, 113),
                        _ => {
                            complete = false;
                            continue;
                        }
                    };
                    format!("((_ to_fp {e} {m}) {raw})")
                } else {
                    raw
                };
                pins.push(json_string(&format!("(assert (= {name} {value}))")));
            }
            fields.push(format!("\"model_pins\":[{}]", pins.join(",")));
            fields.push(format!("\"model_complete\":{complete}"));
        }
        let (analysis_ns, reason_literals) = solver.sat().analysis_stats();
        fields.push(format!("\"analysis_ns\":{analysis_ns}"));
        fields.push(format!("\"analysis_reason_literals\":{reason_literals}"));
        let lowering = solver.bv_theory().aig.lowering_stats();
        fields.push(format!("\"lowering_ns\":{}", lowering.lowering_time_ns));
        fields.push(format!(
            "\"tree_occurrences\":{}",
            lowering.tree_occurrences
        ));
        fields.push(format!(
            "\"unique_subexpressions\":{}",
            lowering.unique_subexpressions
        ));
        fields.push(format!("\"dag_cache_hits\":{}", lowering.dag_cache_hits));
        fields.push(format!(
            "\"lowered_cache_hits\":{}",
            lowering.lowered_cache_hits
        ));
        fields.push(format!("\"strash_hits\":{}", lowering.strash_hits));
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
