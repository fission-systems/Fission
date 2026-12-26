//! `verify --json` reports how strong each tier's answer is, not only its
//! category: the symbolic tier's assurance band and the proof obligations
//! behind it, and the ground-truth tier's run accounting. The symbolic
//! options reach the solver. Runs only the checked-in fixture, in the
//! emulator.
use serde_json::Value;
use std::collections::BTreeSet;
use std::process::Command;

const GROUND_TRUTH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-dir/fixtures/ground_truth_fixture.elf"
);

/// `pick(b, x)` is `b ? x : -x` (see `ground_truth_fixture.c`): two return
/// paths, no loop, so the symbolic tier can decide it.
const PICK: &str = "0x2014e0";

#[test]
fn verify_all_checks_the_same_discovered_functions_as_decomp_all() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-decompiler/fixtures/static_program_stripped.elf"
    );
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
            .args(args)
            .env("FISSION_BENCHMARK_NO_CACHE", "1")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .output()
            .expect("run fission_cli");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).expect("UTF-8 JSON")
    };
    let decompiled = run(&["decomp", fixture, "--all", "--json", "--no-db"]);
    let verified = run(&["verify", fixture, "--all", "--tier", "concrete", "--json"]);
    let targets = |rows: Vec<Value>| {
        rows.into_iter()
            .map(|row| {
                let address = row["address"]
                    .as_str()
                    .expect("function address")
                    .to_owned();
                let name = row["name"].as_str().expect("function name").to_owned();
                (address, name)
            })
            .collect::<BTreeSet<_>>()
    };
    let decompiled = targets(serde_json::from_str(&decompiled).expect("decomp JSON"));
    let verified = targets(
        verified
            .lines()
            .map(|line| serde_json::from_str(line).expect("verify JSON line"))
            .collect(),
    );
    assert!(
        decompiled.len() > 1,
        "fixture should exercise runtime discovery"
    );
    assert_eq!(verified, decompiled);
}

fn verify(extra: &[&str]) -> Value {
    verify_at(GROUND_TRUTH, PICK, "pick", extra)
}

fn verify_at(fixture: &str, address: &str, name: &str, extra: &[&str]) -> Value {
    let mut argv = vec!["verify", fixture, "--addr", address, "--name", name];
    argv.extend(extra);
    argv.push("--json");
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(&argv)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("json")
}

const BANDS: &[&str] = &[
    "proven",
    "conditionally_proven",
    "path_validated",
    "trace_validated",
    "unverified",
];

#[test]
fn the_symbolic_band_agrees_with_the_category() {
    let body = verify(&["--tier", "symbolic"]);
    let symbolic = &body["tiers"]["symbolic"];
    let band = symbolic["assurance"]["band"].as_str().expect("band");
    assert!(BANDS.contains(&band), "{band}");
    // A proof is the only way to `equivalent`; anything else is unverified.
    if symbolic["category"] == "equivalent" {
        assert!(
            band == "proven" || band == "conditionally_proven",
            "{symbolic}"
        );
        // Conditional means some assumption is listed.
        assert_eq!(
            band == "conditionally_proven",
            !symbolic["assurance"]["assumptions"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{symbolic}"
        );
    } else {
        assert_eq!(band, "unverified", "{symbolic}");
    }
}

/// By default the lowering's own path partition is trusted; `--check-paths`
/// makes the solver re-check it, and the obligation says which happened.
#[test]
fn check_paths_reaches_the_solver() {
    let coverage = |body: &Value| {
        body["tiers"]["symbolic"]["assurance"]["obligations"]["hir"]["path_coverage"]["status"]
            .as_str()
            .map(str::to_string)
    };
    let trusted = verify(&["--tier", "symbolic"]);
    let checked = verify(&["--tier", "symbolic", "--check-paths"]);
    let (Some(trusted), Some(checked)) = (coverage(&trusted), coverage(&checked)) else {
        panic!("no path obligations reported:\n{trusted}\n{checked}");
    };
    assert_eq!(trusted, "discharged_by_construction");
    assert_ne!(checked, "discharged_by_construction");
}

#[test]
fn ground_truth_reports_its_run_accounting() {
    let body = verify(&["--tier", "ground-truth", "--runs", "5", "--seed", "11"]);
    let gt = &body["tiers"]["ground_truth"];
    let d = &gt["denominators"];
    assert_eq!(gt["category"], "equivalent", "{gt}");
    assert_eq!(gt["checked"], 5, "{gt}");
    assert_eq!(d["planned_runs"], 5, "{gt}");
    let n = |k: &str| d[k].as_u64().unwrap_or_else(|| panic!("{k}: {gt}"));
    assert!(n("attempted_runs") <= n("planned_runs"), "{gt}");
    assert_eq!(
        n("checked_runs"),
        n("agreed_runs") + n("diverged_runs") + n("suspect_runs") + n("asymmetric_fault_runs"),
        "{gt}"
    );
    assert!(d["consistency_error"].is_null(), "{gt}");
    assert!(gt["assumptions"].is_array(), "{gt}");
    assert!(gt["native_admissible_divergences"].is_u64(), "{gt}");
    assert_eq!(body["seed"], 11);
}

#[test]
fn incomplete_ground_truth_agreement_is_inconclusive() {
    let body = verify_at(
        GROUND_TRUTH,
        "0x201470",
        "sum_bytes",
        &[
            "--tier",
            "ground-truth",
            "--runs",
            "64",
            "--seed",
            "11",
            "--max-inst",
            "4",
        ],
    );
    let ground_truth = &body["tiers"]["ground_truth"];
    assert_eq!(ground_truth["category"], "inconclusive", "{ground_truth}");
    assert_eq!(ground_truth["checked"], 14, "{ground_truth}");
    assert_eq!(
        ground_truth["denominators"]["planned_runs"], 64,
        "{ground_truth}"
    );
    assert_eq!(
        ground_truth["denominators"]["unknown_runs"], 50,
        "{ground_truth}"
    );
}

#[test]
fn incomplete_concrete_agreement_is_inconclusive() {
    let body = verify_at(
        GROUND_TRUTH,
        "0x2014b0",
        "list_len",
        &["--tier", "concrete"],
    );
    let concrete = &body["tiers"]["concrete"];
    assert_eq!(concrete["category"], "inconclusive", "{concrete}");
    assert_eq!(
        concrete["sample_status"], "partial_sampled_agreement",
        "{concrete}"
    );
    assert_eq!(concrete["checked"], 1, "{concrete}");
    assert_eq!(concrete["samples"]["requested"], 7, "{concrete}");
}

/// `--cross-check-oracle` runs the lifted `pick` on the emulator and on the
/// independent tiny p-code interpreter and reports that they agreed, on
/// runs it counts, comparing more than the return register.
#[test]
fn cross_check_oracle_reports_agreement_with_its_runs() {
    let body = verify(&["--tier", "concrete", "--cross-check-oracle", "--runs", "8"]);
    let oracle = &body["oracle_cross"];
    assert_eq!(oracle["category"], "agreed", "{oracle}");
    assert_eq!(oracle["planned_runs"], 8, "{oracle}");
    assert!(oracle["agreed_runs"].as_u64().unwrap() > 0, "{oracle}");
    assert_eq!(oracle["disagreed_runs"], 0, "{oracle}");
    assert!(
        oracle["compared_registers"].as_array().unwrap().len() > 8,
        "{oracle}"
    );
}

/// A batch verifies functions on several workers, and the rows come out as
/// they would from one: same function order, same verdicts, same run
/// accounting. Every tier runs, so each worker builds its own emulator and
/// decompiles its own functions.
#[test]
fn verify_all_prints_the_same_rows_for_any_number_of_jobs() {
    let run = |jobs: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
            .args(["verify", GROUND_TRUTH, "--all", "--json", "--runs", "16"])
            .args(["--jobs", jobs])
            .env("FISSION_BENCHMARK_NO_CACHE", "1")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .output()
            .expect("run fission_cli");
        assert!(out.status.success(), "{out:?}");
        let summary = String::from_utf8(out.stderr).expect("UTF-8 summary");
        let counts: Vec<&str> = summary
            .lines()
            .skip_while(|line| !line.starts_with("verified "))
            .take_while(|line| !line.starts_with("most common reasons"))
            .collect();
        (
            String::from_utf8(out.stdout).expect("UTF-8 JSON"),
            counts.join("\n"),
        )
    };
    let (sequential, sequential_counts) = run("1");
    let (parallel, parallel_counts) = run("3");
    assert!(
        sequential.lines().count() > 3,
        "the fixture should have several functions:\n{sequential}"
    );
    assert_eq!(parallel, sequential);
    assert_eq!(parallel_counts, sequential_counts);
}

/// `--jobs 0` is not a number of workers.
#[test]
fn verify_rejects_zero_jobs() {
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["verify", GROUND_TRUTH, "--all", "--jobs", "0"])
        .output()
        .expect("run fission_cli");
    assert!(!out.status.success());
}
