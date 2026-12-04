//! `verify --json` reports how strong each tier's answer is, not only its
//! category: the symbolic tier's assurance band and the proof obligations
//! behind it, and the ground-truth tier's run accounting. The symbolic
//! options reach the solver. Runs only the checked-in fixture, in the
//! emulator.
use serde_json::Value;
use std::process::Command;

const GROUND_TRUTH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-dir/testdata/ground_truth_fixture.elf"
);

/// `pick(b, x)` is `b ? x : -x` (see `ground_truth_fixture.c`): two return
/// paths, no loop, so the symbolic tier can decide it.
const PICK: &str = "0x2014e0";

fn verify(extra: &[&str]) -> Value {
    let mut argv = vec!["verify", GROUND_TRUTH, "--addr", PICK, "--name", "pick"];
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
