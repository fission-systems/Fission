//! Deterministic work budgets decide what `decomp` prints; the wall clock
//! does not.
//!
//! A stage that runs past its `--work-limit` fails the function closed with
//! `analysis_status: budget_exhausted` and the stage and limit as data, the
//! same on every run. The `--timeout-ms` watchdog only stops a stuck render,
//! so turning it on or off leaves the output unchanged.
use std::process::Command;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-emulator/fixtures/win_x64_write.exe"
);
const ENTRY: &str = "0x140001000";

/// The single JSON row `decomp --addr ENTRY --json` prints, with the fields
/// that measure elapsed time removed. An exhausted budget is an error row,
/// so a single-row batch must exit 1 while retaining its diagnostic JSON.
fn decomp_row(extra: &[&str], expected_exit: i32) -> serde_json::Value {
    let dir = fission_util::tempdir::tempdir().expect("temp dir");
    let path = dir.path().join("sample.exe");
    std::fs::copy(FIXTURE, &path).expect("copy fixture");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("decomp")
        .arg(&path)
        .args(["--addr", ENTRY, "--no-db", "--json"])
        .args(extra)
        .output()
        .expect("run the CLI");
    assert_eq!(
        output.status.code(),
        Some(expected_exit),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    // `--addr` prints the rows themselves, `--all` an object around them.
    let rows = doc.get("functions").unwrap_or(&doc);
    let mut row = rows[0].clone();
    assert!(row.is_object(), "no row in {doc}");
    strip_timing(&mut row);
    row
}

/// What a row says about the function: its code and how it ended.
/// (`preview_build_stats` is telemetry and is left out.)
fn outcome(row: &serde_json::Value) -> serde_json::Value {
    let keys = [
        "code",
        "fell_back",
        "fallback",
        "fallback_reason",
        "failure_domain",
        "analysis_status",
        "budget_exhausted",
        "job_status",
        "timed_out",
    ];
    serde_json::Value::Object(
        keys.iter()
            .filter_map(|key| Some((key.to_string(), row.get(*key)?.clone())))
            .collect(),
    )
}

fn strip_timing(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|key, _| {
                !(key.ends_with("_ms") || key.ends_with("_sec") || key.ends_with("_us"))
            });
            map.values_mut().for_each(strip_timing);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_timing),
        _ => {}
    }
}

#[test]
fn each_stage_budget_fails_the_function_closed_with_its_stage_and_limit() {
    for (flag, stage) in [
        ("nir_build_work=1", "nir_build"),
        ("normalize_work=1", "normalize"),
        ("render_work=1", "render"),
    ] {
        let row = decomp_row(&["--work-limit", flag], 1);
        assert!(
            row["error"].as_str().is_some_and(|error| !error.is_empty()),
            "{flag}: {row}"
        );
        assert_eq!(row["analysis_status"], "budget_exhausted", "{flag}: {row}");
        assert_eq!(row["failure_domain"], "analysis", "{flag}");
        assert_eq!(row["budget_exhausted"]["stage"], stage, "{flag}");
        assert_eq!(row["budget_exhausted"]["limit"], 1, "{flag}");
        assert_eq!(row["fell_back"], true, "{flag}");
        assert_eq!(row["fallback"], "assembly", "{flag}");
        assert!(row.get("timed_out").is_none(), "{flag}: not a timeout");
    }
}

#[test]
fn no_stats_and_brief_omit_preview_telemetry() {
    for flag in ["--no-stats", "--brief"] {
        let row = decomp_row(&[flag], 0);
        assert_eq!(row["fell_back"], false, "{flag}: {row}");
        assert!(row.get("preview_build_stats").is_none(), "{flag}: {row}");
        assert!(row.get("preview_hint_stats").is_none(), "{flag}: {row}");
        assert!(
            row["code"].as_str().is_some_and(|code| !code.is_empty()),
            "{flag}"
        );
    }
}

#[test]
fn the_default_budgets_leave_a_small_function_decompiled() {
    let row = decomp_row(&[], 0);
    assert_eq!(row["fell_back"], false, "{row}");
    assert!(row.get("analysis_status").is_none(), "{row}");
    let stats = &row["preview_build_stats"];
    for stage in ["nir_build", "normalize", "render"] {
        let used = stats[format!("resource_{stage}_work_peak")]
            .as_u64()
            .expect("usage reported");
        assert!(used > 0, "{stage} charged no work: {stats}");
    }
}

/// The row is the same whether the watchdog is off, generous or the default,
/// and whether or not a budget runs out: only work counts decide it.
#[test]
fn the_watchdog_setting_does_not_change_the_row() {
    for budget in [None, Some("normalize_work=1")] {
        let with = |timeout: Option<&str>| {
            let mut extra = Vec::new();
            if let Some(timeout) = timeout {
                extra.extend(["--timeout-ms", timeout]);
            }
            if let Some(budget) = budget {
                extra.extend(["--work-limit", budget]);
            }
            decomp_row(&extra, i32::from(budget.is_some()))
        };
        let off = outcome(&with(Some("0")));
        assert_eq!(outcome(&with(Some("600000"))), off, "{budget:?}");
        assert_eq!(outcome(&with(None)), off, "{budget:?}");
    }
}

/// Callee summaries are shared through a process-wide cache, so whichever
/// function asks first used to pay for them out of its own budget: a
/// function's work, and so whether it stayed under a limit, depended on what
/// the batch happened to decompile before it. Both functions here call the
/// same callee; with one worker the first in the list computes its summary.
#[test]
fn a_function_is_charged_the_same_work_whatever_ran_before_it() {
    const BINARY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/aarch64_control_flow.elf"
    );
    const SHARES_A_CALLEE: &str = "0x101f10c";
    const TARGET: &str = "0x101f56c";
    let usage = |addresses: &[&str]| {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let path = dir.path().join("sample.elf");
        std::fs::copy(BINARY, &path).expect("copy fixture");
        let list = dir.path().join("addresses.txt");
        std::fs::write(&list, addresses.join("\n")).expect("address list");
        let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
            .env("FISSION_RUST_DECOMP_WORKERS", "1")
            .arg("decomp")
            .arg(&path)
            .arg("--addresses-file")
            .arg(&list)
            .args(["--no-db", "--json"])
            .output()
            .expect("run the CLI");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
        let rows = doc.get("functions").unwrap_or(&doc);
        let row = rows
            .as_array()
            .expect("rows")
            .iter()
            .find(|row| row["address"] == TARGET)
            .expect("target row")
            .clone();
        let stats = &row["preview_build_stats"];
        ["nir_build", "normalize", "render"].map(|stage| {
            stats[format!("resource_{stage}_work_peak")]
                .as_u64()
                .unwrap_or_else(|| panic!("{stage} usage in {row}"))
        })
    };
    let alone = usage(&[TARGET]);
    assert!(alone.iter().all(|&units| units > 0), "{alone:?}");
    assert_eq!(usage(&[SHARES_A_CALLEE, TARGET]), alone);
}
