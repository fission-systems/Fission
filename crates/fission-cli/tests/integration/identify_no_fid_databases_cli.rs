//! `identify` with no FID database to search (#2329).
//!
//! Zero matches means two different things: the databases were searched and
//! held nothing for this binary, or there was nothing to search. Only the
//! second one has a cause the caller can fix, and the result used to read the
//! same either way: `ok: true`, `warnings: []`, `functions_matched: 0`.
//!
//! "No database" is made certain by the means `PathConfig` actually uses: a
//! resolved bundle without FID falls back to a per-user installed one (ADR
//! 0022), so an empty `--resource-root` alone is not enough -- a machine that
//! ran `scripts/install-resources.sh` still finds its databases. The test
//! therefore also gives the binary a fresh `HOME`, `XDG_DATA_HOME` and working
//! directory, as `resource_manifest_cli` does. The opposite case (a database
//! is found, so no warning) depends on what is installed and is not asserted
//! here.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const CODE: &str = "fid_no_databases";

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/testdata/ground_truth_fixture.elf")
        .to_string_lossy()
        .into_owned()
}

/// Run the CLI with nothing installed that FID resolution could find: a fresh
/// `HOME`, XDG dirs and working directory, and none of the overrides.
fn run(args: &[&str], home: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_RESOURCE_ROOT")
        .env_remove("FISSION_ROOT")
        .env_remove("FISSION_GHIDRA_DATA_DIR")
        .env_remove("FISSION_SIGNATURE_PATH")
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .output()
        .expect("run fission_cli")
}

/// `--contract v1 identify <fixture> --json` with an empty resource root:
/// the envelope and the stderr text.
fn contract_identify_without_databases() -> (Value, String) {
    let home = fission_util::tempdir::tempdir().expect("temp home");
    let fixture = fixture();
    let output = run(
        &[
            "--contract",
            "v1",
            "--no-db",
            "--resource-root",
            &home.path().to_string_lossy(),
            "identify",
            &fixture,
            "--json",
        ],
        home.path(),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not one JSON value ({error}): {stdout}"));
    (
        envelope,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn no_database_is_a_warning_in_the_envelope_and_on_stderr() {
    let (envelope, stderr) = contract_identify_without_databases();
    assert_eq!(envelope["ok"], true, "the run itself succeeds: {envelope}");

    let warnings = envelope["warnings"].as_array().expect("warnings array");
    let codes: Vec<&str> = warnings
        .iter()
        .filter_map(|warning| warning["code"].as_str())
        .collect();
    assert_eq!(codes, [CODE], "warnings: {warnings:?}");
    assert!(
        warnings[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("--signature-path")),
        "the message names the way out: {warnings:?}"
    );
    assert!(
        stderr.contains("warning: no usable FID database was found"),
        "stderr: {stderr}"
    );
}

#[test]
fn the_warning_does_not_change_the_result() {
    let (envelope, _) = contract_identify_without_databases();
    let data = &envelope["data"];
    assert_eq!(data["functions_matched"], 0, "data: {data}");
    assert!(
        data["functions_considered"].as_u64().is_some(),
        "data: {data}"
    );
    assert_eq!(data["matches"], serde_json::json!([]), "data: {data}");
}
