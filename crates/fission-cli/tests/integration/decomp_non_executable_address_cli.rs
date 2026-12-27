//! `decomp --addr` at an address outside every executable section (#2133).
//!
//! Such an address is still decompiled -- code in a writable section is real
//! code -- but the result must say the bytes are not known to be code: a
//! `warning:` line on stderr and, under `--contract v1`, an
//! `address_not_executable` entry in the envelope's `warnings`. An address in
//! an executable section says nothing, and an unmapped one stays a failure.
//!
//! The fixture is `crates/fission-dir/fixtures/ground_truth_fixture.elf`
//! (x86-64, static, not PIE). Its sections, as `info --sections` reads them:
//! `.comment` (not allocated, so mapped at 0 with no permissions -- the row
//! the issue reports as "the ELF header" at 0x1 in a PIE), `.rodata` at
//! 0x200190 (R), `.text` at 0x201470 (R X, `sum_bytes` at its start) and
//! `.data` at 0x202698 (RW; 0x2026a0 holds the `STT_OBJECT` `g_value`, eight
//! zero bytes that decode as `add [rax], al`).
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const CODE: &str = "address_not_executable";

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/fixtures/ground_truth_fixture.elf")
        .to_string_lossy()
        .into_owned()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

/// `--contract v1 decomp <fixture> --addr <address> --json`: the envelope
/// and the stderr text.
fn contract_decomp(address: &str) -> (Value, String) {
    let fixture = fixture();
    let output = run(&[
        "--contract",
        "v1",
        "--no-db",
        "decomp",
        &fixture,
        "--addr",
        address,
        "--json",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not one JSON value ({error}): {stdout}"));
    (
        envelope,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn warning_codes(envelope: &Value) -> Vec<String> {
    envelope["warnings"]
        .as_array()
        .expect("the envelope always has `warnings`")
        .iter()
        .filter_map(|warning| warning["code"].as_str().map(str::to_string))
        .collect()
}

fn not_executable_message<'a>(envelope: &'a Value) -> &'a str {
    envelope["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .find(|warning| warning["code"] == CODE)
        .and_then(|warning| warning["message"].as_str())
        .unwrap_or_else(|| panic!("no {CODE} warning: {envelope}"))
}

#[test]
fn rodata_is_decompiled_with_a_warning() {
    let (envelope, stderr) = contract_decomp("0x200190");
    assert_eq!(envelope["ok"], true, "{envelope}");
    let message = not_executable_message(&envelope);
    assert!(
        message.starts_with("0x200190 is in .rodata (readable, not executable)"),
        "{message}"
    );
    assert!(
        stderr.contains("warning: 0x200190 is in .rodata"),
        "stderr: {stderr}"
    );
    // The row itself is unchanged: still the synthesized function.
    assert_eq!(envelope["data"][0]["name"], "sub_200190", "{envelope}");
}

#[test]
fn writable_data_is_decompiled_with_a_warning() {
    let (envelope, _) = contract_decomp("0x2026a0");
    assert_eq!(envelope["ok"], true, "{envelope}");
    let message = not_executable_message(&envelope);
    assert!(
        message.starts_with("0x2026a0 is in .data (readable, writable, not executable)"),
        "{message}"
    );
    assert_eq!(envelope["data"][0]["name"], "sub_2026a0", "{envelope}");
}

#[test]
fn a_non_allocated_section_at_address_zero_is_decompiled_with_a_warning() {
    let (envelope, _) = contract_decomp("0x1");
    let message = not_executable_message(&envelope);
    assert!(
        message.starts_with("0x1 is in .comment (no permissions)"),
        "{message}"
    );
}

#[test]
fn a_function_in_text_carries_no_warning() {
    let (envelope, stderr) = contract_decomp("0x201470");
    assert_eq!(envelope["ok"], true, "{envelope}");
    assert_eq!(envelope["warnings"], serde_json::json!([]), "{envelope}");
    assert!(
        !stderr.contains("outside every executable section"),
        "{stderr}"
    );
    assert_eq!(envelope["data"][0]["name"], "sum_bytes", "{envelope}");
}

#[test]
fn an_unmapped_address_is_still_refused_and_not_called_non_executable() {
    let (envelope, _) = contract_decomp("0x900000");
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert!(envelope["error"]["code"].is_string(), "{envelope}");
    assert!(
        !warning_codes(&envelope).contains(&CODE.to_string()),
        "{envelope}"
    );
}

#[test]
fn an_addresses_file_warns_once_per_non_executable_address() {
    let dir = fission_util::tempdir::tempdir().expect("temp dir");
    let addresses = dir.path().join("addrs.txt");
    std::fs::write(&addresses, "0x201470\n0x200190\n0x2026a0\n").expect("write addresses");
    let fixture = fixture();
    let output = run(&[
        "--contract",
        "v1",
        "--no-db",
        "decomp",
        &fixture,
        "--addresses-file",
        addresses.to_str().expect("utf-8 path"),
        "--json",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: Value = serde_json::from_str(stdout.trim()).expect("one envelope");
    let messages: Vec<&str> = envelope["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .filter(|warning| warning["code"] == CODE)
        .filter_map(|warning| warning["message"].as_str())
        .collect();
    assert_eq!(messages.len(), 2, "{envelope}");
    assert!(
        messages[0].starts_with("0x200190 is in .rodata"),
        "{messages:?}"
    );
    assert!(
        messages[1].starts_with("0x2026a0 is in .data"),
        "{messages:?}"
    );
}

#[test]
fn contract_mode_shows_people_the_warning_and_not_the_record_line() {
    let (envelope, stderr) = contract_decomp("0x200190");
    // The bytes are strings, not code: they decode only so far, and the row
    // says that too.
    assert_eq!(
        warning_codes(&envelope),
        vec![CODE.to_string(), "lift_incomplete".to_string()],
        "{envelope}"
    );
    assert!(
        stderr.contains("warning: 0x200190 is in .rodata"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("warning: 0x200190: incomplete function: decode failed at 0x"),
        "stderr: {stderr}"
    );
    // The child's machine-readable line is the supervisor's, not the user's.
    assert!(!stderr.contains("@fission-warning"), "stderr: {stderr}");
}

#[test]
fn a_warning_reaches_the_envelope_of_a_command_that_then_fails() {
    // The address is selected (and warned about) before `--project` refuses
    // a language other than C, so the child exits non-zero after the warning.
    let fixture = fixture();
    let output = run(&[
        "--contract",
        "v1",
        "--no-db",
        "decomp",
        &fixture,
        "--addr",
        "0x200190",
        "--project",
        "--lang",
        "rust",
        "--json",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: Value = serde_json::from_str(stdout.trim()).expect("one envelope");
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert!(
        envelope["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("--lang rust")),
        "{envelope}"
    );
    assert!(
        not_executable_message(&envelope).starts_with("0x200190 is in .rodata"),
        "{envelope}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("@fission-warning"), "stderr: {stderr}");
}

#[test]
fn a_pie_names_the_allocated_section_not_debug_info_mapped_at_zero() {
    // `x64_dyn_lsda_pie_test.elf` is a PIE with DWARF: `.debug_info` (not
    // allocated) is mapped at 0 with 0x1d8d bytes and covers `.interp` at
    // 0x318, which is the section the bytes at 0x318 come from.
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures/x64_dyn_lsda_pie_test.elf")
        .to_string_lossy()
        .into_owned();
    let output = run(&[
        "--contract",
        "v1",
        "--no-db",
        "decomp",
        &fixture,
        "--addr",
        "0x318",
        "--json",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: Value = serde_json::from_str(stdout.trim()).expect("one envelope");
    let message = not_executable_message(&envelope);
    assert!(
        message.starts_with("0x318 is in .interp (readable, not executable)"),
        "{message}"
    );
}

#[test]
fn plain_text_output_warns_on_stderr_and_keeps_stdout_code_only() {
    let fixture = fixture();
    let output = run(&["--no-db", "decomp", &fixture, "--addr", "0x200190"]);
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning: 0x200190 is in .rodata (readable, not executable)"),
        "stderr: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("outside every executable section"),
        "{stdout}"
    );
    assert!(!stderr.contains("@fission-warning"), "stderr: {stderr}");
}

#[test]
fn unmapped_address_fails_in_plain_text_and_json() {
    let fixture = fixture();
    let mut args = vec!["--no-db", "decomp", &fixture, "--addr", "0xdeadbeef"];
    let text = run(&args);
    assert_eq!(text.status.code(), Some(1), "{text:?}");
    assert!(String::from_utf8_lossy(&text.stdout).contains("Error decompiling"));
    args.push("--json");
    let json = run(&args);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    let rows: Value = serde_json::from_slice(&json.stdout).expect("error rows are retained");
    assert!(rows[0]["error"].is_string(), "{rows}");
    let (envelope, _) = contract_decomp("0xdeadbeef");
    assert_eq!(envelope["error"]["code"], "all_items_failed", "{envelope}");
    assert!(envelope["data"][0]["error"].is_string(), "{envelope}");
}

#[test]
fn mixed_address_batch_remains_successful_but_all_failed_batch_does_not() {
    let fixture = fixture();
    let dir = fission_util::tempdir::tempdir().expect("temporary directory");
    let addresses = dir.path().join("addresses.txt");
    let args = [
        "--no-db",
        "decomp",
        &fixture,
        "--addresses-file",
        addresses.to_str().unwrap(),
        "--json",
    ];
    std::fs::write(
        &addresses,
        "0xdeadbeef
0xdeadbeee
",
    )
    .unwrap();
    let failed = run(&args);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    std::fs::write(
        &addresses,
        "0xdeadbeef
0x201470
",
    )
    .unwrap();
    let mixed = run(&args);
    assert!(mixed.status.success(), "{mixed:?}");
    let rows: Value = serde_json::from_slice(&mixed.stdout).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert_eq!(
        rows.as_array()
            .unwrap()
            .iter()
            .filter(|row| row["error"].is_string())
            .count(),
        1
    );
}
