//! `--contract v1`: envelope, exit codes, and the promise that legacy
//! behavior is untouched. None of these need a real binary to analyse.

use serde_json::Value;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

/// stdout must be exactly one JSON document.
fn envelope(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not one JSON value ({error}): {stdout}"))
}

#[test]
fn missing_input_is_an_input_error_with_exit_3() {
    let output = cli(&["--contract", "v1", "list", "no-such-file.exe", "--json"]);
    assert_eq!(output.status.code(), Some(3));
    let body = envelope(&output);
    assert_eq!(body["contract"], "fission-cli/1");
    assert_eq!(body["command"], "list");
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "input_not_found");
    assert_eq!(body["error"]["kind"], "input");
    assert_eq!(body["error"]["retryable"], false);
    assert!(body.get("data").is_none());
}

#[test]
fn fid_build_missing_input_is_an_input_error_with_exit_3() {
    let root = std::env::temp_dir().join(format!(
        "fission-contract-fid-missing-input-{}",
        std::process::id()
    ));
    let output_dir = root.join("signatures");
    let missing_input = root.join("missing-library.a");
    let _ = std::fs::remove_dir_all(&root);
    let output = cli(&[
        "--contract",
        "v1",
        "fid",
        "build",
        missing_input.to_str().expect("utf-8 input path"),
        "-o",
        output_dir.to_str().expect("utf-8 output path"),
        "--name",
        "test-library",
        "--json",
    ]);
    let _ = std::fs::remove_dir_all(root);
    assert_eq!(output.status.code(), Some(3));
    let body = envelope(&output);
    assert_eq!(body["command"], "fid");
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "input_not_found");
    assert_eq!(body["error"]["kind"], "input");
}

#[cfg(feature = "fuzz")]
#[test]
fn fuzz_missing_binary_is_an_input_error_with_exit_3() {
    let output = cli(&[
        "--contract",
        "v1",
        "fuzz",
        "no-such-fuzz-binary.exe",
        "--stdin",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let body = envelope(&output);
    assert_eq!(body["command"], "fuzz");
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "input_not_found");
    assert_eq!(body["error"]["kind"], "input");
}

#[test]
fn directory_inputs_are_input_errors_with_exit_3() {
    let path = std::env::temp_dir().join(format!(
        "fission-contract-directory-input-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("directory input");

    for command in ["info", "list", "strings"] {
        let output = cli(&[
            "--contract",
            "v1",
            command,
            path.to_str().expect("utf-8 path"),
            "--json",
        ]);
        let body = envelope(&output);
        assert_eq!(
            output.status.code(),
            Some(3),
            "{command}: {body} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(body["ok"], false, "{command}: {body}");
        assert_eq!(body["command"], command, "{command}: {body}");
        assert_eq!(
            body["error"]["code"], "input_not_found",
            "{command}: {body}"
        );
    }

    std::fs::remove_dir(&path).expect("remove directory input");
}

/// Output-side filesystem failures do not describe the input binary.
#[test]
fn output_path_failures_are_not_reported_as_input_errors() {
    use std::path::PathBuf;

    let root = std::env::temp_dir().join(format!(
        "fission-contract-output-path-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("existing-directory")).expect("output directory");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/fixtures/ground_truth_fixture.elf");
    let fixture = fixture.to_str().expect("utf-8 fixture path");
    let existing_directory = root.join("existing-directory");
    let missing_parent = root.join("missing-parent").join("out.c");

    let mut failures = Vec::new();
    for path in [&existing_directory, &missing_parent] {
        let output = cli(&[
            "--contract",
            "v1",
            "--no-db",
            "decomp",
            fixture,
            "--all",
            "--output",
            path.to_str().expect("utf-8 output path"),
            "--json",
        ]);
        let body = envelope(&output);
        if output.status.code() != Some(1)
            || body["ok"] != false
            || body["error"]["code"] != "unclassified"
            || body["error"]["kind"] != "failed"
        {
            failures.push(format!(
                "output path {path:?}: exit={:?}, {body}",
                output.status.code()
            ));
        }
    }

    std::fs::remove_dir_all(root).expect("remove temp directory");
    assert!(failures.is_empty(), "{}", failures.join("; "));
}

#[test]
fn contract_mode_requires_the_commands_own_json_flag() {
    let output = cli(&["--contract", "v1", "list", "no-such-file.exe"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(envelope(&output)["error"]["code"], "json_required");
}

#[test]
fn unsupported_contract_version_is_a_usage_error() {
    let output = cli(&["--contract", "v9", "list", "x.exe", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(envelope(&output)["error"]["code"], "usage_error");
}

#[test]
fn missing_required_arguments_are_a_usage_error() {
    let output = cli(&["--contract", "v1", "decomp", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let body = envelope(&output);
    assert_eq!(body["error"]["code"], "usage_error");
    assert_eq!(body["command"], "decomp");
}

#[test]
fn environment_variable_alone_selects_the_contract() {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["list", "no-such-file.exe", "--json"])
        .env("FISSION_CONTRACT", "v1")
        .output()
        .expect("run fission_cli");
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(envelope(&output)["error"]["code"], "input_not_found");
}

#[test]
fn legacy_failure_output_and_exit_code_are_unchanged() {
    let output = cli(&["list", "no-such-file.exe", "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "legacy mode must not start writing to stdout on failure"
    );
}

#[test]
fn help_is_passed_through_in_contract_mode() {
    let output = cli(&["--contract", "v1", "list", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage"));
}

#[test]
fn schema_subcommand_describes_the_envelope_and_error_codes() {
    let schema = envelope(&cli(&["schema"]));
    assert_eq!(schema["properties"]["contract"]["const"], "fission-cli/1");

    let command = envelope(&cli(&["schema", "decomp"]));
    assert_eq!(command["properties"]["command"]["const"], "decomp");

    let codes = envelope(&cli(&["schema", "--error-codes"]));
    let listed: Vec<&str> = codes["error_codes"]
        .as_array()
        .expect("code list")
        .iter()
        .filter_map(|entry| entry["code"].as_str())
        .collect();
    for expected in ["input_not_found", "all_items_failed", "internal_panic"] {
        assert!(listed.contains(&expected), "missing {expected}");
    }

    let list = envelope(&cli(&["schema", "--list"]));
    assert!(
        list["commands"]
            .as_array()
            .expect("command list")
            .iter()
            .any(|name| name == "decomp")
    );

    assert_ne!(cli(&["schema", "no-such-command"]).status.code(), Some(0));
}

#[test]
fn a_file_that_is_not_an_executable_is_an_unsupported_input_with_exit_3() {
    let dir = std::env::temp_dir().join(format!("fission-contract-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("not_a_binary.txt");
    std::fs::write(&path, b"hello, this is text\n").expect("write input");

    let output = cli(&[
        "--contract",
        "v1",
        "list",
        path.to_str().expect("utf-8 path"),
        "--json",
    ]);
    let body = envelope(&output);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "input_unsupported_format");
    assert_eq!(body["error"]["kind"], "input");
    assert_eq!(output.status.code(), Some(3));
    let _ = std::fs::remove_dir_all(&dir);
}

fn switch_fixture() -> String {
    format!(
        "{}/../fission-sleigh/fixtures/x64_pie_relative_switch.elf",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn decompiled_code(args: &[&str]) -> (String, String) {
    let body = envelope(&cli(args));
    assert_eq!(body["ok"], true, "{body}");
    let item = &body["data"][0];
    (
        item["address"].as_str().expect("address").to_string(),
        item["code"].as_str().expect("code").to_string(),
    )
}

#[test]
fn decomp_by_name_is_decomp_by_the_address_that_name_stands_for() {
    let fixture = switch_fixture();
    let by_name = decompiled_code(&[
        "--contract",
        "v1",
        "decomp",
        &fixture,
        "--name",
        "dispatch",
        "--json",
    ]);
    let by_addr = decompiled_code(&[
        "--contract",
        "v1",
        "decomp",
        &fixture,
        "--addr",
        "0x1000",
        "--json",
    ]);
    assert_eq!(by_name.0, "0x1000");
    assert_eq!(by_name, by_addr);
}

#[test]
fn decomp_of_an_unknown_name_is_function_not_found_with_exit_3() {
    let fixture = switch_fixture();
    let output = cli(&[
        "--contract",
        "v1",
        "decomp",
        &fixture,
        "--name",
        "no_such_function",
        "--json",
    ]);
    let body = envelope(&output);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "function_not_found");
    assert_eq!(output.status.code(), Some(3));
}

/// `disasm <fixture> ... --json` under `--contract v1`: the `data` object.
fn disassembly(args: &[&str]) -> Value {
    let mut full = vec!["--contract", "v1", "disasm"];
    full.extend_from_slice(args);
    full.push("--json");
    let body = envelope(&cli(&full));
    assert_eq!(body["ok"], true, "{body}");
    body["data"].clone()
}

#[test]
fn disasm_by_name_is_disasm_by_the_address_that_name_stands_for() {
    let fixture = switch_fixture();
    let by_name = disassembly(&[&fixture, "--name", "dispatch"]);
    let by_addr = disassembly(&[&fixture, "--addr", "0x1000"]);
    assert_eq!(by_name, by_addr);
    // The window form is an array of instruction rows. A name that fell
    // through to `decomp --name` would give `[{"address", "code"}]` instead.
    let rows = by_name.as_array().expect("instruction rows");
    assert_eq!(rows[0]["address"], "0x1000", "{by_name}");
    assert!(rows[0]["instruction"].is_string(), "{by_name}");
    assert!(rows[0].get("code").is_none(), "{by_name}");
}

#[test]
fn disasm_by_name_with_function_is_the_whole_function_at_that_address() {
    let fixture = switch_fixture();
    let by_name = disassembly(&[&fixture, "--name", "dispatch", "--function"]);
    let by_addr = disassembly(&[&fixture, "--addr", "0x1000", "--function"]);
    assert_eq!(by_name, by_addr);

    // `--function` is an object naming the function; the window is a bare
    // array. The two cannot have traded places.
    assert_eq!(by_name["function"]["name"], "dispatch", "{by_name}");
    assert_eq!(by_name["function"]["address"], "0x1000", "{by_name}");
    let window = disassembly(&[&fixture, "--name", "dispatch", "--count", "1"]);
    assert_eq!(window.as_array().map(Vec::len), Some(1), "{window}");
    assert!(
        by_name["instructions"].as_array().map(Vec::len) > Some(1),
        "{by_name}"
    );
}

#[test]
fn disasm_of_an_unknown_name_is_function_not_found_with_exit_3() {
    let fixture = switch_fixture();
    let output = cli(&[
        "--contract",
        "v1",
        "disasm",
        &fixture,
        "--name",
        "no_such_function",
        "--json",
    ]);
    let body = envelope(&output);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["code"], "function_not_found");
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn disasm_name_and_addr_together_are_a_usage_error() {
    let fixture = switch_fixture();
    let output = cli(&["disasm", &fixture, "--name", "dispatch", "--addr", "0x1000"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn name_and_addr_together_are_a_usage_error() {
    let fixture = switch_fixture();
    let output = cli(&["decomp", &fixture, "--name", "dispatch", "--addr", "0x1000"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn schema_works_under_contract_v1_with_or_without_json_flag() {
    for args in [
        &["--contract", "v1", "schema"][..],
        &["--contract", "v1", "schema", "--json"][..],
        &["--contract", "v1", "schema", "--list"][..],
        &["--contract", "v1", "schema", "--error-codes"][..],
    ] {
        let output = cli(args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let body = envelope(&output);
        assert_eq!(body["ok"], true, "{body}");
        assert_eq!(body["command"], "schema", "{body}");
        assert!(body["data"].is_object(), "{body}");
    }

    let unknown = cli(&["--contract", "v1", "schema", "no-such-command"]);
    assert_eq!(unknown.status.code(), Some(1));
    let body = envelope(&unknown);
    assert_eq!(body["ok"], false);
    assert_eq!(body["command"], "schema");
}

#[test]
fn missing_addresses_file_is_input_not_found_under_contract_v1() {
    let fixture = switch_fixture();
    let missing = std::env::temp_dir().join(format!(
        "fission-contract-missing-addrs-{}.txt",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&missing);
    let output = cli(&[
        "--contract",
        "v1",
        "decomp",
        &fixture,
        "--addresses-file",
        missing.to_str().expect("utf-8 path"),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    let body = envelope(&output);
    assert_eq!(body["ok"], false);
    assert_eq!(body["command"], "decomp");
    assert_eq!(body["error"]["code"], "input_not_found");
    assert_eq!(body["error"]["kind"], "input");
}

/// `similar --index` reads a file the caller names, so a missing index is an
/// input that was not found, not an unclassified failure.
#[test]
fn missing_similarity_index_is_input_not_found_under_contract_v1() {
    let fixture = switch_fixture();
    let missing = std::env::temp_dir().join(format!(
        "fission-contract-missing-index-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&missing);
    let output = cli(&[
        "--contract",
        "v1",
        "similar",
        &fixture,
        "--index",
        missing.to_str().expect("utf-8 path"),
        "--json",
    ]);
    let body = envelope(&output);
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["error"]["code"], "input_not_found", "{body}");
    assert_eq!(body["error"]["kind"], "input", "{body}");
    assert_eq!(output.status.code(), Some(3));
}
