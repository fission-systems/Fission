//! Integration tests for `fission_cli schema --capabilities` and v1 payload schema conformance.

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .current_dir(repo_root())
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

fn parse_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "stdout is not valid JSON ({error})\nstatus: {:?}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Strict validator for the Draft 2020-12 subset used across `docs/schemas/*.v1.schema.json`.
fn validate_against_schema(schema: &Value, instance: &Value, path: &str) -> Result<(), String> {
    if let Some(not_schema) = schema.get("not")
        && validate_against_schema(not_schema, instance, path).is_ok()
    {
        return Err(format!("{path}: matched forbidden `not` subschema"));
    }

    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut errors = Vec::new();
        for (idx, branch) in one_of.iter().enumerate() {
            match validate_against_schema(branch, instance, path) {
                Ok(()) => matches += 1,
                Err(err) => errors.push(format!("branch[{idx}]: {err}")),
            }
        }
        if matches != 1 {
            return Err(format!(
                "{path}: expected exactly 1 `oneOf` branch to match, got {matches} ({})",
                errors.join("; ")
            ));
        }
    }

    if let Some(expected_const) = schema.get("const")
        && instance != expected_const
    {
        return Err(format!(
            "{path}: expected const {expected_const}, got {instance}"
        ));
    }

    if let Some(expected_enum) = schema.get("enum").and_then(Value::as_array)
        && !expected_enum.contains(instance)
    {
        return Err(format!(
            "{path}: value {instance} not in enum {expected_enum:?}"
        ));
    }

    if let Some(type_decl) = schema.get("type")
        && !matches_type(type_decl, instance)
    {
        return Err(format!("{path}: expected type {type_decl}, got {instance}"));
    }

    if let Some(min) = schema.get("minimum").and_then(Value::as_i64)
        && let Some(actual) = instance.as_i64()
        && actual < min
    {
        return Err(format!("{path}: integer {actual} < minimum {min}"));
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required.iter().filter_map(Value::as_str) {
                if !obj.contains_key(key) {
                    return Err(format!("{path}: missing required key `{key}`"));
                }
            }
        }

        let props = schema.get("properties").and_then(Value::as_object);
        let additional = schema.get("additionalProperties");
        for (key, value) in obj {
            let child_path = format!("{path}.{key}");
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                validate_against_schema(prop_schema, value, &child_path)?;
            } else if let Some(add_schema) = additional {
                if add_schema.as_bool() == Some(false) {
                    return Err(format!("{path}: unexpected additional property `{key}`"));
                }
                if add_schema.is_object() {
                    validate_against_schema(add_schema, value, &child_path)?;
                }
            }
        }
    }

    if let Some(arr) = instance.as_array()
        && let Some(item_schema) = schema.get("items")
    {
        for (idx, item) in arr.iter().enumerate() {
            let child_path = format!("{path}[{idx}]");
            validate_against_schema(item_schema, item, &child_path)?;
        }
    }

    Ok(())
}

fn matches_type(type_decl: &Value, instance: &Value) -> bool {
    match type_decl {
        Value::String(name) => matches_single_type(name, instance),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| matches_single_type(name, instance)),
        _ => true,
    }
}

fn matches_single_type(name: &str, instance: &Value) -> bool {
    match name {
        "null" => instance.is_null(),
        "boolean" => instance.is_boolean(),
        "integer" => instance.is_i64() || instance.is_u64(),
        "number" => instance.is_number(),
        "string" => instance.is_string(),
        "array" => instance.is_array(),
        "object" => instance.is_object(),
        _ => true,
    }
}

#[test]
fn schema_list_and_capabilities_catalog_are_complete() {
    let list_out = cli(&["schema", "--list"]);
    assert_eq!(list_out.status.code(), Some(0));
    let list_json = parse_json(&list_out);
    assert_eq!(list_json["contract"], "fission-cli/1");

    let typed = list_json["typed_data_commands"]
        .as_array()
        .expect("typed_data_commands array");
    for cmd in [
        "info",
        "list",
        "decomp",
        "quotient",
        "xrefs",
        "strings",
        "disasm",
        "callgraph",
        "db",
        "verify",
        "debug",
    ] {
        assert!(
            typed.iter().any(|v| v.as_str() == Some(cmd)),
            "schema --list typed_data_commands missing `{cmd}`"
        );
    }

    let caps_out = cli(&["schema", "--capabilities"]);
    assert_eq!(caps_out.status.code(), Some(0));
    let caps = parse_json(&caps_out);
    assert_eq!(caps["contract"], "fission-cli/1");
    for topic in [
        "command_surface",
        "ignored_flags",
        "resource_status",
        "feature_gates",
        "build_identity",
        "schemas",
    ] {
        assert!(caps.get(topic).is_some(), "missing topic `{topic}`");
    }

    let commands = caps["command_surface"]["commands"]
        .as_array()
        .expect("command_surface.commands array");
    for expected in [
        "info",
        "list",
        "disasm",
        "decomp",
        "strings",
        "xrefs",
        "callgraph",
        "verify",
        "debug",
        "db",
        "schema",
        "resources",
    ] {
        assert!(
            commands
                .iter()
                .any(|c| c["name"].as_str() == Some(expected)),
            "command_surface missing `{expected}`"
        );
    }

    assert!(caps["build_identity"]["version"].is_string());
    assert!(caps["feature_gates"]["host_os"].is_string());
    assert!(caps["resource_status"]["manifest"]["state"].is_string());
}

/// `windows_native_debugger` is a default feature, so Cargo enables it on
/// every host, but it compiles the Win32 debugger only on Windows. The report
/// says whether this binary can debug Windows processes: false elsewhere.
#[test]
fn capabilities_report_the_win32_debugger_only_on_windows() {
    let out = cli(&["schema", "--capabilities"]);
    assert_eq!(out.status.code(), Some(0));
    let caps = parse_json(&out);
    let gates = &caps["feature_gates"];
    let expected = cfg!(all(windows, feature = "windows_native_debugger"));
    assert_eq!(
        gates["features"]["windows_native_debugger"],
        serde_json::json!(expected),
        "{gates:#}"
    );
    assert_eq!(
        gates["debugger_session_support"]["native_windows"],
        serde_json::json!(expected),
        "{gates:#}"
    );
    if !cfg!(windows) {
        assert_eq!(
            gates["features"]["windows_native_debugger"], false,
            "{gates:#}"
        );
    }
}

#[test]
fn capabilities_topic_and_command_filtering_exclude_ignored_flags() {
    let out = cli(&[
        "schema",
        "--capabilities",
        "--topic",
        "command_surface",
        "decomp",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let json = parse_json(&out);
    assert!(json.get("command_surface").is_some());
    assert!(json.get("resource_status").is_none());

    let decomp_cmds = json["command_surface"]["commands"]
        .as_array()
        .expect("commands");
    assert_eq!(decomp_cmds.len(), 1);
    let decomp = &decomp_cmds[0];
    assert_eq!(decomp["name"], "decomp");

    let supported: Vec<&str> = decomp["supported_flags"]
        .as_array()
        .expect("supported_flags")
        .iter()
        .filter_map(|f| f["flag"].as_str())
        .collect();
    for excluded in [
        "--compiler-id",
        "--profile",
        "--format",
        "--engine",
        "--layer",
    ] {
        assert!(
            !supported.contains(&excluded),
            "`decomp` supported_flags must not include `{excluded}`"
        );
    }

    let ignored: Vec<&str> = decomp["ignored_or_compatibility_flags"]
        .as_array()
        .expect("ignored_or_compatibility_flags")
        .iter()
        .filter_map(|f| f["flag"].as_str())
        .collect();
    for disclosed in ["--compiler-id", "--profile", "--format", "--engine"] {
        assert!(
            ignored.contains(&disclosed),
            "`decomp` ignored_or_compatibility_flags must list `{disclosed}`"
        );
    }
    assert!(!ignored.contains(&"--layer"));

    // Invalid topic fails deterministically under `--contract v1` (matching `schema <unknown>`).
    let bad_topic = cli(&[
        "--contract",
        "v1",
        "schema",
        "--capabilities",
        "--topic",
        "bogus_topic",
    ]);
    assert_eq!(bad_topic.status.code(), Some(1));
    let bad_topic_env = parse_json(&bad_topic);
    assert_eq!(bad_topic_env["ok"], false);
    assert_eq!(bad_topic_env["command"], "schema");

    // Invalid command fails cleanly under `--contract v1` too.
    let bad_cmd = cli(&[
        "--contract",
        "v1",
        "schema",
        "--capabilities",
        "no_such_cmd",
    ]);
    assert_eq!(bad_cmd.status.code(), Some(1));
    let err_env = parse_json(&bad_cmd);
    assert_eq!(err_env["ok"], false);
    assert_eq!(err_env["command"], "schema");
}

#[test]
fn typed_data_schemas_validate_live_contract_v1_outputs() {
    let envelope_schema = parse_json(&cli(&["schema"]));
    let temp_db_path = std::env::temp_dir().join(format!(
        "fission-schema-cap-test-{}.fission.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&temp_db_path);
    let temp_db_str = temp_db_path.to_str().expect("utf8 temp db path");

    // Pick a real function address from `list` on the checked-in test binary.
    let list_out = cli(&[
        "--contract",
        "v1",
        "list",
        "crates/fission-sleigh/testdata/a64_csel_select.so",
        "--json",
        "--no-db",
    ]);
    assert_eq!(list_out.status.code(), Some(0));
    let list_env = parse_json(&list_out);
    let first_addr = list_env["data"][0]["address"]
        .as_str()
        .expect("first function address")
        .to_string();

    let cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "xrefs",
            vec![
                "--contract",
                "v1",
                "xrefs",
                "crates/fission-sleigh/testdata/a64_csel_select.so",
                "--json",
                "--no-db",
            ],
        ),
        (
            "strings",
            vec![
                "--contract",
                "v1",
                "strings",
                "crates/fission-sleigh/testdata/a64_csel_select.so",
                "--json",
                "--no-db",
            ],
        ),
        (
            "strings",
            vec![
                "--contract",
                "v1",
                "strings",
                "crates/fission-sleigh/testdata/a64_csel_select.so",
                "--context",
                "--json",
                "--no-db",
            ],
        ),
        (
            "disasm",
            vec![
                "--contract",
                "v1",
                "disasm",
                "crates/fission-sleigh/testdata/a64_csel_select.so",
                "--addr",
                &first_addr,
                "--json",
                "--no-db",
            ],
        ),
        (
            "callgraph",
            vec![
                "--contract",
                "v1",
                "callgraph",
                "crates/fission-sleigh/testdata/a64_csel_select.so",
                "--json",
                "--no-db",
            ],
        ),
        (
            "db",
            vec![
                "--contract",
                "v1",
                "--db",
                temp_db_str,
                "db",
                "crates/fission-sleigh/testdata/a64_csel_select.so",
                "show",
                "--json",
            ],
        ),
        (
            "verify",
            vec![
                "--contract",
                "v1",
                "verify",
                "crates/fission-dir/testdata/ground_truth_fixture.elf",
                "--addr",
                "0x2014e0",
                "--name",
                "pick",
                "--json",
            ],
        ),
        (
            "debug",
            vec![
                "--contract",
                "v1",
                "debug",
                "--emulator",
                "capabilities",
                "--json",
            ],
        ),
    ];

    for (cmd_name, args) in cases {
        let cmd_schema = parse_json(&cli(&["schema", cmd_name]));
        let run_out = cli(&args);
        assert_eq!(
            run_out.status.code(),
            Some(0),
            "command {args:?} failed: stderr={}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        let env = parse_json(&run_out);
        validate_against_schema(&cmd_schema, &env, cmd_name)
            .unwrap_or_else(|err| panic!("schema mismatch for `{args:?}`: {err}"));
    }

    // Error envelopes must also validate against the base envelope schema.
    let err_out = cli(&["--contract", "v1", "xrefs", "no-such-file.so", "--json"]);
    assert_eq!(err_out.status.code(), Some(3));
    let err_env = parse_json(&err_out);
    validate_against_schema(&envelope_schema, &err_env, "error_envelope")
        .expect("error envelope matches cli-envelope schema");

    let _ = std::fs::remove_file(&temp_db_path);
}
