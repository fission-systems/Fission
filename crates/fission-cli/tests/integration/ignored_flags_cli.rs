//! A flag the CLI accepts but cannot honor says so on stderr instead of being
//! dropped silently.
use std::path::PathBuf;
use std::process::Command;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-sleigh/testdata/x64_static_switch_no_reloc.elf")
}

fn run(args: &[&str]) -> (String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .output()
        .expect("run the CLI");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn a_global_flag_a_subcommand_cannot_honor_is_reported_as_ignored() {
    let binary = fixture();
    // `call` loads the program as `decomp` does but applies no analysis
    // database, so `--no-db` is the flag it cannot honor.
    let (_, stderr) = run(&[
        "--no-db",
        "call",
        binary.to_str().unwrap(),
        "--addr",
        "0x1002030",
        "--max-inst",
        "1",
    ]);
    assert!(
        stderr.contains("--no-db") && stderr.contains("ignored"),
        "expected a warning naming --no-db:\n{stderr}"
    );
}

/// `verify`, `call` and `sandbox` load the program through the same path as
/// `decomp` (#1933), so the flags that decide which program that is are not
/// ignored by them any more.
#[test]
fn load_flags_are_not_ignored_by_the_commands_that_honor_them() {
    let binary = fixture();
    let binary = binary.to_str().unwrap();
    for command in [
        &[
            "verify",
            binary,
            "--addr",
            "0x1002030",
            "--tier",
            "concrete",
        ][..],
        &["call", binary, "--addr", "0x1002030", "--max-inst", "1"],
    ] {
        let mut args = vec![
            "--language",
            "x86:LE:64:default",
            "--arch",
            "x86_64",
            "--library-path",
            "/nonexistent-library-dir",
            "--base",
            "0x1000",
            "--entry",
            "0x1000",
        ];
        args.extend(command);
        let (_, stderr) = run(&args);
        for flag in [
            "--language",
            "--arch",
            "--library-path",
            "--base",
            "--entry",
        ] {
            assert!(
                !stderr.contains(&format!("`{flag}` is accepted but ignored")),
                "{} ignored {flag}:\n{stderr}",
                command[0]
            );
        }
    }
}

#[test]
fn a_flag_that_is_honored_produces_no_warning() {
    let binary = fixture();
    let (_, stderr) = run(&[
        "decomp",
        binary.to_str().unwrap(),
        "--addr",
        "0x1002030",
        "--no-db",
    ]);
    assert!(!stderr.contains("ignored"), "{stderr}");
}

fn exit_code(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .output()
        .expect("run the CLI");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The flags `decomp` and `inventory` used to accept and ignore were removed
/// before 1.0: passing one is a usage error (exit 2) that names it, not a run
/// that silently did something else.
#[test]
fn removed_decomp_and_inventory_flags_are_usage_errors() {
    let binary = fixture();
    let binary = binary.to_str().unwrap();
    for (flag, value) in [
        ("--compiler-id", Some("gcc")),
        ("--profile", Some("quality")),
        ("--engine", Some("mlil-preview")),
        ("--format", Some("elf")),
        ("--layer", Some("hir")),
        ("--dir", None),
    ] {
        let mut args = vec!["decomp", binary, "--addr", "0x1002030", "--no-db", flag];
        args.extend(value);
        let (code, stdout, stderr) = exit_code(&args);
        assert_eq!(code, Some(2), "{flag}: {stderr}");
        assert!(stdout.is_empty(), "{flag}: {stdout}");
        assert!(stderr.contains(flag), "{flag}: {stderr}");
    }
    for flag in ["--compiler-id", "--profile"] {
        let (code, _, stderr) = exit_code(&[
            "inventory",
            "function-facts",
            binary,
            "--output-jsonl",
            "/dev/null",
            "--summary-json",
            "/dev/null",
            flag,
            "x",
        ]);
        assert_eq!(code, Some(2), "{flag}: {stderr}");
        assert!(stderr.contains(flag), "{flag}: {stderr}");
    }
}

/// The flat syntax (`fission_cli BINARY --info`, `--funcs`, `--asm ADDR`,
/// `--decomp ADDR`) was removed before 1.0. It is a usage error, and under the
/// contract the error is a `usage_error` envelope on stdout, not a run.
#[test]
fn flat_syntax_is_a_usage_error() {
    let binary = fixture();
    let binary = binary.to_str().unwrap();
    for flat in [
        &[binary, "--info"][..],
        &[binary, "--funcs"],
        &[binary, "--asm", "0x1002030"],
        &[binary, "--decomp", "0x1002030"],
    ] {
        let (code, stdout, stderr) = exit_code(flat);
        assert_eq!(code, Some(2), "{flat:?}: {stderr}");
        assert!(stdout.is_empty(), "{flat:?}: {stdout}");

        let mut contract = vec!["--contract", "v1"];
        contract.extend(flat);
        contract.push("--json");
        let (code, stdout, _) = exit_code(&contract);
        assert_ne!(code, Some(0), "{flat:?}");
        let envelope: serde_json::Value =
            serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{flat:?}: {e}: {stdout}"));
        assert_eq!(envelope["ok"], false, "{envelope}");
        assert_eq!(envelope["error"]["code"], "usage_error", "{envelope}");
    }
}

/// A hardware breakpoint is not set on any host, so the command must not
/// exit 0 as if it had been.
#[test]
fn hw_bp_fails_instead_of_reporting_success() {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["debug", "--emulator", "hw-bp", "0x1000"])
        .output()
        .expect("run the CLI");
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("hardware breakpoints"));
}
