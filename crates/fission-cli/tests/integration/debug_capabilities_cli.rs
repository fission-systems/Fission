#![cfg(feature = "debugger")]

use serde_json::Value;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .output()
        .expect("run fission_cli")
}

fn json_report(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let start = stdout
        .find('{')
        .unwrap_or_else(|| panic!("no JSON report in stdout: {stdout}"));
    serde_json::from_str(&stdout[start..])
        .unwrap_or_else(|error| panic!("invalid JSON report ({error}): {}", &stdout[start..]))
}

fn operation<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["operations"]
        .as_array()
        .expect("operation list")
        .iter()
        .find(|operation| operation["operation"] == name)
        .unwrap_or_else(|| panic!("missing operation {name} in report: {report:#}"))
}

#[test]
fn native_capability_query_is_structured_and_does_not_need_a_target() {
    let output = cli(&["debug", "capabilities", "--json"]);
    assert!(
        output.status.success(),
        "capability query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_report(&output);

    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["host"]["os"], std::env::consts::OS);
    assert_eq!(report["host"]["architecture"], std::env::consts::ARCH);
    assert_eq!(
        report["operations"].as_array().unwrap().len(),
        fission_dynamic::debug::DebugOperation::ALL.len()
    );
    assert_eq!(
        operation(&report, "attach")["support"]["status"],
        if cfg!(target_os = "windows") && !cfg!(feature = "windows_native_debugger") {
            "unsupported"
        } else if cfg!(target_os = "linux") {
            "conditional"
        } else {
            "conditional"
        }
    );
    // Windows lists modules from its own load and unload events, so the
    // listing needs nothing of the target; the ptrace backends read the
    // target's maps. This arm never ran on Windows until the Win32 debugger
    // became a default feature, and it expected the ptrace answer there.
    assert_eq!(
        operation(&report, "module_list")["support"]["status"],
        if cfg!(target_os = "linux") || cfg!(target_os = "macos") {
            "conditional"
        } else if cfg!(target_os = "windows") && cfg!(feature = "windows_native_debugger") {
            "supported"
        } else {
            "unsupported"
        }
    );
}

#[test]
fn emulator_capability_query_and_text_mode_are_available_without_launching() {
    let output = cli(&["debug", "--emulator", "capabilities", "--json"]);
    assert!(
        output.status.success(),
        "emulator capability query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_report(&output);
    assert_eq!(report["backend"], "emulator");
    assert_eq!(report["availability"]["status"], "available");
    assert_eq!(
        operation(&report, "launch")["support"]["status"],
        "conditional"
    );
    assert_eq!(
        operation(&report, "process_enumeration")["support"]["status"],
        "unsupported"
    );

    let text = cli(&["debug", "--emulator", "capabilities"]);
    assert!(text.status.success());
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("Backend: Emulator"), "{text}");
    assert!(text.contains("Availability: available"), "{text}");
    assert!(text.contains("Operations:"), "{text}");
}

#[test]
fn debug_help_describes_each_native_backend_without_claiming_windows_only_support() {
    let output = cli(&["debug", "--help"]);
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);

    assert!(help.contains("Linux ptrace"), "{help}");
    assert!(help.contains("windows_native_debugger"), "{help}");
    assert!(
        help.contains("macOS native process control is not implemented"),
        "{help}"
    );
    assert!(
        !help.contains("live Windows processes with the native-debugger feature"),
        "stale Windows-only help remains: {help}"
    );
}

#[test]
fn gdb_remote_capability_query_is_side_effect_free_and_rejects_kdnet() {
    let output = cli(&[
        "debug",
        "--target",
        "gdb-remote://127.0.0.1:1234",
        "capabilities",
        "--json",
    ]);
    assert!(
        output.status.success(),
        "gdb-remote capability query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_report(&output);
    assert_eq!(report["backend"], "gdb_remote");
    assert_eq!(report["availability"]["status"], "available");
    assert_eq!(
        operation(&report, "memory_read")["support"]["status"],
        "supported"
    );
    assert_eq!(
        operation(&report, "launch")["support"]["status"],
        "unsupported"
    );

    let rejected = cli(&[
        "debug",
        "--target",
        "kdnet://127.0.0.1:50000",
        "capabilities",
        "--json",
    ]);
    assert!(
        !rejected.status.success(),
        "kdnet URL should be rejected by core gdb-remote target parser"
    );
}

#[test]
fn gdb_remote_rejects_one_shot_and_conflicting_flags() {
    let one_shot = cli(&["debug", "--target", "gdb-remote://127.0.0.1:1234", "regs"]);
    assert!(!one_shot.status.success());
    let stderr = String::from_utf8_lossy(&one_shot.stderr);
    assert!(stderr.contains("session"), "{stderr}");

    let conflict = cli(&[
        "debug",
        "--emulator",
        "--target",
        "gdb-remote://127.0.0.1:1234",
        "capabilities",
    ]);
    assert!(!conflict.status.success());
}

#[test]
fn gdb_remote_session_rejects_launch_arguments_before_connecting() {
    // `--arg` configures a launched program; a remote session launches nothing,
    // so the flag must be refused rather than accepted and ignored. Port 1 has
    // no listener: a connect attempt would fail with a different message.
    let output = cli(&[
        "debug",
        "session",
        "--target",
        "gdb-remote://127.0.0.1:1",
        "--arg",
        "x",
        "-c",
        "regs",
        "--json",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--arg"), "{stderr}");
    assert!(!stderr.contains("failed to connect"), "{stderr}");
}

#[test]
fn gdb_remote_session_accepts_target_before_or_after_subcommand_without_binary() {
    // Regression: clap's `required_unless_present_any` on `DebugSessionArgs::path`
    // does not see a global `--target` passed before `session`. Both positions
    // must reach the transport connect step rather than fail usage with `<BINARY>`.
    for args in [
        [
            "debug",
            "--target",
            "gdb-remote://127.0.0.1:1",
            "session",
            "-c",
            "regs",
            "--json",
        ],
        [
            "debug",
            "session",
            "--target",
            "gdb-remote://127.0.0.1:1",
            "-c",
            "regs",
            "--json",
        ],
    ] {
        let out = cli(&args);
        assert!(!out.status.success(), "port 1 should fail to connect");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("failed to connect to gdb-remote://127.0.0.1:1"),
            "args={args:?} stderr={stderr}"
        );
    }

    let missing_binary = cli(&["debug", "session", "-c", "regs", "--json"]);
    assert!(!missing_binary.status.success());
    let stderr = String::from_utf8_lossy(&missing_binary.stderr);
    assert!(
        stderr.contains("binary path is required unless --attach or --target is used"),
        "stderr={stderr}"
    );
}
