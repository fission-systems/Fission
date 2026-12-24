//! End-to-end control-plane routing and recorder compatibility.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .output()
        .expect("execute xtask")
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("xtask-record-test-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&path).expect("create unique test directory");
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn recorder_preserves_outcomes_and_rejects_unsafe_routes() {
    let temp = TestDirectory::new();
    let success = temp.0.join("success");
    let failure = temp.0.join("failure");
    let denied = temp.0.join("denied");
    let ok = success.to_str().unwrap();
    let bad = failure.to_str().unwrap();
    let no = denied.to_str().unwrap();

    assert!(
        run(&[
            "record",
            "--out",
            ok,
            "--",
            "docs",
            "check",
            "--anchors-only"
        ])
        .status
        .success()
    );
    assert_eq!(
        run(&[
            "record",
            "--out",
            bad,
            "--",
            "release",
            "check",
            "--tag",
            "not-a-tag"
        ])
        .status
        .code(),
        Some(2)
    );
    let before = std::fs::read(success.join("result.json")).unwrap();
    assert_eq!(
        run(&[
            "record",
            "--out",
            ok,
            "--",
            "docs",
            "check",
            "--anchors-only"
        ])
        .status
        .code(),
        Some(1)
    );
    assert_eq!(std::fs::read(success.join("result.json")).unwrap(), before);
    assert_eq!(
        run(&["record", "--out", no, "--", "cleanup", "--apply"])
            .status
            .code(),
        Some(2)
    );
    assert!(!denied.exists());

    let check = Command::new("python3")
        .args([
            "-c",
            r#"
import json, sys
from pathlib import Path
ok, bad = map(Path, sys.argv[1:])
for path, status, code in [(ok, 'exited_zero', 0), (bad, 'exited_nonzero', 2)]:
    manifest = json.loads((path / 'manifest.json').read_text())
    result = json.loads((path / 'result.json').read_text())
    assert manifest['schema_version'] == result['schema_version'] == 1
    assert manifest['kind'] == 'run_manifest'
    assert result['kind'] == 'run_result'
    assert result['status'] == status and result['exit_code'] == code
    assert result['elapsed_seconds'] >= 0
    assert all((path / result[key]).is_file() for key in ('stdout', 'stderr'))
"#,
        ])
        .arg(&success)
        .arg(&failure)
        .status()
        .expect("validate records with Python standard library");
    assert!(check.success());
}

#[test]
fn registry_and_plan_are_machine_readable() {
    let registry = run(&["commands", "--json"]);
    assert!(registry.status.success());
    let plan = run(&["plan", "--", "deps", "-p", "fission-solver"]);
    assert!(plan.status.success());
    let result = Command::new("python3")
        .args([
            "-c",
            r#"
import json, sys
registry, plan = map(json.loads, sys.argv[1:])
names = [spec['name'] for spec in registry['commands']]
assert names == sorted(set(names))
assert set(['bench', 'preflight', 'doctor', 'deps', 'docs', 'setup', 'record', 'impact', 'regress', 'contract', 'ci', 'arch', 'workspace', 'cache', 'qualify', 'dashboard', 'repro']) <= set(names)
assert len(names) == 35
assert 'formal' in names
assert plan['status'] == 'plan_only'
assert plan['argv'] == ['deps', '-p', 'fission-solver']
assert plan['recordable'] is True
"#,
        ])
        .arg(String::from_utf8(registry.stdout).unwrap())
        .arg(String::from_utf8(plan.stdout).unwrap())
        .status()
        .expect("validate JSON documents");
    assert!(result.success());
    assert_eq!(
        run(&["plan", "--", "missing-command"]).status.code(),
        Some(2)
    );
}

#[test]
fn formal_startup_error_identifies_the_operation() {
    let empty = TestDirectory::new();
    for (args, expected) in [
        (&["report", "--json"][..], r#""command": "report""#),
        (&["--json", "audit"][..], r#""command": "audit""#),
        (
            &["--base", "report", "check", "--json"][..],
            r#""command": "check""#,
        ),
        (&["--json"][..], r#""command": null"#),
        (&["unknown", "--json"][..], r#""command": null"#),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .env("PATH", &empty.0)
            .current_dir(&empty.0)
            .arg("formal")
            .args(args)
            .output()
            .expect("execute xtask without Python");
        assert_eq!(output.status.code(), Some(2));
        let message = String::from_utf8(output.stdout).unwrap();
        assert!(message.contains("tool_error"), "{message}");
        assert!(message.contains(expected), "{message}");
    }
}

#[cfg(unix)]
#[test]
fn formal_rejects_silent_helper_even_on_success() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TestDirectory::new();
    let python = temp.0.join("python3");
    std::fs::write(&python, "#!/bin/sh\nexit \"$HELPER_CODE\"\n").unwrap();
    std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o700)).unwrap();
    for code in ["0", "1", "2"] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .env("PATH", &temp.0)
            .env("HELPER_CODE", code)
            .args(["formal", "prove", "--json"])
            .output()
            .expect("run silent helper");
        assert_eq!(output.status.code(), Some(2));
        let message = String::from_utf8(output.stdout).unwrap();
        assert!(message.contains("tool_error"), "{message}");
        assert!(message.contains(r#""command": "prove""#), "{message}");
    }
}

#[test]
fn formal_dispatch_preserves_structured_argument_errors() {
    // Invalid options exercise the real adapter without invoking Lean or Cargo.
    let result = run(&["formal", "check", "--timeout", "0", "--json"]);
    assert_eq!(result.status.code(), Some(2));
    let message = String::from_utf8(result.stdout).unwrap();
    assert!(message.contains("timeout"), "{message}");
    assert!(message.contains("invalid"), "{message}");
}

#[test]
fn all_registered_commands_support_side_effect_free_help() {
    // Test central help for every registered command.
    let registry = run(&["commands", "--json"]);
    assert!(registry.status.success());
    let names = Command::new("python3")
        .args([
            "-c",
            "import json,sys; print('\\n'.join(s['name'] for s in json.loads(sys.argv[1])['commands']))",
        ])
        .arg(String::from_utf8(registry.stdout).unwrap())
        .output()
        .expect("read command registry");
    assert!(names.status.success());
    let temp = TestDirectory::new();
    // A help regression must not find git, gh, cargo or other external tools.
    let help_only = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(args)
            .current_dir(&temp.0)
            .env("PATH", &temp.0)
            .output()
            .expect("execute help without developer tools")
    };
    for name in String::from_utf8(names.stdout).unwrap().lines() {
        let help = help_only(&["help", name]);
        assert!(help.status.success(), "help {name}");
        for flag in ["--help", "-h"] {
            let output = help_only(&[name, flag]);
            assert!(output.status.success(), "{name} {flag}");
            assert_eq!(output.stdout, help.stdout, "{name} {flag}");
        }
    }
    assert_eq!(
        help_only(&["help", "doctor", "extra"]).status.code(),
        Some(2)
    );
    assert_eq!(
        help_only(&["remote", "--os", "linux", "--help"])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn evidence_routes_share_record_and_reproduction_contract() {
    let temp = TestDirectory::new();
    let record = temp.0.join("record");
    let log = temp.0.join("ci.log");
    std::fs::write(&log, "error[E0123]: synthetic compiler diagnostic\n").unwrap();
    let record_path = record.to_str().unwrap();
    assert_eq!(
        run(&["record", "--out", record_path, "--", "arch", "matrix"])
            .status
            .code(),
        Some(3)
    );
    let repro = run(&["repro", "plan", "--record", record_path]);
    assert!(repro.status.success());
    let diagnosis = run(&["ci", "diagnose", "--log", log.to_str().unwrap()]);
    assert!(diagnosis.status.success());
    let ci = run(&["ci", "check"]);
    assert!(ci.status.success());
    let check = Command::new("python3")
        .args([
            "-c",
            r#"
import json, sys
from pathlib import Path
record = Path(sys.argv[1])
arch = json.loads((record / 'stdout.log').read_text())
result = json.loads((record / 'result.json').read_text())
repro, diag = map(json.loads, sys.argv[2:])
assert arch['kind'] == 'architecture_matrix'
assert arch['status'] == 'incomplete'
assert result['status'] == 'exited_nonzero' and result['exit_code'] == 3
assert repro['kind'] == 'reproduction_plan'
assert repro['evidence']['exit_code'] == 3
assert repro['evidence']['execution_authorized'] is False
assert diag['kind'] == 'ci_diagnostics'
assert diag['evidence']['counts'] == {'compile': 1}
assert 'synthetic compiler diagnostic' not in json.dumps(diag)
"#,
        ])
        .arg(&record)
        .arg(String::from_utf8(repro.stdout).unwrap())
        .arg(String::from_utf8(diagnosis.stdout).unwrap())
        .status()
        .expect("validate shared record evidence");
    assert!(check.success());
}

#[test]
fn delivery_and_workspace_commands_separate_usage_errors_from_failures() {
    // A bad command line exits 2 and prints the usage; a failed run exits 1.
    for args in [
        &["coverage", "summary"][..],
        &["coverage", "nope"],
        &["docs", "check", "--anchors-only", "stray"],
        &["dist", "plan", "--target", "x86_64-unknown-linux-gnu"],
        &["deps", "--nope"],
        &["stats", "extra"],
        &["codegen", "workspace-catalog", "--nope"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("usage:"),
            "{args:?}"
        );
    }
    let unknown = run(&["deps", "-p", "no-such-package"]);
    assert_eq!(unknown.status.code(), Some(1));
    let valid = run(&["docs", "check", "--anchors-only"]);
    assert_eq!(valid.status.code(), Some(0));
}
