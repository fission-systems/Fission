//! `fission_cli fuzz` end to end, in the default build. The fixture is the
//! planted-bug ELF from `fission-fuzz` (built from source by its
//! `testdata/src/build.sh`); every execution runs in Fission's emulator.

#[cfg(feature = "fuzz")]
#[test]
fn the_default_build_fuzzes_and_reports_the_planted_crash() {
    use serde_json::Value;
    use std::path::PathBuf;
    use std::process::Command;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let fixture = root.join("crates/fission-fuzz/testdata/planted_x64.elf");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .current_dir(&root)
        .args([
            "fuzz",
            fixture.to_str().expect("utf-8 path"),
            "--name",
            "parse",
            "--seed",
            "1",
            "--execs",
            "2000",
            "--max-inst",
            "10000",
            "--max-len",
            "64",
            "--stop-on-crash",
            "--json",
        ])
        .output()
        .expect("run fission_cli");
    assert!(
        output.status.success(),
        "status {:?}, stderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let crash = &report["crashes"][0];
    assert_eq!(crash["kind"], "memory_fault", "{report:#}");
    // movl $0xdead,(%rax) in `parse`
    assert_eq!(crash["pc"], "0x401041");
    assert_eq!(crash["reproduced"], true);
}

/// The capability catalog says what the binary can do; it must agree with
/// the build.
#[test]
fn the_capability_catalog_reports_the_fuzz_feature_as_built() {
    use std::process::Command;
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["schema", "--capabilities"])
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "not JSON ({e}): {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let fuzz = value.pointer("/feature_gates/features/fuzz");
    assert_eq!(
        fuzz,
        Some(&serde_json::Value::Bool(cfg!(feature = "fuzz"))),
        "{value:#}"
    );
}
