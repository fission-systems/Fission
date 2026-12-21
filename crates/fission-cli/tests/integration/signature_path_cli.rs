//! `--signature-path`: a directory of FID databases the user supplies, searched
//! after the bundle. A path the user typed is never silently ignored.

use serde_json::Value;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_SIGNATURE_PATH")
        .output()
        .expect("run fission_cli")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "not json ({e}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn resources_status_reports_each_signature_path_and_its_databases() {
    let dir = std::env::temp_dir().join(format!("fission-sigpath-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    for name in [
        "one.fn.fpk",
        "one.lib.fpk",
        "two.fidbf",
        "readme.txt",
        "a.sig",
        "B.SIG",
        "notes.sig.txt",
    ] {
        std::fs::write(dir.join(name), b"x").expect("write");
    }
    let path = dir.to_str().expect("utf-8");

    let output = cli(&["--signature-path", path, "resources", "status", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let status = json(&output);
    let entry = &status["signature_paths"][0];
    assert_eq!(entry["path"], path);
    assert_eq!(entry["exists"], true);
    assert_eq!(entry["fid_databases"], 2);
    // `.sig` is matched by extension without regard to case; `notes.sig.txt` is not one.
    assert_eq!(entry["flirt_signatures"], 2);

    // The same directory through the environment.
    let via_env = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["resources", "status", "--json"])
        .env("FISSION_SIGNATURE_PATH", path)
        .output()
        .expect("run");
    assert_eq!(json(&via_env)["signature_paths"][0]["fid_databases"], 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_signature_path_fails_with_input_not_found_and_exit_3() {
    let output = cli(&[
        "--contract",
        "v1",
        "--signature-path",
        "/definitely/not/a/signature/dir",
        "resources",
        "status",
        "--json",
    ]);
    let body = json(&output);
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["error"]["code"], "input_not_found");
    assert_eq!(output.status.code(), Some(3));
}

/// `fid build` writes a database `--signature-path` finds unchanged: built
/// from a two-member static library, it names the library code linked into a
/// stripped program (`crates/fission-decompiler/fixtures/build_fid_fixtures.sh`).
#[test]
fn fid_build_writes_a_database_the_signature_path_uses() {
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-decompiler/fixtures"
    );
    let dir = std::env::temp_dir().join(format!("fission-fid-build-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = dir.to_str().expect("utf-8");

    let build = cli(&[
        "fid",
        "build",
        &format!("{root}/fid_library.a"),
        "-o",
        out,
        "--name",
        "fidtest",
        "--library",
        "fixture-lib",
        "--version",
        "1",
        "--json",
    ]);
    assert_eq!(build.status.code(), Some(0), "{build:?}");
    let report = json(&build);
    assert_eq!(report["summary"]["functions"], 4, "{report}");
    assert_eq!(report["summary"]["relations"], 4, "{report}");
    assert_eq!(report["languages"][0], "x86:LE:64:default");
    for suffix in ["fn", "lib", "rel", "dom"] {
        assert!(
            dir.join(format!("fidtest.{suffix}.fpk")).is_file(),
            "{suffix}"
        );
    }

    // A second build under the same stem is refused without --force.
    let again = cli(&[
        "fid",
        "build",
        &format!("{root}/fid_library.a"),
        "-o",
        out,
        "--name",
        "fidtest",
    ]);
    assert_ne!(again.status.code(), Some(0), "{again:?}");
    assert!(String::from_utf8_lossy(&again.stderr).contains("--force"));

    let identify = cli(&[
        "--signature-path",
        out,
        "identify",
        &format!("{root}/fid_program_stripped.elf"),
        "--json",
        "--no-db",
    ]);
    assert_eq!(identify.status.code(), Some(0), "{identify:?}");
    let mut named: Vec<String> = json(&identify)["matches"]
        .as_array()
        .expect("matches")
        .iter()
        .filter(|m| m["library_family"] == "fixture-lib")
        .map(|m| m["name"].as_str().expect("name").to_string())
        .collect();
    named.sort();
    assert_eq!(
        named,
        [
            "fid_checksum",
            "fid_checksum_string",
            "fid_count_char",
            "fid_reverse"
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
