//! `resources status` names the release the binary and its resource bundle
//! come from, and says when they disagree (#1208). Since ADR 0022 a release
//! ships no bundle: with none resolved the state is `embedded`, which
//! release-tag.yml requires of the packaged binary.

use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn status(resource_root: &Path) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("--resource-root")
        .arg(resource_root)
        .args(["resources", "status", "--json"])
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_RESOURCE_ROOT")
        .env_remove("FISSION_SIGNATURE_PATH")
        .output()
        .expect("run fission_cli");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("json")
}

fn bundle_with_manifest(version: &str) -> fission_util::tempdir::TempDir {
    let root = fission_util::tempdir::tempdir().expect("temp dir");
    std::fs::create_dir(root.path().join("signatures")).expect("signatures");
    let manifest = serde_json::json!({
        "schema": 1,
        "fission_version": version,
        "tag": "v0.0.0-test",
        "sha": "0000000000000000000000000000000000000000",
        "resources": {},
    });
    std::fs::write(
        root.path().join("fission-resources.json"),
        serde_json::to_vec_pretty(&manifest).expect("serialize"),
    )
    .expect("write manifest");
    root
}

#[test]
fn a_bundle_for_this_version_matches() {
    let root = bundle_with_manifest(env!("CARGO_PKG_VERSION"));
    let status = status(root.path());
    assert_eq!(status["build"]["version"], env!("CARGO_PKG_VERSION"));
    let manifest = &status["resource_manifest"];
    assert_eq!(manifest["state"], "match", "{manifest}");
    assert_eq!(
        manifest["path"],
        root.path()
            .join("fission-resources.json")
            .display()
            .to_string()
    );
    assert_eq!(manifest["sha"], "0000000000000000000000000000000000000000");
}

#[test]
fn a_bundle_for_another_version_is_a_mismatch() {
    let root = bundle_with_manifest("0.0.0-another");
    let manifest = status(root.path())["resource_manifest"].clone();
    assert_eq!(manifest["state"], "mismatch", "{manifest}");
    assert!(
        manifest["detail"]
            .as_str()
            .is_some_and(|d| d.contains("version 0.0.0-another")),
        "{manifest}"
    );
}

#[test]
fn a_bundle_without_a_manifest_is_reported_missing() {
    // A pre-0.8 bundle layout (it ships the SLEIGH specs: `languages/` and,
    // before ADR 0022 step 2, `compiled/`) with no manifest.
    let root = fission_util::tempdir::tempdir().expect("temp dir");
    std::fs::create_dir(root.path().join("signatures")).expect("signatures");
    for dir in ["languages", "compiled"] {
        std::fs::create_dir_all(root.path().join("sleigh-specs").join(dir)).expect("sleigh-specs");
    }
    let manifest = status(root.path())["resource_manifest"].clone();
    assert_eq!(manifest["state"], "missing", "{manifest}");
}

#[test]
fn installed_fid_packs_are_not_a_bundle_missing_its_manifest() {
    // Where install-resources.sh puts the FID packs: a signatures tree and
    // nothing a release bundle ships. The binary still reads its own
    // resources, so the state is `embedded`, as the release smokes require.
    let root = fission_util::tempdir::tempdir().expect("temp dir");
    std::fs::create_dir_all(root.path().join("signatures").join("fid")).expect("fid");
    let manifest = status(root.path())["resource_manifest"].clone();
    assert_eq!(manifest["state"], "embedded", "{manifest}");
}

#[test]
fn with_no_bundle_the_binary_reports_its_embedded_resources() {
    // No override, a fresh HOME and an empty working directory: nothing but
    // what is compiled in can resolve (target/ has no share/fission).
    let home = fission_util::tempdir::tempdir().expect("temp home");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["resources", "status", "--json"])
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("XDG_DATA_HOME", home.path().join("data"))
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_RESOURCE_ROOT")
        .env_remove("FISSION_ROOT")
        .env_remove("FISSION_GHIDRA_DATA_DIR")
        .env_remove("FISSION_SIGNATURE_PATH")
        .output()
        .expect("run fission_cli");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let snap: Value = serde_json::from_slice(&output.stdout).expect("json");
    let manifest = &snap["resource_manifest"];
    assert_eq!(manifest["state"], "embedded", "{manifest}");
    assert!(manifest["path"].is_null(), "{manifest}");
    let ghidra = snap["required_resources"]
        .as_array()
        .and_then(|r| r.iter().find(|r| r["name"] == "ghidra_data"))
        .unwrap_or_else(|| panic!("no ghidra_data in {snap}"));
    assert_eq!(ghidra["path"], "embedded:ghidra-data", "{ghidra}");
    assert_eq!(ghidra["present"], true, "{ghidra}");
}
