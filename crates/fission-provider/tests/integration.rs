//! The public API of `fission-provider`, used as a dependent uses it.

use fission_provider::{ErrorClass, Manifest};
use fission_util::tempdir::{TempDir, tempdir};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// SHA-256 of the three bytes `abc` (FIPS 180-2, appendix B.1).
const ABC_DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// A directory holding an "executable" whose bytes are `abc`.
fn install() -> (TempDir, PathBuf) {
    let dir = tempdir().expect("temporary directory");
    let exec = dir.path().join("provider-bin");
    std::fs::write(&exec, b"abc").expect("write executable");
    (dir, exec)
}

fn manifest(id: &str, exec: &Path) -> Value {
    json!({
        "id": id,
        "version": "0.1.0",
        "protocol": [1],
        "exec": { "path": exec },
        "namespaces": [{ "name": "debug", "version": 1 }],
    })
}

fn write(dir: &Path, name: &str, value: &Value) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, value.to_string()).expect("write manifest");
    path
}

#[test]
fn a_manifest_is_read_by_id_from_the_providers_directory() {
    let (dir, exec) = install();
    write(dir.path(), "kd.json", &manifest("kd", &exec));
    let read = Manifest::resolve("kd", Some(dir.path())).expect("manifest");
    assert_eq!(read.id, "kd");
    assert_eq!(read.exec.path, exec);
    assert!(read.sha256.is_none());
}

#[test]
fn a_manifest_is_read_by_path() {
    let (dir, exec) = install();
    let path = write(dir.path(), "any-name.json", &manifest("kd", &exec));
    let read = Manifest::resolve(path.to_str().expect("utf-8 path"), None).expect("manifest");
    assert_eq!(read.id, "kd");
}

#[test]
fn a_manifest_read_by_id_must_carry_that_id() {
    let (dir, exec) = install();
    write(dir.path(), "kd.json", &manifest("other", &exec));
    let error = Manifest::resolve("kd", Some(dir.path())).expect_err("id mismatch");
    assert_eq!(error.class, ErrorClass::Unavailable);
    assert!(error.message.contains("other"), "{error}");
}

#[test]
fn an_id_that_is_not_a_plain_name_is_refused() {
    let (dir, exec) = install();
    write(dir.path(), "...json", &manifest("..", &exec));
    for id in ["..", ".hidden", "Upper", ""] {
        let error = Manifest::resolve(id, Some(dir.path())).expect_err("bad id");
        assert!(error.message.contains("provider id"), "{id:?}: {error}");
    }
}

#[test]
fn a_missing_manifest_is_unavailable() {
    let (dir, _) = install();
    let error = Manifest::resolve("absent", Some(dir.path())).expect_err("missing");
    assert_eq!(error.class, ErrorClass::Unavailable);
    assert_eq!(error.code, "not_found");
}

#[test]
fn a_misspelled_key_is_refused() {
    let (dir, exec) = install();
    let mut value = manifest("kd", &exec);
    value["sha265"] = json!(ABC_DIGEST);
    let path = write(dir.path(), "kd.json", &value);
    let error = Manifest::load(&path).expect_err("unknown key");
    assert_eq!(error.class, ErrorClass::Unavailable);
    assert!(error.message.contains("sha265"), "{error}");
}

#[test]
fn a_relative_executable_is_refused() {
    let (dir, _) = install();
    let path = write(
        dir.path(),
        "kd.json",
        &manifest("kd", Path::new("provider-bin")),
    );
    let error = Manifest::load(&path).expect_err("relative path");
    assert!(error.message.contains("absolute"), "{error}");
}

#[test]
fn a_manifest_that_does_not_speak_version_1_is_refused() {
    let (dir, exec) = install();
    let mut value = manifest("kd", &exec);
    value["protocol"] = json!([2]);
    let path = write(dir.path(), "kd.json", &value);
    let error = Manifest::load(&path).expect_err("protocol");
    assert!(error.message.contains("protocol"), "{error}");
}

#[test]
fn the_digest_of_the_executable_is_reported() {
    let (dir, exec) = install();
    let path = write(dir.path(), "kd.json", &manifest("kd", &exec));
    let read = Manifest::load(&path).expect("manifest");
    assert_eq!(read.verify_executable().expect("digest"), ABC_DIGEST);
}

#[test]
fn a_pinned_digest_is_accepted_in_either_case() {
    let (dir, exec) = install();
    let mut value = manifest("kd", &exec);
    value["sha256"] = json!(ABC_DIGEST.to_ascii_uppercase());
    let path = write(dir.path(), "kd.json", &value);
    let read = Manifest::load(&path).expect("manifest");
    assert_eq!(read.verify_executable().expect("digest"), ABC_DIGEST);
}

#[test]
fn a_digest_mismatch_is_unavailable() {
    let (dir, exec) = install();
    let mut value = manifest("kd", &exec);
    value["sha256"] = json!("0".repeat(64));
    let path = write(dir.path(), "kd.json", &value);
    let read = Manifest::load(&path).expect("manifest");
    let error = read.verify_executable().expect_err("mismatch");
    assert_eq!(error.class, ErrorClass::Unavailable);
    assert_eq!(error.provider, "kd");
    assert!(error.message.contains(ABC_DIGEST), "{error}");
}
