//! The public API of `fission-provider`, used as a dependent uses it.

mod common;

use common::{stub, stub_with};
use fission_provider::{ErrorClass, Manifest, Session};
use fission_util::tempdir::{TempDir, tempdir};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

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

#[test]
fn a_session_starts_calls_and_shuts_down() {
    let stub = stub("ok");
    let mut session = Session::start(&stub.manifest, &stub.options).expect("start");
    assert!(session.namespace("debug", 1).is_some());
    assert!(session.namespace("prove", 1).is_none());
    let result = session.call("echo", json!({"a": 1})).expect("echo");
    assert_eq!(result, json!({"a": 1}));
    session.shutdown().expect("shutdown");
    session.shutdown().expect("a second shutdown does nothing");
}

#[test]
fn a_notification_is_delivered_after_the_response() {
    let stub = stub("ok");
    let mut session = Session::start(&stub.manifest, &stub.options).expect("start");
    assert!(
        session
            .next_notification(Duration::ZERO)
            .expect("nothing pending")
            .is_none()
    );
    session.call("continue", json!({})).expect("continue");
    let stopped = session
        .next_notification(Duration::from_secs(30))
        .expect("read")
        .expect("a notification");
    assert_eq!(stopped.method, "debug.stopped");
    assert_eq!(stopped.params, json!({"reason": "step"}));
}

#[test]
fn only_what_preceded_the_response_is_queued() {
    let stub = stub("ok");
    let mut session = Session::start(&stub.manifest, &stub.options).expect("start");
    session.call("around", json!({})).expect("call");
    let before = session.queued_notification().expect("queued");
    assert_eq!(before.params["message"], "before");
    // The one after the response has not been read yet.
    assert!(session.queued_notification().is_none());
    let after = session
        .next_notification(Duration::from_secs(30))
        .expect("read")
        .expect("a notification");
    assert_eq!(after.params["message"], "after");
}

#[test]
fn the_environment_holds_only_the_allowlist_and_the_provider_directories() {
    let stub = stub_with("ok", |manifest| {
        manifest["permissions"] = json!({"env": ["PATH", "FISSION_PROVIDER_UNSET"]});
    });
    let mut session = Session::start(&stub.manifest, &stub.options).expect("start");
    let seen = session.call("env", json!({})).expect("env");
    let names: Vec<&str> = seen["names"]
        .as_array()
        .expect("names")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for wanted in ["PATH", "PROVIDER_CACHE", "PROVIDER_SCRATCH"] {
        assert!(
            names.iter().any(|name| name.eq_ignore_ascii_case(wanted)),
            "{wanted} missing from {names:?}"
        );
    }
    // Cargo sets these for the test process; none may reach the provider.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    for name in &names {
        assert!(!name.starts_with("CARGO"), "{names:?}");
        assert_ne!(*name, "HOME");
    }
    let canonical =
        |value: &Value| std::fs::canonicalize(value.as_str().expect("path")).expect("canonicalize");
    assert_eq!(canonical(&seen["cwd"]), canonical(&seen["scratch"]));
    assert_eq!(
        Path::new(seen["cache"].as_str().expect("cache")),
        stub.options.cache_dir.join("stub")
    );
    let scratch = canonical(&seen["scratch"]);
    session.shutdown().expect("shutdown");
    drop(session);
    assert!(
        !scratch.exists(),
        "the scratch directory outlived the session"
    );
}

#[test]
fn provenance_records_the_digest_and_whether_it_was_pinned() {
    let unpinned = stub("ok");
    let digest = unpinned.manifest.verify_executable().expect("digest");
    let session = Session::start(&unpinned.manifest, &unpinned.options).expect("start");
    assert_eq!(session.id(), "stub");
    let provenance = serde_json::to_value(session.provenance()).expect("serialize");
    assert_eq!(
        provenance,
        json!({
            "provider": "stub",
            "version": "9.8.7",
            "sha256": digest,
            "pinned": false,
            "confinement": {
                "network": "unconfined",
                "filesystem": "unconfined",
                "processes": "unconfined",
                "environment": "enforced",
            },
            "notifications_dropped": 0,
        })
    );

    let pinned = stub_with("ok", |manifest| manifest["sha256"] = json!(digest));
    let session = Session::start(&pinned.manifest, &pinned.options).expect("start");
    assert!(session.provenance().pinned);
}
