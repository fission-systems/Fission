//! A manifest and options that start the stub provider.

use fission_plugin_protocol::NamespaceRef;
use fission_provider::{LaunchOptions, Manifest, Timeouts};
use fission_util::tempdir::{TempDir, tempdir};
use serde_json::{Value, json};
use std::time::Duration;

pub const STUB: &str = env!("CARGO_BIN_EXE_fission-provider-stub");

pub struct Stub {
    /// Holds the manifest and cache directory for as long as the stub.
    _dir: TempDir,
    pub manifest: Manifest,
    pub options: LaunchOptions,
}

/// The stub in `mode`, with deadlines generous enough for a loaded machine.
/// A test that wants to hit one tightens it.
pub fn stub(mode: &str) -> Stub {
    stub_with(mode, |_| {})
}

pub fn stub_with(mode: &str, edit: impl FnOnce(&mut Value)) -> Stub {
    let dir = tempdir().expect("temporary directory");
    let mut value = json!({
        "id": "stub",
        "version": "0.1.0",
        "protocol": [1],
        "exec": { "path": STUB, "args": [mode] },
        "namespaces": [{ "name": "debug", "version": 1 }],
    });
    edit(&mut value);
    let path = dir.path().join("stub.json");
    std::fs::write(&path, value.to_string()).expect("write manifest");
    let manifest = Manifest::load(&path).expect("stub manifest");
    let options = LaunchOptions {
        cache_dir: dir.path().join("cache"),
        peer_version: "1.2.0".to_string(),
        wants: vec![NamespaceRef {
            namespace: "debug".to_string(),
            versions: vec![1],
        }],
        timeouts: Timeouts {
            handshake: Duration::from_secs(30),
            request: Some(Duration::from_secs(30)),
            cancel_grace: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(5),
        },
        max_total_bytes: 64 << 20,
    };
    Stub {
        _dir: dir,
        manifest,
        options,
    }
}
