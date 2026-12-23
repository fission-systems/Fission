//! Public-API tests for the `trace` module: comparing two launches.

use std::path::PathBuf;

use fission_ttd::trace::{
    DynlinkManifest, HostFileIdentity, LaunchManifest, LaunchMismatch, LibraryIdentity,
};

fn file(path: &str, hash: &str) -> HostFileIdentity {
    HostFileIdentity {
        path: PathBuf::from(path),
        blake3: hash.into(),
    }
}

fn lib(soname: &str, hash: &str, base: u64) -> LibraryIdentity {
    LibraryIdentity {
        soname: soname.into(),
        file: file(&format!("/lib/{soname}"), hash),
        base,
    }
}

fn manifest() -> LaunchManifest {
    LaunchManifest {
        binary_hash: "main-hash".into(),
        arch: "x86-64".into(),
        dynlink: Some(DynlinkManifest {
            mode: "interpreter".into(),
            host_interpreter_requested: true,
            lazy_bind: false,
            interpreter: Some(file("/lib/ld.so", "ld-hash")),
            libraries: vec![lib("libc.so.6", "libc-hash", 0x7f00_0000_0000)],
        }),
    }
}

fn dynlink(m: &mut LaunchManifest) -> &mut DynlinkManifest {
    m.dynlink.as_mut().expect("dynlink")
}

#[test]
fn the_same_launch_has_no_differences() {
    assert!(manifest().diff(&manifest()).is_empty());
}

#[test]
fn a_changed_binary_or_arch_is_named() {
    let mut now = manifest();
    now.binary_hash = "other".into();
    now.arch = "aarch64".into();
    assert_eq!(
        manifest().diff(&now),
        vec![
            LaunchMismatch::BinaryHash {
                recorded: "main-hash".into(),
                current: "other".into(),
            },
            LaunchMismatch::Arch {
                recorded: "x86-64".into(),
                current: "aarch64".into(),
            },
        ]
    );
}

/// The interpreter at the same path with different bytes is the case a path
/// comparison alone would miss.
#[test]
fn an_interpreter_with_the_same_path_and_different_content_differs() {
    let mut now = manifest();
    dynlink(&mut now).interpreter = Some(file("/lib/ld.so", "patched"));
    let diff = manifest().diff(&now);
    assert_eq!(diff.len(), 1);
    assert!(
        matches!(diff[0], LaunchMismatch::Interpreter { .. }),
        "{diff:?}"
    );
}

#[test]
fn options_and_mode_are_compared() {
    let mut now = manifest();
    {
        let d = dynlink(&mut now);
        d.mode = "hle_got".into();
        d.host_interpreter_requested = false;
        d.lazy_bind = true;
    }
    let diff = manifest().diff(&now);
    assert!(diff.contains(&LaunchMismatch::DynlinkMode {
        recorded: "interpreter".into(),
        current: "hle_got".into()
    }));
    assert!(diff.contains(&LaunchMismatch::HostInterpreterRequested {
        recorded: true,
        current: false
    }));
    assert!(diff.contains(&LaunchMismatch::LazyBind {
        recorded: false,
        current: true
    }));
}

#[test]
fn libraries_are_matched_by_soname_not_by_position() {
    let mut recorded = manifest();
    dynlink(&mut recorded).libraries = vec![
        lib("liba.so", "a", 0x1000),
        lib("libb.so", "b", 0x2000),
        lib("libgone.so", "g", 0x3000),
    ];
    let mut now = manifest();
    dynlink(&mut now).libraries = vec![
        // Same libraries, loaded in the other order: not a difference.
        lib("libb.so", "b", 0x2000),
        lib("liba.so", "a-changed", 0x1000),
        lib("libnew.so", "n", 0x4000),
    ];
    let diff = recorded.diff(&now);
    assert_eq!(
        diff,
        vec![
            LaunchMismatch::LibraryFile {
                soname: "liba.so".into(),
                recorded: file("/lib/liba.so", "a"),
                current: file("/lib/liba.so", "a-changed"),
            },
            LaunchMismatch::LibraryMissing {
                soname: "libgone.so".into()
            },
            LaunchMismatch::LibraryUnexpected {
                soname: "libnew.so".into()
            },
        ]
    );
}

#[test]
fn a_library_mapped_somewhere_else_is_a_base_difference() {
    let mut now = manifest();
    dynlink(&mut now).libraries = vec![lib("libc.so.6", "libc-hash", 0x7f00_0200_0000)];
    assert_eq!(
        manifest().diff(&now),
        vec![LaunchMismatch::LibraryBase {
            soname: "libc.so.6".into(),
            recorded: 0x7f00_0000_0000,
            current: 0x7f00_0200_0000,
        }]
    );
}

#[test]
fn dynamic_linking_on_one_side_only_is_one_difference() {
    let mut now = manifest();
    now.dynlink = None;
    assert_eq!(
        manifest().diff(&now),
        vec![LaunchMismatch::DynlinkPresence {
            recorded: true,
            current: false
        }]
    );
    assert!(now.diff(&now.clone()).is_empty());
}
