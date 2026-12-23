//! The manifest of a launch names the host files it read, so a second launch
//! that read different ones is told apart.

use std::path::{Path, PathBuf};

use fission_emulator::MachineState;
use fission_emulator::launch::dynlink_manifest;
use fission_emulator::os::linux::dynlink::{
    DynlinkInfo, DynlinkMode, prepare_dynlink_with_search_paths,
};
use fission_loader::loader::LoadedBinary;
use fission_ttd::trace::{LaunchManifest, LaunchMismatch};

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// A scratch directory that is removed when it goes out of scope.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fission_ttd_{tag}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// The main binary launched against the libraries found in `libs`.
fn launch(libs: &Path) -> (LoadedBinary, DynlinkInfo) {
    let binary = LoadedBinary::from_file(testdata().join("x64_needs_prelinked.elf")).expect("load");
    let mut state = MachineState::new();
    let info = prepare_dynlink_with_search_paths(&mut state, &binary, &[libs.to_path_buf()])
        .expect("dynlink");
    (binary, info)
}

fn manifest_of(binary: &LoadedBinary, info: &DynlinkInfo) -> LaunchManifest {
    LaunchManifest {
        binary_hash: binary.hash.clone(),
        arch: "x86-64".into(),
        dynlink: Some(dynlink_manifest(info)),
    }
}

#[test]
fn a_shared_library_launch_names_each_library_by_path_and_hash() {
    let (binary, info) = launch(&testdata());
    assert_eq!(info.mode, DynlinkMode::SharedLibs);
    let manifest = manifest_of(&binary, &info);
    let dynlink = manifest.dynlink.as_ref().expect("dynlink");
    assert_eq!(dynlink.mode, "shared_libs");
    assert_eq!(dynlink.libraries.len(), 1);
    let lib = &dynlink.libraries[0];
    assert_eq!(lib.soname, "x64_prelinked_lib.so");
    let on_disk = LoadedBinary::from_file(testdata().join("x64_prelinked_lib.so")).expect("lib");
    assert_eq!(
        lib.file.blake3, on_disk.hash,
        "the hash is of the file read"
    );
    assert!(!lib.file.blake3.is_empty());
    // Two launches of the same thing agree.
    let (binary2, info2) = launch(&testdata());
    assert!(manifest.diff(&manifest_of(&binary2, &info2)).is_empty());
}

/// The library at the same soname, found on the same search path, with other
/// bytes: a launch that read it differs from the recorded one in exactly that.
#[test]
fn a_library_that_changed_on_the_host_is_a_difference() {
    let scratch = Scratch::new("manifest");
    let lib = scratch.0.join("x64_prelinked_lib.so");
    std::fs::copy(testdata().join("x64_prelinked_lib.so"), &lib).expect("copy lib");
    let (binary, info) = launch(&scratch.0);
    let recorded = manifest_of(&binary, &info);

    // Trailing bytes after the last section: still the same loadable image.
    let mut bytes = std::fs::read(&lib).expect("read lib");
    bytes.extend_from_slice(b"\0patched");
    std::fs::write(&lib, bytes).expect("patch lib");
    let (binary, info) = launch(&scratch.0);
    let diff = recorded.diff(&manifest_of(&binary, &info));
    assert_eq!(diff.len(), 1, "{diff:?}");
    assert!(
        matches!(&diff[0], LaunchMismatch::LibraryFile { soname, .. } if soname == "x64_prelinked_lib.so"),
        "{diff:?}"
    );
}

/// An interpreter is a host file the launch read: its hash is part of the
/// manifest only when the launch recorded one.
#[test]
fn an_interpreter_needs_both_a_path_and_the_hash_taken_when_it_was_mapped() {
    let mapped = DynlinkInfo {
        mode: DynlinkMode::Interpreter,
        host_interp_path: Some("/lib/ld.so".into()),
        host_interp_blake3: Some("ld-hash".into()),
        host_interpreter_requested: true,
        ..Default::default()
    };
    let manifest = dynlink_manifest(&mapped);
    let interpreter = manifest.interpreter.expect("interpreter");
    assert_eq!(interpreter.path, PathBuf::from("/lib/ld.so"));
    assert_eq!(interpreter.blake3, "ld-hash");
    assert!(manifest.host_interpreter_requested);

    // A path with no hash is an identity nobody checked.
    let unhashed = DynlinkInfo {
        host_interp_blake3: None,
        ..mapped
    };
    assert!(dynlink_manifest(&unhashed).interpreter.is_none());
}
