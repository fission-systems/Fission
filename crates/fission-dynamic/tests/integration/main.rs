//! The crate's integration tests, one module per former test binary.
//!
//! Every `tests/*.rs` file used to be its own test binary, each linked
//! against the whole dependency graph. Linking them one by one was most of a
//! test build's time and disk (docs/BUILD_PERFORMANCE.md). A test's name is
//! now `<file>::<test>` in the binary `integration`; nextest still runs each
//! test in a process of its own.
//!
//! Kept as binaries of their own: `forensic_provenance_memory`, `linux_debug_launch`, `macos_live`.
//! Each is run by name (`--test`), installs a global allocator, or changes
//! the process environment in a way other tests must not share.
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not, so a test cannot be silently left out.

mod debug_capabilities;
mod emulator_debug_session;
mod emulator_stdin;
mod event_bus;
mod forensic_memory_evidence;
mod live_acquisition_epochs;
mod windows_pe_session;

#[test]
fn every_file_is_a_module() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let declared = include_str!("main.rs");
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read tests/integration") {
        let path = entry.expect("directory entry").path();
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if path.extension().is_some_and(|e| e == "rs")
            && stem != "main"
            && !declared.contains(&format!("\nmod {stem};\n"))
        {
            missing.push(stem.to_string());
        }
    }
    assert!(
        missing.is_empty(),
        "tests/integration files not declared in main.rs: {missing:?}"
    );
}
