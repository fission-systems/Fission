//! The crate's integration tests, one module each, in one binary (the crate
//! links the whole debugger stack). `compatibility` is a binary of its own
//! because CI selects it by name on each host.
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not.

mod capabilities;
mod context_alignment;
mod features;
mod macos_memory;
mod session;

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
