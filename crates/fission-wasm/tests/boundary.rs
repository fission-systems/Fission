//! `load` runs the CLI's resource check first. Its own test binary (its own
//! process): the override it sets and the failed load it causes are
//! process-wide, and would leak into the contract tests.

use fission_wasm::handle;
use serde_json::json;

/// A copy of the embedded Ghidra data whose ELF no-return list
/// (`ElfFunctionsThatDoNotReturn`) is damaged. Every `.opinion` is intact, so
/// a load without the resource check selects the language and analyses the
/// binary, only without that list; the check refuses it instead.
#[test]
fn load_answers_with_an_error_when_a_resource_fails_its_check() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/testdata/ground_truth_fixture.elf");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let dir = std::env::temp_dir().join(format!("fission-wasm-damaged-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for file in fission_core::resources::embedded_files() {
        let fission_core::resources::ResourceFile::Embedded { path, bytes } = file else {
            continue;
        };
        let Some(rel) = path.strip_prefix("ghidra-data/") else {
            continue;
        };
        let out = dir.join(rel);
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        let mut bytes = bytes.to_vec();
        if rel.ends_with("ElfFunctionsThatDoNotReturn") {
            bytes.extend_from_slice(b"not_in_the_manifest\n");
        }
        std::fs::write(out, bytes).unwrap();
    }
    // SAFETY: set before this process's first request, which is what reads it.
    unsafe { std::env::set_var("FISSION_GHIDRA_DATA_DIR", &dir) };

    let response = handle(
        &json!({"op": "load", "name": "fixture.elf"}).to_string(),
        &bytes,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(response["status"], "error", "{response}");
    let error = response["error"].as_str().unwrap();
    assert!(
        error.contains("required resources are missing")
            && error.contains("ghidra_data")
            && error.contains("ElfFunctionsThatDoNotReturn"),
        "{error}"
    );
}
