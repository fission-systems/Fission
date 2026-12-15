//! WebAssembly component members. `tests/fixtures/wasm_component/comp.wat` is
//! assembled by `wasm-tools parse`; the oracle for every offset and size is
//! `wasm-tools objdump comp.wasm` (recorded in the fixture README).

use fission_loader::loader::LoadedBinary;
use fission_loader::loader::containers::{
    ContainerFormat, detect_container,
    members::{container_members, extract_container_member, has_members},
};
use std::path::Path;

fn component() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wasm_component/comp.wasm"),
    )
    .expect("read fixture")
}

#[test]
fn a_component_lists_its_modules_including_nested_ones() {
    let bytes = component();
    assert_eq!(
        detect_container(&bytes).unwrap(),
        Some(ContainerFormat::WasmComponent)
    );
    assert!(has_members(ContainerFormat::WasmComponent));
    let members = container_members(&bytes, ContainerFormat::WasmComponent, "c").unwrap();
    // `wasm-tools objdump`: module 0x0a..0x3e (52), module 0x40..0x75 (53),
    // and inside the nested component a module 0x81..0xb0 (47).
    let got: Vec<(&str, usize, usize, &str)> = members
        .iter()
        .map(|m| (m.name.as_str(), m.offset, m.size, m.kind.label()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("module0", 0x0a, 52, "object"),
            ("module1", 0x40, 53, "object"),
            ("component0/module0", 0x81, 47, "object"),
        ]
    );
}

#[test]
fn an_extracted_module_is_the_bytes_in_the_file_and_loads_as_wasm() {
    let bytes = component();
    for (name, start, len) in [
        ("module0", 0x0a, 52),
        ("module1", 0x40, 53),
        ("component0/module0", 0x81, 47),
    ] {
        let (_, module) =
            extract_container_member(&bytes, ContainerFormat::WasmComponent, "c", name).unwrap();
        assert_eq!(module, &bytes[start..start + len], "{name}");
        // A core module in its own right: it loads, with its one exported function.
        let loaded = LoadedBinary::from_bytes(module, name.to_string())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(loaded.functions.len(), 1, "{name}");
    }
}

#[test]
fn a_component_is_not_loaded_as_an_image() {
    let err = LoadedBinary::from_bytes(component(), "comp.wasm".into())
        .expect_err("a component is a container");
    assert!(
        err.to_string()
            .contains("ContainerRequiresExtraction(WasmComponent)"),
        "{err}"
    );
}

#[test]
fn a_damaged_or_truncated_component_is_an_error_not_a_panic() {
    let bytes = component();
    for cut in 0..bytes.len() {
        let _ = container_members(&bytes[..cut], ContainerFormat::WasmComponent, "c");
    }
    // Cut inside the first module section: it runs past the end of the file.
    assert!(container_members(&bytes[..0x30], ContainerFormat::WasmComponent, "c").is_err());
    // A core module is not a component.
    let core = &bytes[0x40..0x40 + 53];
    assert!(container_members(core, ContainerFormat::WasmComponent, "c").is_err());
}
