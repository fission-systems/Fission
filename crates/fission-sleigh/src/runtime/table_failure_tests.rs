//! Tests that point the spec root at a scratch 6502 tree and check `.sla` table failures.

use super::*;
use crate::compiler::discovery::EnvVarGuard;

/// A spec root holding only the 6502 sources, copied from the checkout,
/// as the process's spec root, with a scratch cache. nextest runs each
/// test in its own process.
fn scratch_6502_root() -> (Scratch6502, std::path::PathBuf) {
    let scratch = fission_util::tempdir::tempdir().unwrap();
    let checkout = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("specs");
    let copy = scratch.path().join("specs");
    let languages = copy.join("languages/6502");
    std::fs::create_dir_all(&languages).unwrap();
    for file in std::fs::read_dir(checkout.join("languages/6502")).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), languages.join(file.file_name())).unwrap();
    }
    std::fs::copy(
        checkout.join("ghidra_language_manifest.json"),
        copy.join("ghidra_language_manifest.json"),
    )
    .unwrap();
    let guards = [
        EnvVarGuard::set("FISSION_SLEIGH_SPEC_DIR", &copy),
        EnvVarGuard::set("FISSION_SLEIGH_CACHE_DIR", scratch.path().join("cache")),
    ];
    (Scratch6502 { guards, scratch }, languages)
}

/// The scratch tree and the environment pointing at it; dropping it puts
/// the environment back (guards first) and removes the tree.
struct Scratch6502 {
    #[allow(dead_code)]
    guards: [EnvVarGuard; 2],
    #[allow(dead_code)]
    scratch: fission_util::tempdir::TempDir,
}

/// What is parsed is the image that was checked: replacing the cached
/// file after the check (a damaged cache, another process, an attacker
/// with a window) changes nothing, because no consumer reads the file
/// again. The replacement is a valid image of another language (65C02),
/// so a consumer that re-read the file would parse it without error.
#[test]
fn a_cached_sla_replaced_after_its_check_is_not_what_gets_parsed() {
    let (_scratch, languages) = scratch_6502_root();
    let spec = languages.join("6502.slaspec");
    let checked = crate::compiler::require_packaged_sla_image_for_entry_spec(&spec).unwrap();
    let other = crate::compiler::require_packaged_sla_image_for_entry_spec(
        &languages.join("65c02.slaspec"),
    )
    .unwrap();
    assert_ne!(checked.image, other.image);
    std::fs::write(&checked.path, &*other.image).unwrap();

    // The compiler's frontend.
    let frontend = crate::compiler::compile_frontend_for_entry_spec(&spec).unwrap();
    let expected = crate::compiler::compile_frontend_for_entry_spec_from_source(&spec).unwrap();
    assert!(
        frontend == expected,
        "the frontend was built from the replaced file"
    );

    // The runtime's frontend sources.
    let sources = crate::compiler::frontend_sources(&spec).unwrap();
    assert!(
        sources.sla().unwrap().1 == &checked.image[..],
        "the frontend sources hold the replaced file"
    );

    // The runtime's register and userop tables.
    let maps = sla_runtime_maps_for_language("6502:LE:16:default")
        .unwrap()
        .expect("6502 tables");
    assert_eq!(
        maps.spec_version,
        compute_sla_spec_version(&checked.image),
        "the runtime tables were parsed from the replaced file"
    );
}

/// A `.sla` that should exist but cannot be produced is an error for the
/// table APIs that need it (and logged, then `None`, for the `Option`
/// ones), never a silent "no tables". Negative control: a language of
/// the same tree whose source is intact gets its table.
///
/// Points the process's spec root at a copy of the 6502 sources in which
/// 6502.slaspec is edited, so it no longer compiles to the digest compiled
/// into the binary. nextest runs each test in its own process.
#[test]
fn a_sla_that_cannot_be_produced_is_an_error_not_missing_tables() {
    let (_scratch, languages) = scratch_6502_root();

    // Negative control first: with the source intact, 65C02 (which
    // includes 6502.slaspec) resolves and has a table.
    let intact = BinaryLoadSpec::new("ELF", 0, "65C02:LE:16:default", "gcc", "unit-test");
    let registers = try_register_map_for_load_spec(&intact)
        .expect("65c02 resolves")
        .expect("65c02 has a table");
    assert!(!registers.is_empty());

    let slaspec = languages.join("6502.slaspec");
    let mut text = std::fs::read_to_string(&slaspec).unwrap();
    text.push_str("\ndefine pcodeop fission_test_only_edit;\n");
    std::fs::write(&slaspec, text).unwrap();
    let broken = BinaryLoadSpec::new("ELF", 0, "6502:LE:16:default", "gcc", "unit-test");
    let err = try_register_map_for_load_spec(&broken).expect_err("a broken .sla is an error");
    std::env::remove_var("FISSION_SLEIGH_SPEC_DIR");
    std::env::remove_var("FISSION_SLEIGH_CACHE_DIR");
    assert!(format!("{err:#}").contains("pins 6502/6502"), "{err:#}");
    assert!(try_userop_map_for_load_spec(&broken).is_err());
    assert!(register_map_for_load_spec(&broken).is_none());
}
