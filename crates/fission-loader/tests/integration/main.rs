//! The crate's integration tests, one module per former test binary.
//!
//! Every `tests/*.rs` file used to be its own test binary, each linked
//! against the whole dependency graph. Linking them one by one was most of a
//! test build's time and disk (docs/BUILD_PERFORMANCE.md). A test's name is
//! now `<file>::<test>` in the binary `integration`; nextest still runs each
//! test in a process of its own.
//!
//! Kept in a binary of their own, `tests/boundary/`: the `*_malformed_headers`
//! sweeps, which install a counting global allocator and a panic hook
//! (`boundary/mutation.rs`).
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not, so a test cannot be silently left out.

mod android_packed_relocations;
mod aout_loader;
mod archive_members;
mod avr_loader;
mod bios_loader;
mod cab_members;
mod cfb_members;
mod cgc_loader;
mod clone_contract;
mod coff_malformed_headers;
mod coff_relocations;
mod companions;
mod container_members;
mod cpool;
mod detector_gcc_version;
mod detector_wrapper_evidence;
mod dex_loader;
mod dol_loader;
mod elf_mapping_symbols;
mod elf_plt_stubs;
mod ftab_loader;
mod gb_loader;
mod gba_loader;
mod identity_coverage_and_truncation;
mod java_class;
mod macho_indirect_symbols;
mod macho_kext_filetype;
mod mbn_loader;
mod mclf_loader;
mod mdt_loader;
mod model_refusal;
mod mz_loader;
mod nes_loader;
mod nro_loader;
mod nso_loader;
mod omf_object;
mod pe_ordinal_imports;
mod pe_ready_to_run_machine;
mod pebble_loader;
mod psxexe_loader;
mod relocation_symbol_address;
mod sevenz_members;
mod sim65_loader;
mod truncate_after_load;
mod upx_unpack;
mod wasm_component;
mod xz_members;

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
