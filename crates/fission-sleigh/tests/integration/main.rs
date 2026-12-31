//! The crate's integration tests, one module per former test binary.
//!
//! Every `tests/*.rs` file used to be its own test binary, each linked
//! against the whole dependency graph. Linking them one by one was most of a
//! test build's time and disk (docs/BUILD_PERFORMANCE.md). A test's name is
//! now `<file>::<test>` in the binary `integration`; nextest still runs each
//! test in a process of its own.
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not, so a test cannot be silently left out.

mod aarch64_neon_operands;
mod arm_spec_defects;
mod avr8_flags_stack_and_fmul;
mod cfg_snapshot_fixture;
// A directory module: the decoder against llvm-mc and GNU objdump.
mod decode_differential;
mod encode;
mod implicit_state_operands;
mod instruction_form;
mod intrinsic_contracts;
mod intrinsic_registry_integration;
mod subtable_context_effects;
mod unimplemented_pcode;
mod unlace_provenance;
mod userop_classes;
mod word_addressed_branch_targets;
mod x86_decode_gaps;
mod x86_evex_masked_stores;
mod x86_kuna_parity;
mod x86_vex_wide_crypto_ifma;
mod xtensa_spec_defects;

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
