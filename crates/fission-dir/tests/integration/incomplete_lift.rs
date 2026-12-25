//! Verification of a partly lifted function must not report equivalence: both
//! trees are built from the same partial p-code, so they agree whatever the
//! missing instructions do.

use fission_dir::oracle_cross::cross_check_oracles;
use fission_dir::{
    EmulatorHarness, RunPlan, VerifyOutcome, decompile_one, default_samples,
    diff_prehir_hir_with_return_policy,
};
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

const BASE: u64 = 0x1000;

/// `mov eax,edi; add eax,1; (invalid 0f 04); mov [rsi],eax; add eax,41; ret`
fn truncated_binary() -> LoadedBinary {
    let code = [
        0x89, 0xf8, 0x83, 0xc0, 0x01, 0x0f, 0x04, 0x89, 0x06, 0x83, 0xc0, 0x29, 0xc3,
    ];
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF",
        BASE,
        "x86:LE:64:default",
        "gcc",
        "test",
    );
    LoadedBinaryBuilder::new(
        "incomplete.elf".to_string(),
        DataBuffer::Heap(code.to_vec()),
    )
    .format("ELF")
    .is_64bit(true)
    .entry_point(BASE)
    .load_spec(load_spec)
    .add_section(SectionInfo {
        name: ".text".to_string(),
        virtual_address: BASE,
        virtual_size: code.len() as u64,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .build()
    .expect("fixture")
}

#[test]
fn agreement_over_a_partial_lift_is_vacuous() {
    let binary = truncated_binary();
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "f".to_string(),
        address: BASE,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile");

    // The two trees agree on every sample, which is why the reason matters.
    let samples = default_samples(pair.hir.params.len());
    let report = diff_prehir_hir_with_return_policy(
        &pair.prehir,
        &pair.hir,
        &samples,
        pair.debug_info_declares_void,
        false,
    );
    assert!(
        matches!(report.outcome, VerifyOutcome::Equivalent { .. }),
        "{:?}",
        report.outcome
    );
    let reason = pair.agreement_is_vacuous().expect("vacuous");
    assert!(reason.starts_with("incomplete lift: "), "{reason}");
    assert!(reason.contains("0x1005"), "{reason}");
}

#[test]
fn the_oracle_cross_check_refuses_a_partial_lift() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/x64_mingw_control_flow.exe");
    let mut harness = EmulatorHarness::build(&fixture, Some(1_000)).expect("harness");
    let err = cross_check_oracles(&mut harness, &truncated_binary(), BASE, &RunPlan::default())
        .expect_err("a partial lift");
    assert!(err.starts_with("incomplete lift: "), "{err}");
}
