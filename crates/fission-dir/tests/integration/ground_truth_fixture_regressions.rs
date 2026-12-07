// SPDX-License-Identifier: Apache-2.0
//! Ground truth over real fixture functions that once diverged from the machine
//! (#1549 family B). Each pair of PreHIR and HIR agreed with the other and not
//! with the machine code, so only the emulator tier sees them. A check on a
//! hand-built IR shape cannot stand in for these: both defects need the whole
//! lift -> builder -> normalize chain a real compiler's instruction mix drives.
//!
//! `Diverged` and `Suspect` are what fail here. `Inconclusive` is allowed for
//! the two functions whose synthetic memory model faults the machine on some
//! runs; every run that did execute must agree.

use fission_dir::report::VerifyOutcome;
use fission_dir::{EmulatorHarness, Grounding, RunPlan, check_ground_truth_report, decompile_one};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

const STEP_BUDGET: u64 = 200_000;

fn ground_truth_at(fixture: &str, address: u64) -> (VerifyOutcome, usize, usize) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(fixture);
    let binary = LoadedBinary::from_file(&path).unwrap_or_else(|e| panic!("load {fixture}: {e}"));
    let facts = FactStore::from_binary(&binary);
    let func = binary
        .functions
        .iter()
        .find(|f| f.address == address)
        .unwrap_or_else(|| panic!("{fixture}: no function at {address:#x}"))
        .clone();
    let pair = decompile_one(&binary, &facts, &func)
        .unwrap_or_else(|e| panic!("{fixture} {address:#x}: decompile: {e}"));
    let mut harness = EmulatorHarness::build(&path, Some(STEP_BUDGET))
        .unwrap_or_else(|e| panic!("{fixture}: emulator: {e}"));
    let report = check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &RunPlan::default(),
        &Grounding::for_function(&binary, address, &pair),
    );
    let d = report.denominators;
    (report.outcome, d.checked_runs, d.planned_runs)
}

/// `layout_shift_anchor_pad`: `add eax, [rcx + rdx*8]` over a 128-byte global.
/// Pointer-arithmetic recovery typed the table from the stride and dropped the
/// multiply, so the HIR read `base + i` bytes.
#[test]
fn table_read_with_a_scaled_index_matches_the_machine() {
    let (outcome, checked, planned) =
        ground_truth_at("metamorphic_host_gcc13_x64_layout.elf", 0x1370);
    assert!(
        matches!(outcome, VerifyOutcome::Equivalent { checked } if checked > 0),
        "expected Equivalent, got {outcome:?} ({checked}/{planned} runs)"
    );
}

/// `diag_multi_slot_buf` (layout) and its O2 sibling: `xor al, [rdi+2]`
/// followed by `xor eax, 0x5a` rebuilt the first xor from its inputs at the
/// wide read, after it had already replaced the register, and applied it twice.
#[test]
fn read_modify_write_low_lane_matches_the_machine() {
    for (fixture, address) in [
        ("metamorphic_host_gcc13_x64_layout.elf", 0x1470),
        ("metamorphic_host_gcc13_x64_o2.elf", 0x1440),
    ] {
        let (outcome, checked, planned) = ground_truth_at(fixture, address);
        assert!(
            !matches!(
                outcome,
                VerifyOutcome::Diverged(_) | VerifyOutcome::Suspect(_)
            ),
            "{fixture} {address:#x}: {outcome:?} ({checked}/{planned} runs)"
        );
        assert!(checked > 0, "{fixture} {address:#x}: no run executed");
    }
}
