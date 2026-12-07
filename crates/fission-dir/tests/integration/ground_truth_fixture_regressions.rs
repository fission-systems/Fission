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

/// `fib_iter` (`unrolled_remainder_clang18.c`) as clang 18.1.3 `-O2` unrolls it
/// by 8 and finishes with a remainder loop counted down from `n & 7` (#1986).
/// Its loop-carried registers are zeroed or seeded on the `n < 8` path
/// (`xor edx, edx` names `edx` as an operand), so the HIR read a counter no
/// statement assigned and a `b` that was never set to 1: `fib_iter(1)` returned
/// garbage.
#[test]
fn unrolled_loop_remainder_carries_its_counter_and_both_values() {
    // x86-64 and x86-32 builds of one source (see the fixture's `.c`).
    for (fixture, address) in [
        ("unrolled_remainder_clang18_x64_o2.elf", 0x2011c0),
        ("unrolled_remainder_clang18_x86_o2.elf", 0x401140),
    ] {
        let (outcome, checked, planned) = ground_truth_at(fixture, address);
        assert!(
            !matches!(
                outcome,
                VerifyOutcome::Diverged(_) | VerifyOutcome::Suspect(_)
            ),
            "{fixture} {address:#x}: {outcome:?} ({checked}/{planned} runs)"
        );
        // A divergence stops the run at the first few counterexamples (8
        // checked before the fix); a clean function runs the whole plan.
        assert!(
            checked > 8,
            "{fixture} {address:#x}: only {checked}/{planned} runs executed"
        );
    }
}

/// `nested_loop` (`nested_loop_clang18.c`): clang 18.1.3 `-O2` unrolls the inner
/// loop by 8 and counts its remainder loop down from `m & 7`. The inner counter
/// `ecx` is zeroed by `xor ecx, ecx` at the top of every outer iteration, so the
/// zeroing reaches the join through a phi the outer loop carries. That phi was
/// counted as read by the folded `xor`, which made the entry value of `ecx` an
/// observable input and sent the register to the legacy lowering: the remainder
/// loop printed a counter nothing assigned (`ebp ^ ebx; ebp++`) (#1986).
#[test]
fn unrolled_inner_loop_remainder_starts_from_the_zeroed_counter() {
    for (fixture, address) in [
        ("nested_loop_clang18_x64_o2.elf", 0x2011d0),
        ("nested_loop_clang18_x86_o2.elf", 0x401160),
    ] {
        let (outcome, checked, planned) = ground_truth_at(fixture, address);
        assert!(
            !matches!(
                outcome,
                VerifyOutcome::Diverged(_) | VerifyOutcome::Suspect(_)
            ),
            "{fixture} {address:#x}: {outcome:?} ({checked}/{planned} runs)"
        );
        // Before the fix the run stopped at the third counterexample (9-10
        // checked); a clean function runs well past that.
        assert!(
            checked > 20,
            "{fixture} {address:#x}: only {checked}/{planned} runs executed"
        );
    }
}

/// `memchr` (in `x64_dyn_split_debug_test.elf`): `xor eax, eax` makes `eax` a
/// plan storage once folded zero idioms stop counting as reads, and the only
/// reader of the `eax` join before the `ret` is the return itself. Nothing
/// binds that join, so the return read the pointer the scan started from, not
/// the one it found. A return register whose join only the return reads stays
/// off the plan.
#[test]
fn return_only_join_of_a_planned_register_is_not_left_unbound() {
    for (fixture, address) in [(
        "../../fission-loader/testdata/x64_dyn_split_debug_test.elf",
        0x403480,
    )] {
        let (outcome, checked, planned) = ground_truth_at(fixture, address);
        assert!(
            !matches!(
                outcome,
                VerifyOutcome::Diverged(_) | VerifyOutcome::Suspect(_)
            ),
            "{fixture} {address:#x}: {outcome:?} ({checked}/{planned} runs)"
        );
        assert!(
            checked > 20,
            "{fixture} {address:#x}: only {checked}/{planned} runs executed"
        );
    }
}
