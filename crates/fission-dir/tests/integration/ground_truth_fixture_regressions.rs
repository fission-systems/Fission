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
    ground_truth_at_path(&path, address)
}

fn ground_truth_at_path(path: &std::path::Path, address: u64) -> (VerifyOutcome, usize, usize) {
    let fixture = path.display();
    let binary = LoadedBinary::from_file(path).unwrap_or_else(|e| panic!("load {fixture}: {e}"));
    let facts = FactStore::from_binary(&binary);
    let func = binary
        .functions
        .iter()
        .find(|f| f.address == address)
        .unwrap_or_else(|| panic!("{fixture}: no function at {address:#x}"))
        .clone();
    let pair = decompile_one(&binary, &facts, &func)
        .unwrap_or_else(|e| panic!("{fixture} {address:#x}: decompile: {e}"));
    let mut harness = EmulatorHarness::build(path, Some(STEP_BUDGET))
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

/// AArch64 `adrp` + offset global stores (#1979). `grant` and `log_byte` end in
/// `str w9, [x8, #off]` of an `add`/zero-extended value. Subvariable flow
/// narrowed that value and renamed the global's write into the narrow local,
/// so the HIR stored nothing and the machine's byte was missing from the tree.
#[test]
fn adrp_offset_global_store_matches_the_machine() {
    for (fixture, address) in [
        ("a64_and3.elf", 0x101a904),
        ("a64_segv_grant.elf", 0x101a934),
        ("a64_rfc_auth.elf", 0x101a8f4),
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("fission-causal")
            .join("testdata")
            .join(fixture);
        let (outcome, checked, planned) = ground_truth_at_path(&path, address);
        assert!(
            matches!(outcome, VerifyOutcome::Equivalent { checked } if checked > 0),
            "{fixture} {address:#x}: {outcome:?} ({checked}/{planned} runs)"
        );
    }
}

/// A counter or index carried through a loop and read only at the return (#2072).
/// `count_char` (`n++` under a condition) and `find_index` (an index returned
/// after `break`) as gcc 13.3.0 `-Os` and clang 18.1.3 `-O1` build them. The
/// Return's ABI read of `eax` named the register in another address-space
/// spelling than the lifted p-code, so the loop's phi was never transported and
/// the update disappeared: `count_char("ii", 'i')` returned 0, not 2.
///
/// `Inconclusive` is expected: the arguments are pointers into the synthetic
/// memory model, so no run is native-admissible. Every run that executed must
/// still agree, and nearly all of them executed.
#[test]
fn loop_value_read_only_at_the_return_keeps_its_update() {
    for (fixture, address) in [
        ("return_register_loop_gcc13_x64_os.elf", 0x401000),
        ("return_register_loop_gcc13_x64_os.elf", 0x401015),
        ("return_register_loop_clang18_x64_o1.elf", 0x201220),
    ] {
        let (outcome, checked, planned) = ground_truth_at(fixture, address);
        assert!(
            !matches!(
                outcome,
                VerifyOutcome::Diverged(_) | VerifyOutcome::Suspect(_)
            ),
            "{fixture} {address:#x}: {outcome:?} ({checked}/{planned} runs)"
        );
        assert!(
            checked > 100,
            "{fixture} {address:#x}: only {checked}/{planned} runs executed"
        );
    }
}
