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
use fission_dir::{
    CallOutcome, EmulatorHarness, Grounding, RunPlan, check_ground_truth_report, decompile_one,
};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

const STEP_BUDGET: u64 = 200_000;

fn ground_truth_at(fixture: &str, address: u64) -> (VerifyOutcome, usize, usize) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
    ground_truth_at_path(&path, address)
}

fn ground_truth_at_path(path: &std::path::Path, address: u64) -> (VerifyOutcome, usize, usize) {
    let fixture = path.display();
    let binary = LoadedBinary::from_file(path).unwrap_or_else(|e| panic!("load {fixture}: {e}"));
    let facts = FactStore::from_binary(&binary);
    // A start found by analysis rather than the symbol table is verified the
    // way `fission_cli verify --addr` does: from its address alone.
    let func = binary
        .functions
        .iter()
        .find(|f| f.address == address)
        .cloned()
        .unwrap_or_else(|| fission_loader::loader::FunctionInfo {
            address,
            ..Default::default()
        });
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
/// the one it found. The Return's implicit read of `eax` now resolves to the
/// lifted register space (#2072), so that join is transported and bound.
#[test]
fn return_only_join_of_a_planned_register_is_not_left_unbound() {
    for (fixture, address) in [(
        "../../fission-loader/fixtures/x64_dyn_split_debug_test.elf",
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
            .join("fixtures")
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

/// `clamp` (`mov eax, edx; cmp; cmovl eax, edi; cmp; cmovl eax, esi`) and
/// `scale_selected` (`lea ecx, [rdi-1]; cmp edi, 4; mov eax, 2; cmovge eax, ecx;
/// imul eax, esi`), #1968. The default value of the register was dropped when
/// the guarded value was consumed and the register redefined later in the block
/// (a second cmov, an `imul`): the HIR read an unassigned local on the path
/// where the condition was false. Both functions are `Diverged` on the unfixed
/// builder.
#[test]
fn cmov_default_value_reaches_the_join() {
    for (name, address) in [("clamp", 0x201220), ("scale_selected", 0x201230)] {
        let (outcome, checked, planned) = ground_truth_at("cmov_default_fixture.elf", address);
        assert!(
            matches!(outcome, VerifyOutcome::Equivalent { checked } if checked > 0),
            "{name}: expected Equivalent, got {outcome:?} ({checked}/{planned} runs)"
        );
    }
}

/// The value a register holds when a `cmovCC` is not taken is its reaching
/// definition, however it was computed: `lea_of_source` derives it from the
/// register the guarded move copies, and the default was lost (#1968).
#[test]
fn cmov_reaching_default_is_kept() {
    let (outcome, checked, planned) =
        ground_truth_at("cmov_reaching_default_fixture.elf", 0x201120);
    assert!(
        matches!(outcome, VerifyOutcome::Equivalent { checked } if checked > 0),
        "lea_of_source: expected Equivalent, got {outcome:?} ({checked}/{planned} runs)"
    );
}

/// `widen_mul` / `widen_add` (`mov eax, 3; cmovl eax, edi; imul rax, rdx`): the
/// machine zero-extends the guarded 32-bit value, and the default is the 32-bit
/// constant `mov eax, 3`, whose p-code is a 32-bit copy that the register's
/// 64-bit variable then holds. Sharing one variable between the two
/// sign-extended the guarded value (86 wrong results). These stay `Diverged` for the older reason (the
/// default is not yet carried to the join, so the HIR reads an unassigned local),
/// but no run may compute a value that disagrees with the machine.
#[test]
fn cmov_default_join_does_not_change_the_width_of_the_guarded_value() {
    for (name, address) in [("widen_mul", 0x201250), ("widen_add", 0x201260)] {
        let (outcome, checked, planned) = ground_truth_at("cmov_default_fixture.elf", address);
        if let VerifyOutcome::Diverged(divergences) = &outcome {
            for d in divergences {
                assert!(
                    d.hir_result.is_none(),
                    "{name}: the HIR computed {:?} where the machine gave {:?} for {:?} \
                     ({checked}/{planned} runs)",
                    d.hir_result,
                    d.emulator_result,
                    d.args
                );
            }
        } else {
            assert!(
                matches!(outcome, VerifyOutcome::Equivalent { .. }),
                "{name}: unexpected {outcome:?}"
            );
        }
    }
}

/// `movzx eax, word ptr [..]; sar eax, 8`: the zero extension leaves bit 31
/// clear, so the arithmetic shift brings in zeros. Once the redundant
/// `& 0xffff` was dropped, inlining the 16-bit value under the signed view of
/// the shift lost the zero extension its 32-bit variable held, and the IR
/// read the cast as a sign extension (#1985).
#[test]
fn zero_extension_before_an_arithmetic_shift_is_kept() {
    for (name, address) in [("zext_load_sar", 0x4010b4), ("zext_reg_sar", 0x4010bd)] {
        let (outcome, checked, planned) = ground_truth_at("zext_then_sar_fixture.elf", address);
        assert!(
            matches!(outcome, VerifyOutcome::Equivalent { checked } if checked > 0),
            "{name}: expected Equivalent, got {outcome:?} ({checked}/{planned} runs)"
        );
    }
}

/// musl `memchr` (static x86-64). The 8-byte scan leaves through a block it
/// shares with the entry path (`mov rax, rdi; mov rcx, rdx; jmp tail`), after
/// the scan advanced `rdi`. Two defects once lost the pointer it found: the
/// copy of `rdi` there was hoisted above that block's label, so the scan's
/// exit read the starting pointer (or nothing), and the low lane of `rax`,
/// also written by `setz al`, was declared `bool`, which kept 0 or 1 of the
/// pointer's low byte.
#[test]
fn shared_scan_exit_returns_the_pointer_it_found() {
    let (outcome, checked, planned) = ground_truth_at(
        "../../fission-emulator/fixtures/x64_static_printf_malloc.elf",
        0x1006560,
    );
    assert!(
        !matches!(
            outcome,
            VerifyOutcome::Diverged(_) | VerifyOutcome::Suspect(_)
        ),
        "memchr: {outcome:?} ({checked}/{planned} runs)"
    );
    assert!(checked > 0, "memchr: no run executed ({checked}/{planned})");
}

/// Dynamic ELF32 fixtures (x86-32 PIE/non-PIE and ARM32/Thumb) reach both the
/// call harness and ground truth instead of failing at the ELF loader. `add1`
/// must prove equivalent; the PLT-importing `say` and relocated-static `main`
/// exercise the 32-bit HLE trampoline range and 32-bit REL relocations.
#[test]
fn elf32_dynamic_fixtures_reach_call_and_ground_truth() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fission-emulator/fixtures");
    for name in [
        "x86_32_dyn_pie.elf",
        "x86_32_dyn_nopie.elf",
        "arm32_dyn_arm.elf",
        "arm32_dyn_thumb.elf",
    ] {
        let path = dir.join(name);
        let binary = LoadedBinary::from_file(&path).unwrap_or_else(|e| panic!("{name}: load: {e}"));
        let address = |function: &str| {
            binary
                .functions
                .iter()
                .find(|f| f.name == function)
                .unwrap_or_else(|| panic!("{name}: no function `{function}`"))
                .address
        };
        let add1 = address("add1");
        let (outcome, checked, planned) = ground_truth_at_path(&path, add1);
        assert!(
            matches!(outcome, VerifyOutcome::Equivalent { checked } if checked > 0),
            "{name}: add1 expected Equivalent, got {outcome:?} ({checked}/{planned} runs)"
        );
        let mut harness = EmulatorHarness::build(&path, Some(STEP_BUDGET))
            .unwrap_or_else(|e| panic!("{name}: harness: {e}"));
        let call = harness
            .call(add1, &[41])
            .unwrap_or_else(|e| panic!("{name}: call add1: {e}"));
        assert!(
            matches!(call, CallOutcome::Returned(42)),
            "{name}: add1(41) -> {call:?}"
        );
        let say = address("say");
        let call = harness
            .call(say, &[])
            .unwrap_or_else(|e| panic!("{name}: call say: {e}"));
        assert!(
            matches!(call, CallOutcome::Returned(3)),
            "{name}: say() -> {call:?}"
        );
        let main = address("main");
        let call = harness
            .call(main, &[])
            .unwrap_or_else(|e| panic!("{name}: call main: {e}"));
        assert!(
            matches!(call, CallOutcome::Returned(4)),
            "{name}: main() -> {call:?}"
        );
    }
}

#[test]
fn stack_only_calls_compare_each_new_outgoing_word() {
    // Each call writes the one argument at the current stack pointer.
    // Interception happens before the return-address push.
    let (outcome, checked, planned) = ground_truth_at("multi_arch_calls_i686_o2.elf", 0x113c0);
    assert!(
        matches!(outcome, VerifyOutcome::Equivalent { .. }),
        "{outcome:?}"
    );
    assert_eq!(checked, planned);
}
