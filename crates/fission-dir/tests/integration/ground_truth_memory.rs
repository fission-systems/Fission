//! Memory on both sides of a ground-truth check, on the fixture checked into
//! this crate (`fixtures/ground_truth_fixture.c`).
//!
//! A local whose address the body takes lives in the frame, at the slot the
//! machine uses: the decompiler places each stack slot relative to the
//! canonical frame address. A string literal is the bytes the decompiler
//! read it from.

use fission_dir::product::UnresolvedEffectKind;
use fission_dir::report::VerifyOutcome;
use fission_dir::{
    EmulatorHarness, GroundTruthReport, Grounding, RunPlan, check_ground_truth_report,
    decompile_one,
};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

const RUNS: usize = 64;

fn check(name: &str) -> VerifyOutcome {
    check_in("ground_truth_fixture.elf", name).outcome
}

fn check_in(fixture: &str, name: &str) -> GroundTruthReport {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
    check_at(&path, name)
}

fn check_at(path: &std::path::Path, name: &str) -> GroundTruthReport {
    let path = path.to_path_buf();
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let address = {
        let inner = binary.inner();
        let index = *inner
            .function_name_index
            .get(name)
            .unwrap_or_else(|| panic!("{name} in the fixture's symbols"));
        inner.functions[index].address
    };
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: name.to_string(),
        address,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile");
    let grounding = Grounding::for_function(&binary, address, &pair);
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: RUNS,
            ..RunPlan::default()
        },
        &grounding,
    )
}

/// `int x = a * 3; bump(&x); return a + 1;` -- the call's argument is a
/// frame address, and the stubbed call is compared argument by argument, so
/// a tree whose `&x` is not the machine's diverges.
///
/// `x`'s extent is the decompiler's inference, so agreement needs the whole
/// private frame to agree, and the machine also saves `rbx` there (bytes the
/// tree does not model). Such runs are unknown, not agreement; what this
/// test pins is that no run diverges.
#[test]
fn a_local_whose_address_a_call_receives_is_the_same_pointer_on_both_sides() {
    assert_frame_agreement(check_in("ground_truth_fixture.elf", "give_local"));
}

/// `"fixture text"[i & 7]`: the tree reads the literal's bytes where the
/// decompiler found them.
#[test]
fn a_string_literal_reads_the_bytes_it_was_read_from() {
    match check("literal_char") {
        VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS),
        other => panic!("literal_char: expected agreement, got {other:?}"),
    }
}

/// A local array indexed by the run's value, and a literal passed to a
/// call: both used to be refused (`AddressOfLocal`, "no address for
/// global"). Whatever the decompiled text gets right or wrong about them,
/// they are now checked. (`pass_literal` passes the wrong literal, but to a
/// callee whose prototype was recovered, so it is a suspect.)
#[test]
fn a_local_array_and_a_literal_argument_are_checked() {
    for name in ["pick_local", "pass_literal"] {
        let outcome = check(name);
        assert!(
            matches!(
                outcome,
                VerifyOutcome::Equivalent { .. }
                    | VerifyOutcome::Diverged(_)
                    | VerifyOutcome::Suspect(_)
            ),
            "{name}: expected a verdict, got {outcome:?}"
        );
    }
}

/// `int x = a; bump(&x); return x + 1;` after a `push rax`: the call pushes
/// its return address and the callee's `ret` pops it, so the load after the
/// call reads the slot the store before it wrote. Counting the pushed word
/// twice put the load a word below, at a local nothing wrote, and the
/// returned value was read from it.
///
/// The frame object is the decompiler's inference here too, so runs are
/// unknown rather than agreement (as for `give_local`); none diverges.
#[test]
fn a_local_read_after_a_call_is_the_slot_written_before_it() {
    let report = check_in("ground_truth_fixture.elf", "pass_local");
    assert_frame_agreement(report);
}

/// `volatile int v[4]; ... return v[i & 3];`: the tree reads
/// `*(&local_18 + (i & 3) * 4)`, whose pointer reaches the slots beside
/// `local_18`, which the tree also names (`local_14`, `local_10`, `local_c`)
/// and assigns. Those names stand for the same frame bytes, so a read through
/// the pointer must see what they were assigned.
#[test]
fn a_pointer_into_the_frame_reads_what_the_neighbouring_locals_hold() {
    match check("pick_local") {
        VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS),
        other => panic!("pick_local: expected agreement, got {other:?}"),
    }
}

/// `mov rdi, [rsp]` at entry reads the word the caller left there (the return
/// address; `argc` for a real `_start`). The tree reads it as a local nothing
/// assigns, which is the machine's bytes at that slot, not an undefined
/// variable.
#[test]
fn a_local_at_the_entry_stack_pointer_is_the_callers_word() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/indirect_dispatch_x64.elf");
    match check_at(&path, "_start").outcome {
        VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS),
        other => panic!("_start: expected agreement, got {other:?}"),
    }
}

/// `void dispatch(unsigned op)` (the binary's debug info says so) returns
/// through a tail call, or on `op > 299` with whatever `rax` held. The printed
/// code returns nothing, so the register is not part of what it computes.
/// (Some runs stop where the harness cannot follow a jump-table target; those
/// are skipped, never counted as agreement.)
#[test]
fn a_function_declared_void_has_no_return_value_to_compare() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-sleigh/fixtures/x64_dense_switch_300.so");
    let report = check_at(&path, "dispatch");
    assert!(
        !matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "dispatch: {:?}",
        report.outcome
    );
    assert!(
        report.denominators.checked_runs > 0,
        "{:?}",
        report.denominators
    );

    // The concrete tier compares PreHIR with HIR: PreHIR, built before the
    // declaration applied, ends the `op > 299` path with `return rax;` for a
    // register nothing bound, which is not an error in a function whose
    // result nobody observes.
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let facts = FactStore::from_binary(&binary);
    let address = {
        let inner = binary.inner();
        inner.functions[*inner.function_name_index.get("dispatch").expect("dispatch")].address
    };
    let func = FunctionInfo {
        name: "dispatch".to_string(),
        address,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile");
    assert!(
        pair.debug_info_declares_void,
        "the fixture's DWARF declares `dispatch` void"
    );
    let samples = fission_dir::default_samples(pair.hir.params.len());
    let concrete = fission_dir::diff_prehir_hir_declared(
        &pair.prehir,
        &pair.hir,
        &samples,
        pair.debug_info_declares_void,
    );
    assert_eq!(
        concrete.counts.asymmetric_errors, 0,
        "PreHIR and HIR err on different samples: {:?}",
        concrete.counts
    );
    assert!(!matches!(concrete.outcome, VerifyOutcome::Diverged(_)));
}

/// A `void` the binary does not declare is the decompiler's own claim.
/// `dispatch_value` (`fixtures/void_tail_call_fixture.c`) is `void` in the
/// fixture's DWARF, and every exit of it is a tail jump to an `int` function,
/// so the machine leaves that callee's result in `rax`. The same printed code
/// with that provenance taken away (as for a `void` the decompiler inferred
/// from bare returns, or took from a runtime signature) is a function that
/// drops a return value, and the register is compared again. The control:
/// with the provenance it is not.
#[test]
fn a_void_without_debug_info_does_not_turn_the_return_comparison_off() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/void_tail_call_fixture.so");
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let facts = FactStore::from_binary(&binary);
    let address = {
        let inner = binary.inner();
        inner.functions[*inner
            .function_name_index
            .get("dispatch_value")
            .expect("dispatch_value")]
        .address
    };
    let func = FunctionInfo {
        name: "dispatch_value".to_string(),
        address,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile");
    let declared = Grounding::for_function(&binary, address, &pair);
    assert!(declared.debug_info_declares_void);
    let inferred = Grounding {
        debug_info_declares_void: false,
        ..declared.clone()
    };
    let plan = RunPlan {
        runs: RUNS,
        ..RunPlan::default()
    };
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    let with_debug_info = check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &plan,
        &declared,
    );
    assert!(
        !matches!(with_debug_info.outcome, VerifyOutcome::Diverged(_)),
        "{:?}",
        with_debug_info.outcome
    );
    let without = check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &plan,
        &inferred,
    );
    assert!(
        matches!(without.outcome, VerifyOutcome::Diverged(_)),
        "a `void` no debug info declares must not excuse the return register: {:?}",
        without.outcome
    );
}

/// `histadd` (`fixtures/guarded_exit_fixture.c`) returns early when
/// `line_equal` finds the line already there. Its early exits share one
/// epilogue and the code after the test is reached from two places, and the
/// printed code once called `line_equal` without testing its result: the
/// jump to the epilogue inside the guard was dropped, so `dup_line` ran for
/// a line that was already there. The machine calls it once.
#[test]
fn an_early_exit_on_a_call_result_still_tests_the_result() {
    let report = check_in("guarded_exit_fixture.so", "histadd");
    assert!(
        !matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "histadd: {:?}",
        report.outcome
    );
    assert!(
        report.denominators.checked_runs > 0,
        "{:?}",
        report.denominators
    );
}

/// Code after `error(1, ...)` runs unless `error` is glibc's
/// (`fixtures/status_exit_fixture.c`). The unversioned import once lost
/// everything after the call, although that `error` may return; and the glibc
/// one, whose tree stops at the call, was compared with a machine that went on.
#[test]
fn code_after_an_error_call_is_dropped_only_where_glibc_exits() {
    for fixture in [
        "status_exit_fixture.so",
        "unversioned_status_exit_fixture.so",
    ] {
        for name in ["refuse_negative", "warn_negative", "report"] {
            let report = check_in(fixture, name);
            assert!(
                matches!(report.outcome, VerifyOutcome::Equivalent { checked: RUNS }),
                "{fixture} {name}: {:?}",
                report.outcome
            );
        }
    }
}

/// A test that picks one of two tail calls
/// (`fixtures/conditional_tail_call_fixture.c`): the compiler leaves
/// `je on_b@plt` with `jmp on_a@plt` after it. Lowered as an unconditional
/// transfer, the jump lost its test, the tree called `on_b` and then
/// `on_a`, and printed `on_b` as a data global, so no run could be checked.
/// With the test kept the tree is `if (c) return on_a(); else return on_b();`,
/// runs are checked, and none disagrees with the machine.
#[test]
fn a_conditional_jump_to_a_plt_stub_keeps_its_condition() {
    let report = check_in("conditional_tail_call_fixture.so", "pick");
    assert!(
        !matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "pick: {:?}",
        report.outcome
    );
    // The jump is a tail call only where it is taken: the machine run stubs
    // it there and carries on where it is not. Unstubbed, the taken runs left
    // the decoded function and ended as emulator errors.
    assert_eq!(
        report.denominators.skipped_emulator_errors, 0,
        "{:?}",
        report.denominators
    );
    assert!(
        report.denominators.checked_runs > 0,
        "{:?}",
        report.denominators
    );
}

/// Two arms, each leaving through an exit block of its own (`return cold()`),
/// and one `return 7` join between the first arm and its exit
/// (`fixtures/shared_join_fixture.s`). The jump from the first arm to the join
/// was printed as "fall off the end of the arm", and the first arm's exit block
/// follows the join in layout order, so the tree ran into it: `first_call()`
/// was followed by `return cold_one()` where the machine returns 7.
#[test]
fn an_arm_that_reaches_the_join_does_not_run_into_its_own_exit_block() {
    let report = check_in("shared_join_fixture.so", "pick");
    assert!(
        !matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "pick: {:?}",
        report.outcome
    );
    assert!(
        report.denominators.checked_runs > 0,
        "{:?}",
        report.denominators
    );
}

/// A lookup that tests a value it reassigns between two tests
/// (`fixtures/reassigned_guard_fixture.c`): `if (x) { d = getdata(x); if (d)
/// return tocall(d); } return 0;`. Both tests are a jump on the return
/// register to one block that returns 0, and `getdata` writes that register
/// between them. Guarded-tail promotion took the first test's outcome for the
/// second, dropped the test of `d`, and the tree called `tocall` on the
/// runs where the machine returned 0.
#[test]
fn a_test_of_a_reassigned_value_is_not_decided_by_the_test_before_the_write() {
    let report = check_in("reassigned_guard_fixture.so", "seek_id");
    assert!(
        !matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "seek_id: {:?}",
        report.outcome
    );
    assert!(
        report.denominators.checked_runs > 0,
        "{:?}",
        report.denominators
    );
}

/// An `-O0` frame (`fixtures/ground_truth_fixture_o0.c`): the buffer passed
/// to a call lives in the whole-frame backing, counted from the steady-state
/// stack pointer, while the frame pointer is the base the scalar slots are
/// named from. Placing every slot with one relation for the whole function
/// put the buffer `0x60` bytes off, and the call's argument differed.
///
/// The buffer's address reaches `fill`, so the object it lies in is
/// observable. The decompiler's object for it is the whole 104-byte frame
/// backing, which also covers the saved `rbp` and the spilled parameter --
/// bytes only the machine stores. Those cannot be told apart from a dropped
/// store, so such runs remain unknown memory, not agreement; what this test
/// pins is that no run diverges, i.e. the call argument is the machine's.
#[test]
fn a_frame_with_two_bases_places_each_slot_by_its_own() {
    assert_frame_agreement(check_in("ground_truth_fixture_o0.elf", "frame_buffer"));
}

fn assert_frame_agreement(report: GroundTruthReport) {
    let counts = report.denominators;
    assert_eq!(counts.planned_runs, RUNS, "{counts:?}");
    assert!(
        counts.unjustified_frame_runs <= counts.unknown_runs,
        "{counts:?}"
    );
    assert_eq!(counts.agreed_runs + counts.unknown_runs, RUNS, "{counts:?}");
    match report.outcome {
        VerifyOutcome::Equivalent { checked } => {
            assert_eq!(checked, RUNS);
            assert_eq!(counts.unknown_runs, 0, "{counts:?}");
        }
        VerifyOutcome::Inconclusive { .. } => {
            assert!(counts.unknown_runs > 0, "{counts:?}");
            assert!(report.unresolved_effects.iter().any(|effect| {
                effect.kind == UnresolvedEffectKind::MemoryAlias
                    && (effect
                        .description
                        .contains("escaped-frame memory is unknown")
                        || effect
                            .description
                            .contains("unjustified private-frame exclusion"))
            }));
        }
        other => panic!("expected sampled frame agreement, got {other:?}"),
    }
}
