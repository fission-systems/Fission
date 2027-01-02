//! Calls on both sides of a ground-truth check, on the fixture checked into
//! this crate (`fixtures/ground_truth_fixture.c`).
//!
//! A stubbed call does what any callee may: it rewrites the image's writable
//! data and the memory it was handed, and leaves anything in the registers
//! the convention lets it kill. The same stub runs on both sides, so a
//! decompiled body that is right about the call agrees, and one that keeps a
//! value across the call the machine reloads does not.

use fission_dir::report::VerifyOutcome;
use fission_dir::{
    CallStub, EmulatorHarness, Grounding, InitialState, RunPlan, StubbedEnd, call_sites,
    check_ground_truth_report, check_ground_truth_with, decompile_one,
};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_midend_core::ir::{HirExpr, HirFunction, HirLValue, HirStmt};
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

const RUNS: usize = 64;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/ground_truth_fixture.elf")
}

fn address_of(binary: &LoadedBinary, name: &str) -> u64 {
    let inner = binary.inner();
    let index = *inner
        .function_name_index
        .get(name)
        .unwrap_or_else(|| panic!("{name} in the fixture's symbols"));
    inner.functions[index].address
}

/// Check `name`, with its decompiled tree first passed through `edit`.
fn check_edited(name: &str, edit: impl FnOnce(&mut HirFunction)) -> VerifyOutcome {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let address = address_of(&binary, name);
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: name.to_string(),
        address,
        ..Default::default()
    };
    let mut pair = decompile_one(&binary, &facts, &func).expect("decompile");
    edit(&mut pair.hir);
    let grounding = Grounding::for_function(&binary, address, &pair);
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    check_ground_truth_with(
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

/// `before = g_value; note(before); return before * 3 + g_value;` -- the
/// stub rewrites `g_value` at the call, and the decompiled body, which reads
/// it again after the call as the machine does, agrees on every run.
#[test]
fn a_global_read_on_both_sides_of_a_call_agrees() {
    match check_edited("reload_after_call", |_| {}) {
        VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS),
        other => panic!("reload_after_call: expected agreement, got {other:?}"),
    }
}

/// Replace every read of `from` in `expr` with a read of `to`.
fn rename_reads(expr: &mut HirExpr, from: &str, to: &str) {
    match expr {
        HirExpr::Var(name) if name == from => *name = to.to_string(),
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => rename_reads(expr, from, to),
        HirExpr::Binary { lhs, rhs, .. } => {
            rename_reads(lhs, from, to);
            rename_reads(rhs, from, to);
        }
        HirExpr::Call { args, .. } => args.iter_mut().for_each(|a| rename_reads(a, from, to)),
        _ => {}
    }
}

/// The same body with the copy taken before the call carried past it: the
/// read of `g_value` that saved it moves to after the call, which is what a
/// copy propagation that ignores the call would print. The stub's write to
/// `g_value` makes that differ from the machine, which used the old value.
/// (With a stub that writes nothing, it would agree: the defect would hide.)
#[test]
fn a_copy_carried_across_a_call_differs() {
    let outcome = check_edited("reload_after_call", |hir| {
        let copy = hir
            .body
            .iter()
            .position(|stmt| {
                matches!(stmt, HirStmt::Assign { lhs: HirLValue::Var(_), rhs: HirExpr::Var(g), .. } if g == "g_value")
            })
            .expect("the copy of g_value taken before the call");
        let HirStmt::Assign {
            lhs: HirLValue::Var(saved),
            ..
        } = hir.body.remove(copy)
        else {
            unreachable!()
        };
        for stmt in hir.body.iter_mut() {
            match stmt {
                HirStmt::Expr(expr, _) | HirStmt::Return(Some(expr), _) => {
                    rename_reads(expr, &saved, "g_value")
                }
                HirStmt::Assign { rhs, .. } => rename_reads(rhs, &saved, "g_value"),
                _ => {}
            }
        }
    });
    assert!(
        matches!(outcome, VerifyOutcome::Diverged(_)),
        "expected a difference, got {outcome:?}"
    );
}

/// A stubbed call leaves the stub's word in every register the convention
/// lets a callee kill, and its own result in the return register.
/// `call_then_return` touches none of them after the call, so they reach
/// the function's return as the stub left them.
#[test]
fn a_stubbed_call_overwrites_the_registers_a_call_kills() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let address = address_of(&binary, "call_then_return");
    let flow = call_sites(&binary, address).expect("call sites");
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    let state = InitialState::new(fission_dir::DEFAULT_SEED, 40);
    harness.begin_run(address, &[7], &state).expect("set up");
    let result = |_: usize| 0x5151;
    let clobber = |n: usize, index: usize| 0x1000 + 0x10 * n as u64 + index as u64;
    let writes = |_: usize, _: &[u64]| Vec::new();
    let run = harness
        .run_prepared(
            &flow,
            &CallStub {
                result: &result,
                clobber: Some(&clobber),
                writes: &writes,
            },
        )
        .expect("run");
    assert!(matches!(run.end, StubbedEnd::Returned(7)), "{:?}", run.end);
    // SysV x86-64: rax rcx rdx rsi rdi r8 r9 r10 r11; rax is the result.
    let killed = ["rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
    let names: Vec<String> = killed.iter().map(|r| r.to_string()).collect();
    for (offset, (name, value)) in harness.registers(&names).into_iter().enumerate() {
        assert_eq!(
            value as u64,
            0x1000 + offset as u64 + 1,
            "{name} after the call"
        );
    }
}

/// `_start` uses `call $+5` to leave an internal return address on the stack,
/// then tail-jumps to `__libc_start_main`. The ground-truth call stub returns
/// through that internal address and reaches the same tail jump a second time.
/// The printed tree has the one tail call, so this run is unresolved call-stack
/// behavior rather than a proof that the call is missing from the tree.
#[test]
fn internal_return_address_during_tail_call_is_not_a_divergence() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load static ELF fixture");
    let address = address_of(&binary, "_start");
    assert_eq!(address, 0x1002050);
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "_start".to_string(),
        address,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile _start");
    let grounding = Grounding::for_function(&binary, address, &pair);
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
    let report = check_ground_truth_report(
        &mut harness,
        address,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: 8,
            ..RunPlan::default()
        },
        &grounding,
    );

    assert!(
        matches!(report.outcome, VerifyOutcome::Inconclusive { .. }),
        "the return-address trampoline makes the tail-call count unknown; it must not be a false divergence or agreement: {report:?}"
    );
    assert!(
        report.denominators.unknown_runs > 0,
        "{:?}",
        report.denominators
    );
    assert_eq!(
        report.denominators.diverged_runs, 0,
        "{:?}",
        report.denominators
    );
}

/// glibc's `error(status, ...)` exits when `status` is not zero and returns
/// when it is (`fixtures/status_exit_fixture.c`). The argument of the run's own
/// call decides, and only for an import bound to glibc: an unversioned `error`
/// may be another library's, so a call of it goes on.
#[test]
fn a_glibc_error_call_ends_the_run_when_its_status_is_not_zero() {
    let ends_at_the_call = |fixture: &str, status: u64| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(fixture);
        let binary = LoadedBinary::from_file(&path).expect("load fixture");
        let address = address_of(&binary, "report");
        let flow = call_sites(&binary, address).expect("call sites");
        let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("harness");
        let state = InitialState::new(fission_dir::DEFAULT_SEED, 40);
        harness
            .begin_run(address, &[status, 7], &state)
            .expect("set up");
        let result = |_: usize| 0;
        let run = harness
            .run_prepared(&flow, &CallStub::returning(&result))
            .expect("run");
        match run.end {
            StubbedEnd::NoReturnCall(_) => true,
            StubbedEnd::Returned(_) => false,
            other => panic!("{fixture} with status {status}: {other:?}"),
        }
    };
    assert!(ends_at_the_call("status_exit_fixture.so", 2));
    assert!(!ends_at_the_call("status_exit_fixture.so", 0));
    assert!(!ends_at_the_call("unversioned_status_exit_fixture.so", 2));
}

#[test]
fn outgoing_stack_words_are_checked_at_the_call() {
    let path = fixture().with_file_name("multi_arch_calls_riscv64_o2.elf");
    let binary = LoadedBinary::from_file(&path).expect("load caller");
    let address = address_of(&binary, "call10");
    let func = binary
        .functions
        .iter()
        .find(|f| f.address == address)
        .unwrap();
    let mut pair = decompile_one(&binary, &FactStore::from_binary(&binary), func).unwrap();
    let mut grounding = Grounding::for_function(&binary, address, &pair);
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).unwrap();
    let mut check = |hir: &HirFunction, grounding: &Grounding| {
        check_ground_truth_with(
            &mut harness,
            address,
            &pair.prehir,
            hir,
            &RunPlan {
                runs: RUNS,
                ..Default::default()
            },
            grounding,
        )
    };
    let outcome = check(&pair.hir, &grounding);
    assert!(
        matches!(outcome, VerifyOutcome::Equivalent { checked: RUNS }),
        "{outcome:?}"
    );

    // With the same machine and trees, removing the independent int
    // declaration must restore the unresolved upper-word check.
    let mut unknown = grounding.clone();
    unknown.debug_info_declares_int = false;
    let VerifyOutcome::Inconclusive { reason } = check(&pair.hir, &unknown) else {
        panic!("the tree cannot establish its own return width");
    };
    assert!(reason.contains("return width is unresolved"), "{reason}");
    assert!(!reason.contains("unobserved stack arguments"), "{reason}");

    // The stub return does not depend on its arguments. Swapping just the
    // two stack values must still be observable, even with unchanged PreHIR.
    let Some(HirStmt::Return(Some(HirExpr::Call { target, args, .. }), _)) =
        pair.hir.body.last_mut()
    else {
        panic!("expected a returned call: {:?}", pair.hir.body);
    };
    assert_eq!(args.len(), 10);
    args.swap(8, 9);
    grounding.declared_callees.insert(target.clone());
    let outcome = check(&pair.hir, &grounding);
    let VerifyOutcome::Diverged(differences) = outcome else {
        panic!("missed swapped stack arguments: {outcome:?}");
    };
    assert!(
        differences[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("argument 8")
    );
    grounding.declared_callees.clear();
    assert!(matches!(
        check(&pair.hir, &grounding),
        VerifyOutcome::Suspect(_)
    ));
}

#[test]
fn escaped_frame_local_is_not_an_outgoing_argument_slot() {
    use fission_dir::eval::{World, run_hir, run_prehir};

    let path = fixture().with_file_name("multi_arch_core_i686_o2.elf");
    let binary = LoadedBinary::from_file(&path).unwrap();
    let address = address_of(&binary, "_start");
    let func = binary
        .functions
        .iter()
        .find(|f| f.address == address)
        .unwrap();
    let pair = decompile_one(&binary, &FactStore::from_binary(&binary), func).unwrap();

    // The return address and saved frame pointer occupy two words above
    // EBP. LEA [EBP-16] passes CFA-24. The push storing this argument at
    // CFA-48 must not make the argument point to its own outgoing slot.
    for cfa in [0x10000_u64, 0x70000000] {
        let locals = pair
            .frame_offsets
            .iter()
            .map(|(name, offset)| (name.clone(), cfa.checked_add_signed(*offset).unwrap()))
            .collect();
        let world = World {
            address_bits: Some(32),
            local_addresses: Some(&locals),
            call_return: Some(&|_| 0),
            ..Default::default()
        };
        let pre = &pair.prehir;
        let hir = &pair.hir;
        for run in [
            run_prehir(&pre.body, &pre.params, &pre.locals, &[7, 9], &world),
            run_hir(&hir.body, &hir.params, &hir.locals, &[7, 9], &world),
        ] {
            let run = run.unwrap();
            let call = run.calls.last().unwrap();
            assert_eq!(call.target, "acc_store");
            assert_eq!(call.args, [cfa as i64 - 24, 7, 9]);
        }
    }
}
