//! A call to a thunk that only loads its return address (i386's
//! `__x86.get_pc_thunk.*`) is printed as that constant. Ground truth runs the
//! thunk instead of stubbing it, so the folded tree agrees, a tree with the
//! wrong constant does not, and a dropped call of any other callee is still a
//! call missing from the tree.

use fission_core::architecture::BinaryLoadSpec;
use fission_dir::report::VerifyOutcome;
use fission_dir::{
    EmulatorHarness, Grounding, RunPlan, StubbedEnd, call_sites, check_ground_truth_with,
    decompile_one,
};
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};
use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt};
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::{BTreeMap, BTreeSet};

const RUNS: usize = 32;
const CALLER: u64 = 0x1000;
const RETURN_ADDRESS: u64 = CALLER + 5;
const CALLEE: u64 = 0x1010;

/// `call 0x1010`.
const CALL: [u8; 5] = [0xe8, 0x0b, 0x00, 0x00, 0x00];
/// `long f(long a) { return callee() + a; }` after the call.
const ADD_ARGUMENT_64: &[u8] = &[0x48, 0x01, 0xf8, 0xc3]; // add rax,rdi; ret
const ADD_ARGUMENT_32: &[u8] = &[0x03, 0x44, 0x24, 0x04, 0xc3]; // add eax,[esp+4]; ret

const THUNK_64: &[u8] = &[0x48, 0x8b, 0x04, 0x24, 0xc3]; // mov rax,[rsp]; ret
const THUNK_32: &[u8] = &[0x8b, 0x04, 0x24, 0xc3]; // mov eax,[esp]; ret
/// `mov rax,[rsp]; inc rax; ret`: the return address, and then some.
const NOT_A_THUNK_64: &[u8] = &[0x48, 0x8b, 0x04, 0x24, 0x48, 0xff, 0xc0, 0xc3];

fn image(is_64bit: bool, callee: &[u8]) -> LoadedBinary {
    let mut code = CALL.to_vec();
    code.extend_from_slice(if is_64bit {
        ADD_ARGUMENT_64
    } else {
        ADD_ARGUMENT_32
    });
    let caller_size = code.len() as u64;
    code.resize((CALLEE - CALLER) as usize, 0xcc);
    code.extend_from_slice(callee);
    let size = code.len() as u64;
    let function = |name: &str, address, size| FunctionInfo {
        name: name.into(),
        address,
        size,
        ..Default::default()
    };
    LoadedBinaryBuilder::new("thunk.elf".into(), DataBuffer::Heap(code))
        .format(if is_64bit { "ELF64" } else { "ELF32" })
        .is_64bit(is_64bit)
        .image_base(CALLER)
        .entry_point(CALLER)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: CALLER,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_function(function("f", CALLER, caller_size))
        .add_function(function("callee", CALLEE, callee.len() as u64))
        .load_spec(BinaryLoadSpec::new(
            "ELF",
            CALLER,
            if is_64bit {
                "x86:LE:64:default"
            } else {
                "x86:LE:32:default"
            },
            "gcc",
            "test",
        ))
        .build()
        .expect("thunk image")
}

/// Ground truth of `f`, with its decompiled tree first passed through `edit`.
fn check_edited(binary: &LoadedBinary, edit: impl FnOnce(&mut HirFunction)) -> VerifyOutcome {
    let func = FunctionInfo {
        name: "f".into(),
        address: CALLER,
        ..Default::default()
    };
    let mut pair =
        decompile_one(binary, &FactStore::from_binary(binary), &func).expect("decompile");
    edit(&mut pair.hir);
    let grounding = Grounding::for_function(binary, CALLER, &pair);
    let mut harness = EmulatorHarness::from_binary(binary.clone(), Some(10_000)).expect("harness");
    check_ground_truth_with(
        &mut harness,
        CALLER,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: RUNS,
            ..RunPlan::default()
        },
        &grounding,
    )
}

fn walk(expr: &mut HirExpr, visit: &mut impl FnMut(&mut HirExpr)) {
    visit(expr);
    match expr {
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => walk(expr, visit),
        HirExpr::Binary { lhs, rhs, .. } => {
            walk(lhs, visit);
            walk(rhs, visit);
        }
        _ => {}
    }
}

/// Apply `visit` to every expression of a straight-line body.
fn edit_expressions(hir: &mut HirFunction, mut visit: impl FnMut(&mut HirExpr)) {
    for stmt in &mut hir.body {
        match stmt {
            HirStmt::Expr(expr, _)
            | HirStmt::Return(Some(expr), _)
            | HirStmt::Assign { rhs: expr, .. } => walk(expr, &mut visit),
            _ => {}
        }
    }
}

fn assert_diverged(outcome: &VerifyOutcome) {
    assert!(matches!(outcome, VerifyOutcome::Diverged(_)), "{outcome:?}");
}

#[test]
fn a_folded_return_address_thunk_agrees() {
    let binary = image(true, THUNK_64);
    let flow = call_sites(&binary, CALLER).expect("flow");
    assert_eq!(flow.calls, BTreeMap::new());
    assert_eq!(flow.return_address_calls, BTreeSet::from([CALLER]));

    let outcome = check_edited(&binary, |hir| {
        edit_expressions(hir, |expr| {
            assert!(!matches!(expr, HirExpr::Call { .. }), "{expr:?}");
        });
    });
    assert!(
        matches!(outcome, VerifyOutcome::Equivalent { checked } if checked == RUNS),
        "{outcome:?}"
    );
}

/// The thunk runs, so the constant in the tree is checked against it.
#[test]
fn a_wrong_return_address_differs() {
    let mut edited = 0;
    let outcome = check_edited(&image(true, THUNK_64), |hir| {
        edit_expressions(hir, |expr| {
            if let HirExpr::Const(value, _) = expr
                && *value == RETURN_ADDRESS as i64
            {
                *value += 1;
                edited += 1;
            }
        });
    });
    assert_eq!(edited, 1, "the tree holds the return address once");
    assert_diverged(&outcome);
}

/// A callee that does anything else is a call, and folding it all the same is
/// what the tier has to catch.
#[test]
fn a_dropped_call_of_another_callee_differs() {
    let binary = image(true, NOT_A_THUNK_64);
    let flow = call_sites(&binary, CALLER).expect("flow");
    assert_eq!(flow.calls, BTreeMap::from([(CALLER, Some(RETURN_ADDRESS))]));
    assert_eq!(flow.return_address_calls, BTreeSet::new());

    let mut dropped = 0;
    let outcome = check_edited(&binary, |hir| {
        edit_expressions(hir, |expr| {
            if let HirExpr::Call { ty, .. } = expr {
                *expr = HirExpr::Const(RETURN_ADDRESS as i64, ty.clone());
                dropped += 1;
            }
        });
    });
    assert_eq!(dropped, 1, "the tree makes the call once");
    assert_diverged(&outcome);
}

/// The i386 machine runs the thunk and records no call.
#[test]
fn the_i386_thunk_runs_as_part_of_its_caller() {
    let binary = image(false, THUNK_32);
    let flow = call_sites(&binary, CALLER).expect("flow");
    assert_eq!(flow.calls, BTreeMap::new());
    assert_eq!(flow.return_address_calls, BTreeSet::from([CALLER]));
    let mut harness = EmulatorHarness::from_binary(binary, Some(256)).expect("harness");
    let run = harness
        .call_stubbed(CALLER, &[7], &flow, &|_| 0x2a)
        .expect("run");
    assert!(run.calls.is_empty(), "{:?}", run.calls);
    assert!(
        matches!(run.end, StubbedEnd::Returned(value) if value == RETURN_ADDRESS + 7),
        "{:?}",
        run.end
    );
}
