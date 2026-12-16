//! A call's stub rewrites the memory its arguments point at. The machine and
//! the printed code must hand it the same arguments
//! (`fixtures/stub_arity_fixture.c`).
//!
//! `store_then_call(a, b)` stores a byte through `b`, then calls `sink(a)`.
//! `rsi` still holds `b` at the call. The machine cannot say that `sink` takes
//! one argument, so every argument register was offered to the stub, and its
//! window over `b` overwrote the byte the function had stored: the machine
//! "stored" 0x00 where the printed code, which passes only `a`, kept 0x78.

use fission_dir::report::VerifyOutcome;
use fission_dir::{EmulatorHarness, Grounding, RunPlan, check_ground_truth_with, decompile_one};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_midend_core::ir::{HirFunction, HirLValue, HirStmt};
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

const RUNS: usize = 64;

fn check_edited(edit: impl FnOnce(&mut HirFunction)) -> VerifyOutcome {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/stub_arity_x64_o2.elf");
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let inner = binary.inner();
    let address = inner.functions[*inner
        .function_name_index
        .get("store_then_call")
        .expect("store_then_call in the fixture's symbols")]
    .address;
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "store_then_call".to_string(),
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

#[test]
fn a_stale_argument_register_does_not_make_the_stub_overwrite_a_store() {
    match check_edited(|_| {}) {
        VerifyOutcome::Diverged(found) => {
            panic!("the printed code is right; the stub is what differed: {found:?}")
        }
        VerifyOutcome::Suspect(found) => panic!("unexpected suspect: {found:?}"),
        // Agreement, or agreement on most runs with a few the emulator could not
        // set up: either way no difference was found.
        VerifyOutcome::Equivalent { .. } | VerifyOutcome::Inconclusive { .. } => {}
        VerifyOutcome::Unsupported(reason) => panic!("unexpected unsupported: {reason}"),
    }
}

/// The control: the same check still sees a store the tree dropped, so the fix
/// narrowed what the stub overwrites, not what the comparison can see.
#[test]
fn a_store_the_tree_dropped_is_still_a_divergence() {
    let outcome = check_edited(|hir| {
        let store = hir
            .body
            .iter()
            .position(|stmt| {
                matches!(
                    stmt,
                    HirStmt::Assign {
                        lhs: HirLValue::Deref { .. },
                        ..
                    }
                )
            })
            .expect("the store through the second pointer");
        hir.body.remove(store);
    });
    assert!(
        matches!(outcome, VerifyOutcome::Diverged(_)),
        "a dropped store must differ, got {outcome:?}"
    );
}
