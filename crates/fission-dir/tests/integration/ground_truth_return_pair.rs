//! A function that returns a 64-bit value on a 32-bit target returns it in a
//! register pair (edx:eax on x86-32). Ground truth reads the whole return
//! location, not the primary register alone (issue #1951).
//!
//! The fixture is `testdata/return_pair_fixture.c` built for x86-32. Fission
//! recovers a 32-bit return for both of its 64-bit functions there, so the
//! decompiled trees are what a lost high half looks like; the control edits
//! them back to a 64-bit return.

use fission_dir::report::VerifyOutcome;
use fission_dir::{
    EmulatorHarness, GroundTruthReport, Grounding, PreHirHirPair, RunPlan,
    check_ground_truth_report, decompile_one,
};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_midend_core::ir::{HirExpr, HirStmt, NirType, StmtOrigin};
use fission_midend_prehir::{PreHirExpr, PreHirStmt};
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

const RUNS: usize = 64;

const U64: NirType = NirType::Int {
    bits: 64,
    signed: false,
};

fn check(name: &str, edit: impl FnOnce(&mut PreHirHirPair)) -> GroundTruthReport {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/return_pair_x86.elf");
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let inner = binary.inner();
    let address = inner.functions[*inner.function_name_index.get(name).expect("symbol")].address;
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: name.to_string(),
        address,
        ..Default::default()
    };
    let mut pair = decompile_one(&binary, &facts, &func).expect("decompile");
    edit(&mut pair);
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

/// Declare a 64-bit return on both trees and drop the 32-bit narrowing cast
/// the recovered tree puts around the returned product.
fn widen_product(pair: &mut PreHirHirPair) {
    pair.hir.return_type = U64;
    pair.prehir.return_type = U64;
    for stmt in &mut pair.hir.body {
        if let HirStmt::Return(Some(expr), _) = stmt
            && let HirExpr::Cast { expr: inner, .. } = expr
        {
            *expr = (**inner).clone();
        }
    }
    for stmt in &mut pair.prehir.body {
        if let PreHirStmt::Return(Some(expr), _) = stmt
            && let PreHirExpr::Cast { expr: inner, .. } = expr
        {
            *expr = (**inner).clone();
        }
    }
}

/// `return a * b` as a 64-bit product, which the machine returns in edx:eax:
/// the tree that returns both words agrees on every run.
#[test]
fn a_correct_pair_return_is_equivalent() {
    let report = check("widen_mul", widen_product);
    match report.outcome {
        VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS),
        other => panic!("widen_mul with a 64-bit return: expected agreement, got {other:?}"),
    }
}

/// The tree declares 64 bits but its value is the 32-bit sum: the machine's
/// edx holds the high word, so the pair differs.
#[test]
fn a_tree_that_loses_the_high_word_of_a_declared_pair_diverges() {
    let report = check("hi_then_lo", |pair| {
        pair.hir.return_type = U64;
        pair.prehir.return_type = U64;
    });
    let VerifyOutcome::Diverged(divergences) = &report.outcome else {
        panic!(
            "expected a divergence in the high word, got {:?}",
            report.outcome
        );
    };
    // The machine side of every divergence is the whole pair, computed here
    // from the source: `t << 32 | t + 1` with `t = a + b`.
    for d in divergences {
        let t = (d.args[0] as u32).wrapping_add(d.args[1] as u32);
        let pair = (u64::from(t) << 32) | u64::from(t.wrapping_add(1));
        assert_eq!(d.emulator_result, Some(pair as i64), "args {:?}", d.args);
    }
}

/// What Fission recovers on x86-32 today: a 32-bit return for a function
/// that writes `edx`. The old check read `eax` alone and called this
/// equivalent on every run.
#[test]
fn a_narrow_return_over_a_changed_high_register_is_not_equivalent() {
    for name in ["hi_then_lo", "widen_mul"] {
        let report = check(name, |_| {});
        match &report.outcome {
            VerifyOutcome::Inconclusive { reason } => {
                assert!(reason.contains("unknown"), "{name}: {reason}");
            }
            other => panic!("{name}: a lost high half must not be {other:?}"),
        }
        let unknown = report
            .witnesses
            .iter()
            .find_map(|w| w.detail.as_deref().filter(|d| d.contains("return width")))
            .unwrap_or_else(|| panic!("{name}: no witness names the unresolved return width"));
        assert!(unknown.contains("`edx`"), "{name}: {unknown}");
    }
}

/// A tree that is wrong in the low word is wrong whatever the high register
/// did: `hi_then_lo` writes `edx`, which alone would leave the width
/// unresolved, but the machine's `eax` is not 1 and that is a divergence, not
/// an unknown.
#[test]
fn a_wrong_low_word_stays_diverged_when_the_high_register_changed() {
    let report = check("hi_then_lo", |pair| {
        let one = NirType::Int {
            bits: 32,
            signed: true,
        };
        pair.hir.body = vec![HirStmt::Return(
            Some(HirExpr::Const(1, one.clone())),
            StmtOrigin::NONE,
        )];
        pair.prehir.body = vec![PreHirStmt::Return(
            Some(PreHirExpr::Const(1, one)),
            StmtOrigin::NONE,
        )];
    });
    assert!(
        matches!(report.outcome, VerifyOutcome::Diverged(_)),
        "a wrong low word must be Diverged, got {:?}",
        report.outcome
    );
}

/// One word returned, the high register left as the caller set it: nothing
/// in the pair is unaccounted for.
#[test]
fn a_one_word_return_that_leaves_the_high_register_alone_is_equivalent() {
    match check("narrow_sum", |_| {}).outcome {
        VerifyOutcome::Equivalent { checked } => assert_eq!(checked, RUNS),
        other => panic!("narrow_sum: expected agreement, got {other:?}"),
    }
}
