//! `mutate` on real decompiler output (#1684): the verifier is checked by
//! breaking the printed tree on purpose and watching which tier notices.
//!
//! These tests pin the property that makes a kill rate mean anything: the
//! ground-truth tier, which runs the real machine code, catches broken
//! control flow and broken arithmetic in functions it calls equivalent, and
//! the harness never counts the unmodified tree as a kill.

use fission_decompiler::HirFunction;
use fission_dir::mutate::{KillCounts, MutationOperator, MutationTier, kill_matrix, site_count};
use fission_dir::report::VerifyOutcome;
use fission_dir::{EmulatorHarness, Grounding, RunPlan, check_ground_truth_report, decompile_one};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

/// A MinGW x64 PE built from `fission-emulator/testdata/src/mingw_control_flow.c`.
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/testdata/x64_mingw_control_flow.exe")
}

fn ground_truth_kills(name: &str) -> (fission_dir::mutate::KillMatrix, HirFunction) {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load binary");
    let facts = FactStore::from_binary(&binary);
    let address = binary
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("{name} in the fixture's symbol table"))
        .address;
    let func = FunctionInfo {
        name: name.to_string(),
        address,
        ..Default::default()
    };
    let pair = decompile_one(&binary, &facts, &func).expect("decompile_one");
    let mut harness = EmulatorHarness::build(&path, Some(200_000)).expect("build emulator");
    let plan = RunPlan {
        runs: 64,
        ..RunPlan::default()
    };
    let grounding = Grounding::for_function(&binary, address, &pair);
    let mut check = |hir: &HirFunction| {
        let report =
            check_ground_truth_report(&mut harness, address, &pair.prehir, hir, &plan, &grounding);
        match report.outcome {
            VerifyOutcome::Equivalent { checked: 0 } => "unchecked".to_string(),
            outcome => outcome.category().to_string(),
        }
    };
    // The unmodified tree is the control: it must be equivalent, or there is
    // no baseline to kill against and the test proves nothing.
    assert_eq!(
        check(&pair.hir),
        "equivalent",
        "{name} must ground as equivalent before mutating it"
    );
    let matrix = kill_matrix(
        &pair.hir,
        4,
        &mut [MutationTier {
            name: "ground_truth",
            baseline: None,
            check: &mut check,
        }],
    );
    (matrix, pair.hir)
}

fn cell(matrix: &fission_dir::mutate::KillMatrix, op: MutationOperator) -> KillCounts {
    matrix
        .cells
        .get(&("ground_truth".to_string(), op))
        .cloned()
        .unwrap_or_default()
}

/// `classify_range` returns a different class on each boundary
/// (`v == 0` is class 0, not -1): flipping a `<` to `<=` changes the result
/// there, so the tier must catch a flip on a boundary its runs reach.
#[test]
fn ground_truth_kills_a_flipped_comparison_in_classify_range() {
    let (matrix, hir) = ground_truth_kills("classify_range");
    let flips = cell(&matrix, MutationOperator::FlipComparison);
    assert!(
        site_count(&hir, MutationOperator::FlipComparison) > 0,
        "classify_range has comparisons to flip"
    );
    assert!(
        flips.killed > 0,
        "no flipped comparison in classify_range was caught: {flips:?}; survivors {:?}",
        matrix.survivors
    );
}

/// The other side of the same coin: in `clamp`, `v < lo` and `v <= lo`
/// return the same value (at `v == lo` both give `lo`, which is `v`), so
/// every flip is an *equivalent mutant*. The tier must let them survive --
/// a kill here would be a false divergence. This is why a kill rate below
/// 100% is a list of survivors to read, not a verdict on its own.
#[test]
fn ground_truth_lets_equivalent_flips_in_clamp_survive() {
    let (matrix, hir) = ground_truth_kills("clamp");
    let flips = cell(&matrix, MutationOperator::FlipComparison);
    assert_eq!(
        flips.mutants,
        site_count(&hir, MutationOperator::FlipComparison).min(4)
    );
    assert!(flips.mutants > 0, "clamp has comparisons to flip");
    assert_eq!(
        flips.killed, 0,
        "a flip in clamp does not change what it returns; a kill is a false divergence"
    );
}

/// `count_bits` is a loop over a mask and a shift: an off-by-one constant or
/// a dropped mask changes the count for most inputs.
#[test]
fn ground_truth_kills_arithmetic_mutants_in_count_bits() {
    let (matrix, _) = ground_truth_kills("count_bits");
    let total = matrix.per_tier()["ground_truth"].clone();
    assert!(total.mutants > 0, "count_bits produced no mutants");
    assert!(
        total.killed > 0,
        "no mutant of count_bits was caught: {total:?}; survivors {:?}",
        matrix.survivors
    );
    let consts = cell(&matrix, MutationOperator::ConstOffByOne);
    assert!(
        consts.killed > 0,
        "no off-by-one constant in count_bits was caught: {consts:?}"
    );
}
