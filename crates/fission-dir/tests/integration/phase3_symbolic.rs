//! Phase 3 demo: decompile a real, loop-free corpus function and ask the
//! real `fission-solver::Solver` to *prove* PreHIR and HIR compute the same
//! return value for every input (not just a handful of boundary samples),
//! then prove the check has teeth by corrupting HIR and confirming the
//! solver finds a genuine counterexample.

use fission_dir::decompile_one;
use fission_dir::symbolic::{SymbolicOutcome, check_symbolic_equivalence};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;
use std::path::PathBuf;

/// A MinGW x64 PE built from `fission-emulator/testdata/src/
/// mingw_control_flow.c`. These tests read `control_flow_gcc_O0.exe` from a
/// local dev corpus and skipped when it was absent -- which was everywhere,
/// CI included, so none of them had run.
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/testdata/x64_mingw_control_flow.exe")
}

/// A function's entry, from the fixture's COFF symbols.
fn entry_of(binary: &LoadedBinary, name: &str) -> u64 {
    binary
        .functions
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("{name} in the fixture's symbol table"))
        .address
}

#[test]
fn clamp_dir_and_hir_are_provably_equivalent() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load binary");
    let facts = FactStore::from_binary(&binary);
    // `clamp` is loop-free (if/goto-diamond -> ternary-folded in HIR, per
    // this session's earlier `hir_presentation_recovers_clamp_goto_diamond`
    // finding) -- exactly the symbolic tier's v1 scope.
    let func = FunctionInfo {
        name: "clamp".to_string(),
        address: entry_of(&binary, "clamp"),
        ..Default::default()
    };

    let pair = decompile_one(&binary, &facts, &func).expect("decompile_one");
    match check_symbolic_equivalence(&pair.prehir, &pair.hir) {
        SymbolicOutcome::Equivalent => {}
        SymbolicOutcome::Diverged(cx) => {
            panic!("expected proof, got a counterexample: {:?}", cx.args)
        }
        SymbolicOutcome::Unsupported(reason) => {
            panic!("expected clamp to be provable, got: {reason}")
        }
        SymbolicOutcome::Inconclusive { reason } => {
            panic!("expected clamp to be provable, got inconclusive: {reason}")
        }
    }
}

/// Proves the symbolic tier has teeth: corrupting HIR so it always returns
/// the low bound (as if a structuring bug had collapsed the clamp logic)
/// is *provably* different from PreHIR, and the solver hands back a genuine
/// counterexample -- not a guess from a fixed sample set.
#[test]
fn corrupted_hir_yields_a_real_counterexample() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load binary");
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "clamp".to_string(),
        address: entry_of(&binary, "clamp"),
        ..Default::default()
    };

    let pair = decompile_one(&binary, &facts, &func).expect("decompile_one");
    let mut corrupted_hir = pair.hir.clone();
    let first_param = corrupted_hir.params[0].name.clone();
    corrupted_hir.body = vec![fission_midend_core::ir::HirStmt::Return(
        Some(fission_midend_core::ir::HirExpr::Var(first_param)),
        Default::default(),
    )];

    match check_symbolic_equivalence(&pair.prehir, &corrupted_hir) {
        SymbolicOutcome::Diverged(cx) => {
            assert!(!cx.args.is_empty(), "expected a nonempty counterexample");
            assert_eq!(cx.args.len(), cx.arg_widths.len());
        }
        SymbolicOutcome::Equivalent => {
            panic!("expected the corrupted HIR to be provably different")
        }
        SymbolicOutcome::Unsupported(reason) => {
            panic!("expected a decidable result, got: {reason}")
        }
        SymbolicOutcome::Inconclusive { reason } => {
            panic!("expected a confirmed counterexample, got inconclusive: {reason}")
        }
    }
}

/// Swap the first pair of branches found: a `Select`'s then/else, or an
/// `If`'s bodies. Returns whether anything was swapped.
fn swap_first_branch_pair(stmts: &mut [fission_midend_core::ir::HirStmt]) -> bool {
    use fission_midend_core::ir::{HirExpr, HirStmt};

    fn in_expr(expr: &mut HirExpr) -> bool {
        match expr {
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                if in_expr(cond) {
                    return true;
                }
                std::mem::swap(then_expr, else_expr);
                true
            }
            HirExpr::Binary { lhs, rhs, .. } => in_expr(lhs) || in_expr(rhs),
            HirExpr::Cast { .. } | HirExpr::Unary { .. } => false,
            _ => false,
        }
    }

    for stmt in stmts.iter_mut() {
        let swapped = match stmt {
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                std::mem::swap(then_body, else_body);
                true
            }
            HirStmt::Return(Some(expr), _) | HirStmt::Expr(expr, _) => in_expr(expr),
            HirStmt::Assign { rhs, .. } => in_expr(rhs),
            HirStmt::Block(inner) => swap_first_branch_pair(inner),
            _ => false,
        };
        if swapped {
            return true;
        }
    }
    false
}

/// The teeth the test above lacks. Returning the first parameter removes
/// every branch from HIR, so it diverges even from a solver that thinks all
/// branches merge to zero -- and the solver did think that: it lowered
/// `Ite` to all-false bits, so both sides of a clamp returned 0 and the proof
/// was "0 == 0". Swapping the branches keeps the merge and changes what it
/// selects, which only a solver that encodes `Ite` can see.
#[test]
fn swapped_branches_are_not_proven_equivalent() {
    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load binary");
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "clamp".to_string(),
        address: entry_of(&binary, "clamp"),
        ..Default::default()
    };

    let pair = decompile_one(&binary, &facts, &func).expect("decompile_one");
    let mut swapped_hir = pair.hir.clone();
    assert!(
        swap_first_branch_pair(&mut swapped_hir.body),
        "clamp's HIR has no branch to swap; this test no longer checks anything: {:#?}",
        pair.hir.body
    );

    match check_symbolic_equivalence(&pair.prehir, &swapped_hir) {
        SymbolicOutcome::Diverged(cx) => {
            assert!(!cx.args.is_empty(), "expected a nonempty counterexample");
            assert_eq!(cx.args.len(), cx.arg_widths.len());
        }
        SymbolicOutcome::Equivalent => panic!(
            "a clamp with its branches swapped was proven equivalent to the original: \
             the solver is not encoding if-then-else"
        ),
        SymbolicOutcome::Unsupported(reason) => {
            panic!("expected a decidable result, got: {reason}")
        }
        SymbolicOutcome::Inconclusive { reason } => {
            panic!("expected a confirmed counterexample, got inconclusive: {reason}")
        }
    }
}

#[test]
fn clamp_report_records_input_correspondence_and_return_only_scope() {
    use fission_dir::product::{
        AssuranceBand, CallObservation, FoundationIdentity, ValidationVerdict,
    };
    use fission_dir::symbolic::{
        ReturnComparisonMode, check_symbolic_equivalence_report, symbolic_ast_return_scope,
    };

    let path = fixture();
    let binary = LoadedBinary::from_file(&path).expect("load binary");
    let facts = FactStore::from_binary(&binary);
    let func = FunctionInfo {
        name: "clamp".to_string(),
        address: entry_of(&binary, "clamp"),
        ..Default::default()
    };

    let pair = decompile_one(&binary, &facts, &func).expect("decompile_one");
    let report = check_symbolic_equivalence_report(&pair.prehir, &pair.hir);
    assert_eq!(report.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(report.verdict, ValidationVerdict::Equivalent);
    assert_eq!(report.scope, symbolic_ast_return_scope());
    assert!(
        report.scope.calls == CallObservation::Ignored
            && !report.scope.traps
            && report.scope.memory_ranges.is_empty(),
        "symbolic scope must explicitly exclude memory/traps/calls: {:?}",
        report.scope
    );
    let corr = report
        .correspondence
        .as_ref()
        .expect("verified correspondence must be attached");
    assert_eq!(corr.return_mode, ReturnComparisonMode::LanguageValue);
    assert_eq!(corr.params.len(), pair.hir.params.len());
    assert!(corr.params.iter().all(|p| p.width_matches));
    assert!(matches!(
        report.band(),
        AssuranceBand::Proven | AssuranceBand::ConditionallyProven
    ));

    let foundation = FoundationIdentity {
        model_version: 1,
        function_address: func.address,
        block_count: 1,
        op_count: 1,
        digest: 0xdead_beef,
    };
    let assurance = report
        .to_assurance_report(foundation)
        .expect("project symbolic report into AssuranceReport");
    assert_eq!(assurance.verdict(), ValidationVerdict::Equivalent);
    assert!(assurance.is_proven());

    let mut corrupted_hir = pair.hir.clone();
    let first_param = corrupted_hir.params[0].name.clone();
    corrupted_hir.body = vec![fission_midend_core::ir::HirStmt::Return(
        Some(fission_midend_core::ir::HirExpr::Var(first_param)),
        Default::default(),
    )];
    let bad_report = check_symbolic_equivalence_report(&pair.prehir, &corrupted_hir);
    assert!(matches!(bad_report.outcome, SymbolicOutcome::Diverged(_)));
    assert_eq!(bad_report.verdict, ValidationVerdict::Counterexample);
    assert!(bad_report.evidence.counterexample.is_some());
    let bad_assurance = bad_report
        .to_assurance_report(foundation)
        .expect("counterexample report must satisfy AssuranceReport invariants");
    assert_eq!(bad_assurance.verdict(), ValidationVerdict::Counterexample);
}
