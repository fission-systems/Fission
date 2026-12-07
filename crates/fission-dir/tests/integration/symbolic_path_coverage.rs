use std::collections::HashMap;

use fission_dir::eval::{interpret_hir, interpret_prehir};
use fission_dir::lower_sym::{
    self, LoweredFunctionPaths, PATH_EXPLORE_BUDGET, SymbolicExitKind, SymbolicPathLeaf,
};
use fission_dir::product::{
    AssuranceBand, EvidenceStrength, FoundationIdentity, UnresolvedEffectKind, ValidationVerdict,
};
use fission_dir::report::UnsupportedReason;
use fission_dir::symbolic::{
    DomainNonVacuityStatus, ObligationStatus, OverlapPolicy, SymbolicDomainAssumption,
    SymbolicOutcome, SymbolicVerificationOptions, check_lowered_paths_equivalence,
    check_side_path_obligations, check_symbolic_equivalence_report,
    check_symbolic_equivalence_with_domain, check_symbolic_equivalence_with_options,
};
use fission_midend_core::ir::{
    HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBinding, NirBindingOrigin, NirType,
};
use fission_midend_prehir::{
    PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
};
use fission_solver::ast::{SymExpr, SymNodeId};

fn u4_ty() -> NirType {
    NirType::Int {
        bits: 4,
        signed: false,
    }
}

fn pre_param(name: &str, ty: NirType, slot: usize) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(slot)),
        initializer: None,
    }
}

fn hir_param(name: &str, ty: NirType, slot: usize) -> NirBinding {
    NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(slot)),
        initializer: None,
    }
}

fn pre_ult(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Lt,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

fn hir_ult(lhs: HirExpr, rhs: HirExpr) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::Lt,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

fn bv_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else if bits == 0 {
        0
    } else {
        (1u64 << bits) - 1
    }
}

/// Independent small-width bitvector evaluator for cross-checking lowered path
/// predicates exhaustively over 4-bit inputs.
fn eval_pred_exhaustive(expr: &SymExpr, env: &HashMap<SymNodeId, u64>) -> u64 {
    let w = expr.get_bit_width();
    let val = match expr {
        SymExpr::Const { val, size } => val & bv_mask(*size),
        SymExpr::Var { id, .. } => env[id] & bv_mask(w),
        SymExpr::Eq(a, b) => {
            u64::from(eval_pred_exhaustive(a, env) == eval_pred_exhaustive(b, env))
        }
        SymExpr::Neq(a, b) => {
            u64::from(eval_pred_exhaustive(a, env) != eval_pred_exhaustive(b, env))
        }
        SymExpr::Ult(a, b) => {
            u64::from(eval_pred_exhaustive(a, env) < eval_pred_exhaustive(b, env))
        }
        SymExpr::Ule(a, b) => {
            u64::from(eval_pred_exhaustive(a, env) <= eval_pred_exhaustive(b, env))
        }
        SymExpr::And(a, b) => eval_pred_exhaustive(a, env) & eval_pred_exhaustive(b, env),
        SymExpr::Or(a, b) => eval_pred_exhaustive(a, env) | eval_pred_exhaustive(b, env),
        SymExpr::Xor(a, b) => eval_pred_exhaustive(a, env) ^ eval_pred_exhaustive(b, env),
        SymExpr::Ite { cond, t, f } => {
            if eval_pred_exhaustive(cond, env) != 0 {
                eval_pred_exhaustive(t, env)
            } else {
                eval_pred_exhaustive(f, env)
            }
        }
        other => panic!("unexpected expr in small-width evaluator: {other:?}"),
    };
    val & bv_mask(w)
}

#[test]
fn valid_acyclic_diamonds_and_backward_goto_joins_discharge_obligations() {
    let u4 = u4_ty();

    // PreHIR uses an acyclic goto join where control jumps forward to `dispatch`,
    // then jumps backward once to `finish` without revisiting any label.
    let pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![
            PreHirStmt::Goto("dispatch".to_string()),
            PreHirStmt::Label("finish_low".to_string()),
            PreHirStmt::Return(Some(PreHirExpr::Const(1, u4.clone())), Default::default()),
            PreHirStmt::Label("dispatch".to_string()),
            PreHirStmt::If {
                origin: Default::default(),
                cond: pre_ult(
                    PreHirExpr::Var("x".to_string()),
                    PreHirExpr::Const(5, u4.clone()),
                ),
                then_body: vec![PreHirStmt::Goto("finish_low".to_string())].into(),
                else_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(2, u4.clone())),
                    Default::default(),
                )]
                .into(),
            },
        ],
        ..Default::default()
    };

    // HIR uses nested if/else diamond.
    let hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4.clone(), 0)],
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: hir_ult(HirExpr::Var("x".to_string()), HirExpr::Const(5, u4.clone())),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(1, u4.clone())),
                Default::default(),
            )]
            .into(),
            else_body: vec![HirStmt::If {
                origin: Default::default(),
                cond: hir_ult(
                    HirExpr::Var("x".to_string()),
                    HirExpr::Const(10, u4.clone()),
                ),
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(2, u4.clone())),
                    Default::default(),
                )]
                .into(),
                else_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(2, u4.clone())),
                    Default::default(),
                )]
                .into(),
            }]
            .into(),
        }],
        ..Default::default()
    };

    let report = check_symbolic_equivalence_report(&pre, &hir);
    assert_eq!(report.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(report.verdict, ValidationVerdict::Equivalent);
    assert_eq!(report.band(), AssuranceBand::Proven);
    assert_eq!(report.evidence.strength, EvidenceStrength::Universal);
    assert_eq!(report.evidence.explored_paths, 5);
    assert_eq!(
        report.evidence.budget.max_paths,
        Some(PATH_EXPLORE_BUDGET as u64)
    );

    let oblig = report.path_obligations.as_ref().expect("path obligations");
    assert!(oblig.all_required_discharged);
    assert_eq!(
        oblig.domain_non_vacuity,
        ObligationStatus::DischargedByConstruction
    );
    assert_eq!(
        oblig.domain_kind,
        DomainNonVacuityStatus::UnconstrainedNonEmpty
    );
    assert_eq!(oblig.prehir.return_leaf_count, 2);
    assert_eq!(oblig.hir.return_leaf_count, 3);
    // Lowered paths are covered and exclusive by construction: no solver work.
    assert_eq!(
        oblig.prehir.path_coverage,
        ObligationStatus::DischargedByConstruction
    );
    assert_eq!(
        oblig.prehir.path_exclusivity,
        ObligationStatus::DischargedByConstruction
    );
    assert_eq!(
        oblig.hir.path_coverage,
        ObligationStatus::DischargedByConstruction
    );
    assert_eq!(
        oblig.hir.path_exclusivity,
        ObligationStatus::DischargedByConstruction
    );

    // The opt-in independent solver check agrees with the construction argument.
    let checked = check_symbolic_equivalence_with_options(
        &pre,
        &hir,
        SymbolicVerificationOptions {
            solver_check_lowered_paths: true,
            ..SymbolicVerificationOptions::default()
        },
    );
    assert_eq!(checked.outcome, SymbolicOutcome::Equivalent);
    let checked_oblig = checked.path_obligations.expect("path obligations");
    assert_eq!(
        checked_oblig.prehir.path_coverage,
        ObligationStatus::Discharged
    );
    assert_eq!(
        checked_oblig.prehir.path_exclusivity,
        ObligationStatus::Discharged
    );
    assert_eq!(
        checked_oblig.hir.path_coverage,
        ObligationStatus::Discharged
    );
    assert_eq!(
        checked_oblig.hir.path_exclusivity,
        ObligationStatus::Discharged
    );

    let foundation = FoundationIdentity {
        model_version: 1,
        function_address: 0x1000,
        block_count: 3,
        op_count: 6,
        digest: 0x1234,
    };
    let assurance = report
        .to_assurance_report(foundation)
        .expect("AssuranceReport contract holds");
    assert!(assurance.is_unconditionally_proven());

    // Exhaustively cross-check concrete 4-bit interpreter on all 16 inputs.
    for x in 0..16_i64 {
        let p = interpret_prehir(&pre.body, &pre.params, &pre.locals, &[x])
            .expect("pre eval")
            .expect("pre return");
        let h = interpret_hir(&hir.body, &hir.params, &hir.locals, &[x])
            .expect("hir eval")
            .expect("hir return");
        assert_eq!(p, h, "concrete 4-bit divergence at x={x}");
    }
}

#[test]
fn missing_leaf_and_mutated_path_conditions_are_rejected() {
    let u4 = u4_ty();
    let func_pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: pre_ult(
                PreHirExpr::Var("x".to_string()),
                PreHirExpr::Const(5, u4.clone()),
            ),
            then_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(10, u4.clone())),
                Default::default(),
            )]
            .into(),
            else_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(10, u4.clone())),
                Default::default(),
            )]
            .into(),
        }],
        ..Default::default()
    };
    let func_hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4.clone(), 0)],
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: hir_ult(HirExpr::Var("x".to_string()), HirExpr::Const(5, u4.clone())),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(10, u4.clone())),
                Default::default(),
            )]
            .into(),
            else_body: vec![HirStmt::Return(
                Some(HirExpr::Const(10, u4.clone())),
                Default::default(),
            )]
            .into(),
        }],
        ..Default::default()
    };

    let x_var = SymExpr::new_var("x", 4);
    let SymExpr::Var { id: x_id, .. } = x_var else {
        unreachable!();
    };
    let pre_paths = lower_sym::prehir::lower_paths(
        &func_pre.body,
        &func_pre.params,
        &func_pre.locals,
        std::slice::from_ref(&x_var),
    )
    .expect("lower pre paths");
    let hir_paths = lower_sym::hir::lower_paths(
        &func_hir.body,
        &func_hir.params,
        &func_hir.locals,
        std::slice::from_ref(&x_var),
    )
    .expect("lower hir paths");

    // 1. Drop the second leaf (`!(x < 5)`): missing partition on 5..16.
    let mut dropped = pre_paths.clone();
    dropped.leaves.pop();
    let uncovered_report = check_lowered_paths_equivalence(
        &func_pre,
        &func_hir,
        &dropped,
        &hir_paths,
        std::slice::from_ref(&x_var),
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_eq!(uncovered_report.verdict, ValidationVerdict::Inconclusive);
    let oblig = uncovered_report.path_obligations.expect("obligations");
    assert!(!oblig.all_required_discharged);
    assert!(matches!(
        oblig.prehir.path_coverage,
        ObligationStatus::Failed { .. }
    ));

    // Confirm via independent exhaustive 4-bit evaluation that at least one input is uncovered.
    let uncovered_inputs: Vec<u64> = (0..16_u64)
        .filter(|&x| {
            let env = HashMap::from([(x_id, x)]);
            dropped
                .leaves
                .iter()
                .all(|leaf| eval_pred_exhaustive(&leaf.path_cond, &env) == 0)
        })
        .collect();
    assert_eq!(uncovered_inputs, (5..16_u64).collect::<Vec<_>>());

    // 2. Mutate leaf 0's path condition from `(x < 5)` to `(x < 4)` leaving `x == 4` uncovered.
    let mut gap_mutated = pre_paths.clone();
    gap_mutated.leaves[0].path_cond = SymExpr::new_ult(x_var.clone(), SymExpr::new_const(4, 4));
    let gap_report = check_lowered_paths_equivalence(
        &func_pre,
        &func_hir,
        &gap_mutated,
        &hir_paths,
        std::slice::from_ref(&x_var),
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_eq!(gap_report.verdict, ValidationVerdict::Inconclusive);
    assert!(matches!(
        gap_report
            .path_obligations
            .expect("oblig")
            .prehir
            .path_coverage,
        ObligationStatus::Failed { .. }
    ));

    // 3. Mutate leaf 0's path condition to `(x < 6)` so `x == 5` matches both leaves (overlap).
    let mut overlap_mutated = pre_paths;
    overlap_mutated.leaves[0].path_cond = SymExpr::new_ult(x_var.clone(), SymExpr::new_const(6, 4));
    let overlap_report = check_lowered_paths_equivalence(
        &func_pre,
        &func_hir,
        &overlap_mutated,
        &hir_paths,
        std::slice::from_ref(&x_var),
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_eq!(overlap_report.verdict, ValidationVerdict::Inconclusive);
    let overlap_oblig = overlap_report.path_obligations.expect("oblig");
    assert_eq!(
        overlap_oblig.prehir.path_coverage,
        ObligationStatus::Discharged
    );
    assert!(matches!(
        overlap_oblig.prehir.path_exclusivity,
        ObligationStatus::Failed { .. }
    ));
}

#[test]
fn overlapping_leaves_enforce_exclusivity_and_consistency_policies() {
    let u4 = u4_ty();
    let pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: u4,
        params: vec![hir_param("x", u4_ty(), 0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };

    let x = SymExpr::new_var("x", 4);
    let lt_8 = SymExpr::new_ult(x.clone(), SymExpr::new_const(8, 4));
    let ge_4 = SymExpr::new_not(SymExpr::new_ult(x.clone(), SymExpr::new_const(4, 4)));

    // Overlapping predicates (`4..8`) returning consistent value `x`.
    let consistent_overlap = LoweredFunctionPaths {
        leaves: vec![
            SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: lt_8.clone(),
                exit: SymbolicExitKind::ReturnValue(x.clone()),
            },
            SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: ge_4.clone(),
                exit: SymbolicExitKind::ReturnValue(x.clone()),
            },
        ],
        explored_steps: 2,
        budget_limit: PATH_EXPLORE_BUDGET,
        return_bits: Some(4),
    };
    let single_leaf = LoweredFunctionPaths {
        leaves: vec![SymbolicPathLeaf {
            calls: Vec::new(),
            path_cond: SymExpr::Const { val: 1, size: 1 },
            exit: SymbolicExitKind::ReturnValue(x.clone()),
        }],
        explored_steps: 1,
        budget_limit: PATH_EXPLORE_BUDGET,
        return_bits: Some(4),
    };

    let strict_rep = check_lowered_paths_equivalence(
        &pre,
        &hir,
        &consistent_overlap,
        &single_leaf,
        std::slice::from_ref(&x),
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_eq!(strict_rep.verdict, ValidationVerdict::Inconclusive);
    let strict_oblig = strict_rep.path_obligations.expect("oblig");
    assert!(matches!(
        strict_oblig.prehir.path_exclusivity,
        ObligationStatus::Failed { .. }
    ));
    assert_eq!(
        strict_oblig.prehir.overlap_value_consistency,
        Some(ObligationStatus::Discharged)
    );

    // Obligation level: the overlap is consistent, and `AllowConsistentOverlap`
    // accepts it for the obligation report.
    let side = check_side_path_obligations(
        "PreHIR",
        &consistent_overlap,
        None,
        SymbolicVerificationOptions {
            overlap_policy: OverlapPolicy::AllowConsistentOverlap,
            ..SymbolicVerificationOptions::default()
        },
    );
    assert!(matches!(
        side.path_exclusivity,
        ObligationStatus::Failed { .. }
    ));
    assert_eq!(
        side.overlap_value_consistency,
        Some(ObligationStatus::Discharged)
    );

    // Verdict level: hand-built paths are not the lowering of the bodies, so
    // they cannot back an equivalence proof even under the tolerant policy.
    let tolerant_rep = check_lowered_paths_equivalence(
        &pre,
        &hir,
        &consistent_overlap,
        &single_leaf,
        std::slice::from_ref(&x),
        SymbolicVerificationOptions {
            overlap_policy: OverlapPolicy::AllowConsistentOverlap,
            ..SymbolicVerificationOptions::default()
        },
        None,
    );
    assert_eq!(tolerant_rep.verdict, ValidationVerdict::Inconclusive);
    assert!(!tolerant_rep.is_proven());

    // Conflicting overlap: leaf 1 returns `x ^ 1` when `4 <= x < 8`.
    let conflicting_overlap = LoweredFunctionPaths {
        leaves: vec![
            SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: lt_8,
                exit: SymbolicExitKind::ReturnValue(x.clone()),
            },
            SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: ge_4,
                exit: SymbolicExitKind::ReturnValue(SymExpr::new_xor(
                    x.clone(),
                    SymExpr::new_const(1, 4),
                )),
            },
        ],
        explored_steps: 2,
        budget_limit: PATH_EXPLORE_BUDGET,
        return_bits: Some(4),
    };

    for policy in [
        OverlapPolicy::RequireExclusive,
        OverlapPolicy::AllowConsistentOverlap,
    ] {
        let rep = check_lowered_paths_equivalence(
            &pre,
            &hir,
            &conflicting_overlap,
            &single_leaf,
            std::slice::from_ref(&x),
            SymbolicVerificationOptions {
                overlap_policy: policy,
                ..SymbolicVerificationOptions::default()
            },
            None,
        );
        assert_eq!(rep.verdict, ValidationVerdict::Inconclusive);
        let oblig = rep.path_obligations.expect("oblig");
        assert!(matches!(
            oblig.prehir.overlap_value_consistency,
            Some(ObligationStatus::Failed { .. })
        ));
    }
}

#[test]
fn contradictory_precondition_is_rejected_while_satisfiable_domain_yields_conditional_proof() {
    let u4 = u4_ty();
    // Diverge on `x >= 8`, agree on `x < 8`.
    let pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: pre_ult(
                PreHirExpr::Var("x".to_string()),
                PreHirExpr::Const(8, u4.clone()),
            ),
            then_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("x".to_string())),
                Default::default(),
            )]
            .into(),
            else_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(1, u4.clone())),
                    ty: u4.clone(),
                }),
                Default::default(),
            )]
            .into(),
        }],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4.clone(), 0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };

    // Unconstrained must find a divergence for x >= 8.
    let uncond = check_symbolic_equivalence_report(&pre, &hir);
    let SymbolicOutcome::Diverged(cx) = &uncond.outcome else {
        panic!(
            "expected unconstrained divergence, got {:?}",
            uncond.outcome
        );
    };
    assert!(cx.args[0] >= 8);

    // Contradictory precondition: (x < 3) AND (x > 5) -- vacuous!
    let vacuous = check_symbolic_equivalence_with_domain(
        &pre,
        &hir,
        SymbolicVerificationOptions::default(),
        |vars| {
            let x = &vars[0];
            let lt3 = SymExpr::new_ult(x.clone(), SymExpr::new_const(3, 4));
            let gt5 = SymExpr::new_ult(SymExpr::new_const(5, 4), x.clone());
            Some(SymbolicDomainAssumption {
                predicate: SymExpr::Ite {
                    cond: Box::new(lt3),
                    t: Box::new(gt5),
                    f: Box::new(SymExpr::Const { val: 0, size: 1 }),
                },
                description: "x < 3 && x > 5".to_string(),
            })
        },
    );
    assert_eq!(vacuous.verdict, ValidationVerdict::Inconclusive);
    let vac_oblig = vacuous.path_obligations.expect("obligations");
    assert!(!vac_oblig.all_required_discharged);
    assert!(matches!(
        vac_oblig.domain_non_vacuity,
        ObligationStatus::Failed { .. }
    ));
    assert!(matches!(
        vac_oblig.domain_kind,
        DomainNonVacuityStatus::VacuousContradictory { .. }
    ));

    // Precondition referencing an unbound variable must also be rejected.
    let foreign = check_symbolic_equivalence_with_domain(
        &pre,
        &hir,
        SymbolicVerificationOptions::default(),
        |_| {
            Some(SymbolicDomainAssumption {
                predicate: SymExpr::new_eq(
                    SymExpr::new_var("unbound", 4),
                    SymExpr::new_const(1, 4),
                ),
                description: "foreign variable".to_string(),
            })
        },
    );
    assert_eq!(foreign.verdict, ValidationVerdict::Inconclusive);

    // Satisfiable precondition: x < 8 => conditionally proven!
    let cond_eq = check_symbolic_equivalence_with_domain(
        &pre,
        &hir,
        SymbolicVerificationOptions::default(),
        |vars| {
            Some(SymbolicDomainAssumption {
                predicate: SymExpr::new_ult(vars[0].clone(), SymExpr::new_const(8, 4)),
                description: "x < 8".to_string(),
            })
        },
    );
    assert_eq!(cond_eq.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(cond_eq.band(), AssuranceBand::ConditionallyProven);
    assert!(cond_eq.is_proven());
    assert!(!cond_eq.is_unconditionally_proven());
    let cond_oblig = cond_eq.path_obligations.expect("oblig");
    assert_eq!(cond_oblig.domain_non_vacuity, ObligationStatus::Discharged);
    assert!(matches!(
        cond_oblig.domain_kind,
        DomainNonVacuityStatus::ConstrainedSatisfiable { .. }
    ));

    // Satisfiable precondition (x < 12) where functions still diverge (on 8..12) returns in-domain witness.
    let cond_div = check_symbolic_equivalence_with_domain(
        &pre,
        &hir,
        SymbolicVerificationOptions::default(),
        |vars| {
            Some(SymbolicDomainAssumption {
                predicate: SymExpr::new_ult(vars[0].clone(), SymExpr::new_const(12, 4)),
                description: "x < 12".to_string(),
            })
        },
    );
    let SymbolicOutcome::Diverged(cond_cx) = &cond_div.outcome else {
        panic!(
            "expected constrained divergence, got {:?}",
            cond_div.outcome
        );
    };
    assert!((8..12).contains(&cond_cx.args[0]));
}

#[test]
fn unreachable_branch_is_explicitly_reported_without_breaking_coverage() {
    let u4 = u4_ty();
    let pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(PreHirExpr::Var("x".to_string())),
                rhs: Box::new(PreHirExpr::Var("x".to_string())),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(7, u4.clone())),
                Default::default(),
            )]
            .into(),
            else_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("x".to_string())),
                Default::default(),
            )]
            .into(),
        }],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4, 0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };

    let default_rep = check_symbolic_equivalence_report(&pre, &hir);
    assert_eq!(default_rep.outcome, SymbolicOutcome::Equivalent);
    let default_oblig = default_rep.path_obligations.expect("oblig");
    assert_eq!(default_oblig.prehir.leaf_reachability, None);

    let opt_in_rep = check_symbolic_equivalence_with_options(
        &pre,
        &hir,
        SymbolicVerificationOptions {
            check_leaf_reachability: true,
            ..SymbolicVerificationOptions::default()
        },
    );
    assert_eq!(opt_in_rep.outcome, SymbolicOutcome::Equivalent);
    let opt_in_oblig = opt_in_rep.path_obligations.expect("oblig");
    assert_eq!(opt_in_oblig.prehir.reachable_leaf_count, Some(1));
    assert_eq!(opt_in_oblig.prehir.unreachable_leaf_count, Some(1));
    assert_eq!(
        opt_in_oblig.prehir.leaf_reachability,
        Some(ObligationStatus::Discharged)
    );
}

#[test]
fn cyclic_gotos_and_incomplete_or_nonreturn_exits_are_refused() {
    let u4 = u4_ty();
    let trivial_hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4.clone(), 0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, u4.clone())),
            Default::default(),
        )],
        ..Default::default()
    };

    // 1. Direct goto self-loop without any While/DoWhile/For node.
    let self_loop = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![
            PreHirStmt::Label("loop".to_string()),
            PreHirStmt::Goto("loop".to_string()),
        ],
        ..Default::default()
    };
    let self_rep = check_symbolic_equivalence_report(&self_loop, &trivial_hir);
    assert_eq!(
        self_rep.outcome,
        SymbolicOutcome::Unsupported(UnsupportedReason::ContainsLoop)
    );
    let self_oblig = self_rep.path_obligations.expect("obligations");
    assert_eq!(self_oblig.prehir.cyclic_goto_count, 1);
    assert!(self_oblig.prehir.explored_steps < PATH_EXPLORE_BUDGET);

    // 2. Mutual two-label goto cycle (`goto b; a: goto b; b: goto a;`) guarded conditionally.
    let mutual_cycle = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: pre_ult(
                    PreHirExpr::Var("x".to_string()),
                    PreHirExpr::Const(2, u4.clone()),
                ),
                then_body: vec![PreHirStmt::Goto("a".to_string())].into(),
                else_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(0, u4.clone())),
                    Default::default(),
                )]
                .into(),
            },
            PreHirStmt::Label("a".to_string()),
            PreHirStmt::Goto("b".to_string()),
            PreHirStmt::Label("b".to_string()),
            PreHirStmt::Goto("a".to_string()),
        ],
        ..Default::default()
    };
    let mutual_rep = check_symbolic_equivalence_report(&mutual_cycle, &trivial_hir);
    assert_eq!(
        mutual_rep.outcome,
        SymbolicOutcome::Unsupported(UnsupportedReason::ContainsLoop)
    );
    let mutual_oblig = mutual_rep.path_obligations.expect("obligations");
    assert_eq!(mutual_oblig.prehir.cyclic_goto_count, 1);
    assert!(mutual_oblig.prehir.explored_steps < 16);

    // 3. Void return / fallthrough / unresolved goto refused cleanly.
    let void_branch = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: pre_ult(
                PreHirExpr::Var("x".to_string()),
                PreHirExpr::Const(2, u4.clone()),
            ),
            then_body: vec![PreHirStmt::Return(None, Default::default())].into(),
            else_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(0, u4.clone())),
                Default::default(),
            )]
            .into(),
        }],
        ..Default::default()
    };
    let void_rep = check_symbolic_equivalence_report(&void_branch, &trivial_hir);
    assert_eq!(void_rep.verdict, ValidationVerdict::Unsupported);
    assert_eq!(
        void_rep
            .path_obligations
            .expect("oblig")
            .prehir
            .void_return_count,
        1
    );

    let unresolved = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::Goto("missing".to_string())],
        ..Default::default()
    };
    let unresolved_rep = check_symbolic_equivalence_report(&unresolved, &trivial_hir);
    assert_eq!(unresolved_rep.verdict, ValidationVerdict::Unsupported);
    assert_eq!(
        unresolved_rep
            .path_obligations
            .expect("oblig")
            .prehir
            .unresolved_goto_count,
        1
    );

    // 4. Explicit Fault / NonReturning / Unsupported leaves in lowered paths never promote.
    let x = SymExpr::new_var("x", 4);
    let is_zero = SymExpr::new_eq(x.clone(), SymExpr::new_const(0, 4));
    let is_one = SymExpr::new_eq(x.clone(), SymExpr::new_const(1, 4));
    let else_cond = SymExpr::new_not(SymExpr::Ite {
        cond: Box::new(is_zero.clone()),
        t: Box::new(SymExpr::Const { val: 1, size: 1 }),
        f: Box::new(is_one.clone()),
    });
    let with_fault = LoweredFunctionPaths {
        leaves: vec![
            SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: is_zero,
                exit: SymbolicExitKind::Fault("div_by_zero".to_string()),
            },
            SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: is_one,
                exit: SymbolicExitKind::NonReturning("abort".to_string()),
            },
            SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: else_cond,
                exit: SymbolicExitKind::ReturnValue(SymExpr::new_const(0, 4)),
            },
        ],
        explored_steps: 3,
        budget_limit: PATH_EXPLORE_BUDGET,
        return_bits: Some(4),
    };
    let ok_hir = LoweredFunctionPaths {
        leaves: vec![SymbolicPathLeaf {
            calls: Vec::new(),
            path_cond: SymExpr::Const { val: 1, size: 1 },
            exit: SymbolicExitKind::ReturnValue(SymExpr::new_const(0, 4)),
        }],
        explored_steps: 1,
        budget_limit: PATH_EXPLORE_BUDGET,
        return_bits: Some(4),
    };
    let pre_id = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4, 0)],
        ..Default::default()
    };
    let fault_rep = check_lowered_paths_equivalence(
        &pre_id,
        &trivial_hir,
        &with_fault,
        &ok_hir,
        std::slice::from_ref(&x),
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_eq!(fault_rep.verdict, ValidationVerdict::Inconclusive);
    let oblig = fault_rep.path_obligations.expect("oblig");
    assert_eq!(oblig.prehir.fault_count, 1);
    assert_eq!(oblig.prehir.nonreturning_count, 1);
    assert!(matches!(
        oblig.prehir.complete_exit_modeling,
        ObligationStatus::Failed { .. }
    ));
}

#[test]
fn path_exploration_and_obligation_budget_caps_stay_unproven() {
    let u4 = u4_ty();

    // 1. Build a 13-deep diamond chain of non-returning-branch `If`s without returns until the end -> 2^13 paths > 4096.
    let mut pre_body = Vec::new();
    for _ in 0..13 {
        pre_body.push(PreHirStmt::If {
            origin: Default::default(),
            cond: pre_ult(
                PreHirExpr::Var("x".to_string()),
                PreHirExpr::Const(1, u4.clone()),
            ),
            then_body: Vec::new().into(),
            else_body: Vec::new().into(),
        });
    }
    pre_body.push(PreHirStmt::Return(
        Some(PreHirExpr::Const(0, u4.clone())),
        Default::default(),
    ));
    let pre_blowup = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: pre_body,
        ..Default::default()
    };
    let hir_const = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4.clone(), 0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, u4.clone())),
            Default::default(),
        )],
        ..Default::default()
    };
    let blowup_rep = check_symbolic_equivalence_report(&pre_blowup, &hir_const);
    assert_eq!(blowup_rep.verdict, ValidationVerdict::Unsupported);
    assert!(
        blowup_rep
            .evidence
            .unresolved_effects
            .iter()
            .any(|e| { e.kind == UnresolvedEffectKind::PathBudget })
    );

    // 2. Obligation leaf budget cap (`max_solver_checked_leaves: 1`) prevents unverified Equivalent.
    let two_branch_pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: pre_ult(
                PreHirExpr::Var("x".to_string()),
                PreHirExpr::Const(3, u4.clone()),
            ),
            then_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(0, u4.clone())),
                Default::default(),
            )]
            .into(),
            else_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(0, u4)),
                Default::default(),
            )]
            .into(),
        }],
        ..Default::default()
    };
    let budget_rep = check_symbolic_equivalence_with_options(
        &two_branch_pre,
        &hir_const,
        SymbolicVerificationOptions {
            solver_check_lowered_paths: true,
            max_solver_checked_leaves: 1,
            ..SymbolicVerificationOptions::default()
        },
    );
    assert_eq!(budget_rep.verdict, ValidationVerdict::Inconclusive);
    let budget_oblig = budget_rep.path_obligations.expect("oblig");
    assert!(matches!(
        budget_oblig.prehir.path_coverage,
        ObligationStatus::SkippedBudget { .. }
    ));
    assert!(
        budget_rep
            .evidence
            .unresolved_effects
            .iter()
            .any(|e| { e.kind == UnresolvedEffectKind::PathBudget })
    );
}

/// Run `f` on a thread with a large stack. Lowering a chain of hundreds of
/// sequential `if`s recurses once per statement, and an unoptimized build
/// (`--cargo-profile dev`) has frames big enough to overflow the 2 MiB test
/// thread stack long before the solver's own depth limit.
fn on_big_stack<F: FnOnce() + Send + 'static>(f: F) {
    std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(f)
        .expect("spawn")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

fn pre_eq_const(name: &str, val: i64, ty: &NirType) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs: Box::new(PreHirExpr::Var(name.to_string())),
        rhs: Box::new(PreHirExpr::Const(val, ty.clone())),
        ty: NirType::Bool,
    }
}

fn hir_eq_const(name: &str, val: i64, ty: &NirType, commuted: bool) -> HirExpr {
    let var = Box::new(HirExpr::Var(name.to_string()));
    let konst = Box::new(HirExpr::Const(val, ty.clone()));
    let (lhs, rhs) = if commuted { (konst, var) } else { (var, konst) };
    HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs,
        rhs,
        ty: NirType::Bool,
    }
}

/// `if (x == 0) return 0; if (x == 1) return 1; ... return n;` -- `n + 1` leaves.
///
/// With `commuted`, the HIR side writes `k == x` instead of `x == k`: the same
/// function, but the two query trees are no longer structurally identical, so
/// the solver cannot fold the comparison away and must do real work.
fn chain_functions(n: i64, commuted: bool) -> (PreHirFunction, HirFunction) {
    let u16 = NirType::Int {
        bits: 16,
        signed: false,
    };
    let mut pre_body = Vec::new();
    let mut hir_body = Vec::new();
    for i in 0..n {
        pre_body.push(PreHirStmt::If {
            origin: Default::default(),
            cond: pre_eq_const("x", i, &u16),
            then_body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(i, u16.clone())),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        });
        hir_body.push(HirStmt::If {
            origin: Default::default(),
            cond: hir_eq_const("x", i, &u16, commuted),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(i, u16.clone())),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        });
    }
    pre_body.push(PreHirStmt::Return(
        Some(PreHirExpr::Const(n, u16.clone())),
        Default::default(),
    ));
    hir_body.push(HirStmt::Return(
        Some(HirExpr::Const(n, u16.clone())),
        Default::default(),
    ));
    (
        PreHirFunction {
            return_type: u16.clone(),
            params: vec![pre_param("x", u16.clone(), 0)],
            body: pre_body,
            ..Default::default()
        },
        HirFunction {
            return_type: u16.clone(),
            params: vec![hir_param("x", u16, 0)],
            body: hir_body,
            ..Default::default()
        },
    )
}

#[test]
fn caller_supplied_paths_that_do_not_match_the_bodies_are_never_equivalent() {
    // Bodies differ: `return x` vs `return x + 1`.
    let u4 = u4_ty();
    let pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4.clone(), 0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs: Box::new(HirExpr::Var("x".to_string())),
                rhs: Box::new(HirExpr::Const(1, u4)),
                ty: u4_ty(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    // Sanity: the lowering-driven entry point sees the divergence.
    assert!(matches!(
        check_symbolic_equivalence_report(&pre, &hir).outcome,
        SymbolicOutcome::Diverged(_)
    ));

    // A caller builds paths claiming both bodies return `x`.
    let x = SymExpr::new_var("x", 4);
    let claim_identity = LoweredFunctionPaths {
        leaves: vec![SymbolicPathLeaf {
            calls: Vec::new(),
            path_cond: SymExpr::Const { val: 1, size: 1 },
            exit: SymbolicExitKind::ReturnValue(x.clone()),
        }],
        explored_steps: 1,
        budget_limit: PATH_EXPLORE_BUDGET,
        return_bits: Some(4),
    };
    let rep = check_lowered_paths_equivalence(
        &pre,
        &hir,
        &claim_identity,
        &claim_identity,
        std::slice::from_ref(&x),
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_ne!(rep.verdict, ValidationVerdict::Equivalent);
    assert_ne!(rep.outcome, SymbolicOutcome::Equivalent);
    assert!(!rep.is_proven());
    assert_ne!(rep.evidence.strength, EvidenceStrength::Universal);
}

#[test]
fn caller_supplied_paths_that_match_the_bodies_keep_their_verdict() {
    let u4 = u4_ty();
    let pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("x", u4.clone(), 0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("x", u4, 0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let x = SymExpr::new_var("x", 4);
    let pre_paths = lower_sym::prehir::lower_paths(
        &pre.body,
        &pre.params,
        &pre.locals,
        std::slice::from_ref(&x),
    )
    .expect("lower pre");
    let hir_paths = lower_sym::hir::lower_paths(
        &hir.body,
        &hir.params,
        &hir.locals,
        std::slice::from_ref(&x),
    )
    .expect("lower hir");
    let rep = check_lowered_paths_equivalence(
        &pre,
        &hir,
        &pre_paths,
        &hir_paths,
        std::slice::from_ref(&x),
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_eq!(rep.outcome, SymbolicOutcome::Equivalent);
    assert!(rep.is_unconditionally_proven());
}

#[test]
fn lowered_paths_are_covered_and_exclusive_by_construction_without_solver_work() {
    on_big_stack(|| {
        // 512 leaves exceeds the 256-leaf solver-check budget; the verdict must not
        // depend on that budget because AST lowering partitions the domain by
        // construction (each `If` forks on `c` / `!c` under the same prefix).
        let (pre, hir) = chain_functions(511, false);
        let rep = check_symbolic_equivalence_report(&pre, &hir);
        assert_eq!(rep.outcome, SymbolicOutcome::Equivalent);
        assert_eq!(rep.verdict, ValidationVerdict::Equivalent);
        assert_eq!(rep.evidence.strength, EvidenceStrength::Universal);
        let oblig = rep.path_obligations.expect("obligations");
        assert_eq!(oblig.prehir.return_leaf_count, 512);
        assert_eq!(
            oblig.prehir.path_coverage,
            ObligationStatus::DischargedByConstruction
        );
        assert_eq!(
            oblig.prehir.path_exclusivity,
            ObligationStatus::DischargedByConstruction
        );
        assert!(oblig.all_required_discharged);
    });
}

#[test]
fn opt_in_solver_checks_independently_discharge_lowered_paths() {
    on_big_stack(|| {
        let (pre, hir) = chain_functions(15, false);
        let rep = check_symbolic_equivalence_with_options(
            &pre,
            &hir,
            SymbolicVerificationOptions {
                solver_check_lowered_paths: true,
                ..SymbolicVerificationOptions::default()
            },
        );
        assert_eq!(rep.outcome, SymbolicOutcome::Equivalent);
        let oblig = rep.path_obligations.expect("obligations");
        assert_eq!(oblig.prehir.path_coverage, ObligationStatus::Discharged);
        assert_eq!(oblig.prehir.path_exclusivity, ObligationStatus::Discharged);
        assert_eq!(oblig.hir.path_coverage, ObligationStatus::Discharged);

        // The opt-in checks keep their budget: past it they do not discharge.
        let (pre, hir) = chain_functions(511, false);
        let over = check_symbolic_equivalence_with_options(
            &pre,
            &hir,
            SymbolicVerificationOptions {
                solver_check_lowered_paths: true,
                ..SymbolicVerificationOptions::default()
            },
        );
        assert_eq!(over.verdict, ValidationVerdict::Inconclusive);
    });
}

#[test]
fn aliased_param_vars_cannot_make_distinct_parameters_look_equal() {
    // `f(a, b)`: PreHIR returns `a`, HIR returns `b`. Binding both parameters to
    // ONE symbolic variable makes them the same input, so re-lowering matches the
    // supplied paths trivially and the pair would "prove" equal.
    let u4 = u4_ty();
    let pre = PreHirFunction {
        return_type: u4.clone(),
        params: vec![pre_param("a", u4.clone(), 0), pre_param("b", u4.clone(), 1)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("a".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: u4.clone(),
        params: vec![hir_param("a", u4.clone(), 0), hir_param("b", u4.clone(), 1)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("b".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(matches!(
        check_symbolic_equivalence_report(&pre, &hir).outcome,
        SymbolicOutcome::Diverged(_)
    ));

    let v = SymExpr::new_var("v", 4);
    let aliased = [v.clone(), v];
    let pre_paths = lower_sym::prehir::lower_paths(&pre.body, &pre.params, &pre.locals, &aliased)
        .expect("lower pre");
    let hir_paths = lower_sym::hir::lower_paths(&hir.body, &hir.params, &hir.locals, &aliased)
        .expect("lower hir");
    let rep = check_lowered_paths_equivalence(
        &pre,
        &hir,
        &pre_paths,
        &hir_paths,
        &aliased,
        SymbolicVerificationOptions::default(),
        None,
    );
    assert_ne!(rep.verdict, ValidationVerdict::Equivalent);
    assert_ne!(rep.outcome, SymbolicOutcome::Equivalent);
    assert!(!rep.is_proven());
    assert_ne!(rep.evidence.strength, EvidenceStrength::Universal);

    // Distinct variables behave like the lowering-driven entry point.
    let distinct = [SymExpr::new_var("a", 4), SymExpr::new_var("b", 4)];
    let pre_paths = lower_sym::prehir::lower_paths(&pre.body, &pre.params, &pre.locals, &distinct)
        .expect("lower pre");
    let hir_paths = lower_sym::hir::lower_paths(&hir.body, &hir.params, &hir.locals, &distinct)
        .expect("lower hir");
    let rep = check_lowered_paths_equivalence(
        &pre,
        &hir,
        &pre_paths,
        &hir_paths,
        &distinct,
        SymbolicVerificationOptions::default(),
        None,
    );
    assert!(matches!(rep.outcome, SymbolicOutcome::Diverged(_)));
}

#[test]
fn lowered_leaves_partition_the_input_domain() {
    // Guards the "covered and exclusive by construction" argument: on every
    // 4-bit input exactly one lowered leaf predicate holds, for shapes with
    // nested forks, fall-through joins and forward/backward gotos. A construct
    // added to `exec_from` that does not fork exhaustively breaks this test.
    let u4 = u4_ty();
    let x_of = |lt: i64| {
        pre_ult(
            PreHirExpr::Var("x".to_string()),
            PreHirExpr::Const(lt, u4.clone()),
        )
    };
    let ret =
        |v: i64| PreHirStmt::Return(Some(PreHirExpr::Const(v, u4.clone())), Default::default());

    let nested_with_join = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: x_of(8),
            then_body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: x_of(4),
                then_body: vec![ret(1)].into(),
                else_body: Vec::new().into(),
            }]
            .into(),
            else_body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: x_of(12),
                then_body: vec![ret(2)].into(),
                else_body: Vec::new().into(),
            }]
            .into(),
        },
        ret(3),
    ];
    let goto_diamond = vec![
        PreHirStmt::Goto("dispatch".to_string()),
        PreHirStmt::Label("finish_low".to_string()),
        ret(1),
        PreHirStmt::Label("dispatch".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: x_of(5),
            then_body: vec![PreHirStmt::Goto("finish_low".to_string())].into(),
            else_body: vec![ret(2)].into(),
        },
    ];
    let block_in_if = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: x_of(3),
            then_body: vec![PreHirStmt::Block(
                vec![
                    PreHirStmt::If {
                        origin: Default::default(),
                        cond: x_of(1),
                        then_body: vec![ret(7)].into(),
                        else_body: Vec::new().into(),
                    },
                    ret(8),
                ]
                .into(),
            )]
            .into(),
            else_body: Vec::new().into(),
        },
        ret(9),
    ];

    let x = SymExpr::new_var("x", 4);
    let SymExpr::Var { id: x_id, .. } = x else {
        unreachable!();
    };
    let params = vec![pre_param("x", u4.clone(), 0)];
    for (name, body) in [
        ("nested_with_join", nested_with_join),
        ("goto_diamond", goto_diamond),
        ("block_in_if", block_in_if),
    ] {
        let paths = lower_sym::prehir::lower_paths(&body, &params, &[], std::slice::from_ref(&x))
            .unwrap_or_else(|e| panic!("{name}: lower: {e}"));
        assert!(
            !paths.has_non_return_leaves(),
            "{name}: every leaf must return"
        );
        for input in 0..16_u64 {
            let env = HashMap::from([(x_id, input)]);
            let hits = paths
                .leaves
                .iter()
                .filter(|leaf| eval_pred_exhaustive(&leaf.path_cond, &env) != 0)
                .count();
            assert_eq!(hits, 1, "{name}: x={input} matched {hits} leaves, want 1");
        }
    }
}

#[test]
fn large_structurally_distinct_path_chains_are_not_refused_by_the_solver_budgets() {
    on_big_stack(|| {
        // The return query is a path-condition ITE chain whose *tree* grows with the
        // square of the leaf count. When the two sides differ structurally the
        // solver cannot fold the comparison away; a fixed 1M-visit validation limit
        // used to answer `Unknown` from 384 leaves on (2.36M visits at 512).
        for n in [255, 511, 767] {
            let (pre, hir) = chain_functions(n, true);
            let rep = check_symbolic_equivalence_report(&pre, &hir);
            assert_eq!(
                rep.outcome,
                SymbolicOutcome::Equivalent,
                "{} leaves: {:?}",
                n + 1,
                rep.outcome
            );
            assert_eq!(rep.evidence.strength, EvidenceStrength::Universal);
        }
    });
}

#[test]
fn large_path_chain_that_really_differs_is_still_diverged() {
    on_big_stack(|| {
        // Negative control for the test above: the budget raise must not turn a
        // genuine difference into a proof. HIR returns `n + 1` on the last path.
        let (pre, mut hir) = chain_functions(511, true);
        let u16 = NirType::Int {
            bits: 16,
            signed: false,
        };
        *hir.body.last_mut().expect("final return") =
            HirStmt::Return(Some(HirExpr::Const(999, u16)), Default::default());
        assert!(matches!(
            check_symbolic_equivalence_report(&pre, &hir).outcome,
            SymbolicOutcome::Diverged(_)
        ));
    });
}
