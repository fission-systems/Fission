//! Tests for the symbolic PreHIR/HIR equivalence tier.

use super::{SolverVerdict, classify_solver_result};

fn int(bits: u32, signed: bool) -> fission_midend_core::ir::NirType {
    fission_midend_core::ir::NirType::Int { bits, signed }
}

fn prehir_returning(value: i64, bits: u32) -> fission_midend_prehir::PreHirFunction {
    use fission_midend_prehir::{PreHirExpr, PreHirStmt};
    fission_midend_prehir::PreHirFunction {
        return_type: int(bits, true),
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Const(value, int(bits, true))),
            Default::default(),
        )],
        ..Default::default()
    }
}

fn hir_returning(value: i64, bits: u32) -> fission_midend_core::ir::HirFunction {
    use fission_midend_core::ir::{HirExpr, HirStmt};
    fission_midend_core::ir::HirFunction {
        return_type: int(bits, true),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(value, int(bits, true))),
            Default::default(),
        )],
        ..Default::default()
    }
}

fn name(outcome: &super::SymbolicOutcome) -> &'static str {
    match outcome {
        super::SymbolicOutcome::Equivalent => "Equivalent",
        super::SymbolicOutcome::Diverged(_) => "Diverged",
        super::SymbolicOutcome::Unsupported(_) => "Unsupported",
        super::SymbolicOutcome::Inconclusive { .. } => "Inconclusive",
    }
}

/// A signed `-1` returned at eight bits and at thirty-two is the same
/// value. Zero-extending the narrow side made it `255` and reported a
/// divergence that is not one.
#[test]
fn a_signed_return_is_widened_by_sign_not_by_zero() {
    use super::{SymbolicOutcome, check_symbolic_equivalence};
    let verdict = check_symbolic_equivalence(&prehir_returning(-1, 8), &hir_returning(-1, 32));
    assert!(
        matches!(verdict, SymbolicOutcome::Equivalent),
        "got {}",
        name(&verdict)
    );
    // The check still has teeth: a genuinely different value diverges.
    let different = check_symbolic_equivalence(&prehir_returning(-1, 8), &hir_returning(255, 32));
    assert!(
        matches!(different, SymbolicOutcome::Diverged(_)),
        "got {}",
        name(&different)
    );
}
use fission_solver::ast::SymExpr;
use fission_solver::{SatResult, Solver};

#[test]
fn unknown_from_an_unencoded_operation_cannot_prove_dir_equivalence() {
    let a = SymExpr::new_float_var("a", 32);
    let b = SymExpr::new_float_var("b", 32);
    let unsupported = SymExpr::FAdd(Box::new(a), Box::new(b));
    let mut solver = Solver::new();
    solver.assert(SymExpr::Neq(
        Box::new(unsupported),
        Box::new(SymExpr::new_const(0, 32)),
    ));

    let result = solver.check_sat().expect("solver result");
    assert_eq!(result, SatResult::Unknown);
    assert_eq!(classify_solver_result(result), SolverVerdict::Unknown);
    assert_ne!(
        classify_solver_result(SatResult::Unknown),
        SolverVerdict::Equivalent
    );
}

#[test]
fn lower_sym_rejects_incomplete_return_paths_and_uninitialized_local_reads() {
    use crate::lower_sym;
    use fission_midend_core::ir::NirType;
    use fission_midend_prehir::{PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirStmt};

    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let params = vec![PreHirBinding {
        name: "x".to_string(),
        ty: i32_ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    }];
    let param_vars = vec![SymExpr::new_var("x", 32)];

    // 1. Single guarded return with fallthrough must be rejected rather than
    // discarding `(x > 0)` and claiming constant return 42 on all inputs.
    let incomplete_body = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::SGt,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
            ty: NirType::Bool,
        },
        then_body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Const(42, i32_ty.clone())),
            Default::default(),
        )]
        .into(),
        else_body: Vec::new().into(),
    }];
    let err = lower_sym::prehir::lower(&incomplete_body, &params, &[], &param_vars)
        .expect_err("incomplete return path should be rejected");
    assert!(err.to_string().contains("incomplete return"));

    // 2. Reading an uninitialized local must fail rather than silently seeding to 0.
    let locals = vec![PreHirBinding {
        name: "uninit".to_string(),
        ty: i32_ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    }];
    let uninit_body = vec![PreHirStmt::Return(
        Some(PreHirExpr::Var("uninit".to_string())),
        Default::default(),
    )];
    let err = lower_sym::prehir::lower(&uninit_body, &params, &locals, &param_vars)
        .expect_err("uninitialized local read should be rejected");
    assert!(err.to_string().contains("undeclared variable 'uninit'"));
}

#[test]
fn signed_var_widening_cast_sign_extends_in_symbolic_equivalence() {
    use super::{SymbolicOutcome, check_symbolic_equivalence};
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBinding};
    use fission_midend_prehir::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt};

    let i32_ty = int(32, true);
    let i64_ty = int(64, true);

    let prehir = PreHirFunction {
        return_type: i64_ty.clone(),
        params: vec![PreHirBinding {
            name: "x".to_string(),
            ty: i32_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Cast {
                ty: i64_ty.clone(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: i64_ty.clone(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: i32_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: HirExpr::Binary {
                op: fission_midend_core::ir::HirBinaryOp::SLt,
                lhs: Box::new(HirExpr::Var("x".to_string())),
                rhs: Box::new(HirExpr::Const(0, i32_ty)),
                ty: fission_midend_core::ir::NirType::Bool,
            },
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op: fission_midend_core::ir::HirBinaryOp::Or,
                    lhs: Box::new(HirExpr::Cast {
                        ty: i64_ty.clone(),
                        expr: Box::new(HirExpr::Var("x".to_string())),
                    }),
                    rhs: Box::new(HirExpr::Const(-0x1_0000_0000_i64, i64_ty.clone())),
                    ty: i64_ty.clone(),
                }),
                Default::default(),
            )],
            else_body: vec![HirStmt::Return(
                Some(HirExpr::Cast {
                    ty: i64_ty.clone(),
                    expr: Box::new(HirExpr::Var("x".to_string())),
                }),
                Default::default(),
            )],
        }],
        ..Default::default()
    };

    let verdict = check_symbolic_equivalence(&prehir, &hir);
    assert!(
        matches!(verdict, SymbolicOutcome::Equivalent),
        "signed var widening cast should sign-extend, got {}",
        name(&verdict)
    );
}

#[test]
fn symbolic_counterexample_returns_registered_model_values() {
    use super::{SymbolicOutcome, check_symbolic_equivalence};
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBinding};
    use fission_midend_prehir::{
        PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
    };

    let i32_ty = int(32, true);
    let prehir = PreHirFunction {
        return_type: i32_ty.clone(),
        params: vec![PreHirBinding {
            name: "x".to_string(),
            ty: i32_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(7, i32_ty.clone())),
                    ty: fission_midend_core::ir::NirType::Bool,
                },
                then_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(1, i32_ty.clone())),
                    Default::default(),
                )]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Const(0, i32_ty.clone())),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: i32_ty.clone(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: i32_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, i32_ty)),
            Default::default(),
        )],
        ..Default::default()
    };

    let SymbolicOutcome::Diverged(ce) = check_symbolic_equivalence(&prehir, &hir) else {
        panic!("expected counterexample");
    };
    assert_eq!(ce.args, vec![7]);
    assert_eq!(ce.arg_widths, vec![32]);
}

fn prepare_symbolic_query(
    prehir: &fission_midend_prehir::PreHirFunction,
    hir: &fission_midend_core::ir::HirFunction,
    return_mode: super::ReturnComparisonMode,
) -> Result<super::PreparedSymbolicQuery, Box<super::SymbolicEquivalenceReport>> {
    let mut domain_info = super::prepare_input_domain(prehir, hir, None)?;
    let pre_paths = crate::lower_sym::prehir::lower_paths_checked(
        &prehir.body,
        &prehir.params,
        &prehir.locals,
        &domain_info.param_vars,
    )
    .map_err(|err| {
        Box::new(super::map_lowering_error(
            "PreHIR",
            err,
            domain_info.assumptions.clone(),
            None,
            0,
        ))
    })?;
    let hir_paths = crate::lower_sym::hir::lower_paths_checked(
        &hir.body,
        &hir.params,
        &hir.locals,
        &domain_info.param_vars,
    )
    .map_err(|err| {
        Box::new(super::map_lowering_error(
            "HIR",
            err,
            domain_info.assumptions.clone(),
            None,
            pre_paths.leaves.len() as u64,
        ))
    })?;
    let prehir_expr = pre_paths.fold_return_ite().map_err(|err| {
        Box::new(super::map_lowering_error(
            "PreHIR",
            err,
            domain_info.assumptions.clone(),
            None,
            0,
        ))
    })?;
    let hir_expr = hir_paths.fold_return_ite().map_err(|err| {
        Box::new(super::map_lowering_error(
            "HIR",
            err,
            domain_info.assumptions.clone(),
            None,
            0,
        ))
    })?;
    let options = super::SymbolicVerificationOptions {
        return_mode,
        ..super::SymbolicVerificationOptions::default()
    };
    let pre_rep = super::check_side_path_obligations("PreHIR", &pre_paths, None, options);
    let hir_rep = super::check_side_path_obligations("HIR", &hir_paths, None, options);
    let pre_bits = super::checked_sym_bits(&prehir_expr, domain_info.assumptions.clone())?;
    let hir_bits = super::checked_sym_bits(&hir_expr, domain_info.assumptions.clone())?;
    let (return_relation, cmp_bits, inequality) = super::build_return_inequality(
        prehir_expr.clone(),
        hir_expr.clone(),
        pre_bits,
        domain_info.pre_ret_bits,
        domain_info.pre_ret_signed,
        hir_bits,
        domain_info.hir_ret_bits,
        domain_info.hir_ret_signed,
        return_mode,
        &mut domain_info.assumptions,
    )?;
    let explored_paths = (pre_paths.leaves.len() + hir_paths.leaves.len()) as u64;
    Ok(super::PreparedSymbolicQuery {
        prehir_expr,
        hir_expr,
        inequality,
        correspondence: super::SymbolicInputCorrespondence {
            params: domain_info.param_correspondences,
            return_mode,
            return_relation,
            prehir_return_type: domain_info.prehir_return_type,
            hir_return_type: domain_info.hir_return_type,
            prehir_return_bits: domain_info.pre_ret_bits,
            hir_return_bits: domain_info.hir_ret_bits,
            comparison_bits: cmp_bits,
        },
        assumptions: domain_info.assumptions,
        param_specs: domain_info.param_specs,
        domain_predicate: None,
        explored_paths,
        reads_memory: false,
        makes_calls: false,
        path_obligations: super::SymbolicPathObligationReport {
            domain_non_vacuity: super::ObligationStatus::DischargedByConstruction,
            domain_kind: super::DomainNonVacuityStatus::UnconstrainedNonEmpty,
            prehir: pre_rep,
            hir: hir_rep,
            all_required_discharged: true,
        },
    })
}

#[test]
fn constrained_missing_and_invalid_models_become_inconclusive_while_free_params_zero_complete() {
    use super::{ReturnComparisonMode, SymbolicOutcome, validate_solver_witness_report};
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBinding};
    use fission_midend_prehir::{
        PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
    };

    let i32_ty = int(32, true);
    let u8_ty = fission_midend_core::ir::NirType::Int {
        bits: 8,
        signed: false,
    };
    let pre_param = |name: &str, ty: &fission_midend_core::ir::NirType| PreHirBinding {
        name: name.to_string(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    };
    let hir_param = |name: &str, ty: &fission_midend_core::ir::NirType| NirBinding {
        name: name.to_string(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    };

    // Two-parameter pair: `x` (u8, constrained at x == 7 or x == 0) and `unused` (i32, free).
    let eq_const_pair = |target: i64| {
        let prehir = PreHirFunction {
            return_type: i32_ty.clone(),
            params: vec![pre_param("x", &u8_ty), pre_param("unused", &i32_ty)],
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("x".to_string())),
                        rhs: Box::new(PreHirExpr::Const(target, u8_ty.clone())),
                        ty: fission_midend_core::ir::NirType::Bool,
                    },
                    then_body: vec![PreHirStmt::Return(
                        Some(PreHirExpr::Const(1, i32_ty.clone())),
                        Default::default(),
                    )]
                    .into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Return(
                    Some(PreHirExpr::Const(0, i32_ty.clone())),
                    Default::default(),
                ),
            ],
            ..Default::default()
        };
        let hir = HirFunction {
            return_type: i32_ty.clone(),
            params: vec![hir_param("x", &u8_ty), hir_param("unused", &i32_ty)],
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, i32_ty.clone())),
                Default::default(),
            )],
            ..Default::default()
        };
        (prehir, hir)
    };

    // 1 & 2: Missing constrained model value (`x` -> None) MUST yield Inconclusive,
    // even when `x == 0` would coincidentally satisfy the inequality.
    for target in [7_i64, 0_i64] {
        let (prehir, hir) = eq_const_pair(target);
        let query = match prepare_symbolic_query(&prehir, &hir, ReturnComparisonMode::LanguageValue)
        {
            Ok(q) => q,
            Err(err) => panic!("query lowers, got {err:?}"),
        };
        let node_ids = [101_u32, 102_u32];
        let outcome =
            validate_solver_witness_report(&prehir, &hir, &query, &node_ids, |id| match id {
                101 => None,
                102 => Some(0),
                _ => None,
            })
            .outcome;
        assert!(
            matches!(outcome, SymbolicOutcome::Inconclusive { ref reason } if reason.contains("missing value for constrained parameter 'x'")),
            "target={target}: expected Inconclusive for missing constrained param, got {outcome:?}"
        );
    }

    // 3: Missing value for genuinely free/unconstrained `unused` completes explicitly to 0,
    // while valid `x = 7` replays as Diverged with exact parameter widths `[8, 32]`.
    let (prehir7, hir7) = eq_const_pair(7);
    let query7 = match prepare_symbolic_query(&prehir7, &hir7, ReturnComparisonMode::LanguageValue)
    {
        Ok(q) => q,
        Err(err) => panic!("query lowers, got {err:?}"),
    };
    let node_ids = [201_u32, 202_u32];
    let outcome =
        validate_solver_witness_report(&prehir7, &hir7, &query7, &node_ids, |id| match id {
            201 => Some(7),
            202 => None,
            _ => None,
        })
        .outcome;
    assert_eq!(
        outcome,
        SymbolicOutcome::Diverged(super::Counterexample {
            args: vec![7, 0],
            arg_widths: vec![8, 32],
        })
    );

    // 4: Out-of-width model value for 8-bit `x` (`0x1ff`) yields Inconclusive.
    let out_of_width =
        validate_solver_witness_report(&prehir7, &hir7, &query7, &node_ids, |id| match id {
            201 => Some(0x1ff),
            202 => Some(0),
            _ => None,
        })
        .outcome;
    assert!(
        matches!(out_of_width, SymbolicOutcome::Inconclusive { ref reason } if reason.contains("out-of-width")),
        "expected out-of-width Inconclusive, got {out_of_width:?}"
    );

    // 5: Non-replaying model (`x = 0` when divergence is at `x == 7`) yields Inconclusive.
    let spurious =
        validate_solver_witness_report(&prehir7, &hir7, &query7, &node_ids, |id| match id {
            201 => Some(0),
            202 => Some(0),
            _ => None,
        })
        .outcome;
    assert!(
        matches!(spurious, SymbolicOutcome::Inconclusive { ref reason } if reason.contains("does not satisfy")),
        "expected non-replaying Inconclusive, got {spurious:?}"
    );
}

#[test]
fn witness_validation_preserves_width_sign_boundaries_and_rejects_unsupported_int_widths() {
    use super::{Counterexample, SymbolicOutcome, check_symbolic_equivalence};
    use crate::report::UnsupportedReason;
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBinding, NirType};
    use fission_midend_prehir::{
        PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
    };

    let i8_ty = int(8, true);
    let i32_ty = int(32, true);
    let u32_ty = int(32, false);
    let u8_ty = int(8, false);
    let u64_ty = int(64, false);

    // 1. i8 signed boundary (-1 -> 0xff) preserves 8-bit width.
    let pre_i8 = PreHirFunction {
        return_type: i32_ty.clone(),
        params: vec![PreHirBinding {
            name: "x".to_string(),
            ty: i8_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(-1, i8_ty.clone())),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(1, i32_ty.clone())),
                    Default::default(),
                )]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Const(0, i32_ty.clone())),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    let hir_i8 = HirFunction {
        return_type: i32_ty.clone(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: i8_ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, i32_ty.clone())),
            Default::default(),
        )],
        ..Default::default()
    };
    assert_eq!(
        check_symbolic_equivalence(&pre_i8, &hir_i8),
        SymbolicOutcome::Diverged(Counterexample {
            args: vec![0xff],
            arg_widths: vec![8],
        })
    );

    // 2. u64 full-width boundary (`u64::MAX`) preserves 64-bit width.
    let pre_u64 = PreHirFunction {
        return_type: i32_ty.clone(),
        params: vec![PreHirBinding {
            name: "x".to_string(),
            ty: u64_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(-1_i64, u64_ty.clone())),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(1, i32_ty.clone())),
                    Default::default(),
                )]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Const(0, i32_ty.clone())),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    let hir_u64 = HirFunction {
        return_type: i32_ty.clone(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: u64_ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, i32_ty.clone())),
            Default::default(),
        )],
        ..Default::default()
    };
    assert_eq!(
        check_symbolic_equivalence(&pre_u64, &hir_u64),
        SymbolicOutcome::Diverged(Counterexample {
            args: vec![u64::MAX],
            arg_widths: vec![64],
        })
    );

    // 3. Asymmetric parameter widths (PreHIR u32 vs HIR u8): divergence at x == 300
    //    must still be discovered and reported at width 32 rather than clamped to 8.
    let pre_wide = PreHirFunction {
        return_type: i32_ty.clone(),
        params: vec![PreHirBinding {
            name: "x".to_string(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(300, u32_ty)),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(1, i32_ty.clone())),
                    Default::default(),
                )]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Const(0, i32_ty.clone())),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    let hir_narrow = HirFunction {
        return_type: i32_ty.clone(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: u8_ty,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(0, i32_ty)),
            Default::default(),
        )],
        ..Default::default()
    };
    assert_eq!(
        check_symbolic_equivalence(&pre_wide, &hir_narrow),
        SymbolicOutcome::Diverged(Counterexample {
            args: vec![300],
            arg_widths: vec![32],
        })
    );

    // 4. Unsupported >64-bit or 0-bit integer parameters are explicitly rejected.
    for bad_bits in [0_u32, 128_u32] {
        let bad_ty = int(bad_bits, false);
        let pre_bad = PreHirFunction {
            return_type: bad_ty.clone(),
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(0, bad_ty.clone())),
                Default::default(),
            )],
            ..Default::default()
        };
        let hir_bad = HirFunction {
            return_type: bad_ty.clone(),
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, bad_ty)),
                Default::default(),
            )],
            ..Default::default()
        };
        assert!(
            matches!(
                check_symbolic_equivalence(&pre_bad, &hir_bad),
                SymbolicOutcome::Unsupported(UnsupportedReason::UnsupportedType(_))
            ),
            "expected UnsupportedType for {bad_bits}-bit integer"
        );
    }
}

fn pre_bind(
    name: &str,
    ty: fission_midend_core::ir::NirType,
    origin: Option<fission_midend_core::ir::NirBindingOrigin>,
) -> fission_midend_prehir::PreHirBinding {
    fission_midend_prehir::PreHirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin,
        initializer: None,
    }
}

fn hir_bind(
    name: &str,
    ty: fission_midend_core::ir::NirType,
    origin: Option<fission_midend_core::ir::NirBindingOrigin>,
) -> fission_midend_core::ir::NirBinding {
    fission_midend_core::ir::NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin,
        initializer: None,
    }
}

#[test]
fn rejects_swapped_param_origins_mismatched_storage_and_abi_conflicts() {
    use super::{SymbolicOutcome, check_symbolic_equivalence_report, symbolic_ast_return_scope};
    use crate::product::ValidationVerdict;
    use fission_midend_core::CallingConvention;
    use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBindingOrigin};
    use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirFunction, PreHirStmt};

    let i32_ty = int(32, true);
    let base_pre_add = |p0_orig, p1_orig| PreHirFunction {
        return_type: i32_ty.clone(),
        params: vec![
            pre_bind("a", i32_ty.clone(), p0_orig),
            pre_bind("b", i32_ty.clone(), p1_orig),
        ],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("a".to_string())),
                rhs: Box::new(PreHirExpr::Var("b".to_string())),
                ty: i32_ty.clone(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let base_hir_add = |p0_orig, p1_orig| HirFunction {
        return_type: i32_ty.clone(),
        params: vec![
            hir_bind("a", i32_ty.clone(), p0_orig),
            hir_bind("b", i32_ty.clone(), p1_orig),
        ],
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs: Box::new(HirExpr::Var("a".to_string())),
                rhs: Box::new(HirExpr::Var("b".to_string())),
                ty: i32_ty.clone(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };

    // 1. Even on commutative `a + b`, swapped `ParamIndex` origins MUST NOT prove equivalent.
    let swapped = check_symbolic_equivalence_report(
        &base_pre_add(
            Some(NirBindingOrigin::ParamIndex(0)),
            Some(NirBindingOrigin::ParamIndex(1)),
        ),
        &base_hir_add(
            Some(NirBindingOrigin::ParamIndex(1)),
            Some(NirBindingOrigin::ParamIndex(0)),
        ),
    );
    assert!(matches!(
        swapped.outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));
    assert_eq!(swapped.verdict, ValidationVerdict::Inconclusive);
    assert!(!swapped.is_proven());
    assert!(swapped.correspondence.is_none());
    assert_eq!(swapped.scope, symbolic_ast_return_scope());

    // 2. Stack offset mismatch, asymmetric provenance, and invalid param origins are rejected.
    for (pre_orig, hir_orig) in [
        (
            Some(NirBindingOrigin::StackOffset(8)),
            Some(NirBindingOrigin::StackOffset(16)),
        ),
        (Some(NirBindingOrigin::ParamIndex(0)), None),
        (Some(NirBindingOrigin::Temp), Some(NirBindingOrigin::Temp)),
        (
            Some(NirBindingOrigin::ReturnScaffold),
            Some(NirBindingOrigin::ReturnScaffold),
        ),
    ] {
        let report = check_symbolic_equivalence_report(
            &base_pre_add(pre_orig, Some(NirBindingOrigin::ParamIndex(1))),
            &base_hir_add(hir_orig, Some(NirBindingOrigin::ParamIndex(1))),
        );
        assert!(
            matches!(report.outcome, SymbolicOutcome::Inconclusive { .. }),
            "expected Inconclusive for ({pre_orig:?}, {hir_orig:?}), got {:?}",
            report.outcome
        );
        assert!(!report.is_proven());
    }

    // 3. Conflicting implicit `param_N` hints without explicit origins are rejected.
    let mut pre_hint = base_pre_add(None, None);
    let mut hir_hint = base_hir_add(None, None);
    pre_hint.params[0].name = "param_1".to_string();
    pre_hint.params[1].name = "param_2".to_string();
    pre_hint.body = vec![PreHirStmt::Return(
        Some(PreHirExpr::Var("param_1".to_string())),
        Default::default(),
    )];
    hir_hint.params[0].name = "param_2".to_string();
    hir_hint.params[1].name = "param_1".to_string();
    hir_hint.body = vec![HirStmt::Return(
        Some(HirExpr::Var("param_2".to_string())),
        Default::default(),
    )];
    let hint_report = check_symbolic_equivalence_report(&pre_hint, &hir_hint);
    assert!(matches!(
        hint_report.outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    // 4. Different parameter counts are rejected as Inconclusive.
    let mut one_param = base_hir_add(Some(NirBindingOrigin::ParamIndex(0)), None);
    one_param.params.pop();
    one_param.body = vec![HirStmt::Return(
        Some(HirExpr::Var("a".to_string())),
        Default::default(),
    )];
    let arity_report = check_symbolic_equivalence_report(
        &base_pre_add(
            Some(NirBindingOrigin::ParamIndex(0)),
            Some(NirBindingOrigin::ParamIndex(1)),
        ),
        &one_param,
    );
    assert!(matches!(
        arity_report.outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    // 5. ABI mismatches (`calling_convention`, `is_64bit`, `is_big_endian`,
    //    `suppress_entry_register_params`, `has_unknown_arity_prototype`,
    //    `variadic_fixed_arity`, `int_param_offsets`) are rejected.
    let valid_pre = base_pre_add(
        Some(NirBindingOrigin::ParamIndex(0)),
        Some(NirBindingOrigin::ParamIndex(1)),
    );
    let base_hir = base_hir_add(
        Some(NirBindingOrigin::ParamIndex(0)),
        Some(NirBindingOrigin::ParamIndex(1)),
    );
    let mut cc_mismatch = base_hir.clone();
    cc_mismatch.calling_convention = CallingConvention::SystemVAmd64;
    let mut bitness_mismatch = base_hir.clone();
    bitness_mismatch.is_64bit = false;
    let mut endian_mismatch = base_hir.clone();
    endian_mismatch.is_big_endian = true;
    let mut unknown_arity = base_hir.clone();
    unknown_arity.has_unknown_arity_prototype = true;
    let mut variadic = base_hir.clone();
    variadic.variadic_fixed_arity = Some(1);
    let mut suppress_reg = base_hir.clone();
    suppress_reg.suppress_entry_register_params = true;
    let mut pre_offsets = valid_pre.clone();
    pre_offsets.int_param_offsets = vec![0x08, 0x10];
    let mut hir_offsets = base_hir.clone();
    hir_offsets.int_param_offsets = vec![0x38, 0x30];

    for (pre, hir, label) in [
        (&valid_pre, &cc_mismatch, "calling_convention"),
        (&valid_pre, &bitness_mismatch, "is_64bit"),
        (&valid_pre, &endian_mismatch, "is_big_endian"),
        (&valid_pre, &unknown_arity, "has_unknown_arity_prototype"),
        (&valid_pre, &variadic, "variadic_fixed_arity"),
        (&valid_pre, &suppress_reg, "suppress_entry_register_params"),
        (&pre_offsets, &hir_offsets, "int_param_offsets"),
    ] {
        let report = check_symbolic_equivalence_report(pre, hir);
        assert!(
            matches!(report.outcome, SymbolicOutcome::Inconclusive { .. }),
            "{label}: expected Inconclusive, got {:?}",
            report.outcome
        );
    }
}

#[test]
fn rejects_duplicate_and_colliding_bindings_and_undeclared_live_ins() {
    use super::{SymbolicOutcome, check_symbolic_equivalence_report};
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBindingOrigin};
    use fission_midend_prehir::{PreHirExpr, PreHirFunction, PreHirStmt};

    let i32_ty = int(32, true);
    let o0 = Some(NirBindingOrigin::ParamIndex(0));
    let o1 = Some(NirBindingOrigin::ParamIndex(1));

    // 1. Duplicate parameter names.
    let pre_dup_param = PreHirFunction {
        return_type: i32_ty.clone(),
        params: vec![
            pre_bind("x", i32_ty.clone(), o0),
            pre_bind("x", i32_ty.clone(), o1),
        ],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_ok_two = HirFunction {
        return_type: i32_ty.clone(),
        params: vec![
            hir_bind("x", i32_ty.clone(), o0),
            hir_bind("y", i32_ty.clone(), o1),
        ],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(matches!(
        check_symbolic_equivalence_report(&pre_dup_param, &hir_ok_two).outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    // 2. Duplicate parameter origin on same side.
    let mut pre_dup_orig = pre_dup_param.clone();
    pre_dup_orig.params[1].name = "y".to_string();
    pre_dup_orig.params[1].origin = o0;
    assert!(matches!(
        check_symbolic_equivalence_report(&pre_dup_orig, &hir_ok_two).outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    // 3. Empty parameter name.
    let mut pre_empty = pre_dup_param.clone();
    pre_empty.params[0].name = String::new();
    pre_empty.params[1].name = "y".to_string();
    assert!(matches!(
        check_symbolic_equivalence_report(&pre_empty, &hir_ok_two).outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    // 4. Local colliding with parameter name.
    let pre_one = PreHirFunction {
        return_type: i32_ty.clone(),
        params: vec![pre_bind("x", i32_ty.clone(), o0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let mut hir_shadow = HirFunction {
        return_type: i32_ty.clone(),
        params: vec![hir_bind("x", i32_ty.clone(), o0)],
        locals: vec![hir_bind("x", i32_ty.clone(), None)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    hir_shadow.locals[0].initializer = Some(HirExpr::Const(0, i32_ty.clone()));
    assert!(matches!(
        check_symbolic_equivalence_report(&pre_one, &hir_shadow).outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    // 5. Duplicate local names.
    let mut hir_dup_local = hir_shadow.clone();
    hir_dup_local.locals = vec![
        hir_bind("tmp", i32_ty.clone(), None),
        hir_bind("tmp", i32_ty.clone(), None),
    ];
    assert!(matches!(
        check_symbolic_equivalence_report(&pre_one, &hir_dup_local).outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    // 6. Undeclared live-in variable read in body must fail rather than proving equivalent.
    let pre_livein = PreHirFunction {
        return_type: i32_ty.clone(),
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("global_or_uninit_reg".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_livein = HirFunction {
        return_type: i32_ty.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("global_or_uninit_reg".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let livein_report = check_symbolic_equivalence_report(&pre_livein, &hir_livein);
    assert!(!matches!(
        livein_report.outcome,
        SymbolicOutcome::Equivalent
    ));
    assert!(!livein_report.is_proven());
}

#[test]
fn rejects_non_scalar_and_wide_types_without_silent_clamping() {
    use super::{SymbolicOutcome, check_symbolic_equivalence_report};
    use crate::product::ValidationVerdict;
    use crate::report::UnsupportedReason;
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBindingOrigin, NirType};
    use fission_midend_prehir::{PreHirExpr, PreHirFunction, PreHirStmt};

    let i32_ty = int(32, true);
    let o0 = Some(NirBindingOrigin::ParamIndex(0));
    let unsupported_types = [
        NirType::Float { bits: 32 },
        NirType::Float { bits: 64 },
        NirType::Aggregate {
            size: 16,
            fields: Vec::new(),
        },
        NirType::Ptr(Box::new(i32_ty.clone())),
        NirType::Unknown,
        int(0, false),
        int(128, false),
    ];

    for bad_ty in unsupported_types {
        // 1. Parameter + return type.
        let pre_param = PreHirFunction {
            return_type: bad_ty.clone(),
            params: vec![pre_bind("x", bad_ty.clone(), o0)],
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Var("x".to_string())),
                Default::default(),
            )],
            ..Default::default()
        };
        let hir_param = HirFunction {
            return_type: bad_ty.clone(),
            params: vec![hir_bind("x", bad_ty.clone(), o0)],
            body: vec![HirStmt::Return(
                Some(HirExpr::Var("x".to_string())),
                Default::default(),
            )],
            ..Default::default()
        };
        let param_report = check_symbolic_equivalence_report(&pre_param, &hir_param);
        assert!(
            matches!(
                param_report.outcome,
                SymbolicOutcome::Unsupported(UnsupportedReason::UnsupportedType(_))
            ),
            "param/return {bad_ty:?}: expected UnsupportedType, got {:?}",
            param_report.outcome
        );
        assert_eq!(param_report.verdict, ValidationVerdict::Unsupported);

        // 2. Body cast from valid i32 parameter into unsupported/wide type.
        let pre_cast = PreHirFunction {
            return_type: i32_ty.clone(),
            params: vec![pre_bind("x", i32_ty.clone(), o0)],
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Cast {
                    ty: i32_ty.clone(),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: bad_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("x".to_string())),
                    }),
                }),
                Default::default(),
            )],
            ..Default::default()
        };
        let hir_cast = HirFunction {
            return_type: i32_ty.clone(),
            params: vec![hir_bind("x", i32_ty.clone(), o0)],
            body: vec![HirStmt::Return(
                Some(HirExpr::Cast {
                    ty: i32_ty.clone(),
                    expr: Box::new(HirExpr::Cast {
                        ty: bad_ty.clone(),
                        expr: Box::new(HirExpr::Var("x".to_string())),
                    }),
                }),
                Default::default(),
            )],
            ..Default::default()
        };
        let cast_report = check_symbolic_equivalence_report(&pre_cast, &hir_cast);
        assert!(
            matches!(
                cast_report.outcome,
                SymbolicOutcome::Unsupported(UnsupportedReason::UnsupportedType(_))
            ),
            "cast {bad_ty:?}: expected UnsupportedType, got {:?}",
            cast_report.outcome
        );

        // 3. Initialized local variable with unsupported type.
        let mut bad_local = pre_bind("loc", bad_ty.clone(), None);
        bad_local.initializer = Some(PreHirExpr::Const(0, bad_ty.clone()));
        let pre_local = PreHirFunction {
            return_type: i32_ty.clone(),
            locals: vec![bad_local],
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(0, i32_ty.clone())),
                Default::default(),
            )],
            ..Default::default()
        };
        let mut bad_hir_local = hir_bind("loc", bad_ty.clone(), None);
        bad_hir_local.initializer = Some(HirExpr::Const(0, bad_ty.clone()));
        let hir_local = HirFunction {
            return_type: i32_ty.clone(),
            locals: vec![bad_hir_local],
            body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, i32_ty.clone())),
                Default::default(),
            )],
            ..Default::default()
        };
        let local_report = check_symbolic_equivalence_report(&pre_local, &hir_local);
        assert!(
            matches!(
                local_report.outcome,
                SymbolicOutcome::Unsupported(UnsupportedReason::UnsupportedType(_))
            ),
            "local {bad_ty:?}: expected UnsupportedType, got {:?}",
            local_report.outcome
        );
    }
}

#[test]
fn asymmetric_param_widths_and_signedness_catch_divergence_and_refuse_lossy_equivalence() {
    use super::{SymbolicOutcome, check_symbolic_equivalence_report};
    use crate::product::ValidationVerdict;
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBindingOrigin};
    use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirFunction, PreHirStmt};

    let i32_ty = int(32, true);
    let u32_ty = int(32, false);
    let u8_ty = int(8, false);
    let i64_ty = int(64, true);
    let o0 = Some(NirBindingOrigin::ParamIndex(0));

    // 1. PreHIR u32 returns `(x & 0xff)` cast to u8 while HIR u8 returns `x`:
    //    the solver finds UNSAT because the narrower HIR parameter aliases low 8 bits,
    //    but the correspondence gate MUST refuse equivalence over an asymmetric domain!
    let pre_masked = PreHirFunction {
        return_type: u8_ty.clone(),
        params: vec![pre_bind("x", u32_ty.clone(), o0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Cast {
                ty: u8_ty.clone(),
                expr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0xff, u32_ty.clone())),
                    ty: u32_ty.clone(),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_narrow = HirFunction {
        return_type: u8_ty.clone(),
        params: vec![hir_bind("x", u8_ty.clone(), o0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let masked_report = check_symbolic_equivalence_report(&pre_masked, &hir_narrow);
    assert!(
        matches!(masked_report.outcome, SymbolicOutcome::Inconclusive { .. }),
        "asymmetric parameter width must not receive Equivalent: {:?}",
        masked_report.outcome
    );
    assert_eq!(masked_report.verdict, ValidationVerdict::Inconclusive);
    assert!(!masked_report.is_proven());
    assert!(
        masked_report
            .rejection_reason
            .as_deref()
            .is_some_and(|r| r.contains("asymmetric/incompatible parameter")),
        "unexpected rejection reason: {:?}",
        masked_report.rejection_reason
    );

    // 2. Same-width but differing parameter signedness (i32 vs u32):
    //    bit-identical `x + 1` -> refused as Inconclusive.
    let pre_signed_add = PreHirFunction {
        return_type: u32_ty.clone(),
        params: vec![pre_bind("x", i32_ty.clone(), o0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Cast {
                ty: u32_ty.clone(),
                expr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(1, i32_ty.clone())),
                    ty: i32_ty.clone(),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_unsigned_add = HirFunction {
        return_type: u32_ty.clone(),
        params: vec![hir_bind("x", u32_ty.clone(), o0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: fission_midend_core::ir::HirBinaryOp::Add,
                lhs: Box::new(HirExpr::Var("x".to_string())),
                rhs: Box::new(HirExpr::Const(1, u32_ty.clone())),
                ty: u32_ty.clone(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let signedness_report = check_symbolic_equivalence_report(&pre_signed_add, &hir_unsigned_add);
    assert!(matches!(
        signedness_report.outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));
    assert!(!signedness_report.is_proven());

    // 3. Same-width signed/unsigned divergence on `(i64)x` MUST still find counterexample!
    let pre_widen = PreHirFunction {
        return_type: i64_ty.clone(),
        params: vec![pre_bind("x", i32_ty, o0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Cast {
                ty: i64_ty.clone(),
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_widen = HirFunction {
        return_type: i64_ty.clone(),
        params: vec![hir_bind("x", u32_ty, o0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: i64_ty,
                expr: Box::new(HirExpr::Var("x".to_string())),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let widen_report = check_symbolic_equivalence_report(&pre_widen, &hir_widen);
    let SymbolicOutcome::Diverged(cx) = widen_report.outcome else {
        panic!(
            "expected Diverged for signed vs unsigned widening, got {:?}",
            widen_report.outcome
        );
    };
    assert_eq!(cx.arg_widths, vec![32]);
    assert!(cx.args[0] >= 0x8000_0000);
}

#[test]
fn distinguishes_return_comparison_modes_and_signed_unsigned_returns() {
    use super::{
        ReturnComparisonMode, ReturnObservationRelation, SymbolicOutcome,
        check_symbolic_equivalence_report, check_symbolic_equivalence_with_mode,
    };
    use crate::product::{AssuranceBand, EvidenceStrength, ValidationVerdict};
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBindingOrigin};
    use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirFunction, PreHirStmt};

    let i8_ty = int(8, true);
    let u8_ty = int(8, false);
    let u32_ty = int(32, false);
    let i64_ty = int(64, true);
    let u64_ty = int(64, false);
    let o0 = Some(NirBindingOrigin::ParamIndex(0));

    // 1. i8(-1) vs u8(255): identical raw 0xff bits, but mathematical integer -1 != 255.
    let pre_i8_neg1 = PreHirFunction {
        return_type: i8_ty.clone(),
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Const(-1, i8_ty.clone())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_u8_255 = HirFunction {
        return_type: u8_ty.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(255, u8_ty.clone())),
            Default::default(),
        )],
        ..Default::default()
    };

    let lang_diff = check_symbolic_equivalence_report(&pre_i8_neg1, &hir_u8_255);
    assert!(
        matches!(lang_diff.outcome, SymbolicOutcome::Diverged(_)),
        "i8(-1) and u8(255) must diverge under LanguageValue, got {:?}",
        lang_diff.outcome
    );
    assert_eq!(lang_diff.verdict, ValidationVerdict::Counterexample);

    let exact_diff = check_symbolic_equivalence_with_mode(
        &pre_i8_neg1,
        &hir_u8_255,
        ReturnComparisonMode::ExactScalar,
    );
    assert!(matches!(
        exact_diff.outcome,
        SymbolicOutcome::Inconclusive { .. }
    ));

    let bitpattern_eq = check_symbolic_equivalence_with_mode(
        &pre_i8_neg1,
        &hir_u8_255,
        ReturnComparisonMode::BitPattern,
    );
    assert_eq!(bitpattern_eq.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(
        bitpattern_eq.evidence.strength,
        EvidenceStrength::Conditional
    );
    assert!(!bitpattern_eq.is_unconditionally_proven());
    assert!(matches!(
        bitpattern_eq
            .correspondence
            .as_ref()
            .expect("correspondence")
            .return_relation,
        ReturnObservationRelation::RawBitPattern { bits: 8, .. }
    ));

    // 2. 64-bit boundary: i64(-1) vs u64(u64::MAX) MUST diverge under LanguageValue.
    let pre_i64_neg1 = PreHirFunction {
        return_type: i64_ty.clone(),
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Const(-1, i64_ty)),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_u64_max = HirFunction {
        return_type: u64_ty.clone(),
        body: vec![HirStmt::Return(
            Some(HirExpr::Const(-1_i64, u64_ty)),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(matches!(
        check_symbolic_equivalence_report(&pre_i64_neg1, &hir_u64_max).outcome,
        SymbolicOutcome::Diverged(_)
    ));

    // 3. Non-negative overlap `(i8)(x & 0x7f)` vs `(u32)(x & 0x7f)` with matched `u8` param
    //    proves conditionally equivalent (records signed/unsigned mathematical value assumption).
    let pre_nonneg = PreHirFunction {
        return_type: i8_ty.clone(),
        params: vec![pre_bind("x", u8_ty.clone(), o0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Cast {
                ty: i8_ty.clone(),
                expr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Var("x".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0x7f, u8_ty.clone())),
                    ty: u8_ty.clone(),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_nonneg = HirFunction {
        return_type: u32_ty.clone(),
        params: vec![hir_bind("x", u8_ty.clone(), o0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: u32_ty.clone(),
                expr: Box::new(HirExpr::Binary {
                    op: fission_midend_core::ir::HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("x".to_string())),
                    rhs: Box::new(HirExpr::Const(0x7f, u8_ty)),
                    ty: int(8, false),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let nonneg_report = check_symbolic_equivalence_report(&pre_nonneg, &hir_nonneg);
    assert_eq!(nonneg_report.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(nonneg_report.band(), AssuranceBand::ConditionallyProven);
    assert!(!nonneg_report.is_unconditionally_proven());

    // 4. Changed output widths `i8(-1)` vs `i32(-1)`:
    //    LanguageValue -> Conditional Equivalence, ExactScalar & BitPattern -> Inconclusive.
    let widened_lang =
        check_symbolic_equivalence_report(&prehir_returning(-1, 8), &hir_returning(-1, 32));
    assert_eq!(widened_lang.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(widened_lang.band(), AssuranceBand::ConditionallyProven);
    assert!(matches!(
        widened_lang
            .correspondence
            .as_ref()
            .expect("correspondence")
            .return_relation,
        ReturnObservationRelation::LanguageValueWidened {
            prehir_bits: 8,
            hir_bits: 32,
            cmp_bits: 32,
            signed: true,
        }
    ));
    for mode in [
        ReturnComparisonMode::ExactScalar,
        ReturnComparisonMode::BitPattern,
    ] {
        let r = check_symbolic_equivalence_with_mode(
            &prehir_returning(-1, 8),
            &hir_returning(-1, 32),
            mode,
        );
        assert!(
            matches!(r.outcome, SymbolicOutcome::Inconclusive { .. }),
            "{mode:?}: width mismatch must be rejected, got {:?}",
            r.outcome
        );
    }
}

#[test]
fn exhaustive_4bit_enumeration_crosschecks_symbolic_equivalence_and_assurance_report() {
    use super::{
        ParamIdentityBasis, SymbolicOutcome, as_math_int, check_symbolic_equivalence_report,
        symbolic_ast_return_scope,
    };
    use crate::eval::{interpret_hir, interpret_prehir};
    use crate::product::{
        AssumptionKind, AssuranceBand, AssuranceClassification, EvidenceStrength,
        FoundationIdentity, ValidationVerdict,
    };
    use crate::report::UnsupportedReason;
    use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBindingOrigin};
    use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirFunction, PreHirStmt};

    let i4_ty = int(4, true);
    let u4_ty = int(4, false);
    let o0 = Some(NirBindingOrigin::ParamIndex(0));
    let o1 = Some(NirBindingOrigin::ParamIndex(1));
    let foundation = FoundationIdentity {
        model_version: 1,
        function_address: 0x401000,
        block_count: 1,
        op_count: 1,
        digest: 0x1234,
    };

    // Case A: Exact 4-bit two-arg function `(a + b) ^ 3` vs `(b ^ 0) + a`? No, `(a + b) - 1` vs `(b + a) + (-1)`.
    // Verify all 16 * 16 = 256 4-bit inputs agree exhaustively AND symbolically with Universal Proven band.
    let pre_i4 = PreHirFunction {
        return_type: i4_ty.clone(),
        params: vec![
            pre_bind("a", i4_ty.clone(), o0),
            pre_bind("b", i4_ty.clone(), o1),
        ],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("a".to_string())),
                    rhs: Box::new(PreHirExpr::Var("b".to_string())),
                    ty: i4_ty.clone(),
                }),
                rhs: Box::new(PreHirExpr::Const(1, i4_ty.clone())),
                ty: i4_ty.clone(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_i4 = HirFunction {
        return_type: i4_ty.clone(),
        params: vec![
            hir_bind("a", i4_ty.clone(), o0),
            hir_bind("b", i4_ty.clone(), o1),
        ],
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs: Box::new(HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("b".to_string())),
                    rhs: Box::new(HirExpr::Var("a".to_string())),
                    ty: i4_ty.clone(),
                }),
                rhs: Box::new(HirExpr::Const(-1, i4_ty.clone())),
                ty: i4_ty.clone(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };

    let mut exhaustive_diffs = Vec::new();
    for a in 0_i64..16 {
        for b in 0_i64..16 {
            let p = interpret_prehir(&pre_i4.body, &pre_i4.params, &pre_i4.locals, &[a, b])
                .expect("prehir eval")
                .expect("value");
            let h = interpret_hir(&hir_i4.body, &hir_i4.params, &hir_i4.locals, &[a, b])
                .expect("hir eval")
                .expect("value");
            if as_math_int(p as u64, 4, true) != as_math_int(h as u64, 4, true) {
                exhaustive_diffs.push((a as u64, b as u64));
            }
        }
    }
    assert!(exhaustive_diffs.is_empty());

    let proven_report = check_symbolic_equivalence_report(&pre_i4, &hir_i4);
    assert_eq!(proven_report.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(proven_report.band(), AssuranceBand::Proven);
    assert_eq!(
        proven_report.classification(),
        AssuranceClassification::UniversallyProven
    );
    assert!(proven_report.is_unconditionally_proven());
    assert_eq!(proven_report.scope, symbolic_ast_return_scope());
    let corr = proven_report.correspondence.as_ref().expect("corr");
    assert_eq!(
        corr.params[0].basis,
        ParamIdentityBasis::StorageOrigin(NirBindingOrigin::ParamIndex(0))
    );
    assert_eq!(
        proven_report
            .to_assurance_report(foundation)
            .expect("assurance contract")
            .band(),
        AssuranceBand::Proven
    );

    // Case B: Positional-only (`origin: None`) equivalent pair becomes ConditionallyProven.
    let mut pre_pos = pre_i4.clone();
    let mut hir_pos = hir_i4.clone();
    for p in &mut pre_pos.params {
        p.origin = None;
    }
    for p in &mut hir_pos.params {
        p.origin = None;
    }
    let cond_report = check_symbolic_equivalence_report(&pre_pos, &hir_pos);
    assert_eq!(cond_report.outcome, SymbolicOutcome::Equivalent);
    assert_eq!(cond_report.band(), AssuranceBand::ConditionallyProven);
    assert!(!cond_report.is_unconditionally_proven());
    assert!(
        cond_report
            .evidence
            .assumptions
            .iter()
            .any(|a| a.kind == AssumptionKind::CallingConvention)
    );
    assert_eq!(
        cond_report
            .to_assurance_report(foundation)
            .expect("assurance contract")
            .band(),
        AssuranceBand::ConditionallyProven
    );

    // Case C: Divergent 4-bit pair returning `i4` (prehir) vs `u4` (hir):
    // matched bit pattern for non-negative values (0..=7), diverges on 8..=15.
    let pre_div_i4 = PreHirFunction {
        return_type: i4_ty.clone(),
        params: vec![pre_bind("x", u4_ty.clone(), o0)],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Cast {
                ty: i4_ty,
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_div_u4 = HirFunction {
        return_type: u4_ty.clone(),
        params: vec![hir_bind("x", u4_ty.clone(), o0)],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };

    let mut div_set = Vec::new();
    for x in 0_i64..16 {
        let p = interpret_prehir(&pre_div_i4.body, &pre_div_i4.params, &[], &[x])
            .expect("pre eval")
            .expect("val");
        let h = interpret_hir(&hir_div_u4.body, &hir_div_u4.params, &[], &[x])
            .expect("hir eval")
            .expect("val");
        if as_math_int(p as u64, 4, true) != as_math_int(h as u64, 4, false) {
            div_set.push(x as u64);
        }
    }
    assert_eq!(div_set, (8_u64..16).collect::<Vec<_>>());

    let div_report = check_symbolic_equivalence_report(&pre_div_i4, &hir_div_u4);
    let SymbolicOutcome::Diverged(cx) = &div_report.outcome else {
        panic!("expected Diverged, got {:?}", div_report.outcome);
    };
    assert_eq!(cx.arg_widths, vec![4]);
    assert!(div_set.contains(&cx.args[0]));
    assert_eq!(div_report.verdict, ValidationVerdict::Counterexample);
    assert_eq!(div_report.evidence.strength, EvidenceStrength::None);
    assert!(
        div_report
            .to_assurance_report(foundation)
            .expect("counterexample assurance")
            .is_proven()
            == false
    );

    // Case D: Inconclusive and Unsupported reports also satisfy `AssuranceReport` invariants.
    let mut mismatch_hir = hir_i4;
    mismatch_hir.params.pop();
    mismatch_hir.body = vec![HirStmt::Return(
        Some(HirExpr::Var("a".to_string())),
        Default::default(),
    )];
    let inc_report = check_symbolic_equivalence_report(&pre_i4, &mismatch_hir);
    assert_eq!(inc_report.verdict, ValidationVerdict::Inconclusive);
    assert_eq!(
        inc_report
            .to_assurance_report(foundation)
            .expect("inconclusive assurance")
            .verdict(),
        ValidationVerdict::Inconclusive
    );

    let unsup_ty = fission_midend_core::ir::NirType::Float { bits: 32 };
    let pre_unsup = PreHirFunction {
        return_type: unsup_ty.clone(),
        ..Default::default()
    };
    let hir_unsup = HirFunction {
        return_type: unsup_ty,
        ..Default::default()
    };
    let unsup_report = check_symbolic_equivalence_report(&pre_unsup, &hir_unsup);
    assert!(matches!(
        unsup_report.outcome,
        SymbolicOutcome::Unsupported(UnsupportedReason::UnsupportedType(_))
    ));
    assert_eq!(
        unsup_report
            .to_assurance_report(foundation)
            .expect("unsupported assurance")
            .verdict(),
        ValidationVerdict::Unsupported
    );
}

#[test]
fn unknown_obligation_never_discharges_or_claims_equivalence() {
    use super::{
        ObligationStatus, OverlapPolicy, SymbolicDomainAssumption, SymbolicVerificationOptions,
        evaluate_lowered_paths_with_runner, prepare_input_domain,
    };
    use crate::lower_sym::{
        LoweredFunctionPaths, PATH_EXPLORE_BUDGET, SymbolicExitKind, SymbolicPathLeaf,
    };
    use crate::product::ValidationVerdict;
    use fission_midend_core::ir::{HirExpr, HirFunction, HirStmt, NirBinding};
    use fission_midend_prehir::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt};

    let i4 = int(4, true);
    let pre = PreHirFunction {
        return_type: i4.clone(),
        params: vec![PreHirBinding {
            name: "x".to_string(),
            ty: i4.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: i4.clone(),
        params: vec![NirBinding {
            name: "x".to_string(),
            ty: i4,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };

    // Call index 0 = domain non-vacuity, 1 = prehir coverage, 2 = prehir exclusivity,
    // 3 = prehir overlap consistency. Inject `SatResult::Unknown` at each step in turn.
    for unknown_call in [0usize, 1, 2, 3] {
        let domain_info = prepare_input_domain(&pre, &hir, None).expect("input domain");
        let x = domain_info.param_vars[0].clone();
        let cond_true = SymExpr::Const { val: 1, size: 1 };
        let mut paths = LoweredFunctionPaths {
            leaves: vec![SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: cond_true.clone(),
                exit: SymbolicExitKind::ReturnValue(x.clone()),
            }],
            explored_steps: 1,
            budget_limit: PATH_EXPLORE_BUDGET,
            return_bits: Some(4),
        };
        if unknown_call == 3 {
            // Force `overlap` SAT on query 2 so query 3 (overlap consistency) runs.
            paths.leaves.push(SymbolicPathLeaf {
                calls: Vec::new(),
                path_cond: cond_true.clone(),
                exit: SymbolicExitKind::ReturnValue(x.clone()),
            });
        }
        let dom = SymbolicDomainAssumption {
            predicate: cond_true,
            description: "true".to_string(),
        };
        let mut calls = 0usize;
        let mut runner = |expr: &SymExpr| -> Result<SatResult, String> {
            let idx = calls;
            calls += 1;
            if idx == unknown_call {
                Ok(SatResult::Unknown)
            } else if idx == 2 && unknown_call == 3 {
                Ok(SatResult::Sat)
            } else {
                super::default_solver_sat(expr)
            }
        };
        let options = SymbolicVerificationOptions {
            overlap_policy: OverlapPolicy::AllowConsistentOverlap,
            ..SymbolicVerificationOptions::default()
        };
        let report = evaluate_lowered_paths_with_runner(
            &pre,
            &hir,
            domain_info,
            &paths,
            &paths,
            &super::SideReads::default(),
            options,
            Some(dom),
            super::PathProvenance::Unverified("hand-built test paths".to_string()),
            &mut runner,
        );
        assert_eq!(
            report.verdict,
            ValidationVerdict::Inconclusive,
            "unknown on query {unknown_call} must stay Inconclusive"
        );
        let oblig = report.path_obligations.expect("path obligations present");
        assert!(!oblig.all_required_discharged);
        match unknown_call {
            0 => assert!(matches!(
                oblig.domain_non_vacuity,
                ObligationStatus::Unknown { .. }
            )),
            1 => assert!(matches!(
                oblig.prehir.path_coverage,
                ObligationStatus::Unknown { .. }
            )),
            2 => assert!(matches!(
                oblig.prehir.path_exclusivity,
                ObligationStatus::Unknown { .. }
            )),
            3 => assert!(matches!(
                oblig.prehir.overlap_value_consistency,
                Some(ObligationStatus::Unknown { .. })
            )),
            _ => unreachable!(),
        }
    }
}
