//! Return-inequality construction and solver witness validation.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn build_return_inequality(
    prehir_result: SymExpr,
    hir_result: SymExpr,
    pre_expr_bits: u32,
    pre_ret_bits: u32,
    pre_ret_signed: bool,
    hir_expr_bits: u32,
    hir_ret_bits: u32,
    hir_ret_signed: bool,
    return_mode: ReturnComparisonMode,
    assumptions: &mut Vec<ValidationAssumption>,
) -> Result<(ReturnObservationRelation, u32, PreparedInequality), Box<SymbolicEquivalenceReport>> {
    match return_mode {
        ReturnComparisonMode::ExactScalar => {
            if pre_ret_bits != hir_ret_bits
                || pre_ret_signed != hir_ret_signed
                || pre_expr_bits != pre_ret_bits
                || hir_expr_bits != hir_ret_bits
            {
                return Err(inconclusive_err(
                    None,
                    assumptions.clone(),
                    format!(
                        "ExactScalar return comparison requires identical width and signedness \
                         (PreHIR: declared {}b {}, lowered {}b; HIR: declared {}b {}, lowered {}b)",
                        pre_ret_bits,
                        signed_label(pre_ret_signed),
                        pre_expr_bits,
                        hir_ret_bits,
                        signed_label(hir_ret_signed),
                        hir_expr_bits
                    ),
                ));
            }
            Ok((
                ReturnObservationRelation::ExactScalar {
                    bits: pre_ret_bits,
                    signed: pre_ret_signed,
                },
                pre_ret_bits,
                PreparedInequality::DirectPair {
                    prehir_cmp: prehir_result,
                    hir_cmp: hir_result,
                },
            ))
        }
        ReturnComparisonMode::BitPattern => {
            if pre_ret_bits != hir_ret_bits
                || pre_expr_bits != pre_ret_bits
                || hir_expr_bits != hir_ret_bits
            {
                return Err(inconclusive_err(
                    None,
                    assumptions.clone(),
                    format!(
                        "BitPattern return comparison requires matching bit widths with no \
                         implicit extension (PreHIR: declared {}b / lowered {}b; HIR: declared {}b / lowered {}b)",
                        pre_ret_bits, pre_expr_bits, hir_ret_bits, hir_expr_bits
                    ),
                ));
            }
            if pre_ret_signed != hir_ret_signed {
                assumptions.push(ValidationAssumption {
                    kind: AssumptionKind::CallingConvention,
                    description: format!(
                        "return values compared as raw {}-bit bit-patterns despite signedness \
                         difference (PreHIR: {}, HIR: {})",
                        pre_ret_bits,
                        signed_label(pre_ret_signed),
                        signed_label(hir_ret_signed)
                    ),
                });
            }
            Ok((
                ReturnObservationRelation::RawBitPattern {
                    bits: pre_ret_bits,
                    prehir_signed: pre_ret_signed,
                    hir_signed: hir_ret_signed,
                },
                pre_ret_bits,
                PreparedInequality::DirectPair {
                    prehir_cmp: prehir_result,
                    hir_cmp: hir_result,
                },
            ))
        }
        ReturnComparisonMode::LanguageValue => {
            if pre_expr_bits != pre_ret_bits || hir_expr_bits != hir_ret_bits {
                return Err(inconclusive_err(
                    None,
                    assumptions.clone(),
                    format!(
                        "lowered return expression width differs from declared return type \
                         (PreHIR: declared {}b vs lowered {}b; HIR: declared {}b vs lowered {}b)",
                        pre_ret_bits, pre_expr_bits, hir_ret_bits, hir_expr_bits
                    ),
                ));
            }
            let cmp_bits = pre_expr_bits.max(hir_expr_bits);
            if pre_ret_signed == hir_ret_signed {
                let relation = if pre_expr_bits == hir_expr_bits {
                    ReturnObservationRelation::ExactScalar {
                        bits: cmp_bits,
                        signed: pre_ret_signed,
                    }
                } else {
                    assumptions.push(ValidationAssumption {
                        kind: AssumptionKind::CallingConvention,
                        description: format!(
                            "language-value return comparison {}-extends PreHIR ({}-bit) and HIR \
                             ({}-bit) to common {}-bit domain",
                            if pre_ret_signed { "sign" } else { "zero" },
                            pre_expr_bits,
                            hir_expr_bits,
                            cmp_bits
                        ),
                    });
                    ReturnObservationRelation::LanguageValueWidened {
                        prehir_bits: pre_expr_bits,
                        hir_bits: hir_expr_bits,
                        cmp_bits,
                        signed: pre_ret_signed,
                    }
                };
                let prehir_cmp =
                    lower_sym::resize(prehir_result, pre_expr_bits, cmp_bits, pre_ret_signed);
                let hir_cmp =
                    lower_sym::resize(hir_result, hir_expr_bits, cmp_bits, hir_ret_signed);
                Ok((
                    relation,
                    cmp_bits,
                    PreparedInequality::DirectPair {
                        prehir_cmp,
                        hir_cmp,
                    },
                ))
            } else {
                assumptions.push(ValidationAssumption {
                    kind: AssumptionKind::CallingConvention,
                    description: format!(
                        "language-value return comparison relates PreHIR ({}-bit {}) and HIR \
                         ({}-bit {}) over exact signed/unsigned integer values",
                        pre_expr_bits,
                        signed_label(pre_ret_signed),
                        hir_expr_bits,
                        signed_label(hir_ret_signed)
                    ),
                });
                let (signed_expr, signed_bits, unsigned_expr, unsigned_bits) = if pre_ret_signed {
                    (
                        prehir_result.clone(),
                        pre_expr_bits,
                        hir_result.clone(),
                        hir_expr_bits,
                    )
                } else {
                    (
                        hir_result.clone(),
                        hir_expr_bits,
                        prehir_result.clone(),
                        pre_expr_bits,
                    )
                };
                let sign_bit = SymExpr::Extract {
                    expr: Box::new(signed_expr.clone()),
                    lsb: signed_bits - 1,
                    size: 1,
                };
                let signed_is_neg = SymExpr::new_eq(sign_bit, SymExpr::Const { val: 1, size: 1 });
                let signed_zext = lower_sym::resize(signed_expr, signed_bits, cmp_bits, false);
                let unsigned_zext =
                    lower_sym::resize(unsigned_expr, unsigned_bits, cmp_bits, false);
                let vals_differ = SymExpr::new_neq(signed_zext, unsigned_zext);
                let predicate = SymExpr::Ite {
                    cond: Box::new(signed_is_neg),
                    t: Box::new(SymExpr::Const { val: 1, size: 1 }),
                    f: Box::new(vals_differ),
                };
                Ok((
                    ReturnObservationRelation::LanguageValueSignednessChecked {
                        prehir_bits: pre_expr_bits,
                        prehir_signed: pre_ret_signed,
                        hir_bits: hir_expr_bits,
                        hir_signed: hir_ret_signed,
                        cmp_bits,
                    },
                    cmp_bits,
                    PreparedInequality::SignedUnsignedPair {
                        prehir_expr: prehir_result,
                        hir_expr: hir_result,
                        predicate,
                    },
                ))
            }
        }
    }
}

pub(super) fn signed_label(signed: bool) -> &'static str {
    if signed { "signed" } else { "unsigned" }
}

pub(super) fn incompatible_input_domain_reason(
    corr: &SymbolicInputCorrespondence,
) -> Option<String> {
    let mismatched: Vec<String> = corr
        .params
        .iter()
        .filter(|p| !p.width_matches || !p.signedness_matches)
        .map(|p| {
            format!(
                "param {} ('{}' {}:{}b vs '{}' {}:{:}b)",
                p.index,
                p.prehir_name,
                signed_label(matches!(p.prehir_type, NirType::Int { signed: true, .. })),
                p.prehir_bits,
                p.hir_name,
                signed_label(matches!(p.hir_type, NirType::Int { signed: true, .. })),
                p.hir_bits
            )
        })
        .collect();
    if mismatched.is_empty() {
        None
    } else {
        Some(format!(
            "solver returned UNSAT on asymmetric/incompatible parameter domain(s) [{}]; \
             refusing to promote lossy narrowing or unsigned/signed conflation to equivalence",
            mismatched.join(", ")
        ))
    }
}

pub(super) fn validate_solver_witness_report<F>(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    query: &PreparedSymbolicQuery,
    param_node_ids: &[SymNodeId],
    mut model_value: F,
) -> SymbolicEquivalenceReport
where
    F: FnMut(SymNodeId) -> Option<u64>,
{
    let witness_inconclusive = |reason: String| {
        inconclusive_report(
            Some(query.correspondence.clone()),
            Some(query.path_obligations.clone()),
            query.assumptions.clone(),
            Vec::new(),
            query.explored_paths,
            Some(PATH_EXPLORE_BUDGET as u64),
            reason,
        )
    };

    let mut referenced_vars = HashSet::new();
    let mut collect = |expr: &SymExpr| {
        if let SymExpr::Var { id, .. } = expr {
            referenced_vars.insert(*id);
        }
    };
    query.prehir_expr.visit_preorder(&mut collect);
    query.hir_expr.visit_preorder(&mut collect);
    if let Some(domain_pred) = &query.domain_predicate {
        domain_pred.visit_preorder(&mut collect);
    }

    let mut args = Vec::with_capacity(query.param_specs.len());
    let mut arg_widths = Vec::with_capacity(query.param_specs.len());
    let mut env = HashMap::with_capacity(query.param_specs.len());

    for (spec, &node_id) in query.param_specs.iter().zip(param_node_ids) {
        let val = match model_value(node_id) {
            Some(raw) => {
                if !fits_bits(raw, spec.width_bits) {
                    return witness_inconclusive(format!(
                        "solver returned out-of-width model value 0x{raw:x} for {}-bit \
                         parameter '{}'",
                        spec.width_bits, spec.name
                    ));
                }
                raw
            }
            None => {
                if referenced_vars.contains(&spec.var_id) {
                    return witness_inconclusive(format!(
                        "solver returned incomplete model: missing value for constrained \
                         parameter '{}'",
                        spec.name
                    ));
                }
                // Parameter does not appear in either lowered return expression:
                // explicitly complete the free input with a width-valid zero.
                0
            }
        };
        args.push(val);
        arg_widths.push(spec.width_bits);
        env.insert(spec.var_id, val);
    }

    if let Some(domain_pred) = &query.domain_predicate {
        match eval_sym_bv(domain_pred, &env) {
            Ok(0) => {
                return witness_inconclusive(format!(
                    "solver candidate {args:?} violates assumed domain precondition"
                ));
            }
            Ok(_) => {}
            Err(reason) => return witness_inconclusive(reason),
        }
    }

    // 1. Confirm the candidate tuple actually satisfies the configured return
    //    inequality on the lowered bitvector formulas.
    let (pre_sym_obs, hir_sym_obs, sym_diverges) = match &query.inequality {
        PreparedInequality::DirectPair {
            prehir_cmp,
            hir_cmp,
            ..
        } => {
            let pre_sym = match eval_sym_bv(prehir_cmp, &env) {
                Ok(v) => v,
                Err(reason) => return witness_inconclusive(reason),
            };
            let hir_sym = match eval_sym_bv(hir_cmp, &env) {
                Ok(v) => v,
                Err(reason) => return witness_inconclusive(reason),
            };
            (
                format!("0x{pre_sym:x}"),
                format!("0x{hir_sym:x}"),
                pre_sym != hir_sym,
            )
        }
        PreparedInequality::SignedUnsignedPair {
            prehir_expr,
            hir_expr,
            predicate,
        } => {
            let pred_val = match eval_sym_bv(predicate, &env) {
                Ok(v) => v,
                Err(reason) => return witness_inconclusive(reason),
            };
            let pre_sym = match eval_sym_bv(prehir_expr, &env) {
                Ok(v) => v,
                Err(reason) => return witness_inconclusive(reason),
            };
            let hir_sym = match eval_sym_bv(hir_expr, &env) {
                Ok(v) => v,
                Err(reason) => return witness_inconclusive(reason),
            };
            let pre_val = as_math_int(
                pre_sym,
                query.correspondence.prehir_return_bits,
                matches!(
                    query.correspondence.prehir_return_type,
                    NirType::Int { signed: true, .. }
                ),
            );
            let hir_val = as_math_int(
                hir_sym,
                query.correspondence.hir_return_bits,
                matches!(
                    query.correspondence.hir_return_type,
                    NirType::Int { signed: true, .. }
                ),
            );
            (
                pre_val.to_string(),
                hir_val.to_string(),
                pred_val != 0 && pre_val != hir_val,
            )
        }
    };

    if !sym_diverges {
        return witness_inconclusive(format!(
            "solver counterexample {:?} does not satisfy PreHIR != HIR (PreHIR={}, HIR={})",
            args, pre_sym_obs, hir_sym_obs
        ));
    }

    // 2. Independently replay the concrete tuple against the PreHIR/HIR
    //    interpreter under the same parameter and return comparison relation.
    let eval_args: Vec<i64> = args.iter().map(|&v| v as i64).collect();
    let pre_replay = interpret_prehir(&prehir.body, &prehir.params, &prehir.locals, &eval_args);
    let hir_replay = interpret_hir(&hir.body, &hir.params, &hir.locals, &eval_args);

    match (pre_replay, hir_replay) {
        (Ok(Some(pre_ret)), Ok(Some(hir_ret))) => {
            let (pre_obs, hir_obs, replay_diverges) = compare_concrete_returns(
                pre_ret as u64,
                hir_ret as u64,
                query.correspondence.return_relation,
            );
            if !replay_diverges {
                return witness_inconclusive(format!(
                    "concrete PreHIR/HIR replay agreed on candidate {:?} \
                     (PreHIR={pre_obs}, HIR={hir_obs})",
                    args
                ));
            }
            let inputs: Vec<(String, u64)> = query
                .param_specs
                .iter()
                .zip(&args)
                .map(|(spec, &v)| (spec.name.clone(), v))
                .collect();
            let detail = format!(
                "confirmed symbolic counterexample on {:?}: PreHIR={pre_obs}, HIR={hir_obs}",
                inputs
            );
            SymbolicEquivalenceReport {
                outcome: SymbolicOutcome::Diverged(Counterexample { args, arg_widths }),
                correspondence: Some(query.correspondence.clone()),
                path_obligations: Some(query.path_obligations.clone()),
                rejection_reason: None,
                scope: symbolic_ast_return_scope(),
                verdict: ValidationVerdict::Counterexample,
                evidence: ValidationEvidence {
                    strength: EvidenceStrength::None,
                    budget: ValidationBudget {
                        max_paths: Some(PATH_EXPLORE_BUDGET as u64),
                        ..ValidationBudget::default()
                    },
                    explored_paths: query.explored_paths,
                    executed_traces: 0,
                    assumptions: query.assumptions.clone(),
                    unresolved_effects: Vec::new(),
                    counterexample: Some(DirCounterexample {
                        inputs,
                        foundation_observation: pre_obs,
                        candidate_observation: hir_obs,
                    }),
                    detail,
                },
            }
        }
        (Ok(None), _) | (_, Ok(None)) => witness_inconclusive(
            "concrete replay returned without a value on solver candidate".into(),
        ),
        (Err(err), _) | (_, Err(err)) => {
            witness_inconclusive(format!("concrete replay failed on solver candidate: {err}"))
        }
    }
}

pub(super) fn compare_concrete_returns(
    pre_raw: u64,
    hir_raw: u64,
    relation: ReturnObservationRelation,
) -> (String, String, bool) {
    match relation {
        ReturnObservationRelation::ExactScalar { bits, .. }
        | ReturnObservationRelation::RawBitPattern { bits, .. } => {
            let p = pre_raw & mask_bv(bits);
            let h = hir_raw & mask_bv(bits);
            (format!("0x{p:x}"), format!("0x{h:x}"), p != h)
        }
        ReturnObservationRelation::LanguageValueWidened {
            prehir_bits,
            hir_bits,
            cmp_bits,
            signed,
        } => {
            let p = widen_bv(pre_raw, prehir_bits, cmp_bits, signed);
            let h = widen_bv(hir_raw, hir_bits, cmp_bits, signed);
            (format!("0x{p:x}"), format!("0x{h:x}"), p != h)
        }
        ReturnObservationRelation::LanguageValueSignednessChecked {
            prehir_bits,
            prehir_signed,
            hir_bits,
            hir_signed,
            ..
        } => {
            let p = as_math_int(pre_raw, prehir_bits, prehir_signed);
            let h = as_math_int(hir_raw, hir_bits, hir_signed);
            (p.to_string(), h.to_string(), p != h)
        }
    }
}
