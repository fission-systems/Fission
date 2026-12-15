//! Path evaluation and the prepared-query solve step.

use super::*;

/// Where a [`LoweredFunctionPaths`] pair came from, which decides whether its
/// coverage/exclusivity may be taken by construction and whether it can back a
/// proof at all.
pub(super) enum PathProvenance {
    /// Produced by this crate's AST lowering of exactly the bodies being compared.
    AstLowered,
    /// Supplied by a caller and NOT shown to be the lowering of the bodies. The
    /// path obligations are still solver-checked and reported, but the paths can
    /// never support an equivalence verdict: nothing ties their return values to
    /// the function bodies.
    Unverified(String),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_lowered_paths_with_runner<F>(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    mut domain_info: PreparedInputDomain,
    prehir_paths: &LoweredFunctionPaths,
    hir_paths: &LoweredFunctionPaths,
    reads: &SideReads,
    options: SymbolicVerificationOptions,
    domain: Option<SymbolicDomainAssumption>,
    provenance: PathProvenance,
    run_sat: &mut F,
) -> SymbolicEquivalenceReport
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let from_ast_lowering = matches!(provenance, PathProvenance::AstLowered);
    let explored_paths = (prehir_paths.leaves.len() + hir_paths.leaves.len()) as u64;
    let max_paths = Some(
        prehir_paths
            .budget_limit
            .max(hir_paths.budget_limit)
            .max(PATH_EXPLORE_BUDGET) as u64,
    );

    let (domain_non_vacuity, domain_kind, domain_err) =
        check_domain_non_vacuity_with_runner(&domain_info.param_specs, domain.as_ref(), run_sat);

    let valid_domain_expr = if domain_err.is_none() {
        domain.as_ref().map(|d| &d.predicate)
    } else {
        None
    };

    let prehir_side = check_side_path_obligations_with_runner(
        "PreHIR",
        prehir_paths,
        valid_domain_expr,
        options,
        from_ast_lowering,
        run_sat,
    );
    let hir_side = check_side_path_obligations_with_runner(
        "HIR",
        hir_paths,
        valid_domain_expr,
        options,
        from_ast_lowering,
        run_sat,
    );

    if domain_non_vacuity.is_discharged()
        && let Some(ref dom) = domain
    {
        domain_info.assumptions.push(ValidationAssumption {
            kind: AssumptionKind::InputRange,
            description: format!(
                "precondition assumed (verified satisfiable): {}",
                dom.description
            ),
        });
    }

    if options.overlap_policy == OverlapPolicy::AllowConsistentOverlap {
        for (side_name, side_rep) in [("PreHIR", &prehir_side), ("HIR", &hir_side)] {
            if matches!(side_rep.path_exclusivity, ObligationStatus::Failed { .. })
                && matches!(
                    &side_rep.overlap_value_consistency,
                    Some(status) if status.is_discharged()
                )
            {
                domain_info.assumptions.push(ValidationAssumption {
                    kind: AssumptionKind::Other,
                    description: format!(
                        "{side_name} path predicates overlap on some inputs; accepted only \
                         because overlap value consistency proved identical return values"
                    ),
                });
            }
        }
    }

    let all_required_discharged = domain_non_vacuity.is_discharged()
        && side_obligations_discharged(&prehir_side, options.overlap_policy)
        && side_obligations_discharged(&hir_side, options.overlap_policy);

    let obligations = SymbolicPathObligationReport {
        domain_non_vacuity,
        domain_kind,
        prehir: prehir_side,
        hir: hir_side,
        all_required_discharged,
    };

    if from_ast_lowering {
        if obligations.prehir.cyclic_goto_count > 0 {
            let err = prehir_paths
                .fold_return_ite()
                .expect_err("cyclic goto should fail folding");
            return map_lowering_error(
                "PreHIR",
                err,
                domain_info.assumptions,
                Some(obligations),
                explored_paths,
            );
        }
        if obligations.hir.cyclic_goto_count > 0 {
            let err = hir_paths
                .fold_return_ite()
                .expect_err("cyclic goto should fail folding");
            return map_lowering_error(
                "HIR",
                err,
                domain_info.assumptions,
                Some(obligations),
                explored_paths,
            );
        }
        if !obligations.prehir.complete_exit_modeling.is_discharged() {
            let err = prehir_paths
                .fold_return_ite()
                .expect_err("incomplete PreHIR paths should fail folding");
            return map_lowering_error(
                "PreHIR",
                err,
                domain_info.assumptions,
                Some(obligations),
                explored_paths,
            );
        }
        if !obligations.hir.complete_exit_modeling.is_discharged() {
            let err = hir_paths
                .fold_return_ite()
                .expect_err("incomplete HIR paths should fail folding");
            return map_lowering_error(
                "HIR",
                err,
                domain_info.assumptions,
                Some(obligations),
                explored_paths,
            );
        }
    }

    if !obligations.all_required_discharged {
        let mut unresolved = Vec::new();
        for side in [&obligations.prehir, &obligations.hir] {
            if let Some(detail) = side_has_budget_skip(side) {
                unresolved.push(UnresolvedEffect {
                    kind: UnresolvedEffectKind::PathBudget,
                    description: detail,
                });
            }
        }
        let reason = domain_err.unwrap_or_else(|| summarize_obligation_failure(&obligations));
        return inconclusive_report(
            None,
            Some(obligations),
            domain_info.assumptions,
            unresolved,
            explored_paths,
            max_paths,
            reason,
        );
    }

    if let PathProvenance::Unverified(reason) = provenance {
        return inconclusive_report(
            None,
            Some(obligations),
            domain_info.assumptions,
            Vec::new(),
            explored_paths,
            max_paths,
            reason,
        );
    }

    if let Err(reason) = check_reads_contained(reads, valid_domain_expr, run_sat) {
        return inconclusive_report(
            None,
            Some(obligations),
            domain_info.assumptions,
            vec![UnresolvedEffect {
                kind: UnresolvedEffectKind::MemoryAlias,
                description: reason.clone(),
            }],
            explored_paths,
            max_paths,
            reason,
        );
    }
    let longest_calls =
        match check_call_sequences_agree(prehir_paths, hir_paths, valid_domain_expr, run_sat) {
            Ok(calls) => calls,
            Err(reason) => {
                return inconclusive_report(
                    None,
                    Some(obligations),
                    domain_info.assumptions,
                    vec![UnresolvedEffect {
                        kind: UnresolvedEffectKind::ExternalCall,
                        description: reason.clone(),
                    }],
                    explored_paths,
                    max_paths,
                    reason,
                );
            }
        };
    if reads.any() {
        domain_info.assumptions.push(ValidationAssumption {
            kind: AssumptionKind::Memory,
            description: format!(
                "memory is changed by nothing but the calls the function makes; neither side \
                 stores (checked), and each of HIR's {} read(s) is one PreHIR makes on the same \
                 input after the same calls (checked against PreHIR's {})",
                reads.hir.len(),
                reads.prehir.len()
            ),
        });
    }
    if longest_calls > 0 {
        domain_info.assumptions.push(ValidationAssumption {
            kind: AssumptionKind::ExternalCall,
            description: format!(
                "a call returns the same value to either side when it is made with the same \
                 arguments after the same calls; both sides make the same calls, in the same \
                 order, with the same arguments, on every input (checked; at most \
                 {longest_calls} per path), and a call's value is otherwise unconstrained"
            ),
        });
    }

    let prehir_result = match prehir_paths.fold_return_ite() {
        Ok(expr) => expr,
        Err(err) => {
            return map_lowering_error(
                "PreHIR",
                err,
                domain_info.assumptions,
                Some(obligations),
                explored_paths,
            );
        }
    };
    let hir_result = match hir_paths.fold_return_ite() {
        Ok(expr) => expr,
        Err(err) => {
            return map_lowering_error(
                "HIR",
                err,
                domain_info.assumptions,
                Some(obligations),
                explored_paths,
            );
        }
    };

    let pre_expr_bits = match checked_sym_bits(&prehir_result, domain_info.assumptions.clone()) {
        Ok(bits) => bits,
        Err(mut report) => {
            report.path_obligations = Some(obligations);
            report.evidence.explored_paths = explored_paths;
            report.evidence.budget.max_paths = max_paths;
            return *report;
        }
    };
    let hir_expr_bits = match checked_sym_bits(&hir_result, domain_info.assumptions.clone()) {
        Ok(bits) => bits,
        Err(mut report) => {
            report.path_obligations = Some(obligations);
            report.evidence.explored_paths = explored_paths;
            report.evidence.budget.max_paths = max_paths;
            return *report;
        }
    };

    let (return_relation, cmp_bits, inequality) = match build_return_inequality(
        prehir_result.clone(),
        hir_result.clone(),
        pre_expr_bits,
        domain_info.pre_ret_bits,
        domain_info.pre_ret_signed,
        hir_expr_bits,
        domain_info.hir_ret_bits,
        domain_info.hir_ret_signed,
        options.return_mode,
        &mut domain_info.assumptions,
    ) {
        Ok(res) => res,
        Err(mut report) => {
            report.path_obligations = Some(obligations);
            report.evidence.explored_paths = explored_paths;
            report.evidence.budget.max_paths = max_paths;
            return *report;
        }
    };

    let correspondence = SymbolicInputCorrespondence {
        params: domain_info.param_correspondences,
        return_mode: options.return_mode,
        return_relation,
        prehir_return_type: domain_info.prehir_return_type,
        hir_return_type: domain_info.hir_return_type,
        prehir_return_bits: domain_info.pre_ret_bits,
        hir_return_bits: domain_info.hir_ret_bits,
        comparison_bits: cmp_bits,
    };

    let query = PreparedSymbolicQuery {
        prehir_expr: prehir_result,
        hir_expr: hir_result,
        inequality,
        correspondence,
        assumptions: domain_info.assumptions,
        param_specs: domain_info.param_specs,
        domain_predicate: domain.map(|d| d.predicate.clone()),
        explored_paths,
        path_obligations: obligations,
        reads_memory: reads.any(),
        makes_calls: longest_calls > 0,
    };

    solve_prepared_symbolic_query(prehir, hir, query)
}

pub(super) fn solve_prepared_symbolic_query(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    query: PreparedSymbolicQuery,
) -> SymbolicEquivalenceReport {
    let mut solver = symbolic_query_solver();
    let param_node_ids: Vec<_> = query
        .param_specs
        .iter()
        .map(|spec| {
            // Registers the Var's node so `get_value` can read a counterexample
            // model back for it after a `Sat` result.
            solver.register_node(spec.var.clone())
        })
        .collect();

    if let Some(domain_pred) = &query.domain_predicate {
        solver.assert(SymExpr::new_eq(domain_pred.clone(), bool_const(true)));
    }

    match &query.inequality {
        PreparedInequality::DirectPair {
            prehir_cmp,
            hir_cmp,
            ..
        } => {
            solver.assert(SymExpr::new_neq(prehir_cmp.clone(), hir_cmp.clone()));
        }
        PreparedInequality::SignedUnsignedPair { predicate, .. } => {
            solver.assert(SymExpr::new_eq(predicate.clone(), bool_const(true)));
        }
    }

    let result = match solver.check_sat() {
        Ok(result) => result,
        Err(err) => {
            tracing::debug!("lower_sym: solver error: {err}");
            return unsupported_report(
                Some(query.correspondence),
                Some(query.path_obligations),
                query.assumptions,
                Vec::new(),
                query.explored_paths,
                Some(PATH_EXPLORE_BUDGET as u64),
                UnsupportedReason::Construct("solver query failed"),
                format!("solver query failed: {err}"),
            );
        }
    };

    match classify_solver_result(result) {
        SolverVerdict::Equivalent => {
            if let Some(reason) = incompatible_input_domain_reason(&query.correspondence) {
                return inconclusive_report(
                    Some(query.correspondence),
                    Some(query.path_obligations),
                    query.assumptions,
                    Vec::new(),
                    query.explored_paths,
                    Some(PATH_EXPLORE_BUDGET as u64),
                    reason,
                );
            }
            let strength = if query.assumptions.is_empty() {
                EvidenceStrength::Universal
            } else {
                EvidenceStrength::Conditional
            };
            let detail = format!(
                "solver proved PreHIR and HIR return values equivalent across {} checked \
                 parameter(s) under {:?} ({:?}; path obligations discharged over {} path(s))",
                query.correspondence.params.len(),
                query.correspondence.return_relation,
                strength,
                query.explored_paths
            );
            SymbolicEquivalenceReport {
                outcome: SymbolicOutcome::Equivalent,
                correspondence: Some(query.correspondence),
                path_obligations: Some(query.path_obligations),
                rejection_reason: None,
                scope: symbolic_ast_return_scope(),
                verdict: ValidationVerdict::Equivalent,
                evidence: ValidationEvidence {
                    strength,
                    budget: ValidationBudget {
                        max_paths: Some(PATH_EXPLORE_BUDGET as u64),
                        ..ValidationBudget::default()
                    },
                    explored_paths: query.explored_paths,
                    executed_traces: 0,
                    assumptions: query.assumptions,
                    unresolved_effects: Vec::new(),
                    counterexample: None,
                    detail,
                },
            }
        }
        SolverVerdict::Counterexample if query.makes_calls => inconclusive_report(
            Some(query.correspondence),
            Some(query.path_obligations),
            query.assumptions,
            Vec::new(),
            query.explored_paths,
            Some(PATH_EXPLORE_BUDGET as u64),
            "solver found inputs and call return values on which the return values differ, but \
             nothing is known of what the callees return, so this is not a confirmed divergence"
                .to_string(),
        ),
        SolverVerdict::Counterexample if query.reads_memory => inconclusive_report(
            Some(query.correspondence),
            Some(query.path_obligations),
            query.assumptions,
            Vec::new(),
            query.explored_paths,
            Some(PATH_EXPLORE_BUDGET as u64),
            "solver found inputs and memory contents on which the return values differ, but \
             the memory model is looser than the machine (reads of different widths are \
             independent), so this is not a confirmed divergence"
                .to_string(),
        ),
        SolverVerdict::Counterexample => {
            validate_solver_witness_report(prehir, hir, &query, &param_node_ids, |id| {
                solver.get_value(id)
            })
        }
        SolverVerdict::Unknown => unsupported_report(
            Some(query.correspondence),
            Some(query.path_obligations),
            query.assumptions,
            Vec::new(),
            query.explored_paths,
            Some(PATH_EXPLORE_BUDGET as u64),
            UnsupportedReason::Construct("solver returned Unknown"),
            "solver returned Unknown",
        ),
    }
}
