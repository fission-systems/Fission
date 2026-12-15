//! Solver verdict, prepared-query types, ABI/binding validation and input-domain preparation.

use super::*;

/// The only solver verdict that proves equivalence is `Unsat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SolverVerdict {
    Equivalent,
    Counterexample,
    Unknown,
}

pub(crate) fn classify_solver_result(result: SatResult) -> SolverVerdict {
    match result {
        SatResult::Unsat => SolverVerdict::Equivalent,
        SatResult::Sat => SolverVerdict::Counterexample,
        SatResult::Unknown => SolverVerdict::Unknown,
    }
}

pub(super) fn validate_scalar_type(
    ty: &NirType,
    pointer_bits: Option<u32>,
) -> Result<(u32, bool), &'static str> {
    checked_scalar_type(ty, pointer_bits)
}

pub(super) fn is_valid_param_origin(origin: NirBindingOrigin) -> bool {
    matches!(
        origin,
        NirBindingOrigin::ParamIndex(_)
            | NirBindingOrigin::StackOffset(_)
            | NirBindingOrigin::HomeSlot(_)
            | NirBindingOrigin::DerivedFromStackOffset(_)
    )
}

pub(super) fn parse_positional_slot_hint(name: &str) -> Option<usize> {
    name.strip_prefix("param_")
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|n| n.checked_sub(1))
}

#[derive(Debug, Clone)]
pub(super) struct ParamSpec {
    pub(super) name: String,
    pub(super) var: SymExpr,
    pub(super) var_id: SymNodeId,
    pub(super) width_bits: u32,
}

pub(super) enum PreparedInequality {
    DirectPair {
        prehir_cmp: SymExpr,
        hir_cmp: SymExpr,
    },
    SignedUnsignedPair {
        prehir_expr: SymExpr,
        hir_expr: SymExpr,
        predicate: SymExpr,
    },
}

pub(super) struct PreparedSymbolicQuery {
    pub(super) prehir_expr: SymExpr,
    pub(super) hir_expr: SymExpr,
    pub(super) inequality: PreparedInequality,
    pub(super) correspondence: SymbolicInputCorrespondence,
    pub(super) assumptions: Vec<ValidationAssumption>,
    pub(super) param_specs: Vec<ParamSpec>,
    pub(super) domain_predicate: Option<SymExpr>,
    pub(super) explored_paths: u64,
    pub(super) path_obligations: SymbolicPathObligationReport,
    /// Either side reads memory: a `Sat` model then picks memory contents the
    /// looser-than-machine model allows (see `SharedMemory`), which is not a
    /// counterexample.
    pub(super) reads_memory: bool,
    /// Either side calls out: a `Sat` model then picks return values no
    /// callee may produce, which is not a counterexample either.
    pub(super) makes_calls: bool,
}

pub(super) fn format_failure_evidence(detail: impl Into<String>) -> ValidationEvidence {
    ValidationEvidence::none(detail)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn inconclusive_report(
    correspondence: Option<SymbolicInputCorrespondence>,
    path_obligations: Option<SymbolicPathObligationReport>,
    assumptions: Vec<ValidationAssumption>,
    unresolved_effects: Vec<UnresolvedEffect>,
    explored_paths: u64,
    max_paths: Option<u64>,
    reason: impl Into<String>,
) -> SymbolicEquivalenceReport {
    let reason = reason.into();
    let mut evidence = format_failure_evidence(reason.clone());
    evidence.assumptions = assumptions;
    evidence.unresolved_effects = unresolved_effects;
    evidence.explored_paths = explored_paths;
    evidence.budget.max_paths = max_paths;
    SymbolicEquivalenceReport {
        outcome: SymbolicOutcome::Inconclusive {
            reason: reason.clone(),
        },
        correspondence,
        path_obligations,
        rejection_reason: Some(reason),
        scope: symbolic_ast_return_scope(),
        verdict: ValidationVerdict::Inconclusive,
        evidence,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn unsupported_report(
    correspondence: Option<SymbolicInputCorrespondence>,
    path_obligations: Option<SymbolicPathObligationReport>,
    assumptions: Vec<ValidationAssumption>,
    unresolved_effects: Vec<UnresolvedEffect>,
    explored_paths: u64,
    max_paths: Option<u64>,
    reason: UnsupportedReason,
    detail: impl Into<String>,
) -> SymbolicEquivalenceReport {
    let detail = detail.into();
    let mut evidence = format_failure_evidence(detail.clone());
    evidence.assumptions = assumptions;
    evidence.unresolved_effects = unresolved_effects;
    evidence.explored_paths = explored_paths;
    evidence.budget.max_paths = max_paths;
    SymbolicEquivalenceReport {
        outcome: SymbolicOutcome::Unsupported(reason),
        correspondence,
        path_obligations,
        rejection_reason: Some(detail),
        scope: symbolic_ast_return_scope(),
        verdict: ValidationVerdict::Unsupported,
        evidence,
    }
}

pub(super) fn inconclusive_err(
    correspondence: Option<SymbolicInputCorrespondence>,
    assumptions: Vec<ValidationAssumption>,
    reason: impl Into<String>,
) -> Box<SymbolicEquivalenceReport> {
    Box::new(inconclusive_report(
        correspondence,
        None,
        assumptions,
        Vec::new(),
        0,
        None,
        reason,
    ))
}

pub(super) fn unsupported_err(
    correspondence: Option<SymbolicInputCorrespondence>,
    assumptions: Vec<ValidationAssumption>,
    reason: UnsupportedReason,
    detail: impl Into<String>,
) -> Box<SymbolicEquivalenceReport> {
    Box::new(unsupported_report(
        correspondence,
        None,
        assumptions,
        Vec::new(),
        0,
        None,
        reason,
        detail,
    ))
}

pub(super) fn validate_abi_signature(
    prehir: &PreHirFunction,
    hir: &HirFunction,
) -> Result<(), Box<SymbolicEquivalenceReport>> {
    if hir.has_unknown_arity_prototype {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            "HIR function has unknown-arity prototype; cannot establish exact symbolic input domain",
        ));
    }
    if prehir.variadic_fixed_arity.is_some() || hir.variadic_fixed_arity.is_some() {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            "variadic functions cannot establish a complete symbolic input domain",
        ));
    }
    if prehir.is_64bit != hir.is_64bit {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            format!(
                "PreHIR and HIR disagree on pointer/register bitness ({} vs {})",
                if prehir.is_64bit { 64 } else { 32 },
                if hir.is_64bit { 64 } else { 32 }
            ),
        ));
    }
    if prehir.is_big_endian != hir.is_big_endian {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            "PreHIR and HIR disagree on endianness",
        ));
    }
    if prehir.suppress_entry_register_params != hir.suppress_entry_register_params {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            "PreHIR and HIR disagree on entry register parameter suppression",
        ));
    }
    if prehir.calling_convention != hir.calling_convention {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            format!(
                "PreHIR and HIR disagree on calling convention ({:?} vs {:?})",
                prehir.calling_convention, hir.calling_convention
            ),
        ));
    }
    if !prehir.int_param_offsets.is_empty()
        && !hir.int_param_offsets.is_empty()
        && prehir.int_param_offsets != hir.int_param_offsets
    {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            "PreHIR and HIR disagree on integer parameter ABI slot offsets",
        ));
    }
    if !prehir.float_param_offsets.is_empty()
        && !hir.float_param_offsets.is_empty()
        && prehir.float_param_offsets != hir.float_param_offsets
    {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            "PreHIR and HIR disagree on float parameter ABI slot offsets",
        ));
    }
    Ok(())
}

pub(super) fn validate_side_bindings<F>(
    side: &str,
    params_len: usize,
    params: F,
) -> Result<(), Box<SymbolicEquivalenceReport>>
where
    F: Iterator<Item = (usize, String, Option<NirBindingOrigin>, bool)>,
{
    let mut seen_names = HashSet::with_capacity(params_len);
    let mut seen_origins: Vec<NirBindingOrigin> = Vec::with_capacity(params_len);
    let mut seen_hints = HashSet::with_capacity(params_len);

    for (idx, name, origin, has_init) in params {
        if name.is_empty() {
            return Err(inconclusive_err(
                None,
                Vec::new(),
                format!("{side} parameter at index {idx} has an empty name"),
            ));
        }
        if !seen_names.insert(name.clone()) {
            return Err(inconclusive_err(
                None,
                Vec::new(),
                format!("{side} declares duplicate parameter name '{name}'"),
            ));
        }
        if has_init {
            return Err(inconclusive_err(
                None,
                Vec::new(),
                format!("{side} parameter '{name}' unexpectedly carries an initializer"),
            ));
        }
        if let Some(org) = origin {
            if !is_valid_param_origin(org) {
                return Err(inconclusive_err(
                    None,
                    Vec::new(),
                    format!(
                        "{side} parameter '{name}' carries non-parameter storage origin {org:?}"
                    ),
                ));
            }
            if seen_origins.contains(&org) {
                return Err(inconclusive_err(
                    None,
                    Vec::new(),
                    format!("{side} declares duplicate parameter origin {org:?}"),
                ));
            }
            seen_origins.push(org);
        } else if let Some(slot) = parse_positional_slot_hint(&name)
            && !seen_hints.insert(slot)
        {
            return Err(inconclusive_err(
                None,
                Vec::new(),
                format!("{side} declares duplicate implicit parameter slot hint '{name}'"),
            ));
        }
    }
    Ok(())
}

pub(super) struct PreparedInputDomain {
    pub(super) param_specs: Vec<ParamSpec>,
    pub(super) param_vars: Vec<SymExpr>,
    pub(super) param_correspondences: Vec<ParamCorrespondence>,
    pub(super) pre_ret_bits: u32,
    pub(super) pre_ret_signed: bool,
    pub(super) hir_ret_bits: u32,
    pub(super) hir_ret_signed: bool,
    pub(super) prehir_return_type: NirType,
    pub(super) hir_return_type: NirType,
    pub(super) assumptions: Vec<ValidationAssumption>,
}

pub(super) fn prepare_input_domain(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    pointer_bits: Option<u32>,
) -> Result<PreparedInputDomain, Box<SymbolicEquivalenceReport>> {
    validate_abi_signature(prehir, hir)?;

    if prehir.params.len() != hir.params.len() {
        return Err(inconclusive_err(
            None,
            Vec::new(),
            format!(
                "PreHIR has {} parameter(s) while HIR has {} -- cannot align input domains",
                prehir.params.len(),
                hir.params.len()
            ),
        ));
    }

    validate_side_bindings(
        "PreHIR",
        prehir.params.len(),
        prehir
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| (i, p.name.clone(), p.origin, p.initializer.is_some())),
    )?;
    validate_side_bindings(
        "HIR",
        hir.params.len(),
        hir.params
            .iter()
            .enumerate()
            .map(|(i, p)| (i, p.name.clone(), p.origin, p.initializer.is_some())),
    )?;

    let (pre_ret_bits, pre_ret_signed) = validate_scalar_type(&prehir.return_type, pointer_bits)
        .map_err(|msg| {
            let reason = UnsupportedReason::UnsupportedType(msg);
            let detail = reason.to_string();
            unsupported_err(None, Vec::new(), reason, detail)
        })?;
    let (hir_ret_bits, hir_ret_signed) = validate_scalar_type(&hir.return_type, pointer_bits)
        .map_err(|msg| {
            let reason = UnsupportedReason::UnsupportedType(msg);
            let detail = reason.to_string();
            unsupported_err(None, Vec::new(), reason, detail)
        })?;

    let mut assumptions = Vec::new();
    let mut param_correspondences = Vec::with_capacity(hir.params.len());
    let mut param_specs = Vec::with_capacity(hir.params.len());
    let mut param_vars = Vec::with_capacity(hir.params.len());

    for (idx, (pre_p, hir_p)) in prehir.params.iter().zip(&hir.params).enumerate() {
        let (pre_bits, pre_signed) =
            validate_scalar_type(&pre_p.ty, pointer_bits).map_err(|msg| {
                let reason = UnsupportedReason::UnsupportedType(msg);
                let detail = reason.to_string();
                unsupported_err(None, Vec::new(), reason, detail)
            })?;
        let (hir_bits, hir_signed) =
            validate_scalar_type(&hir_p.ty, pointer_bits).map_err(|msg| {
                let reason = UnsupportedReason::UnsupportedType(msg);
                let detail = reason.to_string();
                unsupported_err(None, Vec::new(), reason, detail)
            })?;

        let basis = match (pre_p.origin, hir_p.origin) {
            (Some(pre_origin), Some(hir_origin)) => {
                if pre_origin != hir_origin {
                    return Err(inconclusive_err(
                        None,
                        assumptions,
                        format!(
                            "parameter {idx} storage/ABI origin mismatch: PreHIR '{}' has {:?} \
                             while HIR '{}' has {:?}",
                            pre_p.name, pre_origin, hir_p.name, hir_origin
                        ),
                    ));
                }
                ParamIdentityBasis::StorageOrigin(pre_origin)
            }
            (Some(pre_origin), None) => {
                return Err(inconclusive_err(
                    None,
                    assumptions,
                    format!(
                        "parameter {idx} provenance mismatch: PreHIR '{}' has origin {:?} \
                         while HIR '{}' has no origin",
                        pre_p.name, pre_origin, hir_p.name
                    ),
                ));
            }
            (None, Some(hir_origin)) => {
                return Err(inconclusive_err(
                    None,
                    assumptions,
                    format!(
                        "parameter {idx} provenance mismatch: PreHIR '{}' has no origin \
                         while HIR '{}' has origin {:?}",
                        pre_p.name, hir_p.name, hir_origin
                    ),
                ));
            }
            (None, None) => {
                if let (Some(pre_slot), Some(hir_slot)) = (
                    parse_positional_slot_hint(&pre_p.name),
                    parse_positional_slot_hint(&hir_p.name),
                ) && pre_slot != hir_slot
                {
                    return Err(inconclusive_err(
                        None,
                        assumptions,
                        format!(
                            "parameter {idx} implicit ABI slot hint mismatch: PreHIR '{}' vs HIR '{}'",
                            pre_p.name, hir_p.name
                        ),
                    ));
                }
                assumptions.push(ValidationAssumption {
                    kind: AssumptionKind::CallingConvention,
                    description: format!(
                        "parameter {idx} ('{}' <-> '{}') paired positionally without stable \
                         storage/ABI origin metadata",
                        pre_p.name, hir_p.name
                    ),
                });
                ParamIdentityBasis::PositionalFallback
            }
        };

        let shared_domain_bits = pre_bits.max(hir_bits);
        let var = SymExpr::new_var(&hir_p.name, shared_domain_bits);
        let SymExpr::Var { id: var_id, .. } = var else {
            unreachable!("SymExpr::new_var always returns Var");
        };
        param_vars.push(var.clone());
        param_specs.push(ParamSpec {
            name: hir_p.name.clone(),
            var,
            var_id,
            width_bits: shared_domain_bits,
        });
        param_correspondences.push(ParamCorrespondence {
            index: idx,
            prehir_name: pre_p.name.clone(),
            hir_name: hir_p.name.clone(),
            basis,
            prehir_type: pre_p.ty.clone(),
            hir_type: hir_p.ty.clone(),
            prehir_bits: pre_bits,
            hir_bits,
            shared_domain_bits,
            width_matches: pre_bits == hir_bits,
            signedness_matches: pre_signed == hir_signed,
        });
    }

    Ok(PreparedInputDomain {
        param_specs,
        param_vars,
        param_correspondences,
        pre_ret_bits,
        pre_ret_signed,
        hir_ret_bits,
        hir_ret_signed,
        prehir_return_type: prehir.return_type.clone(),
        hir_return_type: hir.return_type.clone(),
        assumptions,
    })
}

pub(super) fn map_lowering_error(
    side: &str,
    err: LowerSymError,
    assumptions: Vec<ValidationAssumption>,
    path_obligations: Option<SymbolicPathObligationReport>,
    explored_paths: u64,
) -> SymbolicEquivalenceReport {
    tracing::debug!("lower_sym: {side} side failed: {err}");
    match err {
        LowerSymError::UnsupportedType(msg) => {
            let reason = UnsupportedReason::UnsupportedType(msg);
            let detail = reason.to_string();
            unsupported_report(
                None,
                path_obligations,
                assumptions,
                Vec::new(),
                explored_paths,
                Some(PATH_EXPLORE_BUDGET as u64),
                reason,
                detail,
            )
        }
        LowerSymError::InvalidBinding(msg) => inconclusive_report(
            None,
            path_obligations,
            assumptions,
            Vec::new(),
            explored_paths,
            Some(PATH_EXPLORE_BUDGET as u64),
            msg,
        ),
        LowerSymError::CyclicControlFlow(detail) => unsupported_report(
            None,
            path_obligations,
            assumptions,
            Vec::new(),
            explored_paths,
            Some(PATH_EXPLORE_BUDGET as u64),
            UnsupportedReason::ContainsLoop,
            detail,
        ),
        LowerSymError::BudgetExceeded { steps, limit } => {
            let detail = format!(
                "{side} side exceeded symbolic path-exploration budget ({steps} > {limit} steps)"
            );
            unsupported_report(
                None,
                path_obligations,
                assumptions,
                vec![UnresolvedEffect {
                    kind: UnresolvedEffectKind::PathBudget,
                    description: detail.clone(),
                }],
                explored_paths,
                Some(limit as u64),
                UnsupportedReason::Construct("path-exploration budget exceeded"),
                detail,
            )
        }
        LowerSymError::UnsupportedConstruct(detail) => {
            let reason = UnsupportedReason::Construct(if side == "PreHIR" {
                "PreHIR side uses a construct the symbolic tier doesn't model (see debug logs)"
            } else {
                "HIR side uses a construct the symbolic tier doesn't model (see debug logs)"
            });
            unsupported_report(
                None,
                path_obligations,
                assumptions,
                Vec::new(),
                explored_paths,
                Some(PATH_EXPLORE_BUDGET as u64),
                reason,
                detail,
            )
        }
    }
}
