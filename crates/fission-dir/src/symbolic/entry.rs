//! Public equivalence entry points and the two-sided lowering driver.

use super::*;

/// Check whether `prehir` and `hir` compute the same return value for every
/// input, for the symbolic tier's modeled subset (see [`crate::lower_sym`]'s
/// scope notes -- acyclic, `Bool`/`Int` only, `Div`/`Mod` only by a literal).
pub fn check_symbolic_equivalence(prehir: &PreHirFunction, hir: &HirFunction) -> SymbolicOutcome {
    check_symbolic_equivalence_report(prehir, hir).outcome
}

/// Check symbolic equivalence under the default [`ReturnComparisonMode::LanguageValue`]
/// and return the structured correspondence and assurance report.
#[must_use]
pub fn check_symbolic_equivalence_report(
    prehir: &PreHirFunction,
    hir: &HirFunction,
) -> SymbolicEquivalenceReport {
    check_symbolic_equivalence_with_mode(prehir, hir, ReturnComparisonMode::LanguageValue)
}

/// Check symbolic equivalence under an explicit [`ReturnComparisonMode`],
/// returning checked input correspondence, path obligations, assumptions, and
/// assurance evidence.
#[must_use]
pub fn check_symbolic_equivalence_with_mode(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    return_mode: ReturnComparisonMode,
) -> SymbolicEquivalenceReport {
    check_symbolic_equivalence_with_options(
        prehir,
        hir,
        SymbolicVerificationOptions {
            return_mode,
            ..SymbolicVerificationOptions::default()
        },
    )
}

/// Check symbolic equivalence under explicit verification options (overlap
/// policy, leaf-check budgets, opt-in branch reachability, return mode).
#[must_use]
pub fn check_symbolic_equivalence_with_options(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    options: SymbolicVerificationOptions,
) -> SymbolicEquivalenceReport {
    check_symbolic_equivalence_with_domain(prehir, hir, options, |_| None)
}

/// Check symbolic equivalence under an explicit input-domain precondition built
/// over the shared parameter symbolic variables (`param_vars`).
#[must_use]
pub fn check_symbolic_equivalence_with_domain<F>(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    options: SymbolicVerificationOptions,
    build_domain: F,
) -> SymbolicEquivalenceReport
where
    F: FnOnce(&[SymExpr]) -> Option<SymbolicDomainAssumption>,
{
    if lower_sym::prehir::contains_loop(&prehir.body) || lower_sym::hir::contains_loop(&hir.body) {
        let reason = UnsupportedReason::ContainsLoop;
        let detail = reason.to_string();
        return unsupported_report(None, None, Vec::new(), Vec::new(), 0, None, reason, detail);
    }

    let domain_info = match prepare_input_domain(prehir, hir, options.pointer_bits) {
        Ok(info) => info,
        Err(report) => return *report,
    };

    let domain = build_domain(&domain_info.param_vars);

    // One memory for both sides: the same arrays, so a read of the same
    // width at the same address is the same value on either side.
    let memory = options
        .pointer_bits
        .and_then(SharedMemory::new)
        .map(Rc::new);
    let (prehir_paths, hir_paths, reads) = match lower_both_sides(prehir, hir, &domain_info, memory)
    {
        Ok(lowered) => lowered,
        Err(report) => return *report,
    };

    let mut runner = default_solver_sat;
    evaluate_lowered_paths_with_runner(
        prehir,
        hir,
        domain_info,
        &prehir_paths,
        &hir_paths,
        &reads,
        options,
        domain,
        PathProvenance::AstLowered,
        &mut runner,
    )
}

/// The memory reads each side makes (see [`crate::lower_sym::SharedMemory`]);
/// both empty when the check runs without memory.
#[derive(Debug, Clone, Default)]
pub(super) struct SideReads {
    pub(super) prehir: Vec<MemoryRead>,
    pub(super) hir: Vec<MemoryRead>,
}

impl SideReads {
    pub(super) fn any(&self) -> bool {
        !self.prehir.is_empty() || !self.hir.is_empty()
    }
}

/// Lower both bodies over the shared parameter variables in `domain_info`,
/// reading `memory` when given.
pub(super) fn lower_both_sides(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    domain_info: &PreparedInputDomain,
    memory: Option<Rc<SharedMemory>>,
) -> Result<(LoweredFunctionPaths, LoweredFunctionPaths, SideReads), Box<SymbolicEquivalenceReport>>
{
    // One set of call values for both sides, as for memory.
    let call_values = Rc::new(CallValues::default());
    let (prehir_paths, prehir_reads) = lower_sym::prehir::lower_paths_with_memory(
        &prehir.body,
        &prehir.params,
        &prehir.locals,
        &domain_info.param_vars,
        memory.clone(),
        Rc::clone(&call_values),
    )
    .map_err(|err| {
        Box::new(map_lowering_error(
            "PreHIR",
            err,
            domain_info.assumptions.clone(),
            None,
            0,
        ))
    })?;
    let (hir_paths, hir_reads) = lower_sym::hir::lower_paths_with_memory(
        &hir.body,
        &hir.params,
        &hir.locals,
        &domain_info.param_vars,
        memory,
        call_values,
    )
    .map_err(|err| {
        Box::new(map_lowering_error(
            "HIR",
            err,
            domain_info.assumptions.clone(),
            None,
            prehir_paths.leaves.len() as u64,
        ))
    })?;
    let reads = SideReads {
        prehir: prehir_reads,
        hir: hir_reads,
    };
    Ok((prehir_paths, hir_paths, reads))
}

/// Verify equivalence from pre-lowered [`LoweredFunctionPaths`] built over the
/// caller-supplied `param_vars` (shared across `prehir_paths`, `hir_paths`, and
/// any `domain` predicate).
///
/// The supplied paths are never trusted: both bodies are re-lowered over the
/// same `param_vars` and the supplied paths must be identical to that lowering.
/// When they are, the call is exactly [`check_symbolic_equivalence_with_domain`].
/// When they are not, their path obligations are still solver-checked and
/// reported, but the verdict is capped at `Inconclusive`, because nothing ties
/// the supplied return values to the function bodies (`return x` and
/// `return x + 1` would otherwise "prove" equal from two identical caller-built
/// `x` leaves).
#[must_use]
pub fn check_lowered_paths_equivalence(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    prehir_paths: &LoweredFunctionPaths,
    hir_paths: &LoweredFunctionPaths,
    param_vars: &[SymExpr],
    options: SymbolicVerificationOptions,
    domain: Option<SymbolicDomainAssumption>,
) -> SymbolicEquivalenceReport {
    // Caller-built paths carry no record of the reads they make, so this
    // check runs without memory, whatever `options.pointer_bits` says.
    let mut domain_info = match prepare_input_domain(prehir, hir, None) {
        Ok(info) => info,
        Err(report) => return *report,
    };

    if param_vars.len() != domain_info.param_specs.len() {
        return inconclusive_report(
            None,
            None,
            domain_info.assumptions,
            Vec::new(),
            0,
            None,
            format!(
                "supplied {} param var(s), expected {}",
                param_vars.len(),
                domain_info.param_specs.len()
            ),
        );
    }

    // Two parameters bound to one symbolic variable would make them the same
    // input: re-lowering over aliased vars matches the supplied paths trivially
    // (`f(a, b)`: `return a` vs `return b` would "prove" equal). Every parameter
    // needs its own distinct variable, as `prepare_input_domain` mints them.
    {
        let mut seen = std::collections::HashSet::with_capacity(param_vars.len());
        for (spec, supplied) in domain_info.param_specs.iter().zip(param_vars) {
            if let SymExpr::Var { id, .. } = supplied
                && !seen.insert(*id)
            {
                return inconclusive_report(
                    None,
                    None,
                    domain_info.assumptions,
                    Vec::new(),
                    0,
                    None,
                    format!(
                        "param var for '{}' aliases an earlier parameter's variable; \
                         each parameter needs a distinct symbolic variable",
                        spec.name
                    ),
                );
            }
        }
    }

    for (spec, supplied) in domain_info.param_specs.iter_mut().zip(param_vars) {
        let SymExpr::Var { id, sort, .. } = supplied else {
            return inconclusive_report(
                None,
                None,
                domain_info.assumptions,
                Vec::new(),
                0,
                None,
                format!(
                    "param var for '{}' must be a SymExpr::Var, got {:?}",
                    spec.name, supplied
                ),
            );
        };
        if *sort != Sort::BitVector(spec.width_bits) {
            return inconclusive_report(
                None,
                None,
                domain_info.assumptions,
                Vec::new(),
                0,
                None,
                format!(
                    "param var for '{}' has sort {:?}, expected BitVector({})",
                    spec.name, sort, spec.width_bits
                ),
            );
        }
        spec.var = supplied.clone();
        spec.var_id = *id;
    }
    domain_info.param_vars = param_vars.to_vec();

    if lower_sym::prehir::contains_loop(&prehir.body) || lower_sym::hir::contains_loop(&hir.body) {
        let reason = UnsupportedReason::ContainsLoop;
        let detail = reason.to_string();
        return unsupported_report(None, None, Vec::new(), Vec::new(), 0, None, reason, detail);
    }
    let (relowered_pre, relowered_hir, no_reads) =
        match lower_both_sides(prehir, hir, &domain_info, None) {
            Ok(lowered) => lowered,
            Err(report) => return *report,
        };
    let provenance = if &relowered_pre == prehir_paths && &relowered_hir == hir_paths {
        PathProvenance::AstLowered
    } else {
        PathProvenance::Unverified(
            "supplied paths are not the lowering of the supplied function bodies; \
             they cannot support an equivalence proof"
                .to_string(),
        )
    };

    let mut runner = default_solver_sat;
    evaluate_lowered_paths_with_runner(
        prehir,
        hir,
        domain_info,
        prehir_paths,
        hir_paths,
        &no_reads,
        options,
        domain,
        provenance,
        &mut runner,
    )
}
