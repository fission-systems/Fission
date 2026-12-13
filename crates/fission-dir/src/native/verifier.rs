//! The emulator + solver observation verifier and its contract/assumption checks.

use super::*;

/// Emulator + solver verifier for [`PcodeNativeRegion`] candidates.
///
/// Runs deterministic concrete emulator traces first to catch concrete
/// counterexamples quickly, then attempts universal equivalence proof through
/// the solver. When the symbolic backend returns `Unknown` or fails after at
/// least one agreeing emulator trace, the verifier emits
/// [`ValidationVerdict::Equivalent`] with [`EvidenceStrength::Traces`]
/// (`AssuranceBand::TraceValidated` / `AssuranceClassification::TraceSampledOnly`)
/// rather than upgrading sampled trace agreement to universal proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcodeObservationVerifier {
    default_trace_limit: u64,
}

impl Default for PcodeObservationVerifier {
    fn default() -> Self {
        Self {
            default_trace_limit: 32,
        }
    }
}

impl PcodeObservationVerifier {
    #[must_use]
    pub fn new(default_trace_limit: u64) -> Self {
        Self {
            default_trace_limit: default_trace_limit.max(1),
        }
    }

    pub(super) fn verify_with_symbolic<F>(
        &self,
        foundation: &PcodeFoundation,
        candidate: &DirCandidate,
        scope: &ObservationScope,
        budget: ValidationBudget,
        prove: F,
    ) -> (ValidationVerdict, ValidationEvidence)
    where
        F: FnOnce(&PcodeFoundation, &PcodeNativeRegion) -> Result<SymbolicOutcome, String>,
    {
        let CandidateSemantics::PcodeNativeRegion(region) = &candidate.semantics else {
            return unsupported(
                budget,
                UnresolvedEffectKind::Other,
                "candidate has no executable P-code-native semantics",
            );
        };
        if candidate.source != CandidateSource::PcodeNative {
            return unsupported(
                budget,
                UnresolvedEffectKind::Other,
                "candidate source is not PcodeNative",
            );
        }
        if let Err(detail) = validate_candidate_contract(foundation, candidate, region) {
            return unsupported(
                budget,
                UnresolvedEffectKind::Other,
                &format!("invalid P-code-native candidate contract: {detail}"),
            );
        }
        if !supports_scope(scope, region.selection.output) {
            return unsupported(
                budget,
                UnresolvedEffectKind::Other,
                "verifier supports exactly one location-only observation",
            );
        }
        if budget.max_paths == Some(0) {
            return inconclusive_budget(budget, "single P-code path exceeds max_paths=0");
        }
        if budget.max_traces == Some(0) {
            return inconclusive_budget(budget, "concrete validation exceeds max_traces=0");
        }
        if budget.solver_timeout_ms.is_some() {
            return unsupported(
                budget,
                UnresolvedEffectKind::SolverTimeout,
                "the in-process solver does not yet enforce wall-clock timeouts",
            );
        }

        let trace_limit = budget.max_traces.unwrap_or(self.default_trace_limit);
        let samples = deterministic_samples(&region.inputs, trace_limit);
        let mut executed_traces = 0_u64;
        for sample in &samples {
            let foundation_value = match execute_foundation_region(foundation, region, sample) {
                Ok(value) => value,
                Err(RegionExecError::AliasedMemorySample(_)) => continue,
                Err(RegionExecError::Backend(detail)) => {
                    return inconclusive_backend(
                        budget,
                        executed_traces,
                        format!("emulator failed: {detail}"),
                    );
                }
            };
            let candidate_value = evaluate_expression(&region.expression, sample);
            executed_traces = executed_traces.saturating_add(1);
            if foundation_value != candidate_value {
                return counterexample_evidence(
                    budget,
                    executed_traces,
                    region,
                    sample,
                    foundation_value,
                    candidate_value,
                    "concrete emulator observation differs",
                );
            }
        }
        if executed_traces == 0 {
            return inconclusive_backend(
                budget,
                0,
                "no concrete sample satisfied the non-aliasing memory assumption",
            );
        }

        match prove(foundation, region) {
            Ok(SymbolicOutcome::Equivalent) => (
                ValidationVerdict::Equivalent,
                ValidationEvidence {
                    strength: EvidenceStrength::Universal,
                    budget,
                    explored_paths: 1,
                    executed_traces,
                    assumptions: region_assumptions(region),
                    unresolved_effects: Vec::new(),
                    counterexample: None,
                    detail: format!(
                        "{executed_traces} emulator traces agreed; solver proved the \
                         single-path region equivalent for all admitted inputs"
                    ),
                },
            ),
            Ok(SymbolicOutcome::Counterexample(sample)) => {
                match execute_foundation_region(foundation, region, &sample) {
                    Ok(foundation_value) => {
                        let candidate_value = evaluate_expression(&region.expression, &sample);
                        if foundation_value != candidate_value {
                            counterexample_evidence(
                                budget,
                                executed_traces,
                                region,
                                &sample,
                                foundation_value,
                                candidate_value,
                                "solver counterexample replayed in the emulator",
                            )
                        } else {
                            inconclusive_backend(
                                budget,
                                executed_traces,
                                "solver returned a model that did not replay as a difference",
                            )
                        }
                    }
                    Err(RegionExecError::AliasedMemorySample(detail)) => inconclusive_backend(
                        budget,
                        executed_traces,
                        format!("solver model violated non-aliasing memory assumption: {detail}"),
                    ),
                    Err(RegionExecError::Backend(detail)) => inconclusive_backend(
                        budget,
                        executed_traces,
                        format!("solver model could not be replayed in emulator: {detail}"),
                    ),
                }
            }
            Ok(SymbolicOutcome::Unknown) => (
                ValidationVerdict::Equivalent,
                ValidationEvidence {
                    strength: EvidenceStrength::Traces,
                    budget,
                    explored_paths: 0,
                    executed_traces,
                    assumptions: region_assumptions(region),
                    unresolved_effects: vec![UnresolvedEffect {
                        kind: UnresolvedEffectKind::Other,
                        description: "solver returned unknown".to_string(),
                    }],
                    counterexample: None,
                    detail: format!(
                        "{executed_traces} emulator traces agreed; symbolic result was unknown"
                    ),
                },
            ),
            Err(detail) => (
                ValidationVerdict::Equivalent,
                ValidationEvidence {
                    strength: EvidenceStrength::Traces,
                    budget,
                    explored_paths: 0,
                    executed_traces,
                    assumptions: region_assumptions(region),
                    unresolved_effects: vec![UnresolvedEffect {
                        kind: UnresolvedEffectKind::Other,
                        description: detail.clone(),
                    }],
                    counterexample: None,
                    detail: format!(
                        "{executed_traces} emulator traces agreed; solver failed: {detail}"
                    ),
                },
            ),
        }
    }
}

impl DirVerifier for PcodeObservationVerifier {
    fn verify(
        &self,
        foundation: &PcodeFoundation,
        candidate: &DirCandidate,
        scope: &ObservationScope,
        budget: ValidationBudget,
    ) -> (ValidationVerdict, ValidationEvidence) {
        self.verify_with_symbolic(foundation, candidate, scope, budget, prove_symbolically)
    }
}

fn validate_candidate_contract(
    foundation: &PcodeFoundation,
    candidate: &DirCandidate,
    region: &PcodeNativeRegion,
) -> Result<(), String> {
    let canonical =
        PcodeNativeReconstructor::new(region.selection, region.value_space_ids.iter().copied())
            .reconstruct(foundation)
            .map_err(|error| error.to_string())?
            .into_iter()
            .next()
            .ok_or_else(|| "canonical reconstruction produced no candidate".to_string())?;
    let CandidateSemantics::PcodeNativeRegion(canonical_region) = canonical.semantics else {
        return Err("canonical reconstruction produced unmodeled semantics".to_string());
    };
    if region.inputs != canonical_region.inputs {
        return Err("live-in locations or deterministic input order changed".to_string());
    }
    if candidate.pseudocode != render_region_pseudocode(region) {
        return Err("pseudocode does not match the executable candidate semantics".to_string());
    }

    let root_bits = validate_expression_contract(&region.expression, &region.inputs)?;
    let output_bits = bits_for_size(region.selection.output.size);
    if root_bits != output_bits {
        return Err(format!(
            "root expression is {root_bits} bits but output is {output_bits} bits"
        ));
    }
    Ok(())
}

fn validate_expression_contract(
    expression: &PcodeNativeExpr,
    inputs: &[PcodeNativeInput],
) -> Result<u32, String> {
    match expression {
        PcodeNativeExpr::Input { index, bits } => {
            let input = inputs
                .get(*index)
                .ok_or_else(|| format!("input index {index} is out of bounds"))?;
            let expected = bits_for_size(input.size());
            if *bits != expected {
                return Err(format!(
                    "input {index} is declared as {bits} bits but its location is {expected} bits"
                ));
            }
            Ok(*bits)
        }
        PcodeNativeExpr::Constant { bits, .. } => {
            validate_expression_bits(*bits)?;
            Ok(*bits)
        }
        PcodeNativeExpr::Binary {
            op,
            left,
            right,
            bits,
        } => {
            validate_expression_bits(*bits)?;
            let left_bits = validate_expression_contract(left, inputs)?;
            let right_bits = validate_expression_contract(right, inputs)?;
            let is_shift = matches!(
                op,
                PcodeNativeBinaryOp::ShiftLeft | PcodeNativeBinaryOp::ShiftRightLogical
            );
            if !is_shift && left_bits != right_bits {
                return Err(format!(
                    "{op:?} operands have different widths: {left_bits} and {right_bits}"
                ));
            }
            if (is_shift
                || matches!(
                    op,
                    PcodeNativeBinaryOp::Add
                        | PcodeNativeBinaryOp::Subtract
                        | PcodeNativeBinaryOp::BitAnd
                        | PcodeNativeBinaryOp::BitOr
                        | PcodeNativeBinaryOp::BitXor
                        | PcodeNativeBinaryOp::Multiply
                ))
                && left_bits != *bits
            {
                return Err(format!(
                    "{op:?} result is {bits} bits but operands are {left_bits} bits"
                ));
            }
            Ok(*bits)
        }
        PcodeNativeExpr::Convert { op, value, bits } => {
            validate_expression_bits(*bits)?;
            let from = validate_expression_contract(value, inputs)?;
            match op {
                PcodeNativeConvertOp::ZeroExtend | PcodeNativeConvertOp::SignExtend => {
                    if *bits < from {
                        return Err(format!(
                            "{op:?} widens to {bits} bits from {from}, which is narrower"
                        ));
                    }
                }
                PcodeNativeConvertOp::Truncate { lsb_bits } => {
                    if lsb_bits.saturating_add(*bits) > from {
                        return Err(format!(
                            "truncation of {bits} bits at offset {lsb_bits} exceeds {from} bits"
                        ));
                    }
                }
            }
            Ok(*bits)
        }
        PcodeNativeExpr::Unary { value, bits, .. } => {
            validate_expression_bits(*bits)?;
            validate_expression_contract(value, inputs)?;
            Ok(*bits)
        }
    }
}

pub(super) fn validate_expression_bits(bits: u32) -> Result<(), String> {
    if (8..=64).contains(&bits) && bits.is_multiple_of(8) {
        Ok(())
    } else {
        Err(format!(
            "expression width {bits} is not an admitted 1..=8-byte width"
        ))
    }
}

fn supports_scope(scope: &ObservationScope, output: ObservedLocation) -> bool {
    !scope.return_value
        && !scope.exit_kind
        && scope.live_out_locations == [output]
        && scope.memory_ranges.is_empty()
        && scope.calls == CallObservation::Ignored
        && !scope.traps
}

/// Everything the verifier had to take on trust for this region.
pub(super) fn region_assumptions(region: &PcodeNativeRegion) -> Vec<ValidationAssumption> {
    let mut out = value_space_assumptions(region);
    out.extend(memory_assumptions(region));
    out
}

fn memory_assumptions(region: &PcodeNativeRegion) -> Vec<ValidationAssumption> {
    let loads = region
        .inputs
        .iter()
        .filter(|input| matches!(input.origin, PcodeNativeInputOrigin::Memory { .. }))
        .count();
    if loads == 0 {
        return Vec::new();
    }
    let mut out = vec![ValidationAssumption {
        kind: AssumptionKind::Memory,
        description: format!(
            "{loads} load(s) are treated as free inputs; sound only because the \
             region performs no store, so nothing it does can change the memory \
             it reads"
        ),
    }];
    if loads > 1 {
        out.push(ValidationAssumption {
            kind: AssumptionKind::Memory,
            description: format!(
                "loads through {loads} distinct address expressions are assumed \
                 not to alias; equal expressions already share one input"
            ),
        });
    }
    out
}

fn value_space_assumptions(region: &PcodeNativeRegion) -> Vec<ValidationAssumption> {
    vec![ValidationAssumption {
        kind: AssumptionKind::Memory,
        description: format!(
            "P-code spaces {:?} are register/unique-style value spaces, not memory",
            region.value_space_ids
        ),
    }]
}
