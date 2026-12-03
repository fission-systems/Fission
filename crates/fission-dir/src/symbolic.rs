//! Solver-backed PreHIR/HIR symbolic equivalence (the symbolic tier).
//!
//! Orchestrates [`crate::lower_sym`] (AST -> `SymExpr`) and
//! `fission_solver::Solver` (the real SAT/SMT-style solver): lower PreHIR's and
//! HIR's return value to one closed-form `SymExpr` each over a *shared* set
//! of parameter `Var`s, assert they're unequal, and ask the solver to
//! decide. `Unsat` is a genuine proof of equivalence (for the modeled
//! subset -- see [`crate::lower_sym`]'s scope notes), not "no counterexample
//! found among a few samples" the way [`crate::diff`]'s boundary-value
//! sweep is. `Sat` gives a real counterexample -- the exact input the
//! solver found the two sides diverge on, immediately replayable through
//! [`crate::ground_truth`] to see what the real machine actually computes
//! there.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use fission_midend_core::ir::{HirFunction, NirBindingOrigin, NirType};
use fission_midend_prehir::PreHirFunction;
use fission_solver::Solver;
use fission_solver::ast::{Sort, SymExpr, SymNodeId};
use fission_solver::solver::SatResult;

use crate::eval::{interpret_hir, interpret_prehir};
use crate::lower_sym::{
    self, CallValues, LowerSymError, LoweredFunctionPaths, MemoryRead, PATH_EXPLORE_BUDGET,
    SharedMemory, SymbolicCall, SymbolicExitKind, checked_scalar_type,
};
use crate::product::{
    AssumptionKind, AssuranceBand, AssuranceClassification, AssuranceContractError,
    AssuranceReport, CallObservation, DirCounterexample, EvidenceStrength, FoundationIdentity,
    ObservationScope, UnresolvedEffect, UnresolvedEffectKind, ValidationAssumption,
    ValidationBudget, ValidationEvidence, ValidationVerdict,
};
use crate::report::UnsupportedReason;

/// Explicit observation scope for the symbolic PreHIR/HIR tier: checks AST
/// scalar return values for loop-free bodies only, never whole-machine state,
/// memory side effects, or traps. A body that calls out is proved only once
/// both sides make the same calls (see [`check_call_sequences_agree`]), but
/// that is a precondition of the proof, not an observation it reports, so
/// calls stay [`CallObservation::Ignored`] here.
#[must_use]
pub fn symbolic_ast_return_scope() -> ObservationScope {
    ObservationScope {
        return_value: true,
        exit_kind: false,
        live_out_locations: Vec::new(),
        memory_ranges: Vec::new(),
        calls: CallObservation::Ignored,
        traps: false,
    }
}

/// A validated solver-found counterexample: PreHIR and HIR provably diverge on
/// `args` (each carrying its exact declared bit width in `arg_widths`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterexample {
    pub args: Vec<u64>,
    pub arg_widths: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymbolicOutcome {
    /// `Unsat` -- proved equivalent for the modeled subset and checked
    /// input/output correspondence.
    Equivalent,
    /// `Sat` -- a genuine, solver-found counterexample confirmed by symbolic
    /// evaluation and independent concrete PreHIR/HIR replay.
    Diverged(Counterexample),
    /// Not checkable at this tier (contains a loop/unsupported construct or
    /// unsupported type), or the solver returned `Unknown`.
    Unsupported(UnsupportedReason),
    /// Input correspondence, width/signedness domain, or witness validation
    /// prevents claiming equivalence or confirmed divergence.
    Inconclusive { reason: String },
}

/// Basis establishing why parameter `index` in PreHIR corresponds to parameter
/// `index` in HIR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamIdentityBasis {
    /// Both sides share the same explicit storage/ABI origin.
    StorageOrigin(NirBindingOrigin),
    /// Neither side carries a storage origin (nor conflicting `param_N` hints);
    /// pairing rests on parameter list position and makes equivalence conditional.
    PositionalFallback,
}

/// Checked input correspondence record for one parameter pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamCorrespondence {
    pub index: usize,
    pub prehir_name: String,
    pub hir_name: String,
    pub basis: ParamIdentityBasis,
    pub prehir_type: NirType,
    pub hir_type: NirType,
    pub prehir_bits: u32,
    pub hir_bits: u32,
    pub shared_domain_bits: u32,
    pub width_matches: bool,
    pub signedness_matches: bool,
}

/// How PreHIR and HIR return values are compared at the symbolic tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReturnComparisonMode {
    /// Require identical scalar width and signedness on declared types and
    /// lowered expressions; no implicit widening or sign reinterpretation.
    ExactScalar,
    /// Compare exact mathematical integer values (widening narrower same-sign
    /// values explicitly, and checking signed vs unsigned value ranges without
    /// silently conflating negative signed values with large unsigned bits).
    /// Any cross-width or cross-signedness check records an explicit assumption.
    #[default]
    LanguageValue,
    /// Require equal bit width on both sides and compare raw bit patterns
    /// directly without zero/sign padding across widths.
    BitPattern,
}

/// Exact return-value observation relation used for a symbolic query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnObservationRelation {
    ExactScalar {
        bits: u32,
        signed: bool,
    },
    LanguageValueWidened {
        prehir_bits: u32,
        hir_bits: u32,
        cmp_bits: u32,
        signed: bool,
    },
    LanguageValueSignednessChecked {
        prehir_bits: u32,
        prehir_signed: bool,
        hir_bits: u32,
        hir_signed: bool,
        cmp_bits: u32,
    },
    RawBitPattern {
        bits: u32,
        prehir_signed: bool,
        hir_signed: bool,
    },
}

/// Checked parameter and return-observation mapping between PreHIR and HIR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicInputCorrespondence {
    pub params: Vec<ParamCorrespondence>,
    pub return_mode: ReturnComparisonMode,
    pub return_relation: ReturnObservationRelation,
    pub prehir_return_type: NirType,
    pub hir_return_type: NirType,
    pub prehir_return_bits: u32,
    pub hir_return_bits: u32,
    pub comparison_bits: u32,
}

/// Resolution status of one explicit symbolic proof obligation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObligationStatus {
    /// Discharged by an explicit solver check (`Unsat` for refutation checks,
    /// `Sat` for domain/leaf reachability).
    Discharged,
    /// Discharged by construction (for example, an unconstrained domain over
    /// non-empty parameter bitvectors).
    DischargedByConstruction,
    /// Obligation affirmatively failed (counterexample, gap, conflict, or
    /// missing exit model).
    Failed { detail: String },
    /// Solver returned `Unknown` or failed; NEVER promotes to discharged.
    Unknown { detail: String },
    /// Check exceeded the configured leaf/step budget; NEVER promotes to discharged.
    SkippedBudget { detail: String },
}

impl ObligationStatus {
    /// True only when the obligation was affirmatively discharged (`Unknown`
    /// and `SkippedBudget` never discharge).
    #[must_use]
    pub fn is_discharged(&self) -> bool {
        matches!(self, Self::Discharged | Self::DischargedByConstruction)
    }
}

/// Non-vacuity classification of the symbolic input domain assumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainNonVacuityStatus {
    /// No extra precondition supplied; bitvector parameter domain is non-empty.
    UnconstrainedNonEmpty,
    /// Explicit precondition verified satisfiable (`∃ x. domain(x)`).
    ConstrainedSatisfiable { description: String },
    /// Explicit precondition is unsatisfiable (vacuous); equivalence rejected.
    VacuousContradictory { description: String },
    /// Explicit precondition could not be proved satisfiable (`Unknown` / ill-typed).
    Unproved { description: String, detail: String },
}

/// How overlapping path predicates within a lowered function are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverlapPolicy {
    /// Require path predicates to be mutually exclusive across the domain.
    #[default]
    RequireExclusive,
    /// Permit overlapping path predicates only when proven value-consistent
    /// (`∀ x ∈ domain, p_i(x) ∧ p_j(x) => v_i(x) == v_j(x)`), recording an assumption.
    AllowConsistentOverlap,
}

/// Optional explicit input-domain precondition over the function parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicDomainAssumption {
    pub predicate: SymExpr,
    pub description: String,
}

/// Options controlling symbolic return comparison and path-obligation checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolicVerificationOptions {
    pub return_mode: ReturnComparisonMode,
    pub overlap_policy: OverlapPolicy,
    /// Opt-in independent solver validation of path coverage and exclusivity for
    /// paths produced by this crate's own AST lowering.
    ///
    /// Lowering forks every `If` on `c` / `!c` under the same path prefix, so
    /// lowered leaves partition the input domain by construction; by default
    /// both obligations are reported as
    /// [`ObligationStatus::DischargedByConstruction`] with no solver work. Set
    /// this to re-check them with the solver (cost grows quickly with leaf
    /// count; see `max_solver_checked_leaves`). Caller-supplied paths are never
    /// trusted by construction and are always solver-checked.
    pub solver_check_lowered_paths: bool,
    /// Maximum return leaves per side checked via solver coverage/exclusivity
    /// before reporting `ObligationStatus::SkippedBudget`.
    pub max_solver_checked_leaves: usize,
    /// Opt-in per-leaf reachability checks (`∃ x ∈ domain. p_i(x)`).
    pub check_leaf_reachability: bool,
    /// Budget cap for opt-in per-leaf reachability checks.
    pub max_leaf_reachability_checks: usize,
    /// The target's pointer width in bits (16, 32 or 64), which turns on
    /// pointer-typed values and read-only memory (`Load`, `PtrOffset`,
    /// `Index`, `FieldAccess` through a pointer; see
    /// [`crate::lower_sym::SharedMemory`]). `None` refuses both, as the tier
    /// did before: a pointer lowered at a width the machine does not compute
    /// addresses in would prove wrap-around it does not do.
    ///
    /// Applies to the AST-lowered checks (`check_symbolic_equivalence_with_*`).
    /// [`check_lowered_paths_equivalence`] takes caller-built paths, which
    /// carry no record of the reads they make, and ignores it.
    pub pointer_bits: Option<u32>,
}

impl Default for SymbolicVerificationOptions {
    fn default() -> Self {
        Self {
            return_mode: ReturnComparisonMode::LanguageValue,
            overlap_policy: OverlapPolicy::RequireExclusive,
            solver_check_lowered_paths: false,
            max_solver_checked_leaves: 256,
            check_leaf_reachability: false,
            max_leaf_reachability_checks: 64,
            pointer_bits: None,
        }
    }
}

/// Per-side exit-kind counts and obligation verdicts before/around ITE folding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidePathObligationReport {
    pub total_leaves: usize,
    pub return_leaf_count: usize,
    pub void_return_count: usize,
    pub fallthrough_count: usize,
    pub unresolved_goto_count: usize,
    pub cyclic_goto_count: usize,
    pub nonreturning_count: usize,
    pub fault_count: usize,
    pub unsupported_count: usize,
    pub explored_steps: usize,
    pub budget_limit: usize,
    pub complete_exit_modeling: ObligationStatus,
    pub path_coverage: ObligationStatus,
    pub path_exclusivity: ObligationStatus,
    pub overlap_value_consistency: Option<ObligationStatus>,
    pub reachable_leaf_count: Option<usize>,
    pub unreachable_leaf_count: Option<usize>,
    pub leaf_reachability: Option<ObligationStatus>,
}

/// Complete domain non-vacuity, exit modeling, path coverage, and exclusivity
/// report for a symbolic equivalence query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicPathObligationReport {
    pub domain_non_vacuity: ObligationStatus,
    pub domain_kind: DomainNonVacuityStatus,
    pub prehir: SidePathObligationReport,
    pub hir: SidePathObligationReport,
    pub all_required_discharged: bool,
}

/// Full symbolic verification report reusing [`crate::product`]'s verdict,
/// scope, assumption, and evidence taxonomy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicEquivalenceReport {
    pub outcome: SymbolicOutcome,
    pub correspondence: Option<SymbolicInputCorrespondence>,
    pub path_obligations: Option<SymbolicPathObligationReport>,
    pub rejection_reason: Option<String>,
    pub scope: ObservationScope,
    pub verdict: ValidationVerdict,
    pub evidence: ValidationEvidence,
}

impl SymbolicEquivalenceReport {
    /// User-facing assurance band derived identically to [`AssuranceReport::band`].
    #[must_use]
    pub fn band(&self) -> AssuranceBand {
        if self.verdict != ValidationVerdict::Equivalent {
            return AssuranceBand::Unverified;
        }
        match self.evidence.strength {
            EvidenceStrength::Universal
                if self.evidence.assumptions.is_empty()
                    && self.evidence.unresolved_effects.is_empty() =>
            {
                AssuranceBand::Proven
            }
            EvidenceStrength::Universal | EvidenceStrength::Conditional
                if self.evidence.unresolved_effects.is_empty() =>
            {
                AssuranceBand::ConditionallyProven
            }
            EvidenceStrength::Universal | EvidenceStrength::Conditional => {
                AssuranceBand::Unverified
            }
            EvidenceStrength::BoundedPaths => AssuranceBand::PathValidated,
            EvidenceStrength::Traces => AssuranceBand::TraceValidated,
            EvidenceStrength::None => AssuranceBand::Unverified,
        }
    }

    /// Exhaustive classification matching [`AssuranceReport::classification`].
    #[must_use]
    pub fn classification(&self) -> AssuranceClassification {
        match self.verdict {
            ValidationVerdict::Counterexample => AssuranceClassification::Refuted,
            ValidationVerdict::Inconclusive => AssuranceClassification::Inconclusive,
            ValidationVerdict::Unsupported => AssuranceClassification::Unsupported,
            ValidationVerdict::Equivalent => match self.band() {
                AssuranceBand::Proven => AssuranceClassification::UniversallyProven,
                AssuranceBand::ConditionallyProven => AssuranceClassification::ConditionallyProven,
                AssuranceBand::PathValidated => AssuranceClassification::PathSampledOnly,
                AssuranceBand::TraceValidated => AssuranceClassification::TraceSampledOnly,
                AssuranceBand::Unverified => AssuranceClassification::Inconclusive,
            },
        }
    }

    /// True only when equivalence was proved with matched parameter widths,
    /// matched storage/ABI origins, exact scalar return equality, and zero
    /// additional assumptions.
    #[must_use]
    pub fn is_unconditionally_proven(&self) -> bool {
        self.band().is_unconditionally_proven()
    }

    /// True for universal or conditional symbolic proofs.
    #[must_use]
    pub fn is_proven(&self) -> bool {
        self.band().is_proven()
    }

    /// Project this report into a canonical [`AssuranceReport`] bound to a
    /// P-code [`FoundationIdentity`].
    pub fn to_assurance_report(
        &self,
        foundation: FoundationIdentity,
    ) -> Result<AssuranceReport, AssuranceContractError> {
        AssuranceReport::new(
            foundation,
            self.scope.clone(),
            self.verdict,
            self.evidence.clone(),
        )
    }
}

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

fn validate_scalar_type(
    ty: &NirType,
    pointer_bits: Option<u32>,
) -> Result<(u32, bool), &'static str> {
    checked_scalar_type(ty, pointer_bits)
}

fn is_valid_param_origin(origin: NirBindingOrigin) -> bool {
    matches!(
        origin,
        NirBindingOrigin::ParamIndex(_)
            | NirBindingOrigin::StackOffset(_)
            | NirBindingOrigin::HomeSlot(_)
            | NirBindingOrigin::DerivedFromStackOffset(_)
    )
}

fn parse_positional_slot_hint(name: &str) -> Option<usize> {
    name.strip_prefix("param_")
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|n| n.checked_sub(1))
}

#[derive(Debug, Clone)]
struct ParamSpec {
    name: String,
    var: SymExpr,
    var_id: SymNodeId,
    width_bits: u32,
}

enum PreparedInequality {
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

struct PreparedSymbolicQuery {
    prehir_expr: SymExpr,
    hir_expr: SymExpr,
    inequality: PreparedInequality,
    correspondence: SymbolicInputCorrespondence,
    assumptions: Vec<ValidationAssumption>,
    param_specs: Vec<ParamSpec>,
    domain_predicate: Option<SymExpr>,
    explored_paths: u64,
    path_obligations: SymbolicPathObligationReport,
    /// Either side reads memory: a `Sat` model then picks memory contents the
    /// looser-than-machine model allows (see `SharedMemory`), which is not a
    /// counterexample.
    reads_memory: bool,
    /// Either side calls out: a `Sat` model then picks return values no
    /// callee may produce, which is not a counterexample either.
    makes_calls: bool,
}

fn format_failure_evidence(detail: impl Into<String>) -> ValidationEvidence {
    ValidationEvidence::none(detail)
}

#[allow(clippy::too_many_arguments)]
fn inconclusive_report(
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
fn unsupported_report(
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

fn inconclusive_err(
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

fn unsupported_err(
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

fn validate_abi_signature(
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

fn validate_side_bindings<F>(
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

struct PreparedInputDomain {
    param_specs: Vec<ParamSpec>,
    param_vars: Vec<SymExpr>,
    param_correspondences: Vec<ParamCorrespondence>,
    pre_ret_bits: u32,
    pre_ret_signed: bool,
    hir_ret_bits: u32,
    hir_ret_signed: bool,
    prehir_return_type: NirType,
    hir_return_type: NirType,
    assumptions: Vec<ValidationAssumption>,
}

fn prepare_input_domain(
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

fn map_lowering_error(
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

fn bool_const(val: bool) -> SymExpr {
    SymExpr::Const {
        val: u64::from(val),
        size: 1,
    }
}

fn is_bool_const(expr: &SymExpr) -> Option<bool> {
    match expr {
        SymExpr::Const { val, size: 1 } => Some(*val != 0),
        _ => None,
    }
}

fn bool_not(a: &SymExpr) -> SymExpr {
    match is_bool_const(a) {
        Some(v) => bool_const(!v),
        None => SymExpr::new_not(a.clone()),
    }
}

fn bool_and(a: &SymExpr, b: &SymExpr) -> SymExpr {
    match (is_bool_const(a), is_bool_const(b)) {
        (Some(false), _) | (_, Some(false)) => bool_const(false),
        (Some(true), _) => b.clone(),
        (_, Some(true)) => a.clone(),
        _ => SymExpr::Ite {
            cond: Box::new(a.clone()),
            t: Box::new(b.clone()),
            f: Box::new(bool_const(false)),
        },
    }
}

fn bool_or(a: &SymExpr, b: &SymExpr) -> SymExpr {
    match (is_bool_const(a), is_bool_const(b)) {
        (Some(true), _) | (_, Some(true)) => bool_const(true),
        (Some(false), _) => b.clone(),
        (_, Some(false)) => a.clone(),
        _ => SymExpr::Ite {
            cond: Box::new(a.clone()),
            t: Box::new(bool_const(true)),
            f: Box::new(b.clone()),
        },
    }
}

/// Every read HIR makes must be one PreHIR makes on the same input: the same
/// width at the same address, on an input where PreHIR's read happens too.
///
/// Return values alone cannot see a read HIR adds. `if (p == 0) return 0;
/// return *p;` and `t = *p; if (p == 0) return 0; return t;` return the same
/// value on every input, but the second reads through a null pointer the
/// first never touches, so the machine faults where PreHIR does not. A read
/// HIR drops is no such problem: it can only make HIR fault less.
///
/// `Err` carries the reason the obligation is not discharged; a solver
/// `Unknown` or error is not discharged either.
fn check_reads_contained<F>(
    reads: &SideReads,
    domain: Option<&SymExpr>,
    run_sat: &mut F,
) -> Result<(), String>
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let domain = domain.cloned().unwrap_or_else(|| bool_const(true));
    for (n, read) in reads.hir.iter().enumerate() {
        // The same read, guard and all, needs no solver.
        if reads.prehir.contains(read) {
            continue;
        }
        let mut made_by_prehir = bool_const(false);
        // A read after a different number of calls reads another epoch of
        // memory, so it is never the same read.
        for pre in reads
            .prehir
            .iter()
            .filter(|pre| pre.bits == read.bits && pre.epoch == read.epoch)
        {
            let same_place = SymExpr::new_eq(pre.address.clone(), read.address.clone());
            made_by_prehir = bool_or(&made_by_prehir, &bool_and(&pre.guard, &same_place));
        }
        let uncovered = bool_and(&bool_and(&domain, &read.guard), &bool_not(&made_by_prehir));
        let query = SymExpr::new_eq(uncovered, bool_const(true));
        let bits = read.bits;
        match run_sat(&query) {
            Ok(SatResult::Unsat) => {}
            Ok(SatResult::Sat) => {
                return Err(format!(
                    "HIR read {n} ({bits}-bit) happens on inputs where PreHIR makes no {bits}-bit \
                     read at that address -- HIR may read memory the machine code does not"
                ));
            }
            Ok(SatResult::Unknown) => {
                return Err(format!(
                    "solver returned Unknown checking that HIR read {n} ({bits}-bit) is one \
                     PreHIR makes"
                ));
            }
            Err(err) => {
                return Err(format!(
                    "solver failed checking that HIR read {n} ({bits}-bit) is one PreHIR makes: \
                     {err}"
                ));
            }
        }
    }
    Ok(())
}

/// Path pairs the call-sequence check compares, at most: one disjunct each
/// in a single query.
const MAX_CALL_SEQUENCE_PAIRS: usize = 4096;

/// Where two call sequences can differ: `true` when their shapes differ
/// (length, a target, an argument count or width), otherwise the disjunction
/// of their argument inequalities -- `None` when that is empty, i.e. the
/// sequences are the same terms.
fn call_sequence_mismatch(pre: &[SymbolicCall], hir: &[SymbolicCall]) -> Option<SymExpr> {
    if pre.len() != hir.len() {
        return Some(bool_const(true));
    }
    let mut mismatch: Option<SymExpr> = None;
    for (a, b) in pre.iter().zip(hir) {
        if a.target != b.target || a.args.len() != b.args.len() {
            return Some(bool_const(true));
        }
        for (x, y) in a.args.iter().zip(&b.args) {
            if x == y {
                continue;
            }
            // An argument passed at another width is another call: what
            // the callee sees of the wider register is not written in the IR.
            if x.get_bit_width() != y.get_bit_width() {
                return Some(bool_const(true));
            }
            let differs = SymExpr::new_neq(x.clone(), y.clone());
            mismatch = Some(match mismatch {
                Some(m) => bool_or(&m, &differs),
                None => differs,
            });
        }
    }
    mismatch
}

/// Prove that on every input both sides make the same calls, in the same
/// order, with the same arguments: no pair of a PreHIR path and an HIR path
/// both taken on one input differs in its call sequence.
///
/// This is what lets the `k`th call's value be one variable both sides share
/// ([`crate::lower_sym::CallValues`]). By induction on `k`: on a real
/// input, the two executions agree up to their `k`th call, which is then the
/// same call made in the same state, so it returns the same value to both --
/// a value the query ranges over, as it ranges over every value.
///
/// `Ok` is the number of calls the longest path makes; `Err` the reason the
/// obligation is not discharged.
fn check_call_sequences_agree<F>(
    prehir: &LoweredFunctionPaths,
    hir: &LoweredFunctionPaths,
    domain: Option<&SymExpr>,
    run_sat: &mut F,
) -> Result<usize, String>
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let longest = prehir
        .leaves
        .iter()
        .chain(&hir.leaves)
        .map(|leaf| leaf.calls.len())
        .max()
        .unwrap_or(0);
    if longest == 0 {
        return Ok(0);
    }
    let pairs = prehir.leaves.len() * hir.leaves.len();
    if pairs > MAX_CALL_SEQUENCE_PAIRS {
        return Err(format!(
            "{pairs} PreHIR/HIR path pairs to compare call sequences over, more than \
             {MAX_CALL_SEQUENCE_PAIRS}"
        ));
    }
    let mut differs = bool_const(false);
    for pre in &prehir.leaves {
        for post in &hir.leaves {
            if let Some(mismatch) = call_sequence_mismatch(&pre.calls, &post.calls) {
                let both = bool_and(&pre.path_cond, &post.path_cond);
                differs = bool_or(&differs, &bool_and(&both, &mismatch));
            }
        }
    }
    let domain = domain.cloned().unwrap_or_else(|| bool_const(true));
    let query = SymExpr::new_eq(bool_and(&domain, &differs), bool_const(true));
    match run_sat(&query) {
        Ok(SatResult::Unsat) => Ok(longest),
        Ok(SatResult::Sat) => Err(
            "PreHIR and HIR may make different calls (a target, the order, or an argument) on \
             some input"
                .to_string(),
        ),
        Ok(SatResult::Unknown) => {
            Err("solver returned Unknown comparing the two sides' calls".to_string())
        }
        Err(err) => Err(format!(
            "solver failed comparing the two sides' calls: {err}"
        )),
    }
}

/// Tree-visit bound for the symbolic tier's solver queries.
///
/// A return query is a path-condition ITE chain: every leaf's predicate repeats
/// its prefix, so the *tree* (what validation and lowering walk) grows with the
/// square of the leaf count even though its hash-consed DAG stays linear.
/// Measured on a chain of structurally different PreHIR/HIR bodies: 512 leaves
/// = 2.36M visits (6.6k unique DAG nodes, 11.5k AIG nodes), 1024 leaves = 9.4M
/// (13.3k, 23.5k). The solver's expression-depth limit (2048, two levels per
/// leaf of an ITE chain) stops such chains at about 1000 leaves regardless, so
/// 16M is roughly twice the largest query the tier can build. The unique-node
/// and AIG bounds stay at their defaults (250k / 2M): those queries use under
/// 2% of them.
const SYMBOLIC_QUERY_EXPR_VISITS: usize = 16_000_000;

/// A solver bounded for the symbolic tier's queries (see
/// [`SYMBOLIC_QUERY_EXPR_VISITS`]).
fn symbolic_query_solver() -> Solver {
    let mut solver = Solver::new();
    let defaults = fission_solver::aig::LoweringBudget::default();
    solver.set_lowering_budget(fission_solver::aig::LoweringBudget {
        max_expr_visits: SYMBOLIC_QUERY_EXPR_VISITS,
        ..defaults
    });
    solver
}

fn default_solver_sat(constraint: &SymExpr) -> Result<SatResult, String> {
    let mut solver = symbolic_query_solver();
    solver.assert(constraint.clone());
    solver.check_sat().map_err(|err| err.to_string())
}

fn check_side_path_obligations_with_runner<F>(
    side: &str,
    paths: &LoweredFunctionPaths,
    domain: Option<&SymExpr>,
    options: SymbolicVerificationOptions,
    from_ast_lowering: bool,
    run_sat: &mut F,
) -> SidePathObligationReport
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let mut void_return_count = 0usize;
    let mut fallthrough_count = 0usize;
    let mut unresolved_goto_count = 0usize;
    let mut cyclic_goto_count = 0usize;
    let mut nonreturning_count = 0usize;
    let mut fault_count = 0usize;
    let mut unsupported_count = 0usize;
    let mut return_leaves: Vec<(&SymExpr, &SymExpr)> = Vec::new();

    for leaf in &paths.leaves {
        match &leaf.exit {
            SymbolicExitKind::ReturnValue(val) => return_leaves.push((&leaf.path_cond, val)),
            SymbolicExitKind::VoidReturn => void_return_count += 1,
            SymbolicExitKind::Fallthrough => fallthrough_count += 1,
            SymbolicExitKind::UnresolvedGoto(_) => unresolved_goto_count += 1,
            SymbolicExitKind::CyclicGoto(_) => cyclic_goto_count += 1,
            SymbolicExitKind::NonReturning(_) => nonreturning_count += 1,
            SymbolicExitKind::Fault(_) => fault_count += 1,
            SymbolicExitKind::Unsupported(_) => unsupported_count += 1,
        }
    }

    let total_leaves = paths.leaves.len();
    let return_leaf_count = return_leaves.len();
    let complete_exit_modeling = if total_leaves == 0 {
        ObligationStatus::Failed {
            detail: format!("{side} explored zero paths"),
        }
    } else if return_leaf_count != total_leaves {
        ObligationStatus::Failed {
            detail: format!(
                "{side} has non-value exits (void={void_return_count}, fallthrough={fallthrough_count}, \
                 unresolved_goto={unresolved_goto_count}, cyclic_goto={cyclic_goto_count}, \
                 nonreturning={nonreturning_count}, fault={fault_count}, unsupported={unsupported_count})"
            ),
        }
    } else {
        let mut shape_err = None;
        let expected_bits = return_leaves[0].1.get_bit_width();
        if !(1..=64).contains(&expected_bits) {
            shape_err = Some(format!(
                "{side} return leaf has unsupported {expected_bits}-bit width"
            ));
        } else {
            for (cond, val) in &return_leaves {
                if cond.get_sort() != Sort::BitVector(1) {
                    shape_err = Some(format!(
                        "{side} path predicate must have 1-bit bitvector sort, got {:?}",
                        cond.get_sort()
                    ));
                    break;
                }
                let val_bits = val.get_bit_width();
                if val_bits != expected_bits {
                    shape_err = Some(format!(
                        "{side} return branches produce mismatched widths ({val_bits}-bit vs {expected_bits}-bit)"
                    ));
                    break;
                }
            }
        }
        match shape_err {
            Some(detail) => ObligationStatus::Failed { detail },
            None => ObligationStatus::Discharged,
        }
    };

    if !complete_exit_modeling.is_discharged() {
        let detail = format!("{side} exits are incomplete; coverage/exclusivity not discharged");
        return SidePathObligationReport {
            total_leaves,
            return_leaf_count,
            void_return_count,
            fallthrough_count,
            unresolved_goto_count,
            cyclic_goto_count,
            nonreturning_count,
            fault_count,
            unsupported_count,
            explored_steps: paths.explored_steps,
            budget_limit: paths.budget_limit,
            complete_exit_modeling,
            path_coverage: ObligationStatus::Failed {
                detail: detail.clone(),
            },
            path_exclusivity: ObligationStatus::Failed { detail },
            overlap_value_consistency: None,
            reachable_leaf_count: None,
            unreachable_leaf_count: None,
            leaf_reachability: None,
        };
    }

    let effective_domain = domain.cloned().unwrap_or_else(|| bool_const(true));

    let (path_coverage, path_exclusivity, overlap_value_consistency) = if from_ast_lowering
        && !options.solver_check_lowered_paths
    {
        // Every `If` forks on `c` / `!c` under the same prefix and `Goto`/`Block`
        // keep the prefix, so lowered leaves partition the domain: no solver
        // query is needed (the solver check is opt-in, see the option docs).
        (
            ObligationStatus::DischargedByConstruction,
            ObligationStatus::DischargedByConstruction,
            None,
        )
    } else if return_leaf_count > options.max_solver_checked_leaves {
        let detail = format!(
            "{side} return leaf count ({return_leaf_count}) exceeds obligation check budget ({})",
            options.max_solver_checked_leaves
        );
        (
            ObligationStatus::SkippedBudget {
                detail: detail.clone(),
            },
            ObligationStatus::SkippedBudget { detail },
            None,
        )
    } else {
        // Single O(n) linear pass building union (`seen`) and pairwise overlap
        // (`overlap`) circuits over the return-leaf path predicates.
        let mut seen = bool_const(false);
        let mut overlap = bool_const(false);
        for (cond, _) in &return_leaves {
            overlap = bool_or(&overlap, &bool_and(&seen, cond));
            seen = bool_or(&seen, cond);
        }

        let not_covered = bool_and(&effective_domain, &bool_not(&seen));
        let coverage_query = SymExpr::new_eq(not_covered, bool_const(true));
        let path_coverage = match run_sat(&coverage_query) {
            Ok(SatResult::Unsat) => ObligationStatus::Discharged,
            Ok(SatResult::Sat) => ObligationStatus::Failed {
                detail: format!("{side} path predicates fail to cover the input domain"),
            },
            Ok(SatResult::Unknown) => ObligationStatus::Unknown {
                detail: format!("{side} path-coverage check returned solver Unknown"),
            },
            Err(err) => ObligationStatus::Unknown {
                detail: format!("{side} path-coverage solver check failed: {err}"),
            },
        };

        let overlap_in_domain = bool_and(&effective_domain, &overlap);
        let overlap_query = SymExpr::new_eq(overlap_in_domain, bool_const(true));
        let (path_exclusivity, overlap_value_consistency) = match run_sat(&overlap_query) {
            Ok(SatResult::Unsat) => (ObligationStatus::Discharged, None),
            Ok(SatResult::Sat) => {
                let mut has_val = bool_const(false);
                let mut first_val = return_leaves[0].1.clone();
                let mut conflict = bool_const(false);
                for (cond, val) in &return_leaves {
                    let neq = SymExpr::new_neq(first_val.clone(), (*val).clone());
                    conflict = bool_or(&conflict, &bool_and(&has_val, &bool_and(cond, &neq)));
                    let take_first = bool_and(&bool_not(&has_val), cond);
                    first_val = match is_bool_const(&take_first) {
                        Some(true) => (*val).clone(),
                        Some(false) => first_val,
                        None => SymExpr::Ite {
                            cond: Box::new(take_first),
                            t: Box::new((*val).clone()),
                            f: Box::new(first_val),
                        },
                    };
                    has_val = bool_or(&has_val, cond);
                }
                let conflict_in_domain = bool_and(&effective_domain, &conflict);
                let conflict_query = SymExpr::new_eq(conflict_in_domain, bool_const(true));
                let consistency = match run_sat(&conflict_query) {
                    Ok(SatResult::Unsat) => ObligationStatus::Discharged,
                    Ok(SatResult::Sat) => ObligationStatus::Failed {
                        detail: format!(
                            "{side} overlapping path predicates produce conflicting return values"
                        ),
                    },
                    Ok(SatResult::Unknown) => ObligationStatus::Unknown {
                        detail: format!("{side} overlap-consistency check returned solver Unknown"),
                    },
                    Err(err) => ObligationStatus::Unknown {
                        detail: format!("{side} overlap-consistency solver check failed: {err}"),
                    },
                };
                (
                    ObligationStatus::Failed {
                        detail: format!(
                            "{side} path predicates overlap on at least one in-domain input"
                        ),
                    },
                    Some(consistency),
                )
            }
            Ok(SatResult::Unknown) => (
                ObligationStatus::Unknown {
                    detail: format!("{side} path-exclusivity check returned solver Unknown"),
                },
                None,
            ),
            Err(err) => (
                ObligationStatus::Unknown {
                    detail: format!("{side} path-exclusivity solver check failed: {err}"),
                },
                None,
            ),
        };

        (path_coverage, path_exclusivity, overlap_value_consistency)
    };

    let (reachable_leaf_count, unreachable_leaf_count, leaf_reachability) = if !options
        .check_leaf_reachability
    {
        (None, None, None)
    } else if return_leaf_count > options.max_leaf_reachability_checks {
        (
            None,
            None,
            Some(ObligationStatus::SkippedBudget {
                detail: format!(
                    "{side} leaf reachability count ({return_leaf_count}) exceeds budget ({})",
                    options.max_leaf_reachability_checks
                ),
            }),
        )
    } else {
        let mut reachable = 0usize;
        let mut unreachable = 0usize;
        let mut unknown_detail = None;
        for (cond, _) in &return_leaves {
            let leaf_q = SymExpr::new_eq(bool_and(&effective_domain, cond), bool_const(true));
            match run_sat(&leaf_q) {
                Ok(SatResult::Sat) => reachable += 1,
                Ok(SatResult::Unsat) => unreachable += 1,
                Ok(SatResult::Unknown) => {
                    unknown_detail = Some(format!(
                        "{side} leaf reachability check returned solver Unknown"
                    ));
                    break;
                }
                Err(err) => {
                    unknown_detail = Some(format!("{side} leaf reachability check failed: {err}"));
                    break;
                }
            }
        }
        match unknown_detail {
            Some(detail) => (
                Some(reachable),
                Some(unreachable),
                Some(ObligationStatus::Unknown { detail }),
            ),
            None => (
                Some(reachable),
                Some(unreachable),
                Some(ObligationStatus::Discharged),
            ),
        }
    };

    SidePathObligationReport {
        total_leaves,
        return_leaf_count,
        void_return_count,
        fallthrough_count,
        unresolved_goto_count,
        cyclic_goto_count,
        nonreturning_count,
        fault_count,
        unsupported_count,
        explored_steps: paths.explored_steps,
        budget_limit: paths.budget_limit,
        complete_exit_modeling,
        path_coverage,
        path_exclusivity,
        overlap_value_consistency,
        reachable_leaf_count,
        unreachable_leaf_count,
        leaf_reachability,
    }
}

/// Evaluate structural exit completeness, domain coverage, path exclusivity,
/// overlap consistency, and opt-in leaf reachability for one lowered function.
///
/// `paths` are treated as untrusted: coverage and exclusivity are always
/// checked by the solver (bounded by `max_solver_checked_leaves`).
#[must_use]
pub fn check_side_path_obligations(
    side: &str,
    paths: &LoweredFunctionPaths,
    domain: Option<&SymExpr>,
    options: SymbolicVerificationOptions,
) -> SidePathObligationReport {
    let mut runner = default_solver_sat;
    // The caller's paths carry no provenance, so nothing is trusted by construction.
    check_side_path_obligations_with_runner(side, paths, domain, options, false, &mut runner)
}

fn side_exclusivity_discharged(report: &SidePathObligationReport, policy: OverlapPolicy) -> bool {
    match &report.path_exclusivity {
        ObligationStatus::Discharged | ObligationStatus::DischargedByConstruction => true,
        ObligationStatus::Failed { .. } => {
            policy == OverlapPolicy::AllowConsistentOverlap
                && matches!(
                    &report.overlap_value_consistency,
                    Some(status) if status.is_discharged()
                )
        }
        ObligationStatus::Unknown { .. } | ObligationStatus::SkippedBudget { .. } => false,
    }
}

fn side_obligations_discharged(report: &SidePathObligationReport, policy: OverlapPolicy) -> bool {
    let reachability_ok = match &report.leaf_reachability {
        None => true,
        Some(status) => status.is_discharged(),
    };
    report.complete_exit_modeling.is_discharged()
        && report.path_coverage.is_discharged()
        && side_exclusivity_discharged(report, policy)
        && reachability_ok
}

fn check_domain_non_vacuity_with_runner<F>(
    param_specs: &[ParamSpec],
    domain: Option<&SymbolicDomainAssumption>,
    run_sat: &mut F,
) -> (ObligationStatus, DomainNonVacuityStatus, Option<String>)
where
    F: FnMut(&SymExpr) -> Result<SatResult, String>,
{
    let Some(domain) = domain else {
        return (
            ObligationStatus::DischargedByConstruction,
            DomainNonVacuityStatus::UnconstrainedNonEmpty,
            None,
        );
    };

    if domain.predicate.get_sort() != Sort::BitVector(1) {
        let detail = format!(
            "domain assumption '{}' must have 1-bit bitvector sort, got {:?}",
            domain.description,
            domain.predicate.get_sort()
        );
        return (
            ObligationStatus::Failed {
                detail: detail.clone(),
            },
            DomainNonVacuityStatus::Unproved {
                description: domain.description.clone(),
                detail: detail.clone(),
            },
            Some(detail),
        );
    }

    let known_vars: HashMap<SymNodeId, u32> = param_specs
        .iter()
        .map(|spec| (spec.var_id, spec.width_bits))
        .collect();
    let mut foreign_var = None;
    domain.predicate.visit_preorder(&mut |expr| {
        if foreign_var.is_none()
            && let SymExpr::Var { id, name, .. } = expr
            && !known_vars.contains_key(id)
        {
            foreign_var = Some(format!(
                "domain assumption '{}' references unbound variable '{name}' (id={id})",
                domain.description
            ));
        }
    });
    if let Some(detail) = foreign_var {
        return (
            ObligationStatus::Failed {
                detail: detail.clone(),
            },
            DomainNonVacuityStatus::Unproved {
                description: domain.description.clone(),
                detail: detail.clone(),
            },
            Some(detail),
        );
    }

    let sat_query = SymExpr::new_eq(domain.predicate.clone(), bool_const(true));
    match run_sat(&sat_query) {
        Ok(SatResult::Sat) => (
            ObligationStatus::Discharged,
            DomainNonVacuityStatus::ConstrainedSatisfiable {
                description: domain.description.clone(),
            },
            None,
        ),
        Ok(SatResult::Unsat) => {
            let detail = format!(
                "domain assumption '{}' is contradictory/unsatisfiable; rejecting vacuous equivalence",
                domain.description
            );
            (
                ObligationStatus::Failed {
                    detail: detail.clone(),
                },
                DomainNonVacuityStatus::VacuousContradictory {
                    description: domain.description.clone(),
                },
                Some(detail),
            )
        }
        Ok(SatResult::Unknown) => {
            let detail = format!(
                "domain non-vacuity check for '{}' returned solver Unknown",
                domain.description
            );
            (
                ObligationStatus::Unknown {
                    detail: detail.clone(),
                },
                DomainNonVacuityStatus::Unproved {
                    description: domain.description.clone(),
                    detail: detail.clone(),
                },
                Some(detail),
            )
        }
        Err(err) => {
            let detail = format!(
                "domain non-vacuity check for '{}' failed: {err}",
                domain.description
            );
            (
                ObligationStatus::Unknown {
                    detail: detail.clone(),
                },
                DomainNonVacuityStatus::Unproved {
                    description: domain.description.clone(),
                    detail: detail.clone(),
                },
                Some(detail),
            )
        }
    }
}

fn side_has_budget_skip(report: &SidePathObligationReport) -> Option<String> {
    if let ObligationStatus::SkippedBudget { detail } = &report.path_coverage {
        return Some(detail.clone());
    }
    if let ObligationStatus::SkippedBudget { detail } = &report.path_exclusivity {
        return Some(detail.clone());
    }
    if let Some(ObligationStatus::SkippedBudget { detail }) = &report.overlap_value_consistency {
        return Some(detail.clone());
    }
    if let Some(ObligationStatus::SkippedBudget { detail }) = &report.leaf_reachability {
        return Some(detail.clone());
    }
    None
}

fn summarize_obligation_failure(obligations: &SymbolicPathObligationReport) -> String {
    if !obligations.domain_non_vacuity.is_discharged() {
        match &obligations.domain_non_vacuity {
            ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail } => return detail.clone(),
            ObligationStatus::Discharged | ObligationStatus::DischargedByConstruction => {}
        }
    }
    for side in [&obligations.prehir, &obligations.hir] {
        for status in [&side.complete_exit_modeling, &side.path_coverage] {
            if let ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail } = status
            {
                return detail.clone();
            }
        }
        if let Some(
            ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail },
        ) = &side.overlap_value_consistency
        {
            return detail.clone();
        }
        if let ObligationStatus::Failed { detail }
        | ObligationStatus::Unknown { detail }
        | ObligationStatus::SkippedBudget { detail } = &side.path_exclusivity
        {
            return detail.clone();
        }
        if let Some(
            ObligationStatus::Failed { detail }
            | ObligationStatus::Unknown { detail }
            | ObligationStatus::SkippedBudget { detail },
        ) = &side.leaf_reachability
        {
            return detail.clone();
        }
    }
    "symbolic path obligations were not discharged".to_string()
}

/// Where a [`LoweredFunctionPaths`] pair came from, which decides whether its
/// coverage/exclusivity may be taken by construction and whether it can back a
/// proof at all.
enum PathProvenance {
    /// Produced by this crate's AST lowering of exactly the bodies being compared.
    AstLowered,
    /// Supplied by a caller and NOT shown to be the lowering of the bodies. The
    /// path obligations are still solver-checked and reported, but the paths can
    /// never support an equivalence verdict: nothing ties their return values to
    /// the function bodies.
    Unverified(String),
}

#[allow(clippy::too_many_arguments)]
fn evaluate_lowered_paths_with_runner<F>(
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

fn solve_prepared_symbolic_query(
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

/// Check whether `prehir` and `hir` compute the same return value for every
/// input, for the symbolic tier's modeled subset (see [`crate::lower_sym`]'s
/// scope notes -- acyclic, `Bool`/`Int` only, no `Div`/`Mod`).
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
struct SideReads {
    prehir: Vec<MemoryRead>,
    hir: Vec<MemoryRead>,
}

impl SideReads {
    fn any(&self) -> bool {
        !self.prehir.is_empty() || !self.hir.is_empty()
    }
}

/// Lower both bodies over the shared parameter variables in `domain_info`,
/// reading `memory` when given.
fn lower_both_sides(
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

#[allow(clippy::too_many_arguments)]
fn build_return_inequality(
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

fn signed_label(signed: bool) -> &'static str {
    if signed { "signed" } else { "unsigned" }
}

fn incompatible_input_domain_reason(corr: &SymbolicInputCorrespondence) -> Option<String> {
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

fn validate_solver_witness_report<F>(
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

fn compare_concrete_returns(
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

fn mask_bv(bits: u32) -> u64 {
    match bits {
        0 => 0,
        1..=63 => (1u64 << bits) - 1,
        _ => u64::MAX,
    }
}

fn fits_bits(val: u64, width_bits: u32) -> bool {
    width_bits >= 64 || (val >> width_bits) == 0
}

fn sext_i128(val: u64, bits: u32) -> i128 {
    match bits {
        0 => 0,
        1..=63 => {
            let masked = val & mask_bv(bits);
            let sign_bit = 1u64 << (bits - 1);
            if masked & sign_bit == 0 {
                i128::from(masked)
            } else {
                i128::from(masked) - (1i128 << bits)
            }
        }
        _ => i128::from(val as i64),
    }
}

fn as_math_int(raw: u64, bits: u32, signed: bool) -> i128 {
    if signed {
        sext_i128(raw, bits)
    } else {
        i128::from(raw & mask_bv(bits))
    }
}

fn widen_bv(raw: u64, from_bits: u32, to_bits: u32, signed: bool) -> u64 {
    let narrow = raw & mask_bv(from_bits);
    let widened = if signed && from_bits > 0 && from_bits < to_bits {
        sext_i128(narrow, from_bits) as u64
    } else {
        narrow
    };
    widened & mask_bv(to_bits)
}

pub(crate) fn eval_sym_bv(expr: &SymExpr, env: &HashMap<SymNodeId, u64>) -> Result<u64, String> {
    let width = expr.get_bit_width();
    if !(1..=64).contains(&width) {
        return Err(format!(
            "unsupported {width}-bit expression during witness evaluation"
        ));
    }
    let mask = mask_bv(width);
    let value = match expr {
        SymExpr::Const { val, size } => val & mask_bv(*size),
        SymExpr::Var {
            id,
            name,
            sort: Sort::BitVector(bits),
        } => {
            let val = env.get(id).copied().ok_or_else(|| {
                format!("witness evaluation missing parameter '{name}' (id={id})")
            })?;
            val & mask_bv(*bits)
        }
        SymExpr::Add(a, b) => eval_sym_bv(a, env)?.wrapping_add(eval_sym_bv(b, env)?),
        SymExpr::Sub(a, b) => eval_sym_bv(a, env)?.wrapping_sub(eval_sym_bv(b, env)?),
        SymExpr::Mul(a, b) => eval_sym_bv(a, env)?.wrapping_mul(eval_sym_bv(b, env)?),
        SymExpr::Udiv(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r == 0 { mask } else { l / r }
        }
        SymExpr::Urem(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r == 0 { l } else { l % r }
        }
        SymExpr::And(a, b) => eval_sym_bv(a, env)? & eval_sym_bv(b, env)?,
        SymExpr::Or(a, b) => eval_sym_bv(a, env)? | eval_sym_bv(b, env)?,
        SymExpr::Xor(a, b) => eval_sym_bv(a, env)? ^ eval_sym_bv(b, env)?,
        SymExpr::Shl(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r >= u64::from(width) {
                0
            } else {
                l.wrapping_shl(r as u32)
            }
        }
        SymExpr::Lshr(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r >= u64::from(width) {
                0
            } else {
                l >> (r as u32)
            }
        }
        SymExpr::Ashr(a, b) => {
            let l = sext_i128(eval_sym_bv(a, env)?, width);
            let r = eval_sym_bv(b, env)?;
            if r >= u64::from(width) {
                if l < 0 { mask } else { 0 }
            } else {
                (l >> (r as u32)) as u64
            }
        }
        SymExpr::Eq(a, b) => u64::from(eval_sym_bv(a, env)? == eval_sym_bv(b, env)?),
        SymExpr::Neq(a, b) => u64::from(eval_sym_bv(a, env)? != eval_sym_bv(b, env)?),
        SymExpr::Ult(a, b) => u64::from(eval_sym_bv(a, env)? < eval_sym_bv(b, env)?),
        SymExpr::Ule(a, b) => u64::from(eval_sym_bv(a, env)? <= eval_sym_bv(b, env)?),
        SymExpr::Slt(a, b) => {
            let w = a.get_bit_width().max(b.get_bit_width());
            u64::from(sext_i128(eval_sym_bv(a, env)?, w) < sext_i128(eval_sym_bv(b, env)?, w))
        }
        SymExpr::Sle(a, b) => {
            let w = a.get_bit_width().max(b.get_bit_width());
            u64::from(sext_i128(eval_sym_bv(a, env)?, w) <= sext_i128(eval_sym_bv(b, env)?, w))
        }
        SymExpr::Sgt(a, b) => {
            let w = a.get_bit_width().max(b.get_bit_width());
            u64::from(sext_i128(eval_sym_bv(a, env)?, w) > sext_i128(eval_sym_bv(b, env)?, w))
        }
        SymExpr::Ite { cond, t, f } => {
            if eval_sym_bv(cond, env)? != 0 {
                eval_sym_bv(t, env)?
            } else {
                eval_sym_bv(f, env)?
            }
        }
        SymExpr::Extract { expr, lsb, size } => {
            let inner = eval_sym_bv(expr, env)?;
            if *lsb >= 64 {
                0
            } else {
                (inner >> *lsb) & mask_bv(*size)
            }
        }
        SymExpr::Concat(high, low) => {
            let low_w = low.get_bit_width();
            let hi_v = eval_sym_bv(high, env)?;
            let lo_v = eval_sym_bv(low, env)?;
            if low_w >= 64 {
                lo_v
            } else {
                (hi_v << low_w) | lo_v
            }
        }
        other => {
            return Err(format!(
                "unsupported symbolic operator during witness verification: {other:?}"
            ));
        }
    };
    Ok(value & mask)
}

fn checked_sym_bits(
    e: &SymExpr,
    assumptions: Vec<ValidationAssumption>,
) -> Result<u32, Box<SymbolicEquivalenceReport>> {
    match e.get_sort() {
        Sort::BitVector(bits) if (1..=64).contains(&bits) => Ok(bits),
        Sort::BitVector(bits) => Err(unsupported_err(
            None,
            assumptions,
            UnsupportedReason::UnsupportedType("symbolic tier supports 1..=64-bit integers only"),
            format!("lowered expression has unsupported {bits}-bit width"),
        )),
        other => Err(unsupported_err(
            None,
            assumptions,
            UnsupportedReason::UnsupportedType(
                "symbolic tier requires bitvector sorts on proof paths",
            ),
            format!("lowered expression has non-bitvector sort {other:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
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
        let different =
            check_symbolic_equivalence(&prehir_returning(-1, 8), &hir_returning(255, 32));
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
    fn constrained_missing_and_invalid_models_become_inconclusive_while_free_params_zero_complete()
    {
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
            let query =
                match prepare_symbolic_query(&prehir, &hir, ReturnComparisonMode::LanguageValue) {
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
        let query7 =
            match prepare_symbolic_query(&prehir7, &hir7, ReturnComparisonMode::LanguageValue) {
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
        use super::{
            SymbolicOutcome, check_symbolic_equivalence_report, symbolic_ast_return_scope,
        };
        use crate::product::ValidationVerdict;
        use fission_midend_core::CallingConvention;
        use fission_midend_core::ir::{
            HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBindingOrigin,
        };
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
        let signedness_report =
            check_symbolic_equivalence_report(&pre_signed_add, &hir_unsigned_add);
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
        use fission_midend_core::ir::{
            HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBindingOrigin,
        };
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
}
