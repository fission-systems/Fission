//! Public data types and report structs of the symbolic tier.

use super::*;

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
        return_bits: None,
        exit_kind: false,
        callee_saved: false,
        live_out_locations: Vec::new(),
        memory_ranges: Vec::new(),
        calls: CallObservation::Ignored,
        memory_comparison: None,
        call_comparison: None,
        traps: false,
        unsupported_effects: Vec::new(),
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
