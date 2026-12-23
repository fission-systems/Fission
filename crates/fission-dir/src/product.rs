//! Shared assurance and observation contracts for P-code-rooted verification.
//!
//! [`PcodeFoundation`] identifies the validated P-code function checked by
//! verification backends, and [`AssuranceReport`] records the resulting
//! [`ValidationVerdict`] and evidence strength.

use std::hash::{Hash, Hasher};

use fission_pcode_ir::{PcodeFunction, PcodeValidationError, ValidatedPcodeFunction, Varnode};

/// Version of the canonical byte stream used for [`FoundationIdentity::digest`].
pub const FOUNDATION_IDENTITY_VERSION: u32 = 1;

/// Stable identity of the exact validated P-code function used as the oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FoundationIdentity {
    pub model_version: u32,
    pub function_address: u64,
    pub block_count: u32,
    pub op_count: u32,
    pub digest: u64,
}

/// Immutable, shape-validated P-code admitted to the DIR pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcodeFoundation {
    identity: FoundationIdentity,
    pcode: ValidatedPcodeFunction,
}

impl PcodeFoundation {
    pub fn new(function_address: u64, pcode: PcodeFunction) -> Result<Self, PcodeValidationError> {
        Ok(Self::from_validated(
            function_address,
            pcode.into_validated()?,
        ))
    }

    #[must_use]
    pub fn from_validated(function_address: u64, pcode: ValidatedPcodeFunction) -> Self {
        let identity = foundation_identity(function_address, pcode.as_raw());
        Self { identity, pcode }
    }

    #[must_use]
    pub fn identity(&self) -> FoundationIdentity {
        self.identity
    }

    #[must_use]
    pub fn pcode(&self) -> &ValidatedPcodeFunction {
        &self.pcode
    }

    #[must_use]
    pub fn into_pcode(self) -> ValidatedPcodeFunction {
        self.pcode
    }
}

/// A typed register, temporary, or other non-memory location visible at exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObservedLocation {
    pub space_id: u64,
    pub offset: u64,
    pub size: u32,
}

/// A memory interval included in the observational-equivalence contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObservedMemoryRange {
    pub space_id: u64,
    pub start: u64,
    pub length: u64,
}

/// How calls participate in the observable behavior of a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallObservation {
    Ignored,
    OrderOnly,
    TypedEffects,
}

/// How external memory effects are compared in concrete ground-truth checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryComparisonKind {
    /// Final written byte states agree across all addresses outside the audited
    /// private stack frame exclusion, plus the full extent of every frame
    /// object whose address escaped (returned, stored, passed to a callee, or
    /// received as an input) and whose bounds are known. A frame address with
    /// no known bounding object makes the run inconclusive instead of being
    /// compared over a guessed window. Intermediate write order is not
    /// enforced.
    FinalStateOutsideExcludedFrame,
}

impl MemoryComparisonKind {
    /// Whether this comparison observes every intermediate store in order.
    /// Final-state comparison does not: two runs that end with identical bytes
    /// can still differ in write order.
    #[must_use]
    pub const fn observes_intermediate_store_order(self) -> bool {
        false
    }
}

/// How stubbed callee invocations are compared in concrete ground-truth checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallComparisonKind {
    /// Ordered call sequence, instruction sites, and argument widths/values agree.
    OrderedTrace,
}

/// Explicit boundary of what equivalence means for one DIR artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationScope {
    pub return_value: bool,
    /// Width of the compared return value, when the verifier knows it.
    pub return_bits: Option<u32>,
    pub exit_kind: bool,
    /// Whether callee-saved registers are required to be preserved across the
    /// return.
    pub callee_saved: bool,
    pub live_out_locations: Vec<ObservedLocation>,
    pub memory_ranges: Vec<ObservedMemoryRange>,
    pub calls: CallObservation,
    /// Concrete memory comparison policy, when memory is compared.
    pub memory_comparison: Option<MemoryComparisonKind>,
    /// Concrete call comparison policy, when calls are compared.
    pub call_comparison: Option<CallComparisonKind>,
    pub traps: bool,
    /// Effects known to lie outside this observation scope.
    pub unsupported_effects: Vec<String>,
}

impl Default for ObservationScope {
    fn default() -> Self {
        Self {
            return_value: true,
            return_bits: None,
            exit_kind: true,
            callee_saved: false,
            live_out_locations: Vec::new(),
            memory_ranges: Vec::new(),
            calls: CallObservation::TypedEffects,
            memory_comparison: None,
            call_comparison: None,
            traps: true,
            unsupported_effects: Vec::new(),
        }
    }
}

impl ObservationScope {
    /// Observation contract supported by the first P-code-native region
    /// verifier: one live-out value and no implicit control or memory effects.
    #[must_use]
    pub fn location_only(location: ObservedLocation) -> Self {
        Self {
            return_value: false,
            return_bits: None,
            exit_kind: false,
            callee_saved: false,
            live_out_locations: vec![location],
            memory_ranges: Vec::new(),
            calls: CallObservation::Ignored,
            memory_comparison: None,
            call_comparison: None,
            traps: false,
            unsupported_effects: Vec::new(),
        }
    }
}

/// A condition under which verification evidence is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationAssumption {
    pub kind: AssumptionKind,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssumptionKind {
    InputRange,
    Memory,
    ExternalCall,
    CallingConvention,
    Environment,
    LoopBound,
    Other,
}

impl AssumptionKind {
    /// Stable lowercase identifier for serialization and telemetry projections.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputRange => "input_range",
            Self::Memory => "memory",
            Self::ExternalCall => "external_call",
            Self::CallingConvention => "calling_convention",
            Self::Environment => "environment",
            Self::LoopBound => "loop_bound",
            Self::Other => "other",
        }
    }
}

/// Resource bounds applied by concrete/symbolic validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ValidationBudget {
    pub max_paths: Option<u64>,
    pub max_traces: Option<u64>,
    pub max_loop_unroll: Option<u32>,
    pub solver_timeout_ms: Option<u64>,
}

/// An effect that prevented the verifier from making a stronger statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedEffect {
    pub kind: UnresolvedEffectKind,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnresolvedEffectKind {
    ExternalCall,
    IndirectControlFlow,
    MemoryAlias,
    UnsupportedOpcode,
    Environment,
    SolverTimeout,
    PathBudget,
    Other,
}

impl UnresolvedEffectKind {
    /// Stable lowercase identifier for serialization and telemetry projections.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalCall => "external_call",
            Self::IndirectControlFlow => "indirect_control_flow",
            Self::MemoryAlias => "memory_alias",
            Self::UnsupportedOpcode => "unsupported_opcode",
            Self::Environment => "environment",
            Self::SolverTimeout => "solver_timeout",
            Self::PathBudget => "path_budget",
            Self::Other => "other",
        }
    }
}

/// One input/state witness showing an observable difference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirCounterexample {
    pub inputs: Vec<(String, u64)>,
    pub foundation_observation: String,
    pub candidate_observation: String,
}

/// Overall verification outcome reported by a DIR validator backend.
///
/// NOTE: [`ValidationVerdict::Equivalent`] alone does NOT imply a universal
/// mathematical proof. Consumers deciding whether equivalence was universally
/// proved versus only observed on sampled paths or traces MUST inspect
/// [`AssuranceReport::is_proven`], [`AssuranceReport::is_sampled_only`],
/// [`AssuranceReport::band`], or [`AssuranceReport::classification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationVerdict {
    Equivalent,
    Counterexample,
    Inconclusive,
    Unsupported,
}

impl ValidationVerdict {
    /// Stable lowercase identifier for serialization and telemetry projections.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Equivalent => "equivalent",
            Self::Counterexample => "counterexample",
            Self::Inconclusive => "inconclusive",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Strength of positive evidence.  This is separate from the verdict so an
/// `Equivalent` result cannot accidentally erase path/trace bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStrength {
    Universal,
    Conditional,
    BoundedPaths,
    Traces,
    None,
}

impl EvidenceStrength {
    /// Stable lowercase identifier for serialization and telemetry projections.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Universal => "universal",
            Self::Conditional => "conditional",
            Self::BoundedPaths => "bounded_paths",
            Self::Traces => "traces",
            Self::None => "none",
        }
    }
}

/// Evidence and limitations emitted by a verifier backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationEvidence {
    pub strength: EvidenceStrength,
    pub budget: ValidationBudget,
    pub explored_paths: u64,
    pub executed_traces: u64,
    pub assumptions: Vec<ValidationAssumption>,
    pub unresolved_effects: Vec<UnresolvedEffect>,
    pub counterexample: Option<DirCounterexample>,
    pub detail: String,
}

impl ValidationEvidence {
    #[must_use]
    pub fn none(detail: impl Into<String>) -> Self {
        Self {
            strength: EvidenceStrength::None,
            budget: ValidationBudget::default(),
            explored_paths: 0,
            executed_traces: 0,
            assumptions: Vec::new(),
            unresolved_effects: Vec::new(),
            counterexample: None,
            detail: detail.into(),
        }
    }
}

/// User-facing assurance band derived from verdict, evidence, and limitations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssuranceBand {
    Proven,
    ConditionallyProven,
    PathValidated,
    TraceValidated,
    Unverified,
}

impl AssuranceBand {
    /// Stable lowercase identifier for serialization and telemetry projections.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::ConditionallyProven => "conditionally_proven",
            Self::PathValidated => "path_validated",
            Self::TraceValidated => "trace_validated",
            Self::Unverified => "unverified",
        }
    }

    /// True only when equivalence was proved universally with no assumptions
    /// or unresolved effects.
    #[must_use]
    pub const fn is_unconditionally_proven(self) -> bool {
        matches!(self, Self::Proven)
    }

    /// True when equivalence was proved symbolically/universally (either
    /// unconditionally or modulo explicit [`ValidationAssumption`]s), and false
    /// for sampled path/trace agreement or unverified outcomes.
    #[must_use]
    pub const fn is_proven(self) -> bool {
        matches!(self, Self::Proven | Self::ConditionallyProven)
    }

    /// True when positive agreement rests only on bounded paths or concrete
    /// traces rather than a universal proof.
    #[must_use]
    pub const fn is_sampled_only(self) -> bool {
        matches!(self, Self::PathValidated | Self::TraceValidated)
    }

    /// True when positive agreement rests strictly on concrete trace samples
    /// (for example after a symbolic backend returned `Unknown` or failed).
    #[must_use]
    pub const fn is_trace_only(self) -> bool {
        matches!(self, Self::TraceValidated)
    }
}

/// Exhaustive consumer-facing verdict classification distinguishing universal
/// proofs from sampled path/trace agreement and negative/inconclusive outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssuranceClassification {
    UniversallyProven,
    ConditionallyProven,
    PathSampledOnly,
    TraceSampledOnly,
    Refuted,
    Inconclusive,
    Unsupported,
}

impl AssuranceClassification {
    /// Stable lowercase identifier for serialization and telemetry projections.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UniversallyProven => "universally_proven",
            Self::ConditionallyProven => "conditionally_proven",
            Self::PathSampledOnly => "path_sampled_only",
            Self::TraceSampledOnly => "trace_sampled_only",
            Self::Refuted => "refuted",
            Self::Inconclusive => "inconclusive",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AssuranceContractError {
    #[error("equivalent verdict requires positive evidence")]
    EquivalentWithoutPositiveEvidence,
    #[error("non-equivalent verdict cannot carry positive equivalence evidence")]
    PositiveEvidenceWithoutEquivalence,
    #[error("counterexample verdict requires a counterexample witness")]
    MissingCounterexample,
    #[error("only a counterexample verdict may carry a counterexample witness")]
    UnexpectedCounterexample,
    #[error("bounded-path evidence requires at least one explored path")]
    EmptyPathEvidence,
    #[error("trace evidence requires at least one executed trace")]
    EmptyTraceEvidence,
    #[error("universal or conditional proof cannot carry unresolved effects")]
    ProofWithUnresolvedEffects,
}

/// Complete validation statement for one candidate/foundation pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceReport {
    foundation: FoundationIdentity,
    scope: ObservationScope,
    verdict: ValidationVerdict,
    evidence: ValidationEvidence,
}

impl AssuranceReport {
    pub fn new(
        foundation: FoundationIdentity,
        scope: ObservationScope,
        verdict: ValidationVerdict,
        evidence: ValidationEvidence,
    ) -> Result<Self, AssuranceContractError> {
        match (verdict, evidence.strength) {
            (ValidationVerdict::Equivalent, EvidenceStrength::None) => {
                return Err(AssuranceContractError::EquivalentWithoutPositiveEvidence);
            }
            (ValidationVerdict::Equivalent, _) | (_, EvidenceStrength::None) => {}
            (_, _) => return Err(AssuranceContractError::PositiveEvidenceWithoutEquivalence),
        }

        match (verdict, evidence.counterexample.is_some()) {
            (ValidationVerdict::Counterexample, false) => {
                return Err(AssuranceContractError::MissingCounterexample);
            }
            (ValidationVerdict::Counterexample, true) | (_, false) => {}
            (_, true) => return Err(AssuranceContractError::UnexpectedCounterexample),
        }

        if evidence.strength == EvidenceStrength::BoundedPaths && evidence.explored_paths == 0 {
            return Err(AssuranceContractError::EmptyPathEvidence);
        }
        if evidence.strength == EvidenceStrength::Traces && evidence.executed_traces == 0 {
            return Err(AssuranceContractError::EmptyTraceEvidence);
        }
        if matches!(
            evidence.strength,
            EvidenceStrength::Universal | EvidenceStrength::Conditional
        ) && !evidence.unresolved_effects.is_empty()
        {
            return Err(AssuranceContractError::ProofWithUnresolvedEffects);
        }

        Ok(Self {
            foundation,
            scope,
            verdict,
            evidence,
        })
    }

    #[must_use]
    pub fn foundation(&self) -> FoundationIdentity {
        self.foundation
    }

    #[must_use]
    pub fn scope(&self) -> &ObservationScope {
        &self.scope
    }

    /// Raw validator verdict. Prefer [`Self::is_proven`], [`Self::is_sampled_only`],
    /// [`Self::band`], or [`Self::classification`] when deciding whether universal
    /// equivalence was established, because `ValidationVerdict::Equivalent` also
    /// encompasses trace-only and bounded-path agreement.
    #[must_use]
    pub fn verdict(&self) -> ValidationVerdict {
        self.verdict
    }

    #[must_use]
    pub fn evidence(&self) -> &ValidationEvidence {
        &self.evidence
    }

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

    /// Exhaustive consumer-facing classification separating universal proofs from
    /// sampled path/trace agreement and negative/inconclusive verdicts.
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

    /// True only when equivalence was proved universally with no assumptions
    /// or unresolved effects.
    #[must_use]
    pub fn is_unconditionally_proven(&self) -> bool {
        self.band().is_unconditionally_proven()
    }

    /// True when equivalence was proved universally (unconditionally or under
    /// explicit assumptions with no unresolved effects), never for trace-only or
    /// bounded-path agreement.
    #[must_use]
    pub fn is_proven(&self) -> bool {
        self.band().is_proven()
    }

    /// True when equivalence rests only on bounded path or concrete trace
    /// sampling rather than a universal proof.
    #[must_use]
    pub fn is_sampled_only(&self) -> bool {
        self.band().is_sampled_only()
    }

    /// True when equivalence rests strictly on concrete traces (never universal
    /// proof).
    #[must_use]
    pub fn is_trace_only(&self) -> bool {
        self.band().is_trace_only()
    }

    /// True when the verifier produced a confirmed counterexample witness.
    #[must_use]
    pub fn has_counterexample(&self) -> bool {
        self.verdict == ValidationVerdict::Counterexample && self.evidence.counterexample.is_some()
    }
}

fn foundation_identity(function_address: u64, pcode: &PcodeFunction) -> FoundationIdentity {
    let mut hasher = Fnv1a64::default();
    FOUNDATION_IDENTITY_VERSION.hash(&mut hasher);
    function_address.hash(&mut hasher);
    pcode.blocks.len().hash(&mut hasher);

    let mut op_count = 0_u32;
    for block in &pcode.blocks {
        block.index.hash(&mut hasher);
        block.start_address.hash(&mut hasher);
        block.successors.hash(&mut hasher);
        block.ops.len().hash(&mut hasher);
        op_count = op_count.saturating_add(block.ops.len() as u32);

        for op in &block.ops {
            op.seq_num.hash(&mut hasher);
            op.opcode.hash(&mut hasher);
            op.address.hash(&mut hasher);
            hash_varnode(op.output.as_ref(), &mut hasher);
            op.inputs.len().hash(&mut hasher);
            for input in &op.inputs {
                hash_varnode(Some(input), &mut hasher);
            }
            op.asm_mnemonic.hash(&mut hasher);
        }
    }

    FoundationIdentity {
        model_version: FOUNDATION_IDENTITY_VERSION,
        function_address,
        block_count: pcode.blocks.len() as u32,
        op_count,
        digest: hasher.finish(),
    }
}

fn hash_varnode(varnode: Option<&Varnode>, hasher: &mut Fnv1a64) {
    match varnode {
        Some(varnode) => {
            1_u8.hash(hasher);
            varnode.space_id.hash(hasher);
            varnode.offset.hash(hasher);
            varnode.size.hash(hasher);
            varnode.is_constant.hash(hasher);
            varnode.constant_val.hash(hasher);
        }
        None => 0_u8.hash(hasher),
    }
}

/// Fixed FNV-1a avoids the implementation-defined/randomized state of
/// `DefaultHasher`; the stream itself is versioned above.
struct Fnv1a64(u64);

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self(0xcbf29ce484222325)
    }
}

impl Hasher for Fnv1a64 {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

#[cfg(test)]
mod tests {
    use fission_pcode_ir::{PcodeBasicBlock, PcodeOp, PcodeOpcode, Varnode};

    use super::*;

    fn valid_function(constant: i64) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(Varnode {
                        space_id: 1,
                        offset: 0,
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    }),
                    inputs: vec![Varnode::constant(constant, 8)],
                    asm_mnemonic: Some("mov".to_string()),
                }],
            }],
        }
    }

    #[test]
    fn foundation_rejects_invalid_pcode_shape() {
        let mut function = valid_function(1);
        function.blocks[0].ops[0].output = None;
        assert!(PcodeFoundation::new(0x1000, function).is_err());
    }

    #[test]
    fn foundation_identity_is_deterministic_and_content_sensitive() {
        let left = PcodeFoundation::new(0x1000, valid_function(1)).unwrap();
        let same = PcodeFoundation::new(0x1000, valid_function(1)).unwrap();
        let changed = PcodeFoundation::new(0x1000, valid_function(2)).unwrap();

        assert_eq!(left.identity(), same.identity());
        assert_ne!(left.identity().digest, changed.identity().digest);
    }

    #[test]
    fn assurance_bands_preserve_evidence_strength() {
        let foundation = PcodeFoundation::new(0x1000, valid_function(1)).unwrap();
        let evidence =
            |strength, explored_paths, executed_traces, assumptions| ValidationEvidence {
                strength,
                budget: ValidationBudget::default(),
                explored_paths,
                executed_traces,
                assumptions,
                unresolved_effects: Vec::new(),
                counterexample: None,
                detail: String::new(),
            };
        let report = |evidence| {
            AssuranceReport::new(
                foundation.identity(),
                ObservationScope::default(),
                ValidationVerdict::Equivalent,
                evidence,
            )
            .unwrap()
        };

        let proven = report(evidence(EvidenceStrength::Universal, 0, 0, Vec::new()));
        assert_eq!(proven.band(), AssuranceBand::Proven);

        let conditional = report(evidence(
            EvidenceStrength::Universal,
            0,
            0,
            vec![ValidationAssumption {
                kind: AssumptionKind::InputRange,
                description: "len <= 4096".to_string(),
            }],
        ));
        assert_eq!(conditional.band(), AssuranceBand::ConditionallyProven);

        let paths = report(evidence(EvidenceStrength::BoundedPaths, 8, 0, Vec::new()));
        assert_eq!(paths.band(), AssuranceBand::PathValidated);

        let traces = report(evidence(EvidenceStrength::Traces, 0, 4, Vec::new()));
        assert_eq!(traces.band(), AssuranceBand::TraceValidated);
    }

    #[test]
    fn assurance_contract_rejects_contradictory_backend_results() {
        let foundation = PcodeFoundation::new(0x1000, valid_function(1)).unwrap();
        let result = AssuranceReport::new(
            foundation.identity(),
            ObservationScope::default(),
            ValidationVerdict::Equivalent,
            ValidationEvidence::none("backend forgot evidence"),
        );
        assert_eq!(
            result,
            Err(AssuranceContractError::EquivalentWithoutPositiveEvidence)
        );

        let result = AssuranceReport::new(
            foundation.identity(),
            ObservationScope::default(),
            ValidationVerdict::Counterexample,
            ValidationEvidence {
                strength: EvidenceStrength::Universal,
                budget: ValidationBudget::default(),
                explored_paths: 0,
                executed_traces: 0,
                assumptions: Vec::new(),
                unresolved_effects: Vec::new(),
                counterexample: None,
                detail: String::new(),
            },
        );
        assert_eq!(
            result,
            Err(AssuranceContractError::PositiveEvidenceWithoutEquivalence)
        );
    }

    #[test]
    fn consumer_predicates_distinguish_universal_proof_from_trace_only_agreement() {
        let foundation = PcodeFoundation::new(0x1000, valid_function(1)).unwrap();
        let make =
            |verdict, strength, explored_paths, executed_traces, assumptions, unresolved, ce| {
                AssuranceReport::new(
                    foundation.identity(),
                    ObservationScope::default(),
                    verdict,
                    ValidationEvidence {
                        strength,
                        budget: ValidationBudget::default(),
                        explored_paths,
                        executed_traces,
                        assumptions,
                        unresolved_effects: unresolved,
                        counterexample: ce,
                        detail: String::new(),
                    },
                )
            };

        let proven = make(
            ValidationVerdict::Equivalent,
            EvidenceStrength::Universal,
            1,
            4,
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(proven.band(), AssuranceBand::Proven);
        assert_eq!(
            proven.classification(),
            AssuranceClassification::UniversallyProven
        );
        assert!(proven.is_unconditionally_proven());
        assert!(proven.is_proven());
        assert!(!proven.is_sampled_only());
        assert!(!proven.is_trace_only());
        assert!(!proven.has_counterexample());
        assert_eq!(proven.classification().as_str(), "universally_proven");
        assert_eq!(proven.band().as_str(), "proven");
        assert_eq!(proven.verdict().as_str(), "equivalent");
        assert_eq!(proven.evidence().strength.as_str(), "universal");

        let cond_proven = make(
            ValidationVerdict::Equivalent,
            EvidenceStrength::Conditional,
            1,
            4,
            vec![ValidationAssumption {
                kind: AssumptionKind::Memory,
                description: "non-aliasing".to_string(),
            }],
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(cond_proven.band(), AssuranceBand::ConditionallyProven);
        assert_eq!(
            cond_proven.classification(),
            AssuranceClassification::ConditionallyProven
        );
        assert!(!cond_proven.is_unconditionally_proven());
        assert!(cond_proven.is_proven());
        assert!(!cond_proven.is_sampled_only());
        assert!(!cond_proven.is_trace_only());
        assert_eq!(cond_proven.evidence().strength.as_str(), "conditional");

        let path_only = make(
            ValidationVerdict::Equivalent,
            EvidenceStrength::BoundedPaths,
            8,
            0,
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(path_only.band(), AssuranceBand::PathValidated);
        assert_eq!(
            path_only.classification(),
            AssuranceClassification::PathSampledOnly
        );
        assert!(!path_only.is_unconditionally_proven());
        assert!(!path_only.is_proven());
        assert!(path_only.is_sampled_only());
        assert!(!path_only.is_trace_only());

        let trace_only = make(
            ValidationVerdict::Equivalent,
            EvidenceStrength::Traces,
            0,
            4,
            vec![ValidationAssumption {
                kind: AssumptionKind::Memory,
                description: "non-aliasing".to_string(),
            }],
            vec![UnresolvedEffect {
                kind: UnresolvedEffectKind::Other,
                description: "solver returned unknown".to_string(),
            }],
            None,
        )
        .unwrap();
        assert_eq!(trace_only.verdict(), ValidationVerdict::Equivalent);
        assert_eq!(trace_only.band(), AssuranceBand::TraceValidated);
        assert_eq!(
            trace_only.classification(),
            AssuranceClassification::TraceSampledOnly
        );
        assert!(!trace_only.is_unconditionally_proven());
        assert!(!trace_only.is_proven());
        assert!(trace_only.is_sampled_only());
        assert!(trace_only.is_trace_only());
        assert_eq!(trace_only.classification().as_str(), "trace_sampled_only");
        assert_eq!(trace_only.evidence().assumptions.len(), 1);
        assert_eq!(trace_only.evidence().unresolved_effects.len(), 1);

        let refuted = make(
            ValidationVerdict::Counterexample,
            EvidenceStrength::None,
            1,
            1,
            Vec::new(),
            Vec::new(),
            Some(DirCounterexample {
                inputs: vec![("x".to_string(), 7)],
                foundation_observation: "r0 = 0x1".to_string(),
                candidate_observation: "r0 = 0x2".to_string(),
            }),
        )
        .unwrap();
        assert_eq!(refuted.classification(), AssuranceClassification::Refuted);
        assert!(refuted.has_counterexample());
        assert!(!refuted.is_proven());
        assert!(!refuted.is_sampled_only());

        let inconclusive = make(
            ValidationVerdict::Inconclusive,
            EvidenceStrength::None,
            0,
            2,
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            inconclusive.classification(),
            AssuranceClassification::Inconclusive
        );
        assert!(!inconclusive.is_proven());
        assert!(!inconclusive.is_sampled_only());

        let unsupported = make(
            ValidationVerdict::Unsupported,
            EvidenceStrength::None,
            0,
            0,
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            unsupported.classification(),
            AssuranceClassification::Unsupported
        );
        assert!(!unsupported.is_proven());
        assert!(!unsupported.is_sampled_only());

        // Universal / Conditional proof cannot carry unresolved effects.
        for strength in [EvidenceStrength::Universal, EvidenceStrength::Conditional] {
            let err = make(
                ValidationVerdict::Equivalent,
                strength,
                1,
                1,
                Vec::new(),
                vec![UnresolvedEffect {
                    kind: UnresolvedEffectKind::SolverTimeout,
                    description: "timed out".to_string(),
                }],
                None,
            );
            assert_eq!(err, Err(AssuranceContractError::ProofWithUnresolvedEffects));
        }
    }
}
