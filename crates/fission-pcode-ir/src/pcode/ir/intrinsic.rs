//! Typed, version-scoped declarations and checked effect contracts for ISA userops (`CALLOTHER`).
//!
//! This module gives user-defined SLEIGH operations explicit identities, operand/output width
//! constraints, conservative side-effect lattices, and separated provenance/availability levels so
//! optimization and verification consumers never treat unverified or ambiguous names as pure
//! no-ops.

use crate::pcode::{PcodeOp, PcodeOpcode, Varnode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

/// Does this `CALLOTHER` enter the kernel?
///
/// Every architecture's SLEIGH spec names its own: x86 has `syscall` and
/// `sysenter`, aarch64's `svc` lifts to `CallSupervisor`, ARM32's to
/// `software_interrupt`, and RISC-V's to `ecall`. A supervisor call reads its
/// arguments from registers the p-code never names as inputs, so anything that
/// asks which registers an op consumes -- the emulator's syscall router, the
/// decompiler's parameter count -- must read this one list.
#[must_use]
pub fn is_supervisor_call_userop(name: &str) -> bool {
    name == "sysenter"
        || name == "CallSupervisor"
        || name == "software_interrupt"
        || name == "ecall"
        || name.eq_ignore_ascii_case("syscall")
        || name.contains("syscall")
}

/// Immutable language + specification version identifying the table a `CallOther` index belongs to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IntrinsicScope {
    /// Language identifier of this scope.
    pub language_id: String,
    /// Specification version of this scope.
    pub spec_version: String,
}

impl IntrinsicScope {
    /// Build a scope from a language identifier and specification version.
    #[must_use]
    pub fn new(language_id: impl Into<String>, spec_version: impl Into<String>) -> Self {
        Self {
            language_id: language_id.into(),
            spec_version: spec_version.into(),
        }
    }
}

/// Canonical identity of a declared SLEIGH userop (`CALLOTHER` target).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IntrinsicIdentity {
    /// Scope this identity belongs to.
    pub scope: IntrinsicScope,
    /// Numeric userop identifier.
    pub userop_id: u32,
    /// Userop name.
    pub name: String,
}

/// High-level scalar/value kind carried by a userop operand or return value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntrinsicValueKind {
    /// A raw bit vector.
    BitVector,
    /// A signed integer.
    SignedInt,
    /// An unsigned integer.
    UnsignedInt,
    /// A floating-point value.
    Float,
    /// A boolean value.
    Bool,
    /// A pointer.
    Pointer,
    /// An opaque bit pattern.
    OpaqueBits,
}

/// Width constraint (in bytes, matching [`Varnode::size`]) for an intrinsic operand or output.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntrinsicWidthConstraint {
    /// Width must equal exactly this many bytes.
    ExactBytes(u32),
    /// Width must be one of the listed byte widths.
    OneOfBytes(Vec<u32>),
    /// Width must match the resolved byte width of input `index` (excluding the userop ID slot).
    MatchesOperand(usize),
    /// Width must fall within the inclusive byte range `min..=max`.
    RangeBytes {
        /// Minimum width in bytes, inclusive.
        min: u32,
        /// Maximum width in bytes, inclusive.
        max: u32,
    },
}

impl IntrinsicWidthConstraint {
    /// Validate that this constraint is well formed for an operation taking `input_count` operands.
    pub fn validate(&self, input_count: usize, context: &str) -> Result<(), ContractViolation> {
        match self {
            Self::ExactBytes(0) => Err(ContractViolation::InvalidSignature {
                reason: format!("{context}: ExactBytes(0) is invalid"),
            }),
            Self::ExactBytes(_) => Ok(()),
            Self::OneOfBytes(choices) => {
                if choices.is_empty() || choices.contains(&0) {
                    return Err(ContractViolation::InvalidSignature {
                        reason: format!("{context}: OneOfBytes must be non-empty and non-zero"),
                    });
                }
                Ok(())
            }
            Self::MatchesOperand(idx) => {
                if *idx >= input_count {
                    return Err(ContractViolation::InvalidSignature {
                        reason: format!(
                            "{context}: MatchesOperand({idx}) out of bounds for {input_count} inputs"
                        ),
                    });
                }
                Ok(())
            }
            Self::RangeBytes { min, max } => {
                if *min == 0 || min > max {
                    return Err(ContractViolation::InvalidSignature {
                        reason: format!(
                            "{context}: invalid RangeBytes {{ min: {min}, max: {max} }}"
                        ),
                    });
                }
                Ok(())
            }
        }
    }

    /// Whether `actual_bytes` satisfies this constraint given the resolved input widths.
    #[must_use]
    pub fn matches(&self, actual_bytes: u32, resolved_input_widths: &[u32]) -> bool {
        if actual_bytes == 0 {
            return false;
        }
        match self {
            Self::ExactBytes(expected) => actual_bytes == *expected,
            Self::OneOfBytes(choices) => choices.contains(&actual_bytes),
            Self::MatchesOperand(idx) => resolved_input_widths
                .get(*idx)
                .is_some_and(|expected| actual_bytes == *expected),
            Self::RangeBytes { min, max } => actual_bytes >= *min && actual_bytes <= *max,
        }
    }
}

/// Typed declaration for a single userop input or output slot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OperandDecl {
    /// Name of the operand slot.
    pub name: String,
    /// Value kind carried by this operand.
    pub kind: IntrinsicValueKind,
    /// Width constraint for this operand.
    pub width: IntrinsicWidthConstraint,
}

/// Signature of a userop (excluding slot 0, which carries the SLEIGH userop ID constant).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IntrinsicSignature {
    /// Declared input operands.
    pub inputs: Vec<OperandDecl>,
    /// Optional declared output operand.
    pub output: Option<OperandDecl>,
}

impl IntrinsicSignature {
    /// Check that the input and output width constraints are internally consistent.
    pub fn validate(&self) -> Result<(), ContractViolation> {
        let input_count = self.inputs.len();
        for (idx, input) in self.inputs.iter().enumerate() {
            if let IntrinsicWidthConstraint::MatchesOperand(ref_idx) = input.width
                && ref_idx >= idx
            {
                return Err(ContractViolation::InvalidSignature {
                    reason: format!(
                        "input {idx} ({}) cannot reference later/self operand {ref_idx}",
                        input.name
                    ),
                });
            }
            input
                .width
                .validate(input_count, &format!("input '{}'", input.name))?;
        }
        if let Some(out) = &self.output {
            out.width
                .validate(input_count, &format!("output '{}'", out.name))?;
        }
        Ok(())
    }
}

/// Memory effect of an intrinsic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntrinsicMemoryEffect {
    /// No memory effect.
    None,
    /// Reads global memory.
    ReadsGlobal,
    /// Writes global memory.
    WritesGlobal,
    /// Reads and writes global memory.
    ReadsAndWritesGlobal,
    /// The memory effect is unknown.
    Unknown,
}

impl IntrinsicMemoryEffect {
    /// Combine two memory effects conservatively.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        use IntrinsicMemoryEffect::*;
        match (self, other) {
            (Unknown, _) | (_, Unknown) => Unknown,
            (ReadsAndWritesGlobal, _) | (_, ReadsAndWritesGlobal) => ReadsAndWritesGlobal,
            (ReadsGlobal, WritesGlobal) | (WritesGlobal, ReadsGlobal) => ReadsAndWritesGlobal,
            (None, x) | (x, None) => x,
            (ReadsGlobal, ReadsGlobal) => ReadsGlobal,
            (WritesGlobal, WritesGlobal) => WritesGlobal,
        }
    }
}

/// Register and architectural-state effects of an intrinsic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntrinsicRegisterEffect {
    /// Only the declared output is affected.
    OutputOnly,
    /// Reads architectural flags.
    ReadsFlags,
    /// Writes architectural flags.
    WritesFlags,
    /// Reads and writes architectural flags.
    ReadsAndWritesFlags,
    /// Clobbers architectural state.
    ClobbersArchitecturalState,
    /// The register effect is unknown.
    Unknown,
}

impl IntrinsicRegisterEffect {
    /// Combine two register effects conservatively.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        use IntrinsicRegisterEffect::*;
        match (self, other) {
            (Unknown, _) | (_, Unknown) => Unknown,
            (ClobbersArchitecturalState, _) | (_, ClobbersArchitecturalState) => {
                ClobbersArchitecturalState
            }
            (ReadsAndWritesFlags, _) | (_, ReadsAndWritesFlags) => ReadsAndWritesFlags,
            (ReadsFlags, WritesFlags) | (WritesFlags, ReadsFlags) => ReadsAndWritesFlags,
            (OutputOnly, x) | (x, OutputOnly) => x,
            (ReadsFlags, ReadsFlags) => ReadsFlags,
            (WritesFlags, WritesFlags) => WritesFlags,
        }
    }
}

/// Control-flow effects of an intrinsic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntrinsicControlEffect {
    /// Returns without trapping.
    TotalNoTrap,
    /// May fault.
    MayFault,
    /// May trap or exit.
    MayTrapOrExit,
    /// Does not return.
    NonReturning,
    /// The control-flow effect is unknown.
    Unknown,
}

impl IntrinsicControlEffect {
    /// Combine two control-flow effects conservatively.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        use IntrinsicControlEffect::*;
        match (self, other) {
            (Unknown, _) | (_, Unknown) => Unknown,
            (NonReturning, _) | (_, NonReturning) => NonReturning,
            (MayTrapOrExit, _) | (_, MayTrapOrExit) => MayTrapOrExit,
            (MayFault, _) | (_, MayFault) => MayFault,
            (TotalNoTrap, TotalNoTrap) => TotalNoTrap,
        }
    }
}

/// Effects of an intrinsic on its execution environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntrinsicEnvironmentEffect {
    /// Produces deterministic results.
    Deterministic,
    /// Reads hardware state.
    ReadsHardwareState,
    /// Has an external side effect.
    ExternalSideEffect,
    /// May produce nondeterministic results.
    Nondeterministic,
    /// The environment effect is unknown.
    Unknown,
}

impl IntrinsicEnvironmentEffect {
    /// Combine two environment effects conservatively.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        use IntrinsicEnvironmentEffect::*;
        match (self, other) {
            (Unknown, _) | (_, Unknown) => Unknown,
            (Nondeterministic, _) | (_, Nondeterministic) => Nondeterministic,
            (ExternalSideEffect, _) | (_, ExternalSideEffect) => ExternalSideEffect,
            (ReadsHardwareState, _) | (_, ReadsHardwareState) => ReadsHardwareState,
            (Deterministic, Deterministic) => Deterministic,
        }
    }
}

/// Memory-ordering effects of an intrinsic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntrinsicOrderingEffect {
    /// No ordering effect.
    None,
    /// Acquire ordering.
    Acquire,
    /// Release ordering.
    Release,
    /// Acquire and release ordering.
    AcqRel,
    /// Sequentially consistent ordering.
    SeqCst,
    DeviceBarrier,
    Unknown,
}

impl IntrinsicOrderingEffect {
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        use IntrinsicOrderingEffect::*;
        match (self, other) {
            (Unknown, _) | (_, Unknown) => Unknown,
            (DeviceBarrier, _) | (_, DeviceBarrier) => DeviceBarrier,
            (SeqCst, _) | (_, SeqCst) => SeqCst,
            (AcqRel, _) | (_, AcqRel) => AcqRel,
            (Acquire, Release) | (Release, Acquire) => AcqRel,
            (None, x) | (x, None) => x,
            (Acquire, Acquire) => Acquire,
            (Release, Release) => Release,
        }
    }
}

/// Conservative effect product describing how a userop interacts with architectural and
/// external state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IntrinsicEffects {
    pub memory: IntrinsicMemoryEffect,
    pub registers: IntrinsicRegisterEffect,
    pub control: IntrinsicControlEffect,
    pub environment: IntrinsicEnvironmentEffect,
    pub ordering: IntrinsicOrderingEffect,
}

impl IntrinsicEffects {
    /// Worst-case conservative barrier for undeclared, mismatched, or unverified operations.
    #[must_use]
    pub const fn opaque_barrier() -> Self {
        Self {
            memory: IntrinsicMemoryEffect::Unknown,
            registers: IntrinsicRegisterEffect::Unknown,
            control: IntrinsicControlEffect::Unknown,
            environment: IntrinsicEnvironmentEffect::Unknown,
            ordering: IntrinsicOrderingEffect::Unknown,
        }
    }

    /// Total, deterministic, side-effect-free computation whose value depends solely on its inputs.
    #[must_use]
    pub const fn pure_total() -> Self {
        Self {
            memory: IntrinsicMemoryEffect::None,
            registers: IntrinsicRegisterEffect::OutputOnly,
            control: IntrinsicControlEffect::TotalNoTrap,
            environment: IntrinsicEnvironmentEffect::Deterministic,
            ordering: IntrinsicOrderingEffect::None,
        }
    }

    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        Self {
            memory: self.memory.join(other.memory),
            registers: self.registers.join(other.registers),
            control: self.control.join(other.control),
            environment: self.environment.join(other.environment),
            ordering: self.ordering.join(other.ordering),
        }
    }

    #[must_use]
    pub fn is_pure_value_effect(&self) -> bool {
        self.memory == IntrinsicMemoryEffect::None
            && self.registers == IntrinsicRegisterEffect::OutputOnly
            && self.environment == IntrinsicEnvironmentEffect::Deterministic
            && self.ordering == IntrinsicOrderingEffect::None
    }

    #[must_use]
    pub fn is_total_nontrapping(&self) -> bool {
        self.control == IntrinsicControlEffect::TotalNoTrap
    }

    #[must_use]
    pub fn reads_memory(&self) -> bool {
        !matches!(self.memory, IntrinsicMemoryEffect::None)
    }

    #[must_use]
    pub fn writes_memory(&self) -> bool {
        !matches!(
            self.memory,
            IntrinsicMemoryEffect::None | IntrinsicMemoryEffect::ReadsGlobal
        )
    }

    #[must_use]
    pub fn may_trap(&self) -> bool {
        self.control != IntrinsicControlEffect::TotalNoTrap
    }

    #[must_use]
    pub fn is_ordering_barrier(&self) -> bool {
        self.ordering != IntrinsicOrderingEffect::None
    }

    #[must_use]
    pub fn is_opaque_barrier(&self) -> bool {
        *self == Self::opaque_barrier()
    }
}

/// A backend that executes or analyzes p-code and so answers `CALLOTHER` for itself.
///
/// The set is closed and matches the P-code+ capability audits one to one, so an audit row and a
/// capability entry name the same thing. Backends are **independent**: what one of them implements
/// or has verified says nothing about another. Nothing here derives one backend's availability from
/// another's, and [`BackendIntrinsicCapabilities`] has no lookup that crosses backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SemanticBackend {
    /// The emulator's concrete interpreter.
    Concrete,
    /// Symbolic shadow over the emulator.
    Symbolic,
    /// Concolic path exploration (`fission-sym`).
    Concolic,
    /// Abstract interpretation (value sets, known bits).
    Abstract,
    /// P-code to NIR/HIR lowering.
    NirLowering,
    /// The raw p-code optimizer.
    PcodeOptimizer,
    /// NIR/HIR normalization and structuring.
    NirNormalization,
    /// The verification driver (`fission-dir`).
    Dir,
    /// The constraint solver.
    Solver,
}

impl SemanticBackend {
    pub const ALL: [Self; 9] = [
        Self::Concrete,
        Self::Symbolic,
        Self::Concolic,
        Self::Abstract,
        Self::NirLowering,
        Self::PcodeOptimizer,
        Self::NirNormalization,
        Self::Dir,
        Self::Solver,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Concrete => "concrete",
            Self::Symbolic => "symbolic",
            Self::Concolic => "concolic",
            Self::Abstract => "abstract",
            Self::NirLowering => "nir_lowering",
            Self::PcodeOptimizer => "pcode_optimizer",
            Self::NirNormalization => "nir_normalization",
            Self::Dir => "dir",
            Self::Solver => "solver",
        }
    }
}

impl fmt::Display for SemanticBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How an intrinsic contract's semantics were established.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SemanticProvenance {
    Declared,
    ExternallyDocumented {
        reference: String,
    },
    Inferred {
        source: String,
    },
    /// Verified on `backend` only; `witness` is the independent evidence.
    VerifiedImplementation {
        backend: SemanticBackend,
        witness: String,
    },
}

/// Whether one backend provides an executable/semantic implementation for the intrinsic.
///
/// A value always describes a single backend (the one it names, or the one the table it sits in
/// belongs to); it is never a statement about the others.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ImplementationAvailability {
    Unimplemented,
    DeclaredOnly,
    AvailableUnverified { backend: SemanticBackend },
    Verified { backend: SemanticBackend },
}

impl ImplementationAvailability {
    /// The backend this availability names, if it names one.
    #[must_use]
    pub fn named_backend(&self) -> Option<SemanticBackend> {
        match self {
            Self::AvailableUnverified { backend } | Self::Verified { backend } => Some(*backend),
            Self::Unimplemented | Self::DeclaredOnly => None,
        }
    }
}

/// Backend-reported implementation capabilities, kept **per backend**.
///
/// Entries are keyed by `(backend, language id or family, userop name)`. Every query names the
/// backend it asks about and sees only that backend's entries; a `Verified` entry for
/// [`SemanticBackend::Concrete`] leaves every other backend at [`ImplementationAvailability::DeclaredOnly`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendIntrinsicCapabilities {
    capabilities: BTreeMap<(SemanticBackend, String, String), ImplementationAvailability>,
}

impl BackendIntrinsicCapabilities {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `availability` of `name` on `backend`. An availability that names a backend must
    /// name `backend`: a table entry cannot speak for a different one.
    pub fn register(
        &mut self,
        backend: SemanticBackend,
        language_family_or_id: impl Into<String>,
        name: impl Into<String>,
        availability: ImplementationAvailability,
    ) -> Result<(), ContractViolation> {
        let name = name.into();
        if let Some(named) = availability.named_backend()
            && named != backend
        {
            return Err(ContractViolation::BackendMismatch {
                name,
                expected: backend,
                found: named,
            });
        }
        self.capabilities
            .insert((backend, language_family_or_id.into(), name), availability);
        Ok(())
    }

    /// Whether `backend` has any entry claiming `Verified` support. With none, no declaration on
    /// that backend can be proof eligible, so consumers may skip building a registry whose answer
    /// is already known.
    #[must_use]
    pub fn any_verified_on(&self, backend: SemanticBackend) -> bool {
        self.capabilities.iter().any(|((b, _, _), a)| {
            *b == backend && matches!(a, ImplementationAvailability::Verified { .. })
        })
    }

    /// What `backend` provides for `name` under `language_id` (exact id first, then its family),
    /// or `DeclaredOnly` when that backend has no entry.
    #[must_use]
    pub fn availability_on(
        &self,
        backend: SemanticBackend,
        language_id: &str,
        name: &str,
    ) -> ImplementationAvailability {
        let get = |lang: &str| {
            self.capabilities
                .get(&(backend, lang.to_string(), name.to_string()))
        };
        get(language_id)
            .or_else(|| get(language_family(language_id)))
            .cloned()
            .unwrap_or(ImplementationAvailability::DeclaredOnly)
    }

    #[must_use]
    pub fn supports_verified_on(
        &self,
        backend: SemanticBackend,
        language_id: &str,
        name: &str,
    ) -> bool {
        matches!(
            self.availability_on(backend, language_id, name),
            ImplementationAvailability::Verified { .. }
        )
    }
}

/// Complete typed contract for a single version-scoped userop.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IntrinsicDeclaration {
    pub identity: IntrinsicIdentity,
    pub signature: IntrinsicSignature,
    pub effects: IntrinsicEffects,
    pub provenance: SemanticProvenance,
    pub availability: ImplementationAvailability,
}

impl IntrinsicDeclaration {
    /// Check internal consistency of signature, effects, provenance, and backend availability.
    pub fn validate(&self) -> Result<(), ContractViolation> {
        if self.identity.scope.language_id.trim().is_empty()
            || self.identity.scope.spec_version.trim().is_empty()
            || self.identity.name.trim().is_empty()
        {
            return Err(ContractViolation::InvalidSignature {
                reason: "intrinsic identity scope and name must be non-empty".to_string(),
            });
        }
        self.signature.validate()?;

        // Purity requires justified semantics and cannot claim a total pure function with no result.
        if self.effects.is_pure_value_effect()
            && self.effects.is_total_nontrapping()
            && self.signature.output.is_none()
        {
            return Err(ContractViolation::InvalidEffectAnnotation {
                reason: format!(
                    "userop '{}' declares pure total semantics without an output value",
                    self.identity.name
                ),
            });
        }

        // Verified provenance and Verified availability must agree: missing backend support cannot
        // silently claim proof-grade verification.
        match (&self.provenance, &self.availability) {
            (
                SemanticProvenance::VerifiedImplementation { backend: pb, .. },
                ImplementationAvailability::Verified { backend: ab },
            ) => {
                if pb != ab {
                    return Err(ContractViolation::InvalidEffectAnnotation {
                        reason: format!(
                            "verified provenance backend '{pb}' disagrees with availability '{ab}'"
                        ),
                    });
                }
                if self.effects.is_opaque_barrier() {
                    return Err(ContractViolation::InvalidEffectAnnotation {
                        reason: "verified implementation cannot have completely Unknown effects"
                            .to_string(),
                    });
                }
            }
            (SemanticProvenance::VerifiedImplementation { .. }, _) => {
                return Err(ContractViolation::InvalidEffectAnnotation {
                    reason: format!(
                        "userop '{}' cannot claim VerifiedImplementation without Verified backend availability",
                        self.identity.name
                    ),
                });
            }
            (_, ImplementationAvailability::Verified { .. }) => {
                return Err(ContractViolation::InvalidEffectAnnotation {
                    reason: format!(
                        "userop '{}' cannot claim Verified backend availability without VerifiedImplementation provenance",
                        self.identity.name
                    ),
                });
            }
            _ => {}
        }

        Ok(())
    }

    #[must_use]
    pub fn is_proof_eligible(&self) -> bool {
        matches!(
            (&self.provenance, &self.availability),
            (
                SemanticProvenance::VerifiedImplementation { .. },
                ImplementationAvailability::Verified { .. }
            )
        ) && !self.effects.is_opaque_barrier()
    }
}

/// Why a userop declaration or `CallOther` check failed or was degraded to an opaque barrier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContractViolation {
    VersionSkew {
        expected: String,
        found: String,
    },
    LanguageMismatch {
        expected: String,
        found: String,
    },
    UnresolvedUserop {
        userop_id: u32,
        name: Option<String>,
    },
    AmbiguousDeclaration {
        name: String,
    },
    NameMismatch {
        userop_id: u32,
        expected: String,
        found: String,
    },
    NonConstantUseropIndex,
    ArityMismatch {
        name: String,
        expected: usize,
        found: usize,
    },
    MissingOutput {
        name: String,
    },
    UnexpectedOutput {
        name: String,
    },
    WidthMismatch {
        name: String,
        slot: String,
        expected: IntrinsicWidthConstraint,
        found_bytes: u32,
    },
    InvalidSignature {
        reason: String,
    },
    InvalidEffectAnnotation {
        reason: String,
    },
    MissingBackendImplementation {
        name: String,
    },
    UnsupportedForProof {
        name: String,
    },
    /// A capability or declaration for one backend names another.
    BackendMismatch {
        name: String,
        expected: SemanticBackend,
        found: SemanticBackend,
    },
}

impl fmt::Display for ContractViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionSkew { expected, found } => {
                write!(
                    f,
                    "intrinsic spec version skew: expected '{expected}', found '{found}'"
                )
            }
            Self::LanguageMismatch { expected, found } => {
                write!(
                    f,
                    "intrinsic language mismatch: expected '{expected}', found '{found}'"
                )
            }
            Self::UnresolvedUserop { userop_id, name } => match name {
                Some(n) => write!(f, "unresolved/opaque userop #{userop_id} ('{n}')"),
                None => write!(f, "unresolved/opaque userop #{userop_id}"),
            },
            Self::AmbiguousDeclaration { name } => {
                write!(f, "ambiguous intrinsic declaration for '{name}'")
            }
            Self::NameMismatch {
                userop_id,
                expected,
                found,
            } => write!(
                f,
                "userop #{userop_id} name mismatch: expected '{expected}', found '{found}'"
            ),
            Self::NonConstantUseropIndex => {
                write!(
                    f,
                    "CallOther slot 0 is missing or not a constant userop index"
                )
            }
            Self::ArityMismatch {
                name,
                expected,
                found,
            } => write!(
                f,
                "userop '{name}' operand arity mismatch: expected {expected}, found {found}"
            ),
            Self::MissingOutput { name } => write!(f, "userop '{name}' requires an output varnode"),
            Self::UnexpectedOutput { name } => {
                write!(f, "userop '{name}' forbids an output varnode")
            }
            Self::WidthMismatch {
                name,
                slot,
                expected,
                found_bytes,
            } => write!(
                f,
                "userop '{name}' slot '{slot}' width mismatch: expected {expected:?}, got {found_bytes}B"
            ),
            Self::InvalidSignature { reason } => write!(f, "invalid intrinsic signature: {reason}"),
            Self::InvalidEffectAnnotation { reason } => {
                write!(f, "invalid intrinsic effect annotation: {reason}")
            }
            Self::MissingBackendImplementation { name } => {
                write!(f, "userop '{name}' has no verified backend implementation")
            }
            Self::UnsupportedForProof { name } => {
                write!(f, "userop '{name}' is unsupported for proof")
            }
            Self::BackendMismatch {
                name,
                expected,
                found,
            } => write!(
                f,
                "userop '{name}' is recorded for backend '{expected}' but names backend '{found}'"
            ),
        }
    }
}

impl std::error::Error for ContractViolation {}

/// Verified contract judgment produced when a `CallOther` matches a registered declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedIntrinsicCall {
    pub declaration: IntrinsicDeclaration,
    pub effective_effects: IntrinsicEffects,
    pub proof_eligible: bool,
    pub eliminable_when_unused: bool,
}

/// Outcome of querying an [`IntrinsicRegistry`] for a `PcodeOp::CallOther`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckedIntrinsicOutcome {
    Resolved(CheckedIntrinsicCall),
    OpaqueBarrier {
        userop_id: Option<u32>,
        name: Option<String>,
        reason: ContractViolation,
        effects: IntrinsicEffects,
    },
}

/// Scoped, immutable-at-query-time table mapping userop IDs/names to checked contracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrinsicRegistry {
    /// The backend this table's availability and provenance are about. A declaration that names
    /// another backend is rejected at [`Self::register`]; capabilities are read for this backend
    /// only ([`Self::validate_against_backend`]).
    backend: SemanticBackend,
    scope: IntrinsicScope,
    userop_names: BTreeMap<u32, String>,
    by_id: BTreeMap<u32, IntrinsicDeclaration>,
    by_name: HashMap<String, u32>,
    ambiguous_names: HashMap<String, ContractViolation>,
}

impl IntrinsicRegistry {
    #[must_use]
    pub fn new(
        backend: SemanticBackend,
        scope: IntrinsicScope,
        userop_names: BTreeMap<u32, String>,
    ) -> Self {
        Self {
            backend,
            scope,
            userop_names,
            by_id: BTreeMap::new(),
            by_name: HashMap::new(),
            ambiguous_names: HashMap::new(),
        }
    }

    #[must_use]
    pub fn backend(&self) -> SemanticBackend {
        self.backend
    }

    #[must_use]
    pub fn scope(&self) -> &IntrinsicScope {
        &self.scope
    }

    #[must_use]
    pub fn userop_name(&self, userop_id: u32) -> Option<&str> {
        self.userop_names.get(&userop_id).map(String::as_str)
    }

    #[must_use]
    pub fn declaration(&self, userop_id: u32) -> Option<&IntrinsicDeclaration> {
        self.by_id.get(&userop_id)
    }

    #[must_use]
    pub fn declarations(&self) -> &BTreeMap<u32, IntrinsicDeclaration> {
        &self.by_id
    }

    pub fn register(&mut self, decl: IntrinsicDeclaration) -> Result<(), ContractViolation> {
        decl.validate()?;
        let provenance_backend = match &decl.provenance {
            SemanticProvenance::VerifiedImplementation { backend, .. } => Some(*backend),
            _ => None,
        };
        for named in [decl.availability.named_backend(), provenance_backend]
            .into_iter()
            .flatten()
        {
            if named != self.backend {
                return Err(ContractViolation::BackendMismatch {
                    name: decl.identity.name,
                    expected: self.backend,
                    found: named,
                });
            }
        }
        if decl.identity.scope.language_id != self.scope.language_id {
            return Err(ContractViolation::LanguageMismatch {
                expected: self.scope.language_id.clone(),
                found: decl.identity.scope.language_id,
            });
        }
        if decl.identity.scope.spec_version != self.scope.spec_version {
            return Err(ContractViolation::VersionSkew {
                expected: self.scope.spec_version.clone(),
                found: decl.identity.scope.spec_version,
            });
        }
        let id = decl.identity.userop_id;
        if let Some(table_name) = self.userop_names.get(&id)
            && table_name != &decl.identity.name
        {
            return Err(ContractViolation::NameMismatch {
                userop_id: id,
                expected: table_name.clone(),
                found: decl.identity.name,
            });
        }
        if let Some(existing) = self.by_id.get(&id)
            && existing != &decl
        {
            return Err(ContractViolation::AmbiguousDeclaration {
                name: decl.identity.name,
            });
        }
        if let Some(&prev_id) = self.by_name.get(&decl.identity.name)
            && prev_id != id
        {
            self.ambiguous_names.insert(
                decl.identity.name.clone(),
                ContractViolation::AmbiguousDeclaration {
                    name: decl.identity.name.clone(),
                },
            );
            return Err(ContractViolation::AmbiguousDeclaration {
                name: decl.identity.name,
            });
        }
        self.by_name.insert(decl.identity.name.clone(), id);
        self.by_id.insert(id, decl);
        Ok(())
    }

    /// Re-check every declaration against this registry's backend's capabilities.
    ///
    /// Only entries for [`Self::backend`] are consulted: another backend being `Verified` for the
    /// same userop never supports (or downgrades) this one.
    ///
    /// Absence of a verified backend implementation can never upgrade assurance: any declaration
    /// claiming `VerifiedImplementation` without matching `Verified` backend support is downgraded
    /// to `DeclaredOnly` + `Declared` provenance and recorded as unverified.
    pub fn validate_against_backend(
        &mut self,
        capabilities: &BackendIntrinsicCapabilities,
    ) -> Vec<ContractViolation> {
        let mut issues = Vec::new();
        for decl in self.by_id.values_mut() {
            let backend_avail = capabilities.availability_on(
                self.backend,
                &self.scope.language_id,
                &decl.identity.name,
            );
            let claims_verified = matches!(
                (&decl.provenance, &decl.availability),
                (
                    SemanticProvenance::VerifiedImplementation { .. },
                    ImplementationAvailability::Verified { .. }
                )
            );
            match (&decl.availability, &backend_avail) {
                (
                    ImplementationAvailability::Verified { backend: claimed },
                    ImplementationAvailability::Verified { backend: actual },
                ) if claimed == actual => {}
                _ if claims_verified
                    || matches!(backend_avail, ImplementationAvailability::Unimplemented) =>
                {
                    if matches!(backend_avail, ImplementationAvailability::Unimplemented) {
                        issues.push(ContractViolation::MissingBackendImplementation {
                            name: decl.identity.name.clone(),
                        });
                    } else {
                        issues.push(ContractViolation::UnsupportedForProof {
                            name: decl.identity.name.clone(),
                        });
                    }
                    // A `Verified` witness is bound to the backend that produced it. A different
                    // backend that is itself verified says nothing about the declaration's
                    // witness, so it is recorded as merely available; `Verified` availability
                    // requires `VerifiedImplementation` provenance for the same backend
                    // ([`IntrinsicDeclaration::validate`]).
                    decl.availability = match backend_avail {
                        ImplementationAvailability::Verified { backend } => {
                            ImplementationAvailability::AvailableUnverified { backend }
                        }
                        other => other,
                    };
                    if matches!(
                        decl.provenance,
                        SemanticProvenance::VerifiedImplementation { .. }
                    ) {
                        decl.provenance = SemanticProvenance::Declared;
                    }
                }
                _ => {}
            }
        }
        issues
    }

    /// Check a lifted [`PcodeOpcode::CallOther`] against this scoped contract table.
    ///
    /// Returns [`CheckedIntrinsicOutcome::OpaqueBarrier`] on any scope mismatch, version skew,
    /// unresolved/ambiguous operation, or arity/width violation.
    #[must_use]
    pub fn check_pcode_op(
        &self,
        expected_scope: &IntrinsicScope,
        op: &PcodeOp,
    ) -> CheckedIntrinsicOutcome {
        if expected_scope.language_id != self.scope.language_id {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: extract_userop_id(op),
                name: None,
                reason: ContractViolation::LanguageMismatch {
                    expected: expected_scope.language_id.clone(),
                    found: self.scope.language_id.clone(),
                },
                effects: IntrinsicEffects::opaque_barrier(),
            };
        }
        if expected_scope.spec_version != self.scope.spec_version {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: extract_userop_id(op),
                name: None,
                reason: ContractViolation::VersionSkew {
                    expected: expected_scope.spec_version.clone(),
                    found: self.scope.spec_version.clone(),
                },
                effects: IntrinsicEffects::opaque_barrier(),
            };
        }

        if op.opcode != PcodeOpcode::CallOther {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: None,
                name: None,
                reason: ContractViolation::InvalidSignature {
                    reason: format!("expected CallOther opcode, got {:?}", op.opcode),
                },
                effects: IntrinsicEffects::opaque_barrier(),
            };
        }

        let Some(userop_id) = extract_userop_id(op) else {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: None,
                name: None,
                reason: ContractViolation::NonConstantUseropIndex,
                effects: IntrinsicEffects::opaque_barrier(),
            };
        };

        let table_name = self.userop_names.get(&userop_id).cloned();
        if let Some(name) = &table_name
            && let Some(amb) = self.ambiguous_names.get(name)
        {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: Some(userop_id),
                name: Some(name.clone()),
                reason: amb.clone(),
                effects: IntrinsicEffects::opaque_barrier(),
            };
        }

        let Some(decl) = self.by_id.get(&userop_id) else {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: Some(userop_id),
                name: table_name,
                reason: ContractViolation::UnresolvedUserop {
                    userop_id,
                    name: self.userop_names.get(&userop_id).cloned(),
                },
                effects: IntrinsicEffects::opaque_barrier(),
            };
        };

        if let Some(name) = &table_name
            && name != &decl.identity.name
        {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: Some(userop_id),
                name: Some(name.clone()),
                reason: ContractViolation::NameMismatch {
                    userop_id,
                    expected: decl.identity.name.clone(),
                    found: name.clone(),
                },
                effects: IntrinsicEffects::opaque_barrier(),
            };
        }

        let actual_inputs = &op.inputs[1..];
        let expected_inputs = &decl.signature.inputs;
        if actual_inputs.len() != expected_inputs.len() {
            return CheckedIntrinsicOutcome::OpaqueBarrier {
                userop_id: Some(userop_id),
                name: Some(decl.identity.name.clone()),
                reason: ContractViolation::ArityMismatch {
                    name: decl.identity.name.clone(),
                    expected: expected_inputs.len(),
                    found: actual_inputs.len(),
                },
                effects: IntrinsicEffects::opaque_barrier(),
            };
        }

        let mut resolved_widths = Vec::with_capacity(actual_inputs.len());
        for (input_vn, input_decl) in actual_inputs.iter().zip(expected_inputs.iter()) {
            if !input_decl.width.matches(input_vn.size, &resolved_widths) {
                return CheckedIntrinsicOutcome::OpaqueBarrier {
                    userop_id: Some(userop_id),
                    name: Some(decl.identity.name.clone()),
                    reason: ContractViolation::WidthMismatch {
                        name: decl.identity.name.clone(),
                        slot: input_decl.name.clone(),
                        expected: input_decl.width.clone(),
                        found_bytes: input_vn.size,
                    },
                    effects: IntrinsicEffects::opaque_barrier(),
                };
            }
            resolved_widths.push(input_vn.size);
        }

        match (&decl.signature.output, &op.output) {
            (Some(out_decl), Some(out_vn)) => {
                if !out_decl.width.matches(out_vn.size, &resolved_widths) {
                    return CheckedIntrinsicOutcome::OpaqueBarrier {
                        userop_id: Some(userop_id),
                        name: Some(decl.identity.name.clone()),
                        reason: ContractViolation::WidthMismatch {
                            name: decl.identity.name.clone(),
                            slot: out_decl.name.clone(),
                            expected: out_decl.width.clone(),
                            found_bytes: out_vn.size,
                        },
                        effects: IntrinsicEffects::opaque_barrier(),
                    };
                }
            }
            (Some(_), None) => {
                return CheckedIntrinsicOutcome::OpaqueBarrier {
                    userop_id: Some(userop_id),
                    name: Some(decl.identity.name.clone()),
                    reason: ContractViolation::MissingOutput {
                        name: decl.identity.name.clone(),
                    },
                    effects: IntrinsicEffects::opaque_barrier(),
                };
            }
            (None, Some(_)) => {
                return CheckedIntrinsicOutcome::OpaqueBarrier {
                    userop_id: Some(userop_id),
                    name: Some(decl.identity.name.clone()),
                    reason: ContractViolation::UnexpectedOutput {
                        name: decl.identity.name.clone(),
                    },
                    effects: IntrinsicEffects::opaque_barrier(),
                };
            }
            (None, None) => {}
        }

        let proof_eligible = decl.is_proof_eligible();
        let eliminable_when_unused = proof_eligible
            && decl.effects.is_pure_value_effect()
            && decl.effects.is_total_nontrapping();
        let effective_effects =
            if matches!(decl.availability, ImplementationAvailability::Unimplemented) {
                decl.effects.join(IntrinsicEffects::opaque_barrier())
            } else {
                decl.effects
            };

        CheckedIntrinsicOutcome::Resolved(CheckedIntrinsicCall {
            declaration: decl.clone(),
            effective_effects,
            proof_eligible,
            eliminable_when_unused,
        })
    }
}

fn extract_userop_id(op: &PcodeOp) -> Option<u32> {
    let slot0: &Varnode = op.inputs.first()?;
    if !slot0.is_constant {
        return None;
    }
    u32::try_from(slot0.offset).ok()
}

/// Architecture family of a Ghidra language id (`x86:LE:64:default` -> `x86`).
pub fn language_family(language_id: &str) -> &str {
    language_id.split(':').next().unwrap_or(language_id)
}

#[cfg(test)]
mod tests {
    use super::is_supervisor_call_userop;

    #[test]
    fn recognizes_riscv_ecall_as_supervisor_call() {
        assert!(is_supervisor_call_userop("ecall"));
        assert!(is_supervisor_call_userop("syscall"));
        assert!(is_supervisor_call_userop("sysenter"));
        assert!(is_supervisor_call_userop("CallSupervisor"));
        assert!(is_supervisor_call_userop("software_interrupt"));
        assert!(!is_supervisor_call_userop("ebreak"));
        assert!(!is_supervisor_call_userop("cpuid"));
    }
}
