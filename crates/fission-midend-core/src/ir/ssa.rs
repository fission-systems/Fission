//! Typed scalar-SSA facts shared by builder, type recovery, and later
//! out-of-SSA/HighVariable recovery.
//!
//! Scalar Heritage models guarded register/unique storage, overlapping byte
//! partitions, typed dynamic memory/call effects, exact stack/RAM promotion,
//! and conservative out-of-SSA/HighVariable congruence.

use super::CallEffectSummarySource;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaValueId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaStorageKey {
    pub space_id: u64,
    pub offset: u64,
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SsaAddressSpaceKind {
    Register,
    Unique,
}

/// Conservative admission record for one address space participating in SSA.
///
/// The bounds describe the observed half-open byte range. Memory-like and
/// special spaces do not receive a guard until their alias/effect model exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsaAddressSpaceGuard {
    pub kind: SsaAddressSpaceKind,
    pub observed_start: u64,
    pub observed_end_exclusive: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaOpSite {
    /// Dense CFG block index, not a machine address.
    pub block: u32,
    pub op: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaUseSite {
    /// Dense CFG block index, not a machine address.
    pub block: u32,
    pub op: u32,
    pub input: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsaValueDefinition {
    Input,
    Operation(SsaOpSite),
    Phi { block: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaValue {
    pub id: SsaValueId,
    pub storage: SsaStorageKey,
    pub definition: SsaValueDefinition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsaPhiOperand {
    pub predecessor: u32,
    pub value: SsaValueId,
}

/// Virtual predecessor index denoting the caller's entry edge into block 0
/// when entry block 0 is also a CFG branch target.
pub const SSA_ENTRY_PREDECESSOR: u32 = u32::MAX;

/// One disjoint SSA value participating in a wider P-code varnode access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsaAccessPiece {
    /// Physical byte offset from the start of the original varnode.
    pub byte_offset: u32,
    pub value: SsaValueId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsaDynamicGuardKind {
    Load,
    Store,
    Call,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsaMemoryEffect {
    None,
    Read,
    Write,
    ReadWrite,
}

impl SsaMemoryEffect {
    pub fn reads(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    pub fn writes(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SsaMemoryRegion {
    Stack,
    Ram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsaGuardRangePrecision {
    Unknown,
    Exact,
    Bounded,
}

/// Conservative indirect-effect range for a dynamic memory operation or call.
///
/// Offsets are half-open. `maximum_offset_exclusive == None` means that no
/// finite upper bound is proven. Calls use `space_id == None` until a typed
/// call-effect model can enumerate affected address spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaDynamicGuard {
    pub site: SsaOpSite,
    pub kind: SsaDynamicGuardKind,
    pub effect: SsaMemoryEffect,
    pub region: Option<SsaMemoryRegion>,
    pub space_id: Option<u64>,
    pub minimum_offset: i128,
    pub maximum_offset_exclusive: Option<i128>,
    pub step: u64,
    pub precision: SsaGuardRangePrecision,
    /// Resolved direct-call symbol when type facts identify the target.
    pub call_target: Option<String>,
    /// Provenance of the call-effect summary used to narrow the guard.
    pub call_effect_source: Option<CallEffectSummarySource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaMemoryStorageKey {
    pub region: SsaMemoryRegion,
    pub space_id: u64,
    /// Signed for stack-relative locations; absolute RAM offsets remain non-negative.
    pub offset: i128,
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaMemoryValueId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaMemoryValue {
    pub id: SsaMemoryValueId,
    pub storage: SsaMemoryStorageKey,
    pub definition: SsaValueDefinition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsaMemoryAccessPiece {
    pub byte_offset: u32,
    pub value: SsaMemoryValueId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsaMemoryPhiOperand {
    pub predecessor: u32,
    pub value: SsaMemoryValueId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaMemoryPhiNode {
    pub storage: SsaMemoryStorageKey,
    pub output: SsaMemoryValueId,
    pub operands: Vec<SsaMemoryPhiOperand>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaHighVariableId(pub u32);

/// Conservative source-variable congruence recovered from scalar SSA.
///
/// Phi congruence is forced. Adjacent COPY/CAST congruence is speculative and
/// admitted only when aggregate value covers do not interfere.
/// `crossing_guards` records indirect effects crossed by a member's live range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaHighVariable {
    pub id: SsaHighVariableId,
    pub members: Vec<SsaValueId>,
    pub storage_family: Vec<SsaStorageKey>,
    pub crossing_guards: Vec<SsaOpSite>,
    /// Block-local half-open live intervals used for interference checks.
    pub cover: Vec<SsaCoverBlock>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaCoverBlock {
    pub block: u32,
    pub start: u32,
    pub end_exclusive: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SsaMemoryHighVariableId(pub u32);

/// Memory-side analog of `SsaHighVariable`: congruence over `SsaMemoryValueId`s
/// at one exact stack/RAM storage location. Unlike the scalar case, memory
/// values are only forced-congruent via `memory_phis` (there is no memory
/// analog of a scalar `Copy`/`Cast` speculative merge -- a `Store` never reads
/// a value implying congruence with what preceded it at that address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaMemoryHighVariable {
    pub id: SsaMemoryHighVariableId,
    pub members: Vec<SsaMemoryValueId>,
    /// Block-local half-open live intervals used for interference checks.
    pub cover: Vec<SsaCoverBlock>,
}

/// One parallel-copy requirement for destroying a phi on an incoming edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SsaOutOfSsaCopy {
    pub successor: u32,
    pub predecessor: u32,
    pub storage: SsaStorageKey,
    pub source: SsaValueId,
    pub destination: SsaValueId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsaCallKind {
    Direct,
    Indirect,
    Supervisor { userop: String },
    UnknownUserop { userop: Option<String> },
}

/// Explicit per-call-site ABI scalar/memory effect record in `NirScalarSsa`.
///
/// Populated only when scalar SSA is built with explicit call effects enabled
/// (`SsaBuildConfig::with_call_effects`). Legacy `build_scalar_ssa_with_dominators`
/// leaves `NirScalarSsa::call_effects` empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaCallSiteEffect {
    pub site: SsaOpSite,
    pub kind: SsaCallKind,
    pub target: Option<String>,
    /// Implicit ABI/supervisor argument register reads, each as contiguous storage pieces.
    pub argument_inputs: Vec<Vec<SsaAccessPiece>>,
    /// Implicit ABI/supervisor return-value register definitions at `site`.
    pub return_outputs: Vec<Vec<SsaAccessPiece>>,
    /// Clobbered register definitions at `site` not already covered by `return_outputs`
    /// or `operation_outputs[site]`, ordered strictly ascending by `storage`.
    pub clobber_outputs: Vec<SsaValueId>,
    pub memory_effect: SsaMemoryEffect,
    pub noreturn: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NirPhiNode {
    pub storage: SsaStorageKey,
    pub output: SsaValueId,
    pub operands: Vec<SsaPhiOperand>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NirScalarSsa {
    /// Dense by `SsaValueId`: `values[id.0 as usize].id == id`.
    pub values: Vec<SsaValue>,
    pub address_spaces: BTreeMap<u64, SsaAddressSpaceGuard>,
    pub inputs: BTreeMap<SsaStorageKey, SsaValueId>,
    pub operation_outputs: BTreeMap<SsaOpSite, Vec<SsaAccessPiece>>,
    pub operation_inputs: BTreeMap<SsaUseSite, Vec<SsaAccessPiece>>,
    /// Phi nodes keyed by their dense CFG block index.
    pub phis: BTreeMap<u32, Vec<NirPhiNode>>,
    pub dynamic_guards: BTreeMap<SsaOpSite, SsaDynamicGuard>,
    /// Explicit per-call-site ABI argument reads, return outputs, and clobber
    /// definitions. Empty under legacy `build_scalar_ssa_with_dominators`.
    pub call_effects: BTreeMap<SsaOpSite, SsaCallSiteEffect>,
    /// Promoted exact stack/RAM locations, dense by `SsaMemoryValueId`.
    pub memory_values: Vec<SsaMemoryValue>,
    pub memory_inputs: BTreeMap<SsaMemoryStorageKey, SsaMemoryValueId>,
    pub memory_operation_inputs: BTreeMap<SsaOpSite, Vec<SsaMemoryAccessPiece>>,
    pub memory_operation_outputs: BTreeMap<SsaOpSite, Vec<SsaMemoryAccessPiece>>,
    pub memory_phis: BTreeMap<u32, Vec<SsaMemoryPhiNode>>,
    /// Parallel copies, ordered by successor, predecessor, then storage.
    pub out_of_ssa_copies: Vec<SsaOutOfSsaCopy>,
    /// Dense by `SsaHighVariableId`.
    pub high_variables: Vec<SsaHighVariable>,
    /// Dense by `SsaValueId`.
    pub value_high_variables: Vec<SsaHighVariableId>,
    /// Dense by `SsaMemoryHighVariableId`.
    pub memory_high_variables: Vec<SsaMemoryHighVariable>,
    /// Dense by `SsaMemoryValueId`.
    pub value_memory_high_variables: Vec<SsaMemoryHighVariableId>,
    /// Per-value (pre-merge) live-range cover, dense by `SsaMemoryValueId`.
    /// Deliberately kept separate from `memory_high_variables[..].cover`
    /// (which merges every group member's cover into one per-block range):
    /// a live name-reuse check needs to compare *this specific value's* own
    /// range against another specific value's own range, not against a
    /// whole group's merged range, which can spuriously "cover" a block
    /// almost entirely even when no individual member is live across a
    /// given sub-range within it.
    pub memory_value_covers: Vec<Vec<SsaCoverBlock>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScalarSsaShapeError {
    NonDenseValue {
        index: usize,
        value: SsaValueId,
    },
    UnknownValueReference(SsaValueId),
    MissingAddressSpaceGuard {
        storage: SsaStorageKey,
    },
    StorageOutsideGuard {
        storage: SsaStorageKey,
    },
    InputDefinitionMismatch {
        storage: SsaStorageKey,
        value: SsaValueId,
    },
    OperationDefinitionMismatch {
        site: SsaOpSite,
        value: SsaValueId,
    },
    MalformedOperationOutputPieces {
        site: SsaOpSite,
    },
    MalformedOperationInputPieces {
        site: SsaUseSite,
    },
    PhiDefinitionMismatch {
        block: u32,
        value: SsaValueId,
    },
    PhiOutputStorageMismatch {
        block: u32,
        value: SsaValueId,
        expected: SsaStorageKey,
        actual: SsaStorageKey,
    },
    UnsortedPhiStorage {
        block: u32,
    },
    UnsortedPhiPredecessors {
        block: u32,
        output: SsaValueId,
    },
    MalformedDynamicGuard {
        site: SsaOpSite,
    },
    MalformedCallEffect {
        site: SsaOpSite,
    },
    NonDenseMemoryValue {
        index: usize,
        value: SsaMemoryValueId,
    },
    UnknownMemoryValueReference(SsaMemoryValueId),
    MalformedMemorySsa,
    UnsortedOutOfSsaCopies,
    InvalidOutOfSsaCopy {
        copy: SsaOutOfSsaCopy,
    },
    HighVariableMapLength {
        expected: usize,
        actual: usize,
    },
    NonDenseHighVariable {
        index: usize,
        high: SsaHighVariableId,
    },
    MalformedHighVariable {
        high: SsaHighVariableId,
    },
    HighVariableMembershipMismatch {
        value: SsaValueId,
        expected: SsaHighVariableId,
        actual: SsaHighVariableId,
    },
    MissingHighVariableMember {
        value: SsaValueId,
    },
}

impl NirScalarSsa {
    pub fn value(&self, id: SsaValueId) -> Option<&SsaValue> {
        self.values
            .get(id.0 as usize)
            .filter(|value| value.id == id)
    }

    pub fn memory_value(&self, id: SsaMemoryValueId) -> Option<&SsaMemoryValue> {
        self.memory_values
            .get(id.0 as usize)
            .filter(|value| value.id == id)
    }

    pub fn validate_shape(&self) -> Result<(), ScalarSsaShapeError> {
        for (index, value) in self.values.iter().enumerate() {
            if value.id.0 as usize != index {
                return Err(ScalarSsaShapeError::NonDenseValue {
                    index,
                    value: value.id,
                });
            }
            self.validate_storage_guard(value.storage)?;
        }

        let require_value = |id| {
            self.value(id)
                .map(|_| ())
                .ok_or(ScalarSsaShapeError::UnknownValueReference(id))
        };

        for (storage, value_id) in &self.inputs {
            require_value(*value_id)?;
            let value = self.value(*value_id).expect("validated value");
            if value.storage != *storage || value.definition != SsaValueDefinition::Input {
                return Err(ScalarSsaShapeError::InputDefinitionMismatch {
                    storage: *storage,
                    value: *value_id,
                });
            }
        }

        for (site, pieces) in &self.operation_outputs {
            if !self.access_pieces_are_well_formed(pieces) {
                return Err(ScalarSsaShapeError::MalformedOperationOutputPieces { site: *site });
            }
            for piece in pieces {
                require_value(piece.value)?;
                if self.value(piece.value).expect("validated value").definition
                    != SsaValueDefinition::Operation(*site)
                {
                    return Err(ScalarSsaShapeError::OperationDefinitionMismatch {
                        site: *site,
                        value: piece.value,
                    });
                }
            }
        }

        for (site, pieces) in &self.operation_inputs {
            if !self.access_pieces_are_well_formed(pieces) {
                return Err(ScalarSsaShapeError::MalformedOperationInputPieces { site: *site });
            }
            for piece in pieces {
                require_value(piece.value)?;
            }
        }

        for (block, phis) in &self.phis {
            if !phis
                .windows(2)
                .all(|pair| pair[0].storage < pair[1].storage)
            {
                return Err(ScalarSsaShapeError::UnsortedPhiStorage { block: *block });
            }
            for phi in phis {
                require_value(phi.output)?;
                if self.value(phi.output).expect("validated value").definition
                    != (SsaValueDefinition::Phi { block: *block })
                {
                    return Err(ScalarSsaShapeError::PhiDefinitionMismatch {
                        block: *block,
                        value: phi.output,
                    });
                }
                let output_storage = self.value(phi.output).expect("validated value").storage;
                if output_storage != phi.storage {
                    return Err(ScalarSsaShapeError::PhiOutputStorageMismatch {
                        block: *block,
                        value: phi.output,
                        expected: phi.storage,
                        actual: output_storage,
                    });
                }
                if !phi
                    .operands
                    .windows(2)
                    .all(|pair| pair[0].predecessor < pair[1].predecessor)
                {
                    return Err(ScalarSsaShapeError::UnsortedPhiPredecessors {
                        block: *block,
                        output: phi.output,
                    });
                }
                for operand in &phi.operands {
                    require_value(operand.value)?;
                }
            }
        }

        for (site, guard) in &self.dynamic_guards {
            if guard.site != *site || !guard.is_well_formed() {
                return Err(ScalarSsaShapeError::MalformedDynamicGuard { site: *site });
            }
        }

        for (site, effect) in &self.call_effects {
            if effect.site != *site {
                return Err(ScalarSsaShapeError::MalformedCallEffect { site: *site });
            }
            for pieces in &effect.argument_inputs {
                if !self.access_pieces_are_well_formed(pieces) {
                    return Err(ScalarSsaShapeError::MalformedCallEffect { site: *site });
                }
                for piece in pieces {
                    require_value(piece.value)?;
                }
            }
            let mut defined_storages = BTreeSet::new();
            if let Some(op_pieces) = self.operation_outputs.get(site) {
                for piece in op_pieces {
                    defined_storages
                        .insert(self.value(piece.value).expect("validated value").storage);
                }
            }
            for pieces in &effect.return_outputs {
                if !self.access_pieces_are_well_formed(pieces) {
                    return Err(ScalarSsaShapeError::MalformedCallEffect { site: *site });
                }
                for piece in pieces {
                    require_value(piece.value)?;
                    let value = self.value(piece.value).expect("validated value");
                    if value.definition != SsaValueDefinition::Operation(*site)
                        || !defined_storages.insert(value.storage)
                    {
                        return Err(ScalarSsaShapeError::MalformedCallEffect { site: *site });
                    }
                }
            }
            let mut previous_clobber_storage: Option<SsaStorageKey> = None;
            for &id in &effect.clobber_outputs {
                require_value(id)?;
                let value = self.value(id).expect("validated value");
                if value.definition != SsaValueDefinition::Operation(*site)
                    || !defined_storages.insert(value.storage)
                {
                    return Err(ScalarSsaShapeError::MalformedCallEffect { site: *site });
                }
                if previous_clobber_storage.is_some_and(|prev| prev >= value.storage) {
                    return Err(ScalarSsaShapeError::MalformedCallEffect { site: *site });
                }
                previous_clobber_storage = Some(value.storage);
            }
        }

        for (index, value) in self.memory_values.iter().enumerate() {
            if value.id.0 as usize != index {
                return Err(ScalarSsaShapeError::NonDenseMemoryValue {
                    index,
                    value: value.id,
                });
            }
            if value.storage.size == 0
                || (value.storage.region == SsaMemoryRegion::Ram && value.storage.offset < 0)
                || value
                    .storage
                    .offset
                    .checked_add(i128::from(value.storage.size))
                    .is_none()
            {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
        }
        let require_memory_value = |id: SsaMemoryValueId| {
            self.memory_values
                .get(id.0 as usize)
                .filter(|value| value.id == id)
                .ok_or(ScalarSsaShapeError::UnknownMemoryValueReference(id))
        };
        for (storage, value_id) in &self.memory_inputs {
            let value = require_memory_value(*value_id)?;
            if value.storage != *storage || value.definition != SsaValueDefinition::Input {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
        }
        for (site, pieces) in &self.memory_operation_inputs {
            let Some(guard) = self.dynamic_guards.get(site) else {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            };
            if !guard.effect.reads()
                || pieces.is_empty()
                || (guard.kind == SsaDynamicGuardKind::Load
                    && !self.memory_access_pieces_are_well_formed(pieces))
            {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
            for piece in pieces {
                require_memory_value(piece.value)?;
            }
        }
        for (site, pieces) in &self.memory_operation_outputs {
            if !self.memory_write_pieces_are_well_formed(pieces) {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
            for piece in pieces {
                let value = require_memory_value(piece.value)?;
                if value.definition != SsaValueDefinition::Operation(*site) {
                    return Err(ScalarSsaShapeError::MalformedMemorySsa);
                }
            }
            let Some(guard) = self.dynamic_guards.get(site) else {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            };
            if !guard.effect.writes() {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
        }
        if self.value_memory_high_variables.len() != self.memory_values.len()
            || self.memory_value_covers.len() != self.memory_values.len()
        {
            return Err(ScalarSsaShapeError::MalformedMemorySsa);
        }
        for cover in &self.memory_value_covers {
            if !cover.windows(2).all(|pair| pair[0] < pair[1])
                || cover.iter().any(|c| c.start >= c.end_exclusive)
            {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
        }
        let mut seen_memory_values = vec![false; self.memory_values.len()];
        for (index, high) in self.memory_high_variables.iter().enumerate() {
            let expected_id = SsaMemoryHighVariableId(index as u32);
            if high.id != expected_id
                || high.members.is_empty()
                || !high.members.windows(2).all(|pair| pair[0] < pair[1])
                || !high.cover.windows(2).all(|pair| pair[0] < pair[1])
                || high.cover.iter().any(|c| c.start >= c.end_exclusive)
            {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
            for member in &high.members {
                require_memory_value(*member)?;
                let member_index = member.0 as usize;
                if seen_memory_values[member_index]
                    || self.value_memory_high_variables[member_index] != high.id
                {
                    return Err(ScalarSsaShapeError::MalformedMemorySsa);
                }
                seen_memory_values[member_index] = true;
            }
        }
        if seen_memory_values.iter().any(|seen| !*seen) {
            return Err(ScalarSsaShapeError::MalformedMemorySsa);
        }
        for (block, phis) in &self.memory_phis {
            if !phis
                .windows(2)
                .all(|pair| pair[0].storage < pair[1].storage)
            {
                return Err(ScalarSsaShapeError::MalformedMemorySsa);
            }
            for phi in phis {
                let output = require_memory_value(phi.output)?;
                if output.storage != phi.storage
                    || output.definition != (SsaValueDefinition::Phi { block: *block })
                    || !phi
                        .operands
                        .windows(2)
                        .all(|pair| pair[0].predecessor < pair[1].predecessor)
                {
                    return Err(ScalarSsaShapeError::MalformedMemorySsa);
                }
                for operand in &phi.operands {
                    if require_memory_value(operand.value)?.storage != phi.storage {
                        return Err(ScalarSsaShapeError::MalformedMemorySsa);
                    }
                }
            }
        }

        if !self
            .out_of_ssa_copies
            .windows(2)
            .all(|pair| pair[0] < pair[1])
        {
            return Err(ScalarSsaShapeError::UnsortedOutOfSsaCopies);
        }
        for copy in &self.out_of_ssa_copies {
            require_value(copy.source)?;
            require_value(copy.destination)?;
            if self.value(copy.source).expect("validated value").storage != copy.storage
                || self
                    .value(copy.destination)
                    .expect("validated value")
                    .storage
                    != copy.storage
            {
                return Err(ScalarSsaShapeError::InvalidOutOfSsaCopy { copy: *copy });
            }
        }

        if self.value_high_variables.len() != self.values.len() {
            return Err(ScalarSsaShapeError::HighVariableMapLength {
                expected: self.values.len(),
                actual: self.value_high_variables.len(),
            });
        }
        let mut seen_values = vec![false; self.values.len()];
        for (index, high) in self.high_variables.iter().enumerate() {
            let expected_id = SsaHighVariableId(index as u32);
            if high.id != expected_id {
                return Err(ScalarSsaShapeError::NonDenseHighVariable {
                    index,
                    high: high.id,
                });
            }
            if high.members.is_empty()
                || !high.members.windows(2).all(|pair| pair[0] < pair[1])
                || !high.storage_family.windows(2).all(|pair| pair[0] < pair[1])
                || !high
                    .crossing_guards
                    .windows(2)
                    .all(|pair| pair[0] < pair[1])
                || !high.cover.windows(2).all(|pair| pair[0] < pair[1])
                || high
                    .cover
                    .iter()
                    .any(|cover| cover.start >= cover.end_exclusive)
                || high
                    .crossing_guards
                    .iter()
                    .any(|site| !self.dynamic_guards.contains_key(site))
            {
                return Err(ScalarSsaShapeError::MalformedHighVariable { high: high.id });
            }
            let mut actual_storage_family = Vec::new();
            for member in &high.members {
                require_value(*member)?;
                let member_index = member.0 as usize;
                if seen_values[member_index] {
                    return Err(ScalarSsaShapeError::MalformedHighVariable { high: high.id });
                }
                seen_values[member_index] = true;
                actual_storage_family.push(self.value(*member).expect("validated value").storage);
                let actual = self.value_high_variables[member_index];
                if actual != high.id {
                    return Err(ScalarSsaShapeError::HighVariableMembershipMismatch {
                        value: *member,
                        expected: high.id,
                        actual,
                    });
                }
            }
            actual_storage_family.sort_unstable();
            actual_storage_family.dedup();
            if actual_storage_family != high.storage_family {
                return Err(ScalarSsaShapeError::MalformedHighVariable { high: high.id });
            }
        }
        if let Some((index, _)) = seen_values.iter().enumerate().find(|(_, seen)| !**seen) {
            return Err(ScalarSsaShapeError::MissingHighVariableMember {
                value: SsaValueId(index as u32),
            });
        }

        Ok(())
    }

    fn validate_storage_guard(&self, storage: SsaStorageKey) -> Result<(), ScalarSsaShapeError> {
        let Some(guard) = self.address_spaces.get(&storage.space_id) else {
            return Err(ScalarSsaShapeError::MissingAddressSpaceGuard { storage });
        };
        let Some(end) = storage.offset.checked_add(u64::from(storage.size)) else {
            return Err(ScalarSsaShapeError::StorageOutsideGuard { storage });
        };
        if storage.size == 0
            || storage.offset < guard.observed_start
            || end > guard.observed_end_exclusive
        {
            return Err(ScalarSsaShapeError::StorageOutsideGuard { storage });
        }
        Ok(())
    }

    fn access_pieces_are_well_formed(&self, pieces: &[SsaAccessPiece]) -> bool {
        let Some(first) = pieces.first() else {
            return false;
        };
        if first.byte_offset != 0 {
            return false;
        }
        pieces.windows(2).all(|pair| {
            let Some(left) = self.value(pair[0].value) else {
                return false;
            };
            let Some(right) = self.value(pair[1].value) else {
                return false;
            };
            let Some(next_byte_offset) = pair[0].byte_offset.checked_add(left.storage.size) else {
                return false;
            };
            let Some(next_storage_offset) = left
                .storage
                .offset
                .checked_add(u64::from(left.storage.size))
            else {
                return false;
            };
            pair[1].byte_offset == next_byte_offset
                && right.storage.space_id == left.storage.space_id
                && right.storage.offset == next_storage_offset
        })
    }

    fn memory_access_pieces_are_well_formed(&self, pieces: &[SsaMemoryAccessPiece]) -> bool {
        let Some(first) = pieces.first() else {
            return false;
        };
        if first.byte_offset != 0 || self.memory_value(first.value).is_none() {
            return false;
        }
        pieces.windows(2).all(|pair| {
            let Some(left) = self.memory_value(pair[0].value) else {
                return false;
            };
            let Some(right) = self.memory_value(pair[1].value) else {
                return false;
            };
            pair[0]
                .byte_offset
                .checked_add(left.storage.size)
                .is_some_and(|offset| offset == pair[1].byte_offset)
                && left.storage.region == right.storage.region
                && left.storage.space_id == right.storage.space_id
                && left
                    .storage
                    .offset
                    .checked_add(i128::from(left.storage.size))
                    .is_some_and(|offset| offset == right.storage.offset)
        })
    }

    fn memory_write_pieces_are_well_formed(&self, pieces: &[SsaMemoryAccessPiece]) -> bool {
        if self.memory_access_pieces_are_well_formed(pieces) {
            return true;
        }
        if pieces.is_empty()
            || !pieces
                .iter()
                .all(|piece| piece.byte_offset == 0 && self.memory_value(piece.value).is_some())
        {
            return false;
        }
        pieces.windows(2).all(|pair| {
            let left = &self.memory_values[pair[0].value.0 as usize];
            let right = &self.memory_values[pair[1].value.0 as usize];
            left.storage < right.storage
        })
    }
}

impl SsaDynamicGuard {
    fn is_well_formed(&self) -> bool {
        if (self.kind == SsaDynamicGuardKind::Load && self.effect != SsaMemoryEffect::Read)
            || (self.kind == SsaDynamicGuardKind::Store && self.effect != SsaMemoryEffect::Write)
        {
            return false;
        }
        if self.kind == SsaDynamicGuardKind::Call
            && (self.region.is_some()
                || self.space_id.is_some()
                || self.precision != SsaGuardRangePrecision::Unknown)
        {
            return false;
        }
        if self.kind != SsaDynamicGuardKind::Call
            && (self.call_target.is_some() || self.call_effect_source.is_some())
        {
            return false;
        }
        match self.precision {
            SsaGuardRangePrecision::Unknown => {
                self.minimum_offset == 0
                    && self.maximum_offset_exclusive.is_none()
                    && self.step == 0
            }
            SsaGuardRangePrecision::Exact => {
                self.maximum_offset_exclusive
                    .is_some_and(|maximum| maximum > self.minimum_offset)
                    && self.step == 0
                    && self.space_id.is_some()
                    && self.region.is_some()
            }
            SsaGuardRangePrecision::Bounded => {
                self.maximum_offset_exclusive
                    .is_some_and(|maximum| maximum > self.minimum_offset)
                    && self.space_id.is_some()
                    && self.region.is_some()
                    && self.maximum_offset_exclusive.is_some_and(|maximum| {
                        self.step == 0
                            || u128::from(self.step) <= maximum.abs_diff(self.minimum_offset)
                    })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_storage(offset: i128) -> SsaMemoryStorageKey {
        SsaMemoryStorageKey {
            region: SsaMemoryRegion::Stack,
            space_id: 2,
            offset,
            size: 4,
        }
    }

    #[test]
    fn dynamic_guard_bounded_wide_signed_span_does_not_overflow() {
        let guard = SsaDynamicGuard {
            site: SsaOpSite { block: 0, op: 0 },
            kind: SsaDynamicGuardKind::Load,
            effect: SsaMemoryEffect::Read,
            region: Some(SsaMemoryRegion::Stack),
            space_id: Some(2),
            minimum_offset: i128::MIN,
            maximum_offset_exclusive: Some(10),
            step: 8,
            precision: SsaGuardRangePrecision::Bounded,
            call_target: None,
            call_effect_source: None,
        };
        assert!(guard.is_well_formed());
    }

    #[test]
    fn validate_shape_checks_memory_outputs_and_high_variable_invariants() {
        let storage = mem_storage(-8);
        let store_site = SsaOpSite { block: 0, op: 0 };
        let val = SsaMemoryValue {
            id: SsaMemoryValueId(0),
            storage,
            definition: SsaValueDefinition::Operation(store_site),
        };
        let guard = SsaDynamicGuard {
            site: store_site,
            kind: SsaDynamicGuardKind::Store,
            effect: SsaMemoryEffect::Write,
            region: Some(SsaMemoryRegion::Stack),
            space_id: Some(2),
            minimum_offset: -8,
            maximum_offset_exclusive: Some(-4),
            step: 0,
            precision: SsaGuardRangePrecision::Exact,
            call_target: None,
            call_effect_source: None,
        };
        let mut valid = NirScalarSsa::default();
        valid.dynamic_guards.insert(store_site, guard);
        valid.memory_values.push(val);
        valid.memory_operation_outputs.insert(
            store_site,
            vec![SsaMemoryAccessPiece {
                byte_offset: 0,
                value: SsaMemoryValueId(0),
            }],
        );
        valid.memory_high_variables.push(SsaMemoryHighVariable {
            id: SsaMemoryHighVariableId(0),
            members: vec![SsaMemoryValueId(0)],
            cover: vec![SsaCoverBlock {
                block: 0,
                start: 0,
                end_exclusive: 2,
            }],
        });
        valid
            .value_memory_high_variables
            .push(SsaMemoryHighVariableId(0));
        valid.memory_value_covers.push(vec![SsaCoverBlock {
            block: 0,
            start: 0,
            end_exclusive: 2,
        }]);
        assert_eq!(valid.validate_shape(), Ok(()));

        // 1. Non-zero starting byte_offset on memory_operation_outputs is rejected.
        let mut bad_output = valid.clone();
        bad_output
            .memory_operation_outputs
            .get_mut(&store_site)
            .unwrap()[0]
            .byte_offset = 4;
        assert_eq!(
            bad_output.validate_shape(),
            Err(ScalarSsaShapeError::MalformedMemorySsa)
        );

        // 2. Length mismatch on value_memory_high_variables is rejected.
        let mut bad_hv_len = valid.clone();
        bad_hv_len.value_memory_high_variables.clear();
        assert_eq!(
            bad_hv_len.validate_shape(),
            Err(ScalarSsaShapeError::MalformedMemorySsa)
        );

        // 3. Inverted cover interval in memory_value_covers is rejected.
        let mut bad_cover = valid.clone();
        bad_cover.memory_value_covers[0][0].start = 2;
        assert_eq!(
            bad_cover.validate_shape(),
            Err(ScalarSsaShapeError::MalformedMemorySsa)
        );

        // 4. Uncovered memory value is rejected.
        let mut missing_member = valid;
        missing_member.memory_high_variables.clear();
        assert_eq!(
            missing_member.validate_shape(),
            Err(ScalarSsaShapeError::MalformedMemorySsa)
        );
    }

    #[test]
    fn validate_shape_checks_call_effects_invariants() {
        let storage = |offset: u64| SsaStorageKey {
            space_id: 1,
            offset,
            size: 8,
        };
        let call_site = SsaOpSite { block: 0, op: 1 };
        let other_site = SsaOpSite { block: 0, op: 0 };
        let mut ssa = NirScalarSsa::default();
        ssa.address_spaces.insert(
            1,
            SsaAddressSpaceGuard {
                kind: SsaAddressSpaceKind::Register,
                observed_start: 0,
                observed_end_exclusive: 0x30,
            },
        );
        let arg = SsaValue {
            id: SsaValueId(0),
            storage: storage(0x00),
            definition: SsaValueDefinition::Input,
        };
        let ret = SsaValue {
            id: SsaValueId(1),
            storage: storage(0x08),
            definition: SsaValueDefinition::Operation(call_site),
        };
        let clob0 = SsaValue {
            id: SsaValueId(2),
            storage: storage(0x10),
            definition: SsaValueDefinition::Operation(call_site),
        };
        let clob1 = SsaValue {
            id: SsaValueId(3),
            storage: storage(0x18),
            definition: SsaValueDefinition::Operation(call_site),
        };
        let wrong_def = SsaValue {
            id: SsaValueId(4),
            storage: storage(0x20),
            definition: SsaValueDefinition::Operation(other_site),
        };
        ssa.values = vec![arg, ret, clob0, clob1, wrong_def];
        ssa.high_variables = (0..5u32)
            .map(|i| SsaHighVariable {
                id: SsaHighVariableId(i),
                members: vec![SsaValueId(i)],
                storage_family: vec![ssa.values[i as usize].storage],
                crossing_guards: Vec::new(),
                cover: vec![SsaCoverBlock {
                    block: 0,
                    start: 0,
                    end_exclusive: 1,
                }],
            })
            .collect();
        ssa.value_high_variables = (0..5u32).map(SsaHighVariableId).collect();
        ssa.call_effects.insert(
            call_site,
            SsaCallSiteEffect {
                site: call_site,
                kind: SsaCallKind::Direct,
                target: Some("callee".to_string()),
                argument_inputs: vec![vec![SsaAccessPiece {
                    byte_offset: 0,
                    value: SsaValueId(0),
                }]],
                return_outputs: vec![vec![SsaAccessPiece {
                    byte_offset: 0,
                    value: SsaValueId(1),
                }]],
                clobber_outputs: vec![SsaValueId(2), SsaValueId(3)],
                memory_effect: SsaMemoryEffect::ReadWrite,
                noreturn: false,
            },
        );
        assert_eq!(ssa.validate_shape(), Ok(()));

        // 1. Site mismatch.
        let mut bad_site = ssa.clone();
        bad_site.call_effects.get_mut(&call_site).unwrap().site = other_site;
        assert_eq!(
            bad_site.validate_shape(),
            Err(ScalarSsaShapeError::MalformedCallEffect { site: call_site })
        );

        // 2. Duplicate storage between return_outputs and clobber_outputs.
        let mut dup_storage = ssa.clone();
        dup_storage
            .call_effects
            .get_mut(&call_site)
            .unwrap()
            .clobber_outputs
            .insert(0, SsaValueId(1));
        assert_eq!(
            dup_storage.validate_shape(),
            Err(ScalarSsaShapeError::MalformedCallEffect { site: call_site })
        );

        // 3. Unsorted clobber_outputs.
        let mut unsorted = ssa.clone();
        unsorted
            .call_effects
            .get_mut(&call_site)
            .unwrap()
            .clobber_outputs
            .swap(0, 1);
        assert_eq!(
            unsorted.validate_shape(),
            Err(ScalarSsaShapeError::MalformedCallEffect { site: call_site })
        );

        // 4. Wrong definition site on clobber output.
        let mut bad_def = ssa;
        bad_def
            .call_effects
            .get_mut(&call_site)
            .unwrap()
            .clobber_outputs
            .push(SsaValueId(4));
        assert_eq!(
            bad_def.validate_shape(),
            Err(ScalarSsaShapeError::MalformedCallEffect { site: call_site })
        );
    }
}
