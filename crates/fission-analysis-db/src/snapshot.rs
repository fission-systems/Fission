//! The published program snapshot, its partial form, publication outcome and deltas.

use super::*;
use fission_loader::LoadedBinary;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize)]
pub struct ProgramSnapshot {
    pub(super) schema: String,
    pub(super) binary: BinaryMetadata,
    pub(super) memory_blocks: Vec<MemoryBlock>,
    pub(super) functions: Vec<FunctionRecord>,
    pub(super) symbols: Vec<SymbolRecord>,
    pub(super) relocations: Vec<RelocationRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) constant_pool: Vec<ConstantPoolRecord>,
    #[serde(skip)]
    pub(super) function_intervals: AddressIntervalIndex,
    #[serde(skip)]
    pub(super) memory_block_intervals: AddressIntervalIndex,
    #[serde(skip)]
    pub(super) program_identity: Arc<ProgramViewIdentity>,
}

impl PartialEq for ProgramSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.schema == other.schema
            && self.binary == other.binary
            && self.memory_blocks == other.memory_blocks
            && self.functions == other.functions
            && self.symbols == other.symbols
            && self.relocations == other.relocations
            && self.constant_pool == other.constant_pool
            && self.function_intervals == other.function_intervals
            && self.memory_block_intervals == other.memory_block_intervals
    }
}

impl Eq for ProgramSnapshot {}

#[derive(Deserialize)]
struct RawProgramSnapshot {
    schema: String,
    binary: BinaryMetadata,
    memory_blocks: Vec<MemoryBlock>,
    functions: Vec<FunctionRecord>,
    symbols: Vec<SymbolRecord>,
    relocations: Vec<RelocationRecord>,
    #[serde(default)]
    constant_pool: Vec<ConstantPoolRecord>,
}

impl<'de> serde::Deserialize<'de> for ProgramSnapshot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawProgramSnapshot::deserialize(deserializer)?;
        ProgramSnapshotBuilder::from_raw_parts(
            raw.schema,
            raw.binary,
            raw.memory_blocks,
            raw.functions,
            raw.symbols,
            raw.relocations,
        )
        .with_constant_pool(raw.constant_pool)
        .build()
        .map_err(serde::de::Error::custom)
    }
}

pub(crate) fn build_memory_block_intervals(memory_blocks: &[MemoryBlock]) -> AddressIntervalIndex {
    AddressIntervalIndex::from_items(memory_blocks, |block| {
        block
            .start
            .checked_add(block.size)
            .map(|end| (block.start, end))
    })
}

pub(crate) fn build_function_intervals(functions: &[FunctionRecord]) -> AddressIntervalIndex {
    AddressIntervalIndex::from_items(functions, |function| {
        function
            .entry
            .checked_add(function.size)
            .map(|end| (function.entry, end))
    })
}

/// Diagnostic snapshot returned by [`SnapshotPublication::Partial`] when a staged
/// snapshot fails integrity validation. Tables remain readable for diagnostics,
/// while derived query indexes are withheld so an unvalidated snapshot cannot
/// masquerade as authoritative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialProgramSnapshot {
    pub(super) schema: String,
    pub(super) binary: BinaryMetadata,
    pub(super) memory_blocks: Vec<MemoryBlock>,
    pub(super) functions: Vec<FunctionRecord>,
    pub(super) symbols: Vec<SymbolRecord>,
    pub(super) relocations: Vec<RelocationRecord>,
    pub(super) constant_pool: Vec<ConstantPoolRecord>,
    pub(super) report: SnapshotIntegrityReport,
}

impl PartialProgramSnapshot {
    pub fn schema(&self) -> &str {
        &self.schema
    }

    pub fn binary(&self) -> &BinaryMetadata {
        &self.binary
    }

    pub fn memory_blocks(&self) -> &[MemoryBlock] {
        &self.memory_blocks
    }

    pub fn functions(&self) -> &[FunctionRecord] {
        &self.functions
    }

    pub fn symbols(&self) -> &[SymbolRecord] {
        &self.symbols
    }

    pub fn relocations(&self) -> &[RelocationRecord] {
        &self.relocations
    }

    pub fn constant_pool(&self) -> &[ConstantPoolRecord] {
        &self.constant_pool
    }

    pub fn integrity_report(&self) -> &SnapshotIntegrityReport {
        &self.report
    }

    pub fn fact_inventory(&self) -> FactInventory {
        integrity::fact_inventory_from_tables(
            &self.memory_blocks,
            &self.functions,
            &self.symbols,
            &self.relocations,
            &self.constant_pool,
        )
    }

    pub fn to_builder(&self) -> ProgramSnapshotBuilder {
        ProgramSnapshotBuilder::from_raw_parts(
            self.schema.clone(),
            self.binary.clone(),
            self.memory_blocks.clone(),
            self.functions.clone(),
            self.symbols.clone(),
            self.relocations.clone(),
        )
        .with_constant_pool(self.constant_pool.clone())
    }
}

/// Outcome of the checked publication boundary on [`ProgramSnapshotBuilder::publish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotPublication {
    Valid(ProgramSnapshot),
    Partial(PartialProgramSnapshot),
}

impl SnapshotPublication {
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid(_))
    }

    pub fn into_result(self) -> Result<ProgramSnapshot, SnapshotIntegrityReport> {
        match self {
            Self::Valid(snapshot) => Ok(snapshot),
            Self::Partial(partial) => Err(partial.report),
        }
    }

    pub fn integrity_report(&self) -> SnapshotIntegrityReport {
        match self {
            Self::Valid(snapshot) => snapshot.integrity_report(),
            Self::Partial(partial) => partial.report.clone(),
        }
    }
}

/// Typed delta applied through [`ProgramSnapshotBuilder`] or
/// [`ProgramSnapshot::apply_delta`] to construct a replacement snapshot.
///
/// IDs inside a delta are resolved in the scope it is applied to (a builder's
/// staging IDs, or the IDs of the snapshot `apply_delta` is called on). The
/// `id` field of a row passed to an `Add*` delta is ignored; the builder
/// assigns a fresh one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramSnapshotDelta {
    ReplaceBinaryMetadata(BinaryMetadata),
    UpdateFunctionRange {
        id: FunctionId,
        entry: u64,
        size: u64,
    },
    RenameFunction {
        id: FunctionId,
        name: String,
    },
    AddFunction(FunctionRecord),
    RemoveFunction(FunctionId),
    UpdateMemoryBlockRange {
        id: MemoryBlockId,
        start: u64,
        size: u64,
    },
    AddMemoryBlock(MemoryBlock),
    RemoveMemoryBlock(MemoryBlockId),
    AddSymbol(SymbolRecord),
    RenameSymbol {
        id: SymbolId,
        name: String,
    },
    RemoveSymbol(SymbolId),
    AddRelocation(RelocationRecord),
    RemoveRelocation(RelocationId),
}

impl ProgramSnapshot {
    pub fn empty() -> Self {
        Self {
            schema: PROGRAM_SNAPSHOT_SCHEMA.to_string(),
            binary: BinaryMetadata {
                content_hash: String::new(),
                format: String::new(),
                bitness: 0,
                image_base: 0,
                entry_point: 0,
                processor: None,
                endian: None,
                abi: None,
                language_id: None,
                compiler_spec_id: None,
                packing: None,
            },
            memory_blocks: Vec::new(),
            functions: Vec::new(),
            symbols: Vec::new(),
            relocations: Vec::new(),
            constant_pool: Vec::new(),
            function_intervals: AddressIntervalIndex::default(),
            memory_block_intervals: AddressIntervalIndex::default(),
            program_identity: Arc::new(ProgramViewIdentity::empty()),
        }
    }

    pub fn builder(binary: BinaryMetadata) -> ProgramSnapshotBuilder {
        ProgramSnapshotBuilder::new(binary)
    }

    pub fn to_builder(&self) -> ProgramSnapshotBuilder {
        let mut builder = ProgramSnapshotBuilder::from_raw_parts(
            self.schema.clone(),
            self.binary.clone(),
            self.memory_blocks.clone(),
            self.functions.clone(),
            self.symbols.clone(),
            self.relocations.clone(),
        )
        .with_constant_pool(self.constant_pool.clone());
        builder.project_decision_revision = self.program_identity.project_decision_revision;
        builder.has_project_decisions = self.program_identity.has_project_decisions;
        builder
    }

    /// Structured identity binding binary content, load mapping, spec,
    /// analysis revision, and project decision revision.
    pub fn identity(&self) -> &ProgramViewIdentity {
        &self.program_identity
    }

    /// Validate that this snapshot is canonically sound and matches the
    /// identity, load mapping, spec, and project decisions of `binary`.
    pub fn validate_for_loaded_binary(
        &self,
        binary: &LoadedBinary,
    ) -> Result<(), ProgramJoinError> {
        let integrity = self.integrity_report();
        if !integrity.is_valid() {
            return Err(ProgramJoinError::InvalidSnapshot(integrity));
        }

        let bin_id = ProgramViewIdentity::from_loaded_binary(binary);
        let snap_id = &self.program_identity;
        let mut mismatches = Vec::new();

        match (&bin_id.content_hash, &snap_id.content_hash) {
            (IdentityField::Available(b), IdentityField::Available(s)) if b == s => {}
            (IdentityField::Available(b), IdentityField::Available(s)) => {
                mismatches.push(ProgramJoinMismatch::ContentHashMismatch {
                    binary: b.clone(),
                    snapshot: s.clone(),
                });
            }
            (IdentityField::Unavailable, IdentityField::Unavailable) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "binary",
                    field: "content_hash",
                });
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "snapshot",
                    field: "content_hash",
                });
            }
            (IdentityField::Unavailable, _) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "binary",
                    field: "content_hash",
                });
            }
            (_, IdentityField::Unavailable) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "snapshot",
                    field: "content_hash",
                });
            }
        }

        match (&bin_id.format, &snap_id.format) {
            (IdentityField::Available(b), IdentityField::Available(s)) if b == s => {}
            (IdentityField::Available(b), IdentityField::Available(s)) => {
                mismatches.push(ProgramJoinMismatch::FormatMismatch {
                    binary: b.clone(),
                    snapshot: s.clone(),
                });
            }
            (IdentityField::Unavailable, IdentityField::Unavailable) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "binary",
                    field: "format",
                });
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "snapshot",
                    field: "format",
                });
            }
            (IdentityField::Unavailable, _) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "binary",
                    field: "format",
                });
            }
            (_, IdentityField::Unavailable) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "snapshot",
                    field: "format",
                });
            }
        }

        match (bin_id.bitness, snap_id.bitness) {
            (IdentityField::Available(b), IdentityField::Available(s)) if b == s => {}
            (IdentityField::Available(b), IdentityField::Available(s)) => {
                mismatches.push(ProgramJoinMismatch::BitnessMismatch {
                    binary: b,
                    snapshot: s,
                });
            }
            (IdentityField::Unavailable, IdentityField::Unavailable) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "binary",
                    field: "bitness",
                });
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "snapshot",
                    field: "bitness",
                });
            }
            (IdentityField::Unavailable, _) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "binary",
                    field: "bitness",
                });
            }
            (_, IdentityField::Unavailable) => {
                mismatches.push(ProgramJoinMismatch::MissingRequiredIdentity {
                    side: "snapshot",
                    field: "bitness",
                });
            }
        }

        if bin_id.image_base != snap_id.image_base {
            mismatches.push(ProgramJoinMismatch::ImageBaseMismatch {
                binary: bin_id.image_base,
                snapshot: snap_id.image_base,
            });
        }
        if bin_id.entry_point != snap_id.entry_point {
            mismatches.push(ProgramJoinMismatch::EntryPointMismatch {
                binary: bin_id.entry_point,
                snapshot: snap_id.entry_point,
            });
        }
        if bin_id.load_mapping_digest != snap_id.load_mapping_digest {
            mismatches.push(ProgramJoinMismatch::LoadMappingMismatch {
                binary: bin_id.load_mapping_digest,
                snapshot: snap_id.load_mapping_digest,
            });
        }

        for (field, bin_val, snap_val) in [
            ("processor", &bin_id.processor, &snap_id.processor),
            ("endian", &bin_id.endian, &snap_id.endian),
            ("abi", &bin_id.abi, &snap_id.abi),
            ("language_id", &bin_id.language_id, &snap_id.language_id),
            (
                "compiler_spec_id",
                &bin_id.compiler_spec_id,
                &snap_id.compiler_spec_id,
            ),
        ] {
            if bin_val != snap_val {
                mismatches.push(ProgramJoinMismatch::LoadSpecMismatch {
                    field,
                    binary: bin_val.clone(),
                    snapshot: snap_val.clone(),
                });
            }
        }

        let decision_mismatch = match (
            bin_id.project_decision_revision,
            snap_id.project_decision_revision,
        ) {
            (IdentityField::Available(b), IdentityField::Available(s)) => b != s,
            (IdentityField::Available(_), IdentityField::Unavailable) => {
                bin_id.has_project_decisions
            }
            (IdentityField::Unavailable, IdentityField::Available(_)) => {
                snap_id.has_project_decisions
            }
            (IdentityField::Unavailable, IdentityField::Unavailable) => {
                bin_id.has_project_decisions != snap_id.has_project_decisions
            }
        };
        if decision_mismatch || bin_id.has_project_decisions != snap_id.has_project_decisions {
            mismatches.push(ProgramJoinMismatch::ProjectDecisionRevisionMismatch {
                binary: bin_id.project_decision_revision,
                snapshot: snap_id.project_decision_revision,
            });
        }

        if mismatches.is_empty() {
            Ok(())
        } else {
            Err(ProgramJoinError::IdentityMismatch(mismatches))
        }
    }

    pub fn schema(&self) -> &str {
        &self.schema
    }

    pub fn binary(&self) -> &BinaryMetadata {
        &self.binary
    }

    pub fn memory_blocks(&self) -> &[MemoryBlock] {
        &self.memory_blocks
    }

    pub fn functions(&self) -> &[FunctionRecord] {
        &self.functions
    }

    pub fn symbols(&self) -> &[SymbolRecord] {
        &self.symbols
    }

    pub fn relocations(&self) -> &[RelocationRecord] {
        &self.relocations
    }

    /// The constant-pool entries of a bytecode binary, ordered by
    /// `(space, token)`. Empty for every other format.
    pub fn constant_pool(&self) -> &[ConstantPoolRecord] {
        &self.constant_pool
    }

    /// The pool entry a `cpool` token names in `space`. The table's key is
    /// unique, so there is at most one.
    pub fn constant_pool_entry(
        &self,
        space: fission_loader::loader::PoolSpace,
        token: u32,
    ) -> Option<&ConstantPoolRecord> {
        let index = self
            .constant_pool
            .binary_search_by(|row| (row.space, row.token).cmp(&(space, token)))
            .ok()?;
        self.constant_pool.get(index)
    }

    pub fn try_from_loaded_binary(binary: &LoadedBinary) -> Result<Self, SnapshotIntegrityReport> {
        ProgramSnapshotBuilder::from_loaded_binary(binary).build()
    }

    pub fn publish_loaded_binary(binary: &LoadedBinary) -> SnapshotPublication {
        ProgramSnapshotBuilder::from_loaded_binary(binary).publish()
    }

    /// [`ProgramSnapshotBuilder::publish_quarantining_rows`] over the loader's
    /// facts: one malformed loader row costs that row (and the rows that
    /// reference it), not the whole program.
    pub fn publish_loaded_binary_quarantining_rows(
        binary: &LoadedBinary,
    ) -> QuarantinedPublication {
        ProgramSnapshotBuilder::from_loaded_binary(binary).publish_quarantining_rows()
    }

    pub fn apply_delta(&self, delta: ProgramSnapshotDelta) -> Result<Self, SnapshotUpdateError> {
        self.apply_deltas([delta])
    }

    /// Publish a replacement snapshot with `deltas` applied in order. IDs in
    /// the deltas are this snapshot's IDs; rows added by the batch get fresh
    /// IDs, so a delta cannot refer to a row added earlier in the same batch.
    /// The batch is all-or-nothing: any refused delta or failed validation
    /// publishes nothing.
    pub fn apply_deltas(
        &self,
        deltas: impl IntoIterator<Item = ProgramSnapshotDelta>,
    ) -> Result<Self, SnapshotUpdateError> {
        let mut builder = self.to_builder();
        for (index, delta) in deltas.into_iter().enumerate() {
            builder
                .apply_delta(delta)
                .map_err(|error| SnapshotUpdateError::RejectedDelta { index, error })?;
        }
        builder
            .canonicalize()
            .build()
            .map_err(SnapshotUpdateError::Integrity)
    }

    pub fn function_at(&self, entry: u64) -> Option<&FunctionRecord> {
        let index = self
            .functions
            .partition_point(|function| function.entry < entry);
        self.functions
            .get(index)
            .filter(|function| function.entry == entry)
    }

    pub fn functions_at(&self, entry: u64) -> impl Iterator<Item = &FunctionRecord> {
        let start = self
            .functions
            .partition_point(|function| function.entry < entry);
        let count = self.functions[start..].partition_point(|function| function.entry == entry);
        self.functions[start..start + count].iter()
    }

    /// Return the most specific function range containing `address`.
    ///
    /// For overlapping non-zero ranges, the smallest range wins and stable IDs
    /// break ties, keeping the query deterministic. A sized function that
    /// covers `address` wins, whatever else starts there: an assembly label or
    /// alias of size zero at the same entry (`_start`, say) says where
    /// something begins, not where it ends, and letting it win at the entry made
    /// the answer change between `entry` and `entry + 4` of the one function.
    /// A zero-sized function is returned only when no sized function covers
    /// the address.
    pub fn function_containing(&self, address: u64) -> Option<&FunctionRecord> {
        let functions = &self.functions;
        self.function_intervals
            .find_best(address, |candidate, current| {
                let candidate = &functions[candidate];
                current.is_none_or(|current| {
                    let current = &functions[current];
                    (candidate.size, candidate.entry, candidate.id)
                        < (current.size, current.entry, current.id)
                })
            })
            .and_then(|index| functions.get(index))
            .or_else(|| self.function_at(address))
    }

    pub fn memory_block_containing(&self, address: u64) -> Option<&MemoryBlock> {
        let blocks = &self.memory_blocks;
        self.memory_block_intervals
            .find_best(address, |candidate, current| {
                current.is_none_or(|current| {
                    (blocks[candidate].start, blocks[candidate].id)
                        < (blocks[current].start, blocks[current].id)
                })
            })
            .and_then(|index| blocks.get(index))
    }

    pub fn symbols_at(&self, address: u64) -> impl Iterator<Item = &SymbolRecord> {
        let start = self
            .symbols
            .partition_point(|symbol| symbol.address < address);
        let count = self.symbols[start..].partition_point(|symbol| symbol.address == address);
        self.symbols[start..start + count].iter()
    }

    pub fn relocations_at(&self, address: u64) -> impl Iterator<Item = &RelocationRecord> {
        let start = self
            .relocations
            .partition_point(|relocation| relocation.address < address);
        let count =
            self.relocations[start..].partition_point(|relocation| relocation.address == address);
        self.relocations[start..start + count].iter()
    }

    pub fn memory_blocks_overlapping(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = &MemoryBlock> {
        self.memory_blocks.iter().filter(move |block| {
            start < end
                && block.start < end
                && block
                    .start
                    .checked_add(block.size)
                    .is_some_and(|block_end| start < block_end)
        })
    }

    pub fn fact_inventory(&self) -> FactInventory {
        integrity::fact_inventory(self)
    }

    /// Validate the immutable snapshot contract without consulting parser or
    /// decompiler state. Consumers can fail closed before caching these facts.
    pub fn integrity_report(&self) -> SnapshotIntegrityReport {
        integrity::integrity_report(self)
    }
}

impl Default for ProgramSnapshot {
    fn default() -> Self {
        Self::empty()
    }
}
