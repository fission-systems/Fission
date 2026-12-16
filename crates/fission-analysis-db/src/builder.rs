//! Snapshot builder: staging IDs, delta/update errors and canonicalization.

use super::*;
use fission_loader::LoadedBinary;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

/// Foreign-key value that [`ProgramSnapshotBuilder::canonicalize`] writes for
/// a reference that names no unique staged row. It is never issued as a
/// staging ID, so it can only ever be reported as dangling.
pub(super) const UNRESOLVED_ID: u32 = u32::MAX;

/// Monotonic staging-ID source for one builder table. IDs are never reused:
/// removing a row does not move `next` back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdAllocator {
    next: u32,
}

impl IdAllocator {
    /// First ID above every ID already present (exhausted when that would be
    /// [`UNRESOLVED_ID`]).
    fn above(ids: impl Iterator<Item = u32>) -> Self {
        Self {
            next: ids
                .max()
                .map_or(0, |max| max.saturating_add(1).min(UNRESOLVED_ID)),
        }
    }

    fn allocate(&mut self, table: SnapshotTable) -> Result<u32, SnapshotDeltaError> {
        if self.next == UNRESOLVED_ID {
            return Err(SnapshotDeltaError::IdSpaceExhausted { table });
        }
        let id = self.next;
        self.next += 1;
        Ok(id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StagingIds {
    memory_blocks: IdAllocator,
    functions: IdAllocator,
    symbols: IdAllocator,
    relocations: IdAllocator,
}

impl StagingIds {
    pub(super) fn above(
        memory_blocks: &[MemoryBlock],
        functions: &[FunctionRecord],
        symbols: &[SymbolRecord],
        relocations: &[RelocationRecord],
    ) -> Self {
        Self {
            memory_blocks: IdAllocator::above(memory_blocks.iter().map(|row| row.id.0)),
            functions: IdAllocator::above(functions.iter().map(|row| row.id.0)),
            symbols: IdAllocator::above(symbols.iter().map(|row| row.id.0)),
            relocations: IdAllocator::above(relocations.iter().map(|row| row.id.0)),
        }
    }
}

/// Why [`ProgramSnapshotBuilder::apply_delta`] refused a typed delta. A refused
/// delta leaves the builder unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SnapshotDeltaError {
    /// The delta names an ID no staged row carries: it was removed earlier,
    /// it was never issued, or it came from a different snapshot.
    UnknownTarget { table: SnapshotTable, id: u32 },
    /// Several staged rows carry the ID, so the delta cannot say which one.
    AmbiguousTarget {
        table: SnapshotTable,
        id: u32,
        rows: usize,
    },
    /// An added row references an ID that names no live staged row.
    DanglingReference {
        table: SnapshotTable,
        field: String,
        target_table: SnapshotTable,
        target_id: u32,
    },
    /// Every staging ID for the table has been issued.
    IdSpaceExhausted { table: SnapshotTable },
}

impl fmt::Display for SnapshotDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownTarget { table, id } => {
                write!(
                    f,
                    "delta names {table:?} id {id}, which no staged row carries"
                )
            }
            Self::AmbiguousTarget { table, id, rows } => {
                write!(
                    f,
                    "delta names {table:?} id {id}, which {rows} staged rows carry"
                )
            }
            Self::DanglingReference {
                table,
                field,
                target_table,
                target_id,
            } => write!(
                f,
                "added {table:?} row references {target_table:?} id {target_id} via `{field}`, \
                 which no live staged row carries"
            ),
            Self::IdSpaceExhausted { table } => {
                write!(f, "no unissued staging id is left for {table:?}")
            }
        }
    }
}

impl std::error::Error for SnapshotDeltaError {}

/// Failure of [`ProgramSnapshot::apply_deltas`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotUpdateError {
    /// The delta at `index` in the batch was refused; nothing was published.
    RejectedDelta {
        index: usize,
        error: SnapshotDeltaError,
    },
    /// Every delta applied, but the resulting tables fail validation.
    Integrity(SnapshotIntegrityReport),
}

impl SnapshotUpdateError {
    /// The integrity report, when the batch applied but failed validation.
    pub fn integrity_report(&self) -> Option<&SnapshotIntegrityReport> {
        match self {
            Self::Integrity(report) => Some(report),
            Self::RejectedDelta { .. } => None,
        }
    }
}

impl fmt::Display for SnapshotUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RejectedDelta { index, error } => write!(f, "delta {index} rejected: {error}"),
            Self::Integrity(report) => report.fmt(f),
        }
    }
}

impl std::error::Error for SnapshotUpdateError {}

const TABLE_MEMORY_BLOCKS: usize = 0;
pub(super) const TABLE_FUNCTIONS: usize = 1;
const TABLE_SYMBOLS: usize = 2;
const TABLE_RELOCATIONS: usize = 3;

/// Staged builder used to construct or derive replacement snapshots prior to
/// validation at [`Self::publish`] / [`Self::build`].
///
/// Rows are changed only through typed deltas ([`Self::apply_delta`]), which
/// resolve IDs in the builder's staging scope (see the crate docs).
#[derive(Debug, Clone, Eq)]
pub struct ProgramSnapshotBuilder {
    pub(super) schema: String,
    pub(super) binary: BinaryMetadata,
    pub(super) memory_blocks: Vec<MemoryBlock>,
    pub(super) functions: Vec<FunctionRecord>,
    pub(super) symbols: Vec<SymbolRecord>,
    pub(super) relocations: Vec<RelocationRecord>,
    pub(super) constant_pool: Vec<ConstantPoolRecord>,
    pub(super) staging_ids: StagingIds,
    /// Per-table flag tracking whether `rows[i].id == i` (all IDs unique and `< UNRESOLVED_ID`).
    pub(super) dense_unique_ids: [bool; 4],
    pub(super) project_decision_revision: IdentityField<u64>,
    pub(super) has_project_decisions: bool,
}

impl PartialEq for ProgramSnapshotBuilder {
    fn eq(&self, other: &Self) -> bool {
        self.schema == other.schema
            && self.binary == other.binary
            && self.memory_blocks == other.memory_blocks
            && self.functions == other.functions
            && self.symbols == other.symbols
            && self.relocations == other.relocations
            && self.constant_pool == other.constant_pool
            && self.staging_ids == other.staging_ids
            && self.project_decision_revision == other.project_decision_revision
            && self.has_project_decisions == other.has_project_decisions
    }
}

fn is_dense_unique_ids<T>(rows: &[T], get_id: impl Fn(&T) -> u32) -> bool {
    rows.len() < UNRESOLVED_ID as usize
        && rows
            .iter()
            .enumerate()
            .all(|(index, row)| get_id(row) as usize == index)
}

fn is_sorted_by<T>(rows: &[T], order: impl Fn(&T, &T) -> Ordering) -> bool {
    rows.windows(2)
        .all(|pair| order(&pair[0], &pair[1]) != Ordering::Greater)
}

/// Index of the single staged row carrying `id`.
fn unique_row<T>(
    rows: &[T],
    dense: bool,
    table: SnapshotTable,
    id: u32,
    get_id: impl Fn(&T) -> u32,
) -> Result<usize, SnapshotDeltaError> {
    if dense {
        let index = id as usize;
        return if index < rows.len() {
            Ok(index)
        } else {
            Err(SnapshotDeltaError::UnknownTarget { table, id })
        };
    }
    let mut found = None;
    let mut count = 0;
    for (index, row) in rows.iter().enumerate() {
        if get_id(row) == id {
            count += 1;
            found.get_or_insert(index);
        }
    }
    match (found, count) {
        (Some(index), 1) => Ok(index),
        (None, _) => Err(SnapshotDeltaError::UnknownTarget { table, id }),
        (Some(_), rows) => Err(SnapshotDeltaError::AmbiguousTarget { table, id, rows }),
    }
}

/// Check that an added row's foreign key names exactly one live staged row.
fn resolve_reference<T>(
    rows: &[T],
    dense: bool,
    table: SnapshotTable,
    field: &str,
    target_table: SnapshotTable,
    target_id: u32,
    get_id: impl Fn(&T) -> u32,
) -> Result<(), SnapshotDeltaError> {
    match unique_row(rows, dense, target_table, target_id, get_id) {
        Ok(_) => Ok(()),
        Err(SnapshotDeltaError::UnknownTarget { .. }) => {
            Err(SnapshotDeltaError::DanglingReference {
                table,
                field: field.to_string(),
                target_table,
                target_id,
            })
        }
        Err(error) => Err(error),
    }
}

enum IdRemap {
    Identity { len: usize },
    Dense(Vec<u32>),
    Map(HashMap<u32, u32>),
}

impl IdRemap {
    fn remap(&self, old: u32) -> u32 {
        match self {
            Self::Identity { len } => {
                if (old as usize) < *len {
                    old
                } else {
                    UNRESOLVED_ID
                }
            }
            Self::Dense(map) => map.get(old as usize).copied().unwrap_or(UNRESOLVED_ID),
            Self::Map(map) => map.get(&old).copied().unwrap_or(UNRESOLVED_ID),
        }
    }
}

fn canonicalize_ids_no_map<T>(
    rows: &mut [T],
    dense: bool,
    order: impl Fn(&T, &T) -> Ordering,
    set_id: impl Fn(&mut T, u32),
) -> bool {
    let already_sorted = is_sorted_by(rows, &order);
    if dense && already_sorted {
        return true;
    }
    if !already_sorted {
        rows.sort_by(order);
    }
    for (index, row) in rows.iter_mut().enumerate() {
        // A table too long for a `u32` index cannot be published; the
        // out-of-range rows get an ID that validation rejects.
        let new_id = u32::try_from(index)
            .ok()
            .filter(|&id| id < UNRESOLVED_ID)
            .unwrap_or(UNRESOLVED_ID);
        set_id(row, new_id);
    }
    rows.len() < UNRESOLVED_ID as usize
}

/// Sort `rows` into canonical order, renumber them by position, and return
/// the staging-ID to canonical-ID remap. Staging IDs carried by more than one
/// row are left out of the map, so references to them become dangling
/// instead of picking one of the rows.
fn canonicalize_ids_with_remap<T>(
    rows: &mut [T],
    dense: bool,
    order: impl Fn(&T, &T) -> Ordering,
    get_id: impl Fn(&T) -> u32,
    set_id: impl Fn(&mut T, u32),
) -> (IdRemap, bool) {
    let already_sorted = is_sorted_by(rows, &order);
    if dense && already_sorted {
        return (IdRemap::Identity { len: rows.len() }, true);
    }
    if dense {
        rows.sort_by(order);
        let mut dense_map = vec![UNRESOLVED_ID; rows.len()];
        for (index, row) in rows.iter_mut().enumerate() {
            let old_id = get_id(row);
            let new_id = index as u32;
            dense_map[old_id as usize] = new_id;
            set_id(row, new_id);
        }
        return (IdRemap::Dense(dense_map), true);
    }
    let mut id_counts: HashMap<u32, usize> = HashMap::with_capacity(rows.len());
    for row in rows.iter() {
        *id_counts.entry(get_id(row)).or_default() += 1;
    }
    if !already_sorted {
        rows.sort_by(order);
    }
    let mut old_to_new = HashMap::with_capacity(rows.len());
    for (index, row) in rows.iter_mut().enumerate() {
        let old_id = get_id(row);
        // A table too long for a `u32` index cannot be published; the
        // out-of-range rows get an ID that validation rejects.
        let new_id = u32::try_from(index)
            .ok()
            .filter(|&id| id < UNRESOLVED_ID)
            .unwrap_or(UNRESOLVED_ID);
        if id_counts.get(&old_id).copied() == Some(1) && new_id != UNRESOLVED_ID {
            old_to_new.insert(old_id, new_id);
        }
        set_id(row, new_id);
    }
    (
        IdRemap::Map(old_to_new),
        rows.len() < UNRESOLVED_ID as usize,
    )
}

pub(crate) fn memory_block_order(left: &MemoryBlock, right: &MemoryBlock) -> Ordering {
    (left.start, &left.name, left.file_offset).cmp(&(right.start, &right.name, right.file_offset))
}

pub(crate) fn function_order(left: &FunctionRecord, right: &FunctionRecord) -> Ordering {
    (left.entry, &left.name, left.size).cmp(&(right.entry, &right.name, right.size))
}

pub(crate) fn symbol_order(left: &SymbolRecord, right: &SymbolRecord) -> Ordering {
    (left.address, left.kind, &left.name).cmp(&(right.address, right.kind, &right.name))
}

/// Canonical order of the constant-pool table: its lookup key.
pub(crate) fn constant_pool_order(
    left: &ConstantPoolRecord,
    right: &ConstantPoolRecord,
) -> Ordering {
    (left.space, left.token).cmp(&(right.space, right.token))
}

pub(crate) fn relocation_order(left: &RelocationRecord, right: &RelocationRecord) -> Ordering {
    (left.address, left.relocation_type, &left.symbol_name).cmp(&(
        right.address,
        right.relocation_type,
        &right.symbol_name,
    ))
}

impl ProgramSnapshotBuilder {
    pub fn new(binary: BinaryMetadata) -> Self {
        Self::from_raw_parts(
            PROGRAM_SNAPSHOT_SCHEMA.to_string(),
            binary,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }

    /// Stage rows exactly as given. Their IDs become staging IDs; duplicates
    /// are allowed here and surface as ambiguous targets or dangling
    /// references later.
    pub fn from_raw_parts(
        schema: String,
        binary: BinaryMetadata,
        memory_blocks: Vec<MemoryBlock>,
        functions: Vec<FunctionRecord>,
        symbols: Vec<SymbolRecord>,
        relocations: Vec<RelocationRecord>,
    ) -> Self {
        let staging_ids = StagingIds::above(&memory_blocks, &functions, &symbols, &relocations);
        let dense_unique_ids = [
            is_dense_unique_ids(&memory_blocks, |row| row.id.0),
            is_dense_unique_ids(&functions, |row| row.id.0),
            is_dense_unique_ids(&symbols, |row| row.id.0),
            is_dense_unique_ids(&relocations, |row| row.id.0),
        ];
        Self {
            schema,
            binary,
            memory_blocks,
            functions,
            symbols,
            relocations,
            constant_pool: Vec::new(),
            staging_ids,
            dense_unique_ids,
            project_decision_revision: IdentityField::Unavailable,
            has_project_decisions: false,
        }
    }

    pub fn from_loaded_binary(binary: &LoadedBinary) -> Self {
        let memory_blocks = build_memory_blocks(binary);
        let memory_block_intervals = build_memory_block_intervals(&memory_blocks);
        let functions = build_functions(&binary.functions, &memory_blocks, &memory_block_intervals);
        let symbols = build_symbols(binary, &functions);
        let relocations = build_relocations(binary, &symbols);
        let architecture = binary.architecture.as_ref();
        let load_spec = binary.load_spec.as_ref();
        let (decision_rev, has_decisions) = project_decision_state_from_binary(binary);

        let mut builder = Self::from_raw_parts(
            PROGRAM_SNAPSHOT_SCHEMA.to_string(),
            BinaryMetadata {
                content_hash: binary.hash.clone(),
                format: binary.format.clone(),
                bitness: if binary.is_64bit { 64 } else { 32 },
                image_base: binary.image_base,
                entry_point: binary.entry_point,
                processor: architecture.map(|value| value.processor.clone()),
                endian: architecture.map(|value| value.endian.clone()),
                abi: architecture.and_then(|value| value.abi.clone()),
                language_id: load_spec.map(|value| value.pair.language_id.as_str().to_string()),
                compiler_spec_id: load_spec
                    .map(|value| value.pair.compiler_spec_id.as_str().to_string()),
                packing: PackingFact::from_loaded_binary(binary).map(Box::new),
            },
            memory_blocks,
            functions,
            symbols,
            relocations,
        );
        builder.project_decision_revision = IdentityField::Available(decision_rev);
        builder.has_project_decisions = has_decisions;
        builder.constant_pool = build_constant_pool(binary);
        builder
    }

    /// Stage the constant-pool table exactly as given. Rows are not edited by
    /// deltas; [`Self::canonicalize`] sorts them by `(space, token)` and
    /// numbers them.
    pub fn with_constant_pool(mut self, constant_pool: Vec<ConstantPoolRecord>) -> Self {
        self.constant_pool = constant_pool;
        self
    }

    pub fn with_schema(mut self, schema: impl Into<String>) -> Self {
        self.schema = schema.into();
        self
    }

    pub fn with_binary(mut self, binary: BinaryMetadata) -> Self {
        self.binary = binary;
        self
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

    /// Stage a memory block under a fresh staging ID (the row's own `id` is
    /// ignored) and return that ID.
    pub fn add_memory_block(
        &mut self,
        mut block: MemoryBlock,
    ) -> Result<MemoryBlockId, SnapshotDeltaError> {
        let expected_dense_id = self.memory_blocks.len();
        let id = MemoryBlockId(
            self.staging_ids
                .memory_blocks
                .allocate(SnapshotTable::MemoryBlocks)?,
        );
        block.id = id;
        self.dense_unique_ids[TABLE_MEMORY_BLOCKS] &=
            (id.0 as usize) == expected_dense_id && expected_dense_id < UNRESOLVED_ID as usize;
        self.memory_blocks.push(block);
        Ok(id)
    }

    /// Stage a function under a fresh staging ID. Its `memory_block`, if any,
    /// must name exactly one live staged block.
    pub fn add_function(
        &mut self,
        mut function: FunctionRecord,
    ) -> Result<FunctionId, SnapshotDeltaError> {
        if let Some(block) = function.memory_block {
            resolve_reference(
                &self.memory_blocks,
                self.dense_unique_ids[TABLE_MEMORY_BLOCKS],
                SnapshotTable::Functions,
                "memory_block",
                SnapshotTable::MemoryBlocks,
                block.0,
                |row| row.id.0,
            )?;
        }
        let expected_dense_id = self.functions.len();
        let id = FunctionId(
            self.staging_ids
                .functions
                .allocate(SnapshotTable::Functions)?,
        );
        function.id = id;
        self.dense_unique_ids[TABLE_FUNCTIONS] &=
            (id.0 as usize) == expected_dense_id && expected_dense_id < UNRESOLVED_ID as usize;
        self.functions.push(function);
        Ok(id)
    }

    /// Stage a symbol under a fresh staging ID.
    pub fn add_symbol(&mut self, mut symbol: SymbolRecord) -> Result<SymbolId, SnapshotDeltaError> {
        let expected_dense_id = self.symbols.len();
        let id = SymbolId(self.staging_ids.symbols.allocate(SnapshotTable::Symbols)?);
        symbol.id = id;
        self.dense_unique_ids[TABLE_SYMBOLS] &=
            (id.0 as usize) == expected_dense_id && expected_dense_id < UNRESOLVED_ID as usize;
        self.symbols.push(symbol);
        Ok(id)
    }

    /// Stage a relocation under a fresh staging ID. Its `symbol`, if any,
    /// must name exactly one live staged symbol.
    pub fn add_relocation(
        &mut self,
        mut relocation: RelocationRecord,
    ) -> Result<RelocationId, SnapshotDeltaError> {
        if let Some(symbol) = relocation.symbol {
            resolve_reference(
                &self.symbols,
                self.dense_unique_ids[TABLE_SYMBOLS],
                SnapshotTable::Relocations,
                "symbol",
                SnapshotTable::Symbols,
                symbol.0,
                |row| row.id.0,
            )?;
        }
        let expected_dense_id = self.relocations.len();
        let id = RelocationId(
            self.staging_ids
                .relocations
                .allocate(SnapshotTable::Relocations)?,
        );
        relocation.id = id;
        self.dense_unique_ids[TABLE_RELOCATIONS] &=
            (id.0 as usize) == expected_dense_id && expected_dense_id < UNRESOLVED_ID as usize;
        self.relocations.push(relocation);
        Ok(id)
    }

    /// Apply one typed delta in the builder's staging scope.
    ///
    /// Update and remove deltas must name exactly one staged row; a delta
    /// naming a missing row is refused rather than treated as a no-op, since
    /// it was derived from a state the builder does not hold. Add deltas get a
    /// fresh staging ID that no earlier row, live or removed, has carried, and
    /// their foreign keys must name live rows. Removing a row does not touch
    /// rows that reference it: their references stay on the retired ID, which
    /// is never reissued, and publication reports them as dangling. On error
    /// the builder is unchanged.
    pub fn apply_delta(
        &mut self,
        delta: ProgramSnapshotDelta,
    ) -> Result<&mut Self, SnapshotDeltaError> {
        match delta {
            ProgramSnapshotDelta::ReplaceBinaryMetadata(binary) => {
                self.binary = binary;
            }
            ProgramSnapshotDelta::UpdateFunctionRange { id, entry, size } => {
                let index = unique_row(
                    &self.functions,
                    self.dense_unique_ids[TABLE_FUNCTIONS],
                    SnapshotTable::Functions,
                    id.0,
                    |row| row.id.0,
                )?;
                let row = &mut self.functions[index];
                row.entry = entry;
                row.size = size;
            }
            ProgramSnapshotDelta::RenameFunction { id, name } => {
                let index = unique_row(
                    &self.functions,
                    self.dense_unique_ids[TABLE_FUNCTIONS],
                    SnapshotTable::Functions,
                    id.0,
                    |row| row.id.0,
                )?;
                self.functions[index].name = name;
            }
            ProgramSnapshotDelta::AddFunction(function) => {
                self.add_function(function)?;
            }
            ProgramSnapshotDelta::RemoveFunction(id) => {
                let index = unique_row(
                    &self.functions,
                    self.dense_unique_ids[TABLE_FUNCTIONS],
                    SnapshotTable::Functions,
                    id.0,
                    |row| row.id.0,
                )?;
                if index + 1 < self.functions.len() {
                    self.dense_unique_ids[TABLE_FUNCTIONS] = false;
                }
                self.functions.remove(index);
            }
            ProgramSnapshotDelta::UpdateMemoryBlockRange { id, start, size } => {
                let index = unique_row(
                    &self.memory_blocks,
                    self.dense_unique_ids[TABLE_MEMORY_BLOCKS],
                    SnapshotTable::MemoryBlocks,
                    id.0,
                    |row| row.id.0,
                )?;
                let row = &mut self.memory_blocks[index];
                row.start = start;
                row.size = size;
            }
            ProgramSnapshotDelta::AddMemoryBlock(block) => {
                self.add_memory_block(block)?;
            }
            ProgramSnapshotDelta::RemoveMemoryBlock(id) => {
                let index = unique_row(
                    &self.memory_blocks,
                    self.dense_unique_ids[TABLE_MEMORY_BLOCKS],
                    SnapshotTable::MemoryBlocks,
                    id.0,
                    |row| row.id.0,
                )?;
                if index + 1 < self.memory_blocks.len() {
                    self.dense_unique_ids[TABLE_MEMORY_BLOCKS] = false;
                }
                self.memory_blocks.remove(index);
            }
            ProgramSnapshotDelta::AddSymbol(symbol) => {
                self.add_symbol(symbol)?;
            }
            ProgramSnapshotDelta::RenameSymbol { id, name } => {
                let index = unique_row(
                    &self.symbols,
                    self.dense_unique_ids[TABLE_SYMBOLS],
                    SnapshotTable::Symbols,
                    id.0,
                    |row| row.id.0,
                )?;
                self.symbols[index].name = name;
            }
            ProgramSnapshotDelta::RemoveSymbol(id) => {
                let index = unique_row(
                    &self.symbols,
                    self.dense_unique_ids[TABLE_SYMBOLS],
                    SnapshotTable::Symbols,
                    id.0,
                    |row| row.id.0,
                )?;
                if index + 1 < self.symbols.len() {
                    self.dense_unique_ids[TABLE_SYMBOLS] = false;
                }
                self.symbols.remove(index);
            }
            ProgramSnapshotDelta::AddRelocation(relocation) => {
                self.add_relocation(relocation)?;
            }
            ProgramSnapshotDelta::RemoveRelocation(id) => {
                let index = unique_row(
                    &self.relocations,
                    self.dense_unique_ids[TABLE_RELOCATIONS],
                    SnapshotTable::Relocations,
                    id.0,
                    |row| row.id.0,
                )?;
                if index + 1 < self.relocations.len() {
                    self.dense_unique_ids[TABLE_RELOCATIONS] = false;
                }
                self.relocations.remove(index);
            }
        }
        Ok(self)
    }

    /// Sort all four tables into canonical order, reassign sequential row IDs,
    /// and remap foreign keys. A reference whose staging ID names no row, or
    /// names several, becomes a dangling reference that validation reports;
    /// it never binds to some other row.
    ///
    /// This ends the staging scope: staging IDs handed out before the call
    /// mean nothing afterwards, and new rows are numbered after the canonical
    /// ones.
    pub fn canonicalize(mut self) -> Self {
        let (block_map, block_dense) = canonicalize_ids_with_remap(
            &mut self.memory_blocks,
            self.dense_unique_ids[TABLE_MEMORY_BLOCKS],
            memory_block_order,
            |row| row.id.0,
            |row, id| row.id = MemoryBlockId(id),
        );
        for function in &mut self.functions {
            function.memory_block = function
                .memory_block
                .map(|old| MemoryBlockId(block_map.remap(old.0)));
        }

        let (symbol_map, symbol_dense) = canonicalize_ids_with_remap(
            &mut self.symbols,
            self.dense_unique_ids[TABLE_SYMBOLS],
            symbol_order,
            |row| row.id.0,
            |row, id| row.id = SymbolId(id),
        );
        for relocation in &mut self.relocations {
            relocation.symbol = relocation
                .symbol
                .map(|old| SymbolId(symbol_map.remap(old.0)));
        }

        let fn_dense = canonicalize_ids_no_map(
            &mut self.functions,
            self.dense_unique_ids[TABLE_FUNCTIONS],
            function_order,
            |row, id| row.id = FunctionId(id),
        );
        let reloc_dense = canonicalize_ids_no_map(
            &mut self.relocations,
            self.dense_unique_ids[TABLE_RELOCATIONS],
            relocation_order,
            |row, id| row.id = RelocationId(id),
        );
        self.constant_pool.sort_by(constant_pool_order);
        for (index, row) in self.constant_pool.iter_mut().enumerate() {
            row.id = ConstantPoolId(index as u32);
        }
        self.dense_unique_ids = [block_dense, fn_dense, symbol_dense, reloc_dense];
        self.staging_ids = StagingIds::above(
            &self.memory_blocks,
            &self.functions,
            &self.symbols,
            &self.relocations,
        );
        self
    }

    /// Checked publication boundary: validates every table invariant on the
    /// staged rows and, only when they hold, derives the interval indexes and
    /// exposes a [`ProgramSnapshot`].
    ///
    /// The indexes are built once, here, from the rows just validated, and the
    /// published snapshot cannot be mutated afterwards, so publication does
    /// not re-derive them to compare. [`ProgramSnapshot::integrity_report`]
    /// remains the independent audit: it re-derives both indexes from the
    /// rows and compares them with the cached ones.
    pub fn publish(self) -> SnapshotPublication {
        let report = self.validate_tables();
        if report.is_valid() {
            SnapshotPublication::Valid(self.seal())
        } else {
            SnapshotPublication::Partial(self.into_partial(report))
        }
    }

    /// Publication that rejects individual rows instead of the whole snapshot.
    ///
    /// When the only violations are confined to rows (a range that overflows
    /// the address space, a foreign key naming no row, a function outside the
    /// block it names), those rows are left out, as is every row whose foreign
    /// key names a left-out row, and the remaining rows are published. No row
    /// is altered to make it valid: a row is either published exactly as
    /// staged or listed in [`QuarantinedPublication::rejected_rows`] with its
    /// reasons. Violations that belong to the snapshot as a whole (schema,
    /// binary identity, row IDs, canonical order) are not attributable to a
    /// row, so they still yield [`SnapshotPublication::Partial`] with nothing
    /// quarantined.
    pub fn publish_quarantining_rows(self) -> QuarantinedPublication {
        quarantine::publish_quarantining_rows(self)
    }

    pub(super) fn validate_tables(&self) -> SnapshotIntegrityReport {
        integrity::validate_tables(&integrity::SnapshotTables {
            schema: &self.schema,
            binary: &self.binary,
            memory_blocks: &self.memory_blocks,
            functions: &self.functions,
            symbols: &self.symbols,
            relocations: &self.relocations,
            constant_pool: &self.constant_pool,
        })
    }

    /// Derive the interval indexes from rows that have just passed
    /// [`Self::validate_tables`] and expose them as a published snapshot.
    pub(super) fn seal(self) -> ProgramSnapshot {
        let memory_block_intervals = build_memory_block_intervals(&self.memory_blocks);
        let function_intervals = build_function_intervals(&self.functions);
        let program_identity = ProgramViewIdentity::from_snapshot_parts(
            &self.schema,
            &self.binary,
            &self.memory_blocks,
            &self.functions,
            &self.symbols,
            &self.relocations,
            &self.constant_pool,
            self.project_decision_revision,
            self.has_project_decisions,
        );
        ProgramSnapshot {
            schema: self.schema,
            binary: self.binary,
            memory_blocks: self.memory_blocks,
            functions: self.functions,
            symbols: self.symbols,
            relocations: self.relocations,
            constant_pool: self.constant_pool,
            function_intervals,
            memory_block_intervals,
            program_identity: Arc::new(program_identity),
        }
    }

    pub(super) fn into_partial(self, report: SnapshotIntegrityReport) -> PartialProgramSnapshot {
        PartialProgramSnapshot {
            schema: self.schema,
            binary: self.binary,
            memory_blocks: self.memory_blocks,
            functions: self.functions,
            symbols: self.symbols,
            relocations: self.relocations,
            constant_pool: self.constant_pool,
            report,
        }
    }

    pub fn build(self) -> Result<ProgramSnapshot, SnapshotIntegrityReport> {
        self.publish().into_result()
    }
}
