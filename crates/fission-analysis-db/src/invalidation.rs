//! Query dependency tokens, negative-dependency invalidation, and pinned
//! snapshot isolation for derived facts over [`ProgramSnapshot`].
//!
//! # Isolation model: snapshot isolation vs serializability
//!
//! [`RevisionedAddressResolver`] provides [`IsolationLevel::SnapshotIsolation`],
//! **not** serializability and **not** general multi-version row storage:
//!
//! - Every [`PinnedReadView`] pins an immutable `Arc<ProgramSnapshot>` paired
//!   with its [`SnapshotRevisionStamp`] (`generation`, per-table generations,
//!   resource configuration generation/digest, `analysis_revision`, and
//!   `load_mapping_digest`). Readers never observe torn multi-table states.
//! - Writers publish replacement snapshots atomically via single-writer commit
//!   methods ([`RevisionedAddressResolver::apply_deltas`] and
//!   [`RevisionedAddressResolver::set_resource_config_digest`]).
//! - Derived computations carried from an older snapshot may finish coherently
//!   on their own pinned read view, but **cannot** publish directly as current
//!   ([`RevisionedAddressResolver::publish_derived`] rejects stale
//!   generations) and may be admitted only through
//!   [`RevisionedAddressResolver::revalidate_and_publish`] if every recorded
//!   [`QueryDependencyToken`] — including negative dependencies on empty
//!   ranges/points — remains uninvalidated through the current generation.
//! - Unlike serializability, concurrent read-only snapshots do not acquire
//!   phantom-preventing two-phase locks or abort another reader simply because
//!   a writer committed concurrently elsewhere in memory.

use super::{
    FNV_OFFSET_BASIS, FunctionRecord, IdentityField, MemoryBlock, ProgramSnapshot,
    ProgramSnapshotDelta, SnapshotTable, SnapshotUpdateError, SymbolKind, SymbolRecord,
    fnv_write_bytes, fnv_write_str, fnv_write_u64,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::mem::size_of;
use std::sync::Arc;

const DEFAULT_MAX_RETAINED_DELTAS: usize = 64;

/// Concurrency guarantee provided by [`RevisionedAddressResolver`] and
/// [`PinnedReadView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationLevel {
    /// Readers observe a consistent, immutable `Arc<ProgramSnapshot>` at the
    /// generation when their [`PinnedReadView`] was acquired. Writers commit
    /// atomically and derived outputs cannot become current unless validated
    /// against the latest generation. Does **not** provide serializability
    /// (read-write conflict detection across concurrent writers) or full MVCC.
    SnapshotIsolation,
}

/// Inclusive closed address interval `[start, end_inclusive]` safe across `u64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AddressSpan {
    pub start: u64,
    pub end_inclusive: u64,
}

impl AddressSpan {
    pub fn point(address: u64) -> Self {
        Self {
            start: address,
            end_inclusive: address,
        }
    }

    pub fn from_half_open(start: u64, end: u64) -> Option<Self> {
        (start < end).then_some(Self {
            start,
            end_inclusive: end - 1,
        })
    }

    pub fn from_start_size(start: u64, size: u64) -> Self {
        if size == 0 {
            Self::point(start)
        } else {
            Self {
                start,
                end_inclusive: start.saturating_add(size - 1),
            }
        }
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.start <= other.end_inclusive && other.start <= self.end_inclusive
    }
}

/// Monotonic revision counter per canonical table plus binary/config metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TableGenerations {
    pub binary_metadata: u64,
    pub memory_blocks: u64,
    pub functions: u64,
    pub symbols: u64,
    pub relocations: u64,
    /// Never bumped by a delta: the constant-pool table is built from the
    /// loader's facts and is not edited afterwards.
    #[serde(default)]
    pub constant_pool: u64,
}

impl TableGenerations {
    pub fn for_table(&self, table: SnapshotTable) -> u64 {
        match table {
            SnapshotTable::MemoryBlocks => self.memory_blocks,
            SnapshotTable::Functions => self.functions,
            SnapshotTable::Symbols => self.symbols,
            SnapshotTable::Relocations => self.relocations,
            SnapshotTable::ConstantPool => self.constant_pool,
        }
    }

    pub fn bump_table(&mut self, table: SnapshotTable) {
        match table {
            SnapshotTable::MemoryBlocks => self.memory_blocks += 1,
            SnapshotTable::Functions => self.functions += 1,
            SnapshotTable::Symbols => self.symbols += 1,
            SnapshotTable::Relocations => self.relocations += 1,
            SnapshotTable::ConstantPool => self.constant_pool += 1,
        }
    }
}

/// Revision coordinates identifying the exact snapshot + resource configuration
/// state over which a query or derived fact was computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRevisionStamp {
    pub generation: u64,
    pub table_generations: TableGenerations,
    pub resource_config_generation: u64,
    pub resource_config_digest: u64,
    pub analysis_revision: IdentityField<u64>,
    pub load_mapping_digest: IdentityField<u64>,
}

impl SnapshotRevisionStamp {
    pub fn initial(snapshot: &ProgramSnapshot, resource_config_digest: u64) -> Self {
        let identity = snapshot.identity();
        Self {
            generation: 0,
            table_generations: TableGenerations::default(),
            resource_config_generation: 0,
            resource_config_digest,
            analysis_revision: identity.analysis_revision,
            load_mapping_digest: identity.load_mapping_digest,
        }
    }
}

/// Conservative address/table change summary recorded for one committed delta
/// batch or configuration update. Used both for targeted invalidation (including
/// negative dependencies) and bounded delta-log revalidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaFootprint {
    pub base_generation: u64,
    pub target_generation: u64,
    pub config_changed: bool,
    pub memory_blocks_changed: bool,
    pub functions_changed: bool,
    pub symbols_changed: bool,
    pub relocations_changed: bool,
    pub memory_block_spans: Vec<AddressSpan>,
    pub function_spans: Vec<AddressSpan>,
    pub symbol_spans: Vec<AddressSpan>,
    pub relocation_spans: Vec<AddressSpan>,
}

impl DeltaFootprint {
    /// Compute the footprint of `deltas` relative to the pre-delta `base`
    /// snapshot so removed/moved/renamed rows record both their pre-delta and
    /// post-delta address footprints.
    pub fn from_deltas(
        base: &ProgramSnapshot,
        deltas: &[ProgramSnapshotDelta],
        base_generation: u64,
        target_generation: u64,
    ) -> Self {
        let mut footprint = Self {
            base_generation,
            target_generation,
            config_changed: false,
            memory_blocks_changed: false,
            functions_changed: false,
            symbols_changed: false,
            relocations_changed: false,
            memory_block_spans: Vec::new(),
            function_spans: Vec::new(),
            symbol_spans: Vec::new(),
            relocation_spans: Vec::new(),
        };

        for delta in deltas {
            match delta {
                ProgramSnapshotDelta::ReplaceBinaryMetadata(binary) => {
                    if binary != base.binary() {
                        footprint.config_changed = true;
                    }
                }
                ProgramSnapshotDelta::UpdateFunctionRange { id, entry, size } => {
                    footprint.functions_changed = true;
                    if let Some(old) = base.functions().iter().find(|f| f.id == *id) {
                        footprint
                            .function_spans
                            .push(AddressSpan::from_start_size(old.entry, old.size));
                    }
                    footprint
                        .function_spans
                        .push(AddressSpan::from_start_size(*entry, *size));
                }
                ProgramSnapshotDelta::RenameFunction { id, .. } => {
                    footprint.functions_changed = true;
                    if let Some(old) = base.functions().iter().find(|f| f.id == *id) {
                        footprint
                            .function_spans
                            .push(AddressSpan::from_start_size(old.entry, old.size));
                    }
                }
                ProgramSnapshotDelta::AddFunction(function) => {
                    footprint.functions_changed = true;
                    footprint
                        .function_spans
                        .push(AddressSpan::from_start_size(function.entry, function.size));
                }
                ProgramSnapshotDelta::RemoveFunction(id) => {
                    footprint.functions_changed = true;
                    if let Some(old) = base.functions().iter().find(|f| f.id == *id) {
                        footprint
                            .function_spans
                            .push(AddressSpan::from_start_size(old.entry, old.size));
                    }
                }
                ProgramSnapshotDelta::UpdateMemoryBlockRange { id, start, size } => {
                    footprint.memory_blocks_changed = true;
                    if let Some(old) = base.memory_blocks().iter().find(|b| b.id == *id) {
                        footprint
                            .memory_block_spans
                            .push(AddressSpan::from_start_size(old.start, old.size));
                    }
                    footprint
                        .memory_block_spans
                        .push(AddressSpan::from_start_size(*start, *size));
                }
                ProgramSnapshotDelta::AddMemoryBlock(block) => {
                    footprint.memory_blocks_changed = true;
                    footprint
                        .memory_block_spans
                        .push(AddressSpan::from_start_size(block.start, block.size));
                }
                ProgramSnapshotDelta::RemoveMemoryBlock(id) => {
                    footprint.memory_blocks_changed = true;
                    if let Some(old) = base.memory_blocks().iter().find(|b| b.id == *id) {
                        footprint
                            .memory_block_spans
                            .push(AddressSpan::from_start_size(old.start, old.size));
                    }
                }
                ProgramSnapshotDelta::AddSymbol(symbol) => {
                    footprint.symbols_changed = true;
                    footprint
                        .symbol_spans
                        .push(AddressSpan::point(symbol.address));
                }
                ProgramSnapshotDelta::RenameSymbol { id, .. } => {
                    footprint.symbols_changed = true;
                    if let Some(old) = base.symbols().iter().find(|s| s.id == *id) {
                        footprint.symbol_spans.push(AddressSpan::point(old.address));
                    }
                }
                ProgramSnapshotDelta::RemoveSymbol(id) => {
                    footprint.symbols_changed = true;
                    if let Some(old) = base.symbols().iter().find(|s| s.id == *id) {
                        footprint.symbol_spans.push(AddressSpan::point(old.address));
                    }
                }
                ProgramSnapshotDelta::AddRelocation(relocation) => {
                    footprint.relocations_changed = true;
                    footprint
                        .relocation_spans
                        .push(AddressSpan::from_start_size(
                            relocation.address,
                            u64::from(relocation.size),
                        ));
                }
                ProgramSnapshotDelta::RemoveRelocation(id) => {
                    footprint.relocations_changed = true;
                    if let Some(old) = base.relocations().iter().find(|r| r.id == *id) {
                        footprint
                            .relocation_spans
                            .push(AddressSpan::from_start_size(
                                old.address,
                                u64::from(old.size),
                            ));
                    }
                }
            }
        }

        footprint
    }

    pub fn from_config_change(base_generation: u64, target_generation: u64) -> Self {
        Self {
            base_generation,
            target_generation,
            config_changed: true,
            memory_blocks_changed: false,
            functions_changed: false,
            symbols_changed: false,
            relocations_changed: false,
            memory_block_spans: Vec::new(),
            function_spans: Vec::new(),
            symbol_spans: Vec::new(),
            relocation_spans: Vec::new(),
        }
    }

    pub fn table_changed(&self, table: SnapshotTable) -> bool {
        match table {
            SnapshotTable::MemoryBlocks => self.memory_blocks_changed,
            SnapshotTable::Functions => self.functions_changed,
            SnapshotTable::Symbols => self.symbols_changed,
            SnapshotTable::Relocations => self.relocations_changed,
            // No delta edits the pool.
            SnapshotTable::ConstantPool => false,
        }
    }

    pub fn spans_for_table(&self, table: SnapshotTable) -> &[AddressSpan] {
        match table {
            SnapshotTable::MemoryBlocks => &self.memory_block_spans,
            SnapshotTable::Functions => &self.function_spans,
            SnapshotTable::Symbols => &self.symbol_spans,
            SnapshotTable::Relocations => &self.relocation_spans,
            SnapshotTable::ConstantPool => &[],
        }
    }

    pub fn estimated_bytes(&self) -> usize {
        size_of::<Self>()
            + (self.memory_block_spans.capacity()
                + self.function_spans.capacity()
                + self.symbol_spans.capacity()
                + self.relocation_spans.capacity())
                * size_of::<AddressSpan>()
    }
}

/// Natural key identifying a winning row across snapshot republications
/// without relying on snapshot-scoped canonical row IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "fact_kind", rename_all = "snake_case")]
pub enum NaturalFactKey {
    Function {
        entry: u64,
        name: String,
        size: u64,
    },
    MemoryBlock {
        start: u64,
        name: String,
        size: u64,
    },
    Symbol {
        address: u64,
        kind: SymbolKind,
        name: String,
    },
}

/// Scope of a predicate query over a canonical table or snapshot spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PredicateScope {
    AddressRange { start: u64, end: u64 },
    WholeTable,
    BinaryAndSpec,
}

/// Shape of a point, range, containment, or predicate read against
/// [`ProgramSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QueryShape {
    Point {
        table: SnapshotTable,
        address: u64,
    },
    ContainingPoint {
        table: SnapshotTable,
        address: u64,
    },
    Range {
        table: SnapshotTable,
        start: u64,
        end: u64,
    },
    Predicate {
        table: SnapshotTable,
        scope: PredicateScope,
    },
}

/// Result shape captured in a [`QueryDependencyToken`], explicitly recording
/// empty results (negative dependencies) and contender winners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObservedQueryOutcome {
    Empty,
    Winner {
        winner: NaturalFactKey,
        contender_count: usize,
    },
    MatchedSet {
        count: usize,
        digest: u64,
    },
}

/// Why a query read could not produce a complete dependency witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    Cancelled,
    PartialSnapshot,
    UnknownConfig,
    UnvalidatedRevision,
}

/// Completeness status recorded on a [`QueryDependencyToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum QueryCompleteness {
    Complete,
    Incomplete { reason: IncompleteReason },
}

/// Recorded read witness over a point, interval, winner selection, or
/// predicate, including empty (`ObservedQueryOutcome::Empty`) negative reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryDependencyToken {
    pub query: QueryShape,
    pub observed: ObservedQueryOutcome,
    pub completeness: QueryCompleteness,
    pub input_generation: u64,
    pub table_generation: u64,
    pub config_generation: u64,
}

impl QueryDependencyToken {
    pub fn is_complete(&self) -> bool {
        matches!(self.completeness, QueryCompleteness::Complete)
    }

    pub fn estimated_bytes(&self) -> usize {
        let extra = match &self.observed {
            ObservedQueryOutcome::Winner { winner, .. } => match winner {
                NaturalFactKey::Function { name, .. }
                | NaturalFactKey::MemoryBlock { name, .. }
                | NaturalFactKey::Symbol { name, .. } => name.capacity(),
            },
            ObservedQueryOutcome::Empty | ObservedQueryOutcome::MatchedSet { .. } => 0,
        };
        size_of::<Self>() + extra
    }

    /// Coarse table-generation invalidation check. Incomplete tokens are always
    /// treated as invalidated.
    pub fn is_invalidated_by_table_generations(&self, current: &SnapshotRevisionStamp) -> bool {
        if !self.is_complete() {
            return true;
        }
        match &self.query {
            QueryShape::Predicate {
                scope: PredicateScope::BinaryAndSpec,
                ..
            } => {
                self.config_generation != current.resource_config_generation
                    || self.table_generation != current.table_generations.binary_metadata
            }
            QueryShape::Point { table, .. }
            | QueryShape::ContainingPoint { table, .. }
            | QueryShape::Range { table, .. }
            | QueryShape::Predicate { table, .. } => {
                self.table_generation != current.table_generations.for_table(*table)
            }
        }
    }

    /// Precise interval- and negative-dependency invalidation check against one
    /// committed [`DeltaFootprint`].
    pub fn is_invalidated_by_footprint(&self, footprint: &DeltaFootprint) -> bool {
        if !self.is_complete() {
            return true;
        }
        match &self.query {
            QueryShape::Predicate {
                scope: PredicateScope::BinaryAndSpec,
                ..
            } => footprint.config_changed,
            QueryShape::Predicate {
                table,
                scope: PredicateScope::WholeTable,
            } => footprint.table_changed(*table),
            QueryShape::Point { table, address }
            | QueryShape::ContainingPoint { table, address } => {
                let target = AddressSpan::point(*address);
                footprint
                    .spans_for_table(*table)
                    .iter()
                    .any(|span| span.overlaps(&target))
            }
            QueryShape::Range { table, start, end }
            | QueryShape::Predicate {
                table,
                scope: PredicateScope::AddressRange { start, end },
            } => {
                let Some(range_span) = AddressSpan::from_half_open(*start, *end) else {
                    return false;
                };
                footprint
                    .spans_for_table(*table)
                    .iter()
                    .any(|span| span.overlaps(&range_span))
            }
        }
    }
}

/// Strategy used by [`RevisionedAddressResolver`] to invalidate cached derived
/// facts and revalidate stale computations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationPolicy {
    /// Baseline conservative policy: any table change invalidates every query
    /// that read that table (including negative reads).
    ConservativeTableGeneration,
    /// Interval- and negative-dependency-aware policy: empty/point/range reads
    /// invalidate only when a delta's pre- or post-change address footprint
    /// overlaps the queried address/range (or config/binary spec changed).
    IntervalAndNegativeAware,
}

/// Canonical derived fact for one address, resolved deterministically from a
/// single pinned [`ProgramSnapshot`] and resource configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressResolution {
    pub address: u64,
    pub function_name: Option<String>,
    pub function_entry: Option<u64>,
    pub function_size: Option<u64>,
    pub primary_symbol: Option<String>,
    pub symbol_names: Vec<String>,
    pub memory_block_name: Option<String>,
    pub executable: bool,
    pub language_id: Option<String>,
    pub compiler_spec_id: Option<String>,
    pub resource_config_digest: u64,
}

impl AddressResolution {
    pub fn estimated_bytes(&self) -> usize {
        let str_cap = |opt: &Option<String>| opt.as_ref().map_or(0, String::capacity);
        size_of::<Self>()
            + str_cap(&self.function_name)
            + str_cap(&self.primary_symbol)
            + str_cap(&self.memory_block_name)
            + str_cap(&self.language_id)
            + str_cap(&self.compiler_spec_id)
            + self.symbol_names.capacity() * size_of::<String>()
            + self
                .symbol_names
                .iter()
                .map(String::capacity)
                .sum::<usize>()
    }
}

/// Explicit reason why a derived resolution abstained instead of guessing or
/// publishing stale/partial state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbstainReason {
    Cancelled,
    PartialSnapshot,
    UnvalidatedRevision,
}

/// Outcome of computing [`AddressResolution`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub enum DerivedResolutionOutcome {
    Resolved(AddressResolution),
    Abstained { reason: AbstainReason },
}

/// Derived resolution output paired with the pinned input revision and exact
/// query dependency witnesses needed for generation checking or revalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedResolutionComputation {
    pub address: u64,
    pub input_stamp: SnapshotRevisionStamp,
    pub outcome: DerivedResolutionOutcome,
    pub dependencies: Vec<QueryDependencyToken>,
}

/// Outcome of trying to publish a [`DerivedResolutionComputation`] into
/// [`RevisionedAddressResolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PublishDerivedOutcome {
    Published { generation: u64 },
    RevalidatedAndPublished { computed_at: u64, published_at: u64 },
    RejectedStaleGeneration { computed_at: u64, current: u64 },
    RejectedInvalidated { computed_at: u64, current: u64 },
    RejectedIncomplete { reason: AbstainReason },
}

/// Deterministic symbol tie-breaker priority for `primary_symbol`:
/// `Export < Function < Import < Label < Data < RelocationTarget`, then
/// canonical symbol name and table ID.
pub fn symbol_kind_priority(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Export => 0,
        SymbolKind::Function => 1,
        SymbolKind::Import => 2,
        SymbolKind::Label => 3,
        SymbolKind::Data => 4,
        SymbolKind::RelocationTarget => 5,
    }
}

fn pick_primary_symbol<'a>(symbols: &[&'a SymbolRecord]) -> Option<&'a SymbolRecord> {
    symbols.iter().copied().min_by(|left, right| {
        (symbol_kind_priority(left.kind), &left.name, left.id).cmp(&(
            symbol_kind_priority(right.kind),
            &right.name,
            right.id,
        ))
    })
}

fn digest_symbols(symbols: &[&SymbolRecord]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    fnv_write_u64(&mut hash, symbols.len() as u64);
    for sym in symbols {
        fnv_write_u64(&mut hash, sym.address);
        fnv_write_bytes(&mut hash, &[symbol_kind_priority(sym.kind)]);
        fnv_write_str(&mut hash, &sym.name);
    }
    hash
}

fn digest_blocks(blocks: &[&MemoryBlock]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    fnv_write_u64(&mut hash, blocks.len() as u64);
    for block in blocks {
        fnv_write_u64(&mut hash, block.start);
        fnv_write_u64(&mut hash, block.size);
        fnv_write_str(&mut hash, &block.name);
    }
    hash
}

fn digest_functions(functions: &[&FunctionRecord]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    fnv_write_u64(&mut hash, functions.len() as u64);
    for func in functions {
        fnv_write_u64(&mut hash, func.entry);
        fnv_write_u64(&mut hash, func.size);
        fnv_write_str(&mut hash, &func.name);
    }
    hash
}

/// Immutable read view pinned to one committed [`ProgramSnapshot`] revision.
/// Readers finish coherently on this view regardless of concurrent commits, and
/// must pass their computation back through validation/revalidation before any
/// derived result becomes current.
#[derive(Debug, Clone)]
pub struct PinnedReadView {
    snapshot: Arc<ProgramSnapshot>,
    stamp: SnapshotRevisionStamp,
    _view_guard: Arc<()>,
}

impl PinnedReadView {
    pub fn isolation_level(&self) -> IsolationLevel {
        IsolationLevel::SnapshotIsolation
    }

    pub fn snapshot(&self) -> &ProgramSnapshot {
        &self.snapshot
    }

    pub fn stamp(&self) -> &SnapshotRevisionStamp {
        &self.stamp
    }

    pub fn query_binary_and_spec_token(&self) -> QueryDependencyToken {
        let mut hash = FNV_OFFSET_BASIS;
        let binary = self.snapshot.binary();
        fnv_write_str(&mut hash, &binary.content_hash);
        fnv_write_str(&mut hash, &binary.format);
        fnv_write_bytes(&mut hash, &[binary.bitness]);
        fnv_write_u64(&mut hash, binary.image_base);
        fnv_write_u64(&mut hash, binary.entry_point);
        if let Some(lang) = &binary.language_id {
            fnv_write_str(&mut hash, lang);
        }
        if let Some(cspec) = &binary.compiler_spec_id {
            fnv_write_str(&mut hash, cspec);
        }
        fnv_write_u64(&mut hash, self.stamp.resource_config_digest);
        QueryDependencyToken {
            query: QueryShape::Predicate {
                table: SnapshotTable::Functions,
                scope: PredicateScope::BinaryAndSpec,
            },
            observed: ObservedQueryOutcome::MatchedSet {
                count: 1,
                digest: hash,
            },
            completeness: QueryCompleteness::Complete,
            input_generation: self.stamp.generation,
            table_generation: self.stamp.table_generations.binary_metadata,
            config_generation: self.stamp.resource_config_generation,
        }
    }

    pub fn query_function_at(&self, entry: u64) -> (Option<&FunctionRecord>, QueryDependencyToken) {
        let matches = self.snapshot.functions_at(entry).collect::<Vec<_>>();
        let winner = matches.first().copied();
        let observed = match winner {
            Some(func) => ObservedQueryOutcome::Winner {
                winner: NaturalFactKey::Function {
                    entry: func.entry,
                    name: func.name.clone(),
                    size: func.size,
                },
                contender_count: matches.len(),
            },
            None => ObservedQueryOutcome::Empty,
        };
        let token = QueryDependencyToken {
            query: QueryShape::Point {
                table: SnapshotTable::Functions,
                address: entry,
            },
            observed,
            completeness: QueryCompleteness::Complete,
            input_generation: self.stamp.generation,
            table_generation: self.stamp.table_generations.functions,
            config_generation: self.stamp.resource_config_generation,
        };
        (winner, token)
    }

    pub fn query_function_containing(
        &self,
        address: u64,
    ) -> (Option<&FunctionRecord>, QueryDependencyToken) {
        let winner = self.snapshot.function_containing(address);
        let sized_contenders = self.snapshot.function_intervals.count_containing(address);
        let zero_size_at_entry = self
            .snapshot
            .functions_at(address)
            .filter(|f| f.size == 0)
            .count();
        let contender_count = sized_contenders + zero_size_at_entry;
        let observed = match winner {
            Some(func) => ObservedQueryOutcome::Winner {
                winner: NaturalFactKey::Function {
                    entry: func.entry,
                    name: func.name.clone(),
                    size: func.size,
                },
                contender_count,
            },
            None => ObservedQueryOutcome::Empty,
        };
        let token = QueryDependencyToken {
            query: QueryShape::ContainingPoint {
                table: SnapshotTable::Functions,
                address,
            },
            observed,
            completeness: QueryCompleteness::Complete,
            input_generation: self.stamp.generation,
            table_generation: self.stamp.table_generations.functions,
            config_generation: self.stamp.resource_config_generation,
        };
        (winner, token)
    }

    pub fn query_symbols_at(&self, address: u64) -> (Vec<&SymbolRecord>, QueryDependencyToken) {
        let matches = self.snapshot.symbols_at(address).collect::<Vec<_>>();
        let observed = if matches.is_empty() {
            ObservedQueryOutcome::Empty
        } else {
            ObservedQueryOutcome::MatchedSet {
                count: matches.len(),
                digest: digest_symbols(&matches),
            }
        };
        let token = QueryDependencyToken {
            query: QueryShape::Point {
                table: SnapshotTable::Symbols,
                address,
            },
            observed,
            completeness: QueryCompleteness::Complete,
            input_generation: self.stamp.generation,
            table_generation: self.stamp.table_generations.symbols,
            config_generation: self.stamp.resource_config_generation,
        };
        (matches, token)
    }

    pub fn query_memory_block_containing(
        &self,
        address: u64,
    ) -> (Option<&MemoryBlock>, QueryDependencyToken) {
        let winner = self.snapshot.memory_block_containing(address);
        let contender_count = self
            .snapshot
            .memory_block_intervals
            .count_containing(address);
        let observed = match winner {
            Some(block) => ObservedQueryOutcome::Winner {
                winner: NaturalFactKey::MemoryBlock {
                    start: block.start,
                    name: block.name.clone(),
                    size: block.size,
                },
                contender_count,
            },
            None => ObservedQueryOutcome::Empty,
        };
        let token = QueryDependencyToken {
            query: QueryShape::ContainingPoint {
                table: SnapshotTable::MemoryBlocks,
                address,
            },
            observed,
            completeness: QueryCompleteness::Complete,
            input_generation: self.stamp.generation,
            table_generation: self.stamp.table_generations.memory_blocks,
            config_generation: self.stamp.resource_config_generation,
        };
        (winner, token)
    }

    pub fn query_memory_blocks_overlapping(
        &self,
        start: u64,
        end: u64,
    ) -> (Vec<&MemoryBlock>, QueryDependencyToken) {
        let matches = self
            .snapshot
            .memory_blocks_overlapping(start, end)
            .collect::<Vec<_>>();
        let observed = if matches.is_empty() {
            ObservedQueryOutcome::Empty
        } else {
            ObservedQueryOutcome::MatchedSet {
                count: matches.len(),
                digest: digest_blocks(&matches),
            }
        };
        let token = QueryDependencyToken {
            query: QueryShape::Range {
                table: SnapshotTable::MemoryBlocks,
                start,
                end,
            },
            observed,
            completeness: QueryCompleteness::Complete,
            input_generation: self.stamp.generation,
            table_generation: self.stamp.table_generations.memory_blocks,
            config_generation: self.stamp.resource_config_generation,
        };
        (matches, token)
    }

    /// Predicate read over the functions table.
    ///
    /// The predicate is applied to rows inside the declared scope only:
    /// `AddressRange` intersects the predicate with functions whose span
    /// overlaps `[start, end)`, so the recorded dependency matches what was
    /// actually read. `WholeTable` reads every row. `BinaryAndSpec` cannot
    /// describe a read of the functions table (it only tracks binary metadata
    /// and resource config), so it is widened to `WholeTable` and stamped with
    /// the functions-table generation; the returned token records the widened
    /// scope.
    pub fn query_predicate_functions(
        &self,
        scope: PredicateScope,
        predicate: impl Fn(&FunctionRecord) -> bool,
    ) -> (Vec<&FunctionRecord>, QueryDependencyToken) {
        let query_scope = match scope {
            PredicateScope::BinaryAndSpec => PredicateScope::WholeTable,
            other => other,
        };
        let range = match &query_scope {
            PredicateScope::AddressRange { start, end } => {
                Some(AddressSpan::from_half_open(*start, *end))
            }
            _ => None,
        };
        let matches = self
            .snapshot
            .functions()
            .iter()
            .filter(|func| match &range {
                Some(Some(span)) => {
                    AddressSpan::from_start_size(func.entry, func.size).overlaps(span)
                        && predicate(func)
                }
                Some(None) => false,
                None => predicate(func),
            })
            .collect::<Vec<_>>();
        let observed = if matches.is_empty() {
            ObservedQueryOutcome::Empty
        } else {
            ObservedQueryOutcome::MatchedSet {
                count: matches.len(),
                digest: digest_functions(&matches),
            }
        };
        let token = QueryDependencyToken {
            query: QueryShape::Predicate {
                table: SnapshotTable::Functions,
                scope: query_scope,
            },
            observed,
            completeness: QueryCompleteness::Complete,
            input_generation: self.stamp.generation,
            table_generation: self.stamp.table_generations.functions,
            config_generation: self.stamp.resource_config_generation,
        };
        (matches, token)
    }

    /// Resolve `address` using only this pinned snapshot and resource config.
    /// Cancellation abstains explicitly without producing partial cached facts.
    pub fn compute_address_resolution(
        &self,
        address: u64,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> DerivedResolutionComputation {
        let cancelled = || DerivedResolutionComputation {
            address,
            input_stamp: self.stamp,
            outcome: DerivedResolutionOutcome::Abstained {
                reason: AbstainReason::Cancelled,
            },
            dependencies: vec![QueryDependencyToken {
                query: QueryShape::ContainingPoint {
                    table: SnapshotTable::Functions,
                    address,
                },
                observed: ObservedQueryOutcome::Empty,
                completeness: QueryCompleteness::Incomplete {
                    reason: IncompleteReason::Cancelled,
                },
                input_generation: self.stamp.generation,
                table_generation: self.stamp.table_generations.functions,
                config_generation: self.stamp.resource_config_generation,
            }],
        };

        if is_cancelled() {
            return cancelled();
        }
        let spec_token = self.query_binary_and_spec_token();

        if is_cancelled() {
            return cancelled();
        }
        let (func, func_token) = self.query_function_containing(address);

        if is_cancelled() {
            return cancelled();
        }
        let (symbols, sym_token) = self.query_symbols_at(address);

        if is_cancelled() {
            return cancelled();
        }
        let (block, block_token) = self.query_memory_block_containing(address);

        if is_cancelled() {
            return cancelled();
        }

        let primary_symbol = pick_primary_symbol(&symbols).map(|sym| sym.name.clone());
        let symbol_names = symbols.into_iter().map(|sym| sym.name.clone()).collect();
        let binary = self.snapshot.binary();
        let resolution = AddressResolution {
            address,
            function_name: func.map(|f| f.name.clone()),
            function_entry: func.map(|f| f.entry),
            function_size: func.map(|f| f.size),
            primary_symbol,
            symbol_names,
            memory_block_name: block.map(|b| b.name.clone()),
            executable: block.is_some_and(|b| b.permissions.execute),
            language_id: binary.language_id.clone(),
            compiler_spec_id: binary.compiler_spec_id.clone(),
            resource_config_digest: self.stamp.resource_config_digest,
        };

        DerivedResolutionComputation {
            address,
            input_stamp: self.stamp,
            outcome: DerivedResolutionOutcome::Resolved(resolution),
            dependencies: vec![spec_token, func_token, sym_token, block_token],
        }
    }
}

/// Measurements exposed by [`RevisionedAddressResolver::metrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidationMetrics {
    pub queries_total: u64,
    pub cache_hits: u64,
    pub recomputations: u64,
    pub deltas_committed: u64,
    pub deltas_rejected: u64,
    pub invalidation_fanout_total: u64,
    pub max_invalidation_fanout_per_delta: usize,
    pub false_invalidations: u64,
    pub stale_publish_rejections: u64,
    pub incomplete_publish_rejections: u64,
    pub revalidation_successes: u64,
    pub revalidation_failures: u64,
    pub cached_entries: usize,
    pub retained_delta_log_entries: usize,
    pub max_retained_deltas: usize,
    pub estimated_retained_bytes: usize,
    pub active_pinned_views: usize,
}

impl InvalidationMetrics {
    pub fn recomputation_cost_ratio(&self) -> f64 {
        if self.queries_total == 0 {
            0.0
        } else {
            self.recomputations as f64 / self.queries_total as f64
        }
    }
}

#[derive(Debug, Clone)]
struct CachedEntry {
    resolution: AddressResolution,
    dependencies: Vec<QueryDependencyToken>,
}

impl CachedEntry {
    fn estimated_bytes(&self) -> usize {
        size_of::<u64>()
            + size_of::<Self>()
            + self.resolution.estimated_bytes()
            + self
                .dependencies
                .iter()
                .map(QueryDependencyToken::estimated_bytes)
                .sum::<usize>()
    }
}

/// Revisioned derived-fact cache over [`ProgramSnapshot`] supporting pinned
/// read views, validated publication, negative dependencies, bounded history,
/// and comparative invalidation policies.
#[derive(Debug)]
pub struct RevisionedAddressResolver {
    current: Arc<ProgramSnapshot>,
    stamp: SnapshotRevisionStamp,
    policy: InvalidationPolicy,
    max_retained_deltas: usize,
    delta_log: VecDeque<DeltaFootprint>,
    cache: BTreeMap<u64, CachedEntry>,
    recently_invalidated: HashMap<u64, AddressResolution>,
    metrics: InvalidationMetrics,
    pinned_view_tracker: Arc<()>,
}

impl RevisionedAddressResolver {
    pub fn new(snapshot: ProgramSnapshot, policy: InvalidationPolicy) -> Self {
        let stamp = SnapshotRevisionStamp::initial(&snapshot, 0);
        Self {
            current: Arc::new(snapshot),
            stamp,
            policy,
            max_retained_deltas: DEFAULT_MAX_RETAINED_DELTAS,
            delta_log: VecDeque::new(),
            cache: BTreeMap::new(),
            recently_invalidated: HashMap::new(),
            metrics: InvalidationMetrics {
                max_retained_deltas: DEFAULT_MAX_RETAINED_DELTAS,
                ..InvalidationMetrics::default()
            },
            pinned_view_tracker: Arc::new(()),
        }
    }

    pub fn with_max_retained_deltas(mut self, max_retained_deltas: usize) -> Self {
        self.max_retained_deltas = max_retained_deltas;
        self.metrics.max_retained_deltas = max_retained_deltas;
        while self.delta_log.len() > self.max_retained_deltas {
            self.delta_log.pop_front();
        }
        self
    }

    pub fn policy(&self) -> InvalidationPolicy {
        self.policy
    }

    pub fn isolation_level(&self) -> IsolationLevel {
        IsolationLevel::SnapshotIsolation
    }

    pub fn current_snapshot(&self) -> &ProgramSnapshot {
        &self.current
    }

    pub fn current_stamp(&self) -> &SnapshotRevisionStamp {
        &self.stamp
    }

    pub fn cached_len(&self) -> usize {
        self.cache.len()
    }

    pub fn pin_read_view(&self) -> PinnedReadView {
        PinnedReadView {
            snapshot: Arc::clone(&self.current),
            stamp: self.stamp,
            _view_guard: Arc::clone(&self.pinned_view_tracker),
        }
    }

    pub fn metrics(&self) -> InvalidationMetrics {
        let mut out = self.metrics;
        out.cached_entries = self.cache.len();
        out.retained_delta_log_entries = self.delta_log.len();
        out.max_retained_deltas = self.max_retained_deltas;
        out.active_pinned_views = Arc::strong_count(&self.pinned_view_tracker).saturating_sub(1);
        out.estimated_retained_bytes = self
            .delta_log
            .iter()
            .map(DeltaFootprint::estimated_bytes)
            .sum::<usize>()
            + self
                .cache
                .values()
                .map(CachedEntry::estimated_bytes)
                .sum::<usize>()
            + self
                .recently_invalidated
                .values()
                .map(AddressResolution::estimated_bytes)
                .sum::<usize>();
        out
    }

    fn push_footprint(&mut self, footprint: DeltaFootprint) {
        if self.max_retained_deltas == 0 {
            return;
        }
        self.delta_log.push_back(footprint);
        while self.delta_log.len() > self.max_retained_deltas {
            self.delta_log.pop_front();
        }
    }

    fn evict_invalidated_entries(&mut self, footprint: &DeltaFootprint) {
        let policy = self.policy;
        let current_stamp = self.stamp;
        let invalidated_keys = self
            .cache
            .iter()
            .filter_map(|(&address, entry)| {
                let is_invalid = match policy {
                    InvalidationPolicy::ConservativeTableGeneration => entry
                        .dependencies
                        .iter()
                        .any(|tok| tok.is_invalidated_by_table_generations(&current_stamp)),
                    InvalidationPolicy::IntervalAndNegativeAware => entry
                        .dependencies
                        .iter()
                        .any(|tok| tok.is_invalidated_by_footprint(footprint)),
                };
                is_invalid.then_some(address)
            })
            .collect::<Vec<_>>();

        let fanout = invalidated_keys.len();
        for address in invalidated_keys {
            if let Some(removed) = self.cache.remove(&address) {
                self.recently_invalidated
                    .insert(address, removed.resolution);
            }
        }
        self.metrics.invalidation_fanout_total += fanout as u64;
        self.metrics.max_invalidation_fanout_per_delta =
            self.metrics.max_invalidation_fanout_per_delta.max(fanout);
    }

    /// Atomically apply `deltas` and advance revision stamps. Rejected deltas or
    /// integrity failures leave the current snapshot, stamp, and cache intact.
    pub fn apply_deltas(
        &mut self,
        deltas: impl IntoIterator<Item = ProgramSnapshotDelta>,
    ) -> Result<SnapshotRevisionStamp, SnapshotUpdateError> {
        let collected = deltas.into_iter().collect::<Vec<_>>();
        let new_snapshot = match self.current.apply_deltas(collected.iter().cloned()) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                self.metrics.deltas_rejected += 1;
                return Err(err);
            }
        };

        let base_generation = self.stamp.generation;
        let target_generation = base_generation + 1;
        let footprint = DeltaFootprint::from_deltas(
            &self.current,
            &collected,
            base_generation,
            target_generation,
        );

        self.stamp.generation = target_generation;
        if footprint.config_changed {
            self.stamp.table_generations.binary_metadata += 1;
        }
        if footprint.memory_blocks_changed {
            self.stamp
                .table_generations
                .bump_table(SnapshotTable::MemoryBlocks);
        }
        if footprint.functions_changed {
            self.stamp
                .table_generations
                .bump_table(SnapshotTable::Functions);
        }
        if footprint.symbols_changed {
            self.stamp
                .table_generations
                .bump_table(SnapshotTable::Symbols);
        }
        if footprint.relocations_changed {
            self.stamp
                .table_generations
                .bump_table(SnapshotTable::Relocations);
        }
        let identity = new_snapshot.identity();
        self.stamp.analysis_revision = identity.analysis_revision;
        self.stamp.load_mapping_digest = identity.load_mapping_digest;

        self.current = Arc::new(new_snapshot);
        self.metrics.deltas_committed += 1;
        self.evict_invalidated_entries(&footprint);
        self.push_footprint(footprint);
        Ok(self.stamp)
    }

    /// Update external resource/spec configuration digest, invalidating
    /// config-dependent cached derivations without mutating snapshot tables.
    pub fn set_resource_config_digest(&mut self, new_digest: u64) -> SnapshotRevisionStamp {
        if new_digest == self.stamp.resource_config_digest {
            return self.stamp;
        }
        let base_generation = self.stamp.generation;
        let target_generation = base_generation + 1;
        let footprint = DeltaFootprint::from_config_change(base_generation, target_generation);

        self.stamp.generation = target_generation;
        self.stamp.resource_config_generation += 1;
        self.stamp.resource_config_digest = new_digest;
        self.metrics.deltas_committed += 1;

        self.evict_invalidated_entries(&footprint);
        self.push_footprint(footprint);
        self.stamp
    }

    fn insert_validated_resolution(
        &mut self,
        address: u64,
        resolution: AddressResolution,
        dependencies: Vec<QueryDependencyToken>,
    ) {
        if let Some(previous) = self.recently_invalidated.remove(&address)
            && previous == resolution
        {
            self.metrics.false_invalidations += 1;
        }
        self.cache.insert(
            address,
            CachedEntry {
                resolution,
                dependencies,
            },
        );
    }

    /// Strictly publish a derived resolution only if it is complete and was
    /// computed on the exact current input generation.
    pub fn publish_derived(
        &mut self,
        computation: DerivedResolutionComputation,
    ) -> PublishDerivedOutcome {
        let resolution = match computation.outcome {
            DerivedResolutionOutcome::Resolved(resolution) => resolution,
            DerivedResolutionOutcome::Abstained { reason } => {
                self.metrics.incomplete_publish_rejections += 1;
                return PublishDerivedOutcome::RejectedIncomplete { reason };
            }
        };
        if !computation
            .dependencies
            .iter()
            .all(QueryDependencyToken::is_complete)
        {
            self.metrics.incomplete_publish_rejections += 1;
            return PublishDerivedOutcome::RejectedIncomplete {
                reason: AbstainReason::UnvalidatedRevision,
            };
        }
        if computation.input_stamp.generation != self.stamp.generation {
            self.metrics.stale_publish_rejections += 1;
            return PublishDerivedOutcome::RejectedStaleGeneration {
                computed_at: computation.input_stamp.generation,
                current: self.stamp.generation,
            };
        }
        self.insert_validated_resolution(computation.address, resolution, computation.dependencies);
        PublishDerivedOutcome::Published {
            generation: self.stamp.generation,
        }
    }

    /// Publish an older pinned computation only after verifying that none of
    /// its recorded dependencies (including negative/empty dependencies) were
    /// invalidated between `computed_at` and the current generation.
    pub fn revalidate_and_publish(
        &mut self,
        computation: DerivedResolutionComputation,
    ) -> PublishDerivedOutcome {
        let resolution = match computation.outcome {
            DerivedResolutionOutcome::Resolved(resolution) => resolution,
            DerivedResolutionOutcome::Abstained { reason } => {
                self.metrics.incomplete_publish_rejections += 1;
                return PublishDerivedOutcome::RejectedIncomplete { reason };
            }
        };
        if !computation
            .dependencies
            .iter()
            .all(QueryDependencyToken::is_complete)
        {
            self.metrics.incomplete_publish_rejections += 1;
            return PublishDerivedOutcome::RejectedIncomplete {
                reason: AbstainReason::UnvalidatedRevision,
            };
        }
        let computed_at = computation.input_stamp.generation;
        let current = self.stamp.generation;
        if computed_at == current {
            self.insert_validated_resolution(
                computation.address,
                resolution,
                computation.dependencies,
            );
            return PublishDerivedOutcome::Published {
                generation: current,
            };
        }
        if computed_at > current {
            self.metrics.revalidation_failures += 1;
            return PublishDerivedOutcome::RejectedInvalidated {
                computed_at,
                current,
            };
        }

        let invalidated = match self.policy {
            InvalidationPolicy::ConservativeTableGeneration => computation
                .dependencies
                .iter()
                .any(|tok| tok.is_invalidated_by_table_generations(&self.stamp)),
            InvalidationPolicy::IntervalAndNegativeAware => {
                let log_covers_computed_at = self
                    .delta_log
                    .front()
                    .is_some_and(|first| first.base_generation <= computed_at)
                    && self
                        .delta_log
                        .back()
                        .is_some_and(|last| last.target_generation == current);
                if log_covers_computed_at {
                    let relevant_footprints = self
                        .delta_log
                        .iter()
                        .filter(|fp| fp.base_generation >= computed_at);
                    computation.dependencies.iter().any(|tok| {
                        relevant_footprints
                            .clone()
                            .any(|fp| tok.is_invalidated_by_footprint(fp))
                    })
                } else {
                    // Delta history was bounded/trimmed past `computed_at`: fail
                    // closed to conservative per-table generation checking.
                    computation
                        .dependencies
                        .iter()
                        .any(|tok| tok.is_invalidated_by_table_generations(&self.stamp))
                }
            }
        };

        if invalidated {
            self.metrics.revalidation_failures += 1;
            return PublishDerivedOutcome::RejectedInvalidated {
                computed_at,
                current,
            };
        }

        // Restamp surviving tokens to the current table/config generations
        // before admitting the derived value into the current cache.
        let mut restamped = computation.dependencies;
        for token in &mut restamped {
            token.input_generation = current;
            token.config_generation = self.stamp.resource_config_generation;
            token.table_generation = match &token.query {
                QueryShape::Predicate {
                    scope: PredicateScope::BinaryAndSpec,
                    ..
                } => self.stamp.table_generations.binary_metadata,
                QueryShape::Point { table, .. }
                | QueryShape::ContainingPoint { table, .. }
                | QueryShape::Range { table, .. }
                | QueryShape::Predicate { table, .. } => {
                    self.stamp.table_generations.for_table(*table)
                }
            };
        }

        self.insert_validated_resolution(computation.address, resolution, restamped);
        self.metrics.revalidation_successes += 1;
        PublishDerivedOutcome::RevalidatedAndPublished {
            computed_at,
            published_at: current,
        }
    }

    /// Resolve `address` through the incremental cache, recomputing on a pinned
    /// read view on miss or invalidation. Cancelled computations abstain
    /// explicitly and never overwrite the cache.
    pub fn resolve_address(
        &mut self,
        address: u64,
        mut is_cancelled: impl FnMut() -> bool,
    ) -> DerivedResolutionOutcome {
        self.metrics.queries_total += 1;
        if is_cancelled() {
            self.metrics.incomplete_publish_rejections += 1;
            return DerivedResolutionOutcome::Abstained {
                reason: AbstainReason::Cancelled,
            };
        }
        if let Some(entry) = self.cache.get(&address) {
            self.metrics.cache_hits += 1;
            return DerivedResolutionOutcome::Resolved(entry.resolution.clone());
        }

        let view = self.pin_read_view();
        let computation = view.compute_address_resolution(address, is_cancelled);
        match &computation.outcome {
            DerivedResolutionOutcome::Resolved(resolution) => {
                self.metrics.recomputations += 1;
                let out = resolution.clone();
                self.insert_validated_resolution(address, out.clone(), computation.dependencies);
                DerivedResolutionOutcome::Resolved(out)
            }
            DerivedResolutionOutcome::Abstained { reason } => {
                self.metrics.incomplete_publish_rejections += 1;
                DerivedResolutionOutcome::Abstained { reason: *reason }
            }
        }
    }
}
