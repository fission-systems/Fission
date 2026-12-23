//! Canonical memory-object identity and provenance-aware alias analysis.
//!
//! Replaces variable-spelling heuristics (`"local_"` / `"stack_"` prefixes) with
//! revision-qualified [`MemoryAccessDescriptor`] values grounded in proven
//! storage origins ([`NirBindingOrigin`]), explicit address-taking forms
//! (`AddressOfLocal`, `AddressOfGlobal`), constant guest addresses, and
//! cycle-safe intra-procedural pointer copy provenance.

use super::super::cleanup::expr_has_side_effects;
use crate::analysis::defuse::collect_expr_vars;
use crate::prelude::*;
use crate::{HashMap, HashSet};
use fission_midend_core::ir::{
    SsaDynamicGuard, SsaGuardRangePrecision, SsaMemoryRegion, SsaMemoryStorageKey,
};

const MAX_PROVENANCE_DEPTH: usize = 16;

/// Coarse storage space of a memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryAddressSpace {
    StackFrame,
    GlobalStatic,
    HeapOrExternal,
    Unknown,
}

/// Canonical memory-object identity independent of recovered variable spelling.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MemoryObjectId {
    /// Unified caller/local stack-frame byte coordinate space (indexed by
    /// proven frame offsets from `StackOffset`, `DerivedFromStackOffset`, `HomeSlot`).
    StackFrame,
    /// Outgoing argument area in the stack frame (`OutgoingArgSlot`).
    OutgoingArgFrame,
    /// Dedicated return scaffold storage (`ReturnScaffold`).
    ReturnScaffold,
    /// Dedicated variadic-argument save region (`VaRegion`).
    VaRegion,
    /// Specific declared local binding whose address was taken without a concrete
    /// frame offset, keyed deterministically by its slot index in `func.locals`.
    LocalAllocation { binding_index: usize },
    /// Explicit `AddressOfLocal(name)` with no matching binding in `func.locals`.
    UndeclaredLocal { name: String },
    /// Symbolic global storage (`AddressOfGlobal(symbol)`).
    GlobalSymbol { symbol: String },
    /// Constant guest RAM address (byte coordinate space masked to pointer width).
    ConstantRam,
    /// Base pointer supplied via function parameter `param_index`.
    ParameterBase { param_index: usize },
    /// Unproven / arbitrary pointee target.
    Unknown,
}

/// How an object identity was established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceEvidence {
    BindingOrigin(NirBindingOrigin),
    AddressOfLocal,
    AddressOfGlobal,
    ConstantGuestAddress,
    PointerCopy { source_var: String },
    SsaMemoryFact,
    Unproven,
}

/// Offset precision relative to [`MemoryObjectId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OffsetPrecision {
    Exact,
    Strided { stride: i64 },
    Unknown,
}

/// Half-open byte interval `[start, end_exclusive)` relative to a memory object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteInterval {
    pub start: i128,
    pub end_exclusive: i128,
}

impl ByteInterval {
    pub fn from_offset_width(start: i128, width_bytes: u32) -> Option<Self> {
        let end_exclusive = start.checked_add(i128::from(width_bytes))?;
        Some(Self {
            start,
            end_exclusive,
        })
    }

    pub fn width(self) -> i128 {
        self.end_exclusive.saturating_sub(self.start)
    }

    pub fn is_non_empty(self) -> bool {
        self.end_exclusive > self.start
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.is_non_empty()
            && other.is_non_empty()
            && self.start < other.end_exclusive
            && other.start < self.end_exclusive
    }
}

/// Lifetime / escape classification of the underlying object or local storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EscapeStatus {
    NonEscaping,
    AddressTakenLocal,
    Escaped,
}

/// Explicit assumptions governing an alias descriptor.
///
/// Fission never infers source-language strict aliasing, implicit parameter
/// `noalias`, or distinct-global disjointness from recovered pseudocode types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AliasAssumptions {
    pub pointer_bytes: u32,
    pub strict_aliasing_assumed: bool,
    pub distinct_params_noalias_assumed: bool,
    pub distinct_globals_noalias_assumed: bool,
}

impl AliasAssumptions {
    pub fn conservative(pointer_bytes: u32) -> Self {
        Self {
            pointer_bytes,
            strict_aliasing_assumed: false,
            distinct_params_noalias_assumed: false,
            distinct_globals_noalias_assumed: false,
        }
    }
}

/// Revision-qualified description of a memory access used for alias queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryAccessDescriptor {
    pub revision: u64,
    pub address_space: MemoryAddressSpace,
    pub object: MemoryObjectId,
    pub evidence: ProvenanceEvidence,
    pub interval: Option<ByteInterval>,
    pub width_bytes: Option<u32>,
    pub precision: OffsetPrecision,
    pub escape: EscapeStatus,
    pub through_pointer_value: bool,
    pub assumptions: AliasAssumptions,
}

impl MemoryAccessDescriptor {
    /// Whether this access targets a concrete, non-escaped stack location safe
    /// for intra-block redundant-load caching.
    pub fn is_rle_cacheable(&self) -> bool {
        self.address_space == MemoryAddressSpace::StackFrame
            && self.precision == OffsetPrecision::Exact
            && self.width_bytes.is_some_and(|w| w > 0)
            && self.interval.is_some_and(ByteInterval::is_non_empty)
            && !self.through_pointer_value
            && self.escape != EscapeStatus::Escaped
            && !matches!(self.object, MemoryObjectId::Unknown)
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self.object, MemoryObjectId::Unknown)
            || self.address_space == MemoryAddressSpace::Unknown
            || self.precision == OffsetPrecision::Unknown
    }
}

/// Four-valued alias query result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AliasResult {
    NoAlias,
    MayAlias,
    PartialAlias,
    MustAlias,
}

/// Returned by [`AliasAnalysisContext::try_alias`] when descriptors belong to
/// stale or mismatched IR revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AliasRevisionMismatch {
    pub expected_revision: u64,
    pub lhs_revision: u64,
    pub rhs_revision: u64,
}

impl std::fmt::Display for AliasRevisionMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "alias revision mismatch: expected {}, got lhs={} rhs={}",
            self.expected_revision, self.lhs_revision, self.rhs_revision
        )
    }
}

/// Cumulative precision and unknown-rate counters for alias queries.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AliasQueryStats {
    pub queries: usize,
    pub no_alias: usize,
    pub may_alias: usize,
    pub partial_alias: usize,
    pub must_alias: usize,
    pub unknown_descriptors: usize,
    pub revision_mismatches: usize,
}

impl AliasQueryStats {
    pub fn record_result(
        &mut self,
        lhs: &MemoryAccessDescriptor,
        rhs: &MemoryAccessDescriptor,
        result: Result<AliasResult, AliasRevisionMismatch>,
    ) {
        self.queries += 1;
        if lhs.is_unknown() {
            self.unknown_descriptors += 1;
        }
        if rhs.is_unknown() {
            self.unknown_descriptors += 1;
        }
        match result {
            Ok(AliasResult::NoAlias) => self.no_alias += 1,
            Ok(AliasResult::MayAlias) => self.may_alias += 1,
            Ok(AliasResult::PartialAlias) => self.partial_alias += 1,
            Ok(AliasResult::MustAlias) => self.must_alias += 1,
            Err(_) => {
                self.revision_mismatches += 1;
                self.may_alias += 1;
            }
        }
    }

    /// Fraction of queried descriptors (two per query) with `Unknown` identity/precision.
    pub fn unknown_rate(&self) -> f64 {
        let total = self.queries.saturating_mul(2);
        if total == 0 {
            0.0
        } else {
            self.unknown_descriptors as f64 / total as f64
        }
    }
}

#[derive(Debug, Clone)]
struct IndexedBinding {
    index: usize,
    ty: NirType,
    origin: Option<NirBindingOrigin>,
}

#[derive(Debug, Default, Clone)]
struct AddressDecomposition {
    base: Option<PreHirExpr>,
    const_offset: i128,
    saw_const: bool,
    stride: Option<i64>,
    came_from_binary_add_sub: bool,
    via_ptr_offset: bool,
    via_structured_field_or_index: bool,
    invalid: bool,
}

/// Canonical per-function provenance and alias-query context.
#[derive(Debug, Clone)]
pub struct AliasAnalysisContext {
    revision: u64,
    pointer_bytes: u32,
    locals: HashMap<String, IndexedBinding>,
    params: HashMap<String, IndexedBinding>,
    multi_def_vars: HashSet<String>,
    single_def_expr: HashMap<String, PreHirExpr>,
    address_taken_vars: HashSet<String>,
    escaped_vars: HashSet<String>,
}

impl AliasAnalysisContext {
    /// Build a revision-qualified alias analysis context for `func`.
    pub fn for_function(func: &PreHirFunction) -> Self {
        let pointer_bytes = if func.is_64bit { 8 } else { 4 };
        let revision = compute_function_revision(func);

        let mut params = HashMap::default();
        for (index, param) in func.params.iter().enumerate() {
            params.insert(
                param.name.clone(),
                IndexedBinding {
                    index,
                    ty: param.ty.clone(),
                    origin: param.origin,
                },
            );
        }

        let mut locals = HashMap::default();
        for (index, local) in func.locals.iter().enumerate() {
            locals.insert(
                local.name.clone(),
                IndexedBinding {
                    index,
                    ty: local.ty.clone(),
                    origin: local.origin,
                },
            );
        }

        let mut def_counts: HashMap<String, usize> = HashMap::default();
        let mut candidate_single_def: HashMap<String, PreHirExpr> = HashMap::default();
        let mut assign_edges: HashMap<String, Vec<String>> = HashMap::default();
        let mut directly_address_taken: HashSet<String> = HashSet::default();
        let mut directly_escaped: HashSet<String> = HashSet::default();

        for binding in &func.locals {
            if let Some(init) = &binding.initializer {
                *def_counts.entry(binding.name.clone()).or_insert(0) += 1;
                candidate_single_def.insert(binding.name.clone(), init.clone());
                record_assign_provenance(
                    &binding.name,
                    init,
                    &mut assign_edges,
                    &mut directly_address_taken,
                    &mut directly_escaped,
                );
            }
        }

        collect_stmt_provenance(
            &func.body,
            &mut def_counts,
            &mut candidate_single_def,
            &mut assign_edges,
            &mut directly_address_taken,
            &mut directly_escaped,
        );

        let mut multi_def_vars = HashSet::default();
        let mut single_def_expr = HashMap::default();
        for (name, count) in def_counts {
            if count > 1 {
                multi_def_vars.insert(name);
            } else if count == 1
                && let Some(expr) = candidate_single_def.remove(&name)
            {
                single_def_expr.insert(name, expr);
            }
        }

        let mut address_taken_vars = directly_address_taken;
        crate::analysis::exposure::extend_with_reached_slots(&mut address_taken_vars, func);
        let mut escaped_vars = directly_escaped;

        // Propagate escape backwards along `dst <- source` pointer copies: if
        // `p` holds `&local_a` and `p` reaches a call/store/return, then
        // `local_a` has escaped.
        let mut reverse_edges: HashMap<String, Vec<String>> = HashMap::default();
        for (dst, srcs) in assign_edges {
            for src in srcs {
                reverse_edges.entry(src).or_default().push(dst.clone());
            }
        }
        let local_names: Vec<String> = locals.keys().cloned().collect();
        for local_name in &local_names {
            if !escaped_vars.contains(local_name.as_str())
                && reaches_escaped_var(local_name, &reverse_edges, &escaped_vars)
            {
                escaped_vars.insert(local_name.clone());
            }
        }
        crate::analysis::exposure::extend_with_reached_slots(&mut escaped_vars, func);
        let frame_intervals: Vec<(String, Option<ByteInterval>)> = locals
            .iter()
            .filter_map(|(name, info)| {
                let off = match info.origin {
                    Some(
                        NirBindingOrigin::StackOffset(off)
                        | NirBindingOrigin::DerivedFromStackOffset(off)
                        | NirBindingOrigin::HomeSlot(off),
                    ) => off,
                    _ => return None,
                };
                let interval = access_type_byte_size(&info.ty, pointer_bytes)
                    .and_then(|w| ByteInterval::from_offset_width(i128::from(off), w))
                    .filter(|iv| iv.is_non_empty());
                Some((name.clone(), interval))
            })
            .collect();
        let escaped_frame_locals: Vec<(String, Option<ByteInterval>)> = frame_intervals
            .iter()
            .filter(|(name, _)| escaped_vars.contains(name.as_str()))
            .cloned()
            .collect();
        let overlapping_escaped: Vec<String> = frame_intervals
            .iter()
            .filter(|(name, _)| !escaped_vars.contains(name.as_str()))
            .filter(|(name, iv)| {
                escaped_frame_locals.iter().any(|(other_name, other_iv)| {
                    other_name != name
                        && match (iv, other_iv) {
                            (Some(a), Some(b)) => a.overlaps(*b),
                            _ => true,
                        }
                })
            })
            .map(|(name, _)| name.clone())
            .collect();
        escaped_vars.extend(overlapping_escaped);

        Self {
            revision,
            pointer_bytes,
            locals,
            params,
            multi_def_vars,
            single_def_expr,
            address_taken_vars,
            escaped_vars,
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn pointer_bytes(&self) -> u32 {
        self.pointer_bytes
    }

    /// Describe a direct read or write to the named storage slot of `name`, if `name`
    /// resides in addressable frame/stack storage. Returns `None` for pure register
    /// temps and non-address-taken parameters without frame backing.
    pub fn describe_var_access(&self, name: &str) -> Option<MemoryAccessDescriptor> {
        let (is_local, binding) = if let Some(local) = self.locals.get(name) {
            (true, local)
        } else if let Some(param) = self.params.get(name) {
            (false, param)
        } else {
            return None;
        };
        let width_bytes = access_type_byte_size(&binding.ty, self.pointer_bytes);
        let escape = self.local_escape_status(name);
        match binding.origin {
            Some(
                origin @ (NirBindingOrigin::StackOffset(off)
                | NirBindingOrigin::DerivedFromStackOffset(off)
                | NirBindingOrigin::HomeSlot(off)),
            ) => Some(self.build_symbolic_descriptor(
                MemoryAddressSpace::StackFrame,
                MemoryObjectId::StackFrame,
                ProvenanceEvidence::BindingOrigin(origin),
                i128::from(off),
                0,
                None,
                width_bytes,
                escape,
                false,
            )),
            Some(origin @ NirBindingOrigin::OutgoingArgSlot(off)) => {
                Some(self.build_symbolic_descriptor(
                    MemoryAddressSpace::StackFrame,
                    MemoryObjectId::OutgoingArgFrame,
                    ProvenanceEvidence::BindingOrigin(origin),
                    i128::from(off),
                    0,
                    None,
                    width_bytes,
                    escape,
                    false,
                ))
            }
            Some(origin @ NirBindingOrigin::ReturnScaffold) => {
                Some(self.build_symbolic_descriptor(
                    MemoryAddressSpace::StackFrame,
                    MemoryObjectId::ReturnScaffold,
                    ProvenanceEvidence::BindingOrigin(origin),
                    0,
                    0,
                    None,
                    width_bytes,
                    escape,
                    false,
                ))
            }
            Some(origin @ NirBindingOrigin::VaRegion) => Some(self.build_symbolic_descriptor(
                MemoryAddressSpace::StackFrame,
                MemoryObjectId::VaRegion,
                ProvenanceEvidence::BindingOrigin(origin),
                0,
                0,
                None,
                width_bytes,
                escape,
                false,
            )),
            Some(
                NirBindingOrigin::Temp
                | NirBindingOrigin::TempPreserved
                | NirBindingOrigin::EntryFloatRegister { .. }
                | NirBindingOrigin::ParamIndex(_),
            )
            | None => {
                if is_local && self.address_taken_vars.contains(name) {
                    Some(self.build_symbolic_descriptor(
                        MemoryAddressSpace::StackFrame,
                        MemoryObjectId::LocalAllocation {
                            binding_index: binding.index,
                        },
                        ProvenanceEvidence::AddressOfLocal,
                        0,
                        0,
                        None,
                        width_bytes,
                        escape,
                        false,
                    ))
                } else {
                    None
                }
            }
        }
    }

    pub fn describe_load(&self, ptr: &PreHirExpr, ty: &NirType) -> MemoryAccessDescriptor {
        self.describe_pointer_access(ptr, access_type_byte_size(ty, self.pointer_bytes))
    }

    pub fn describe_deref(&self, ptr: &PreHirExpr, ty: &NirType) -> MemoryAccessDescriptor {
        self.describe_pointer_access(ptr, access_type_byte_size(ty, self.pointer_bytes))
    }

    pub fn describe_field_access(
        &self,
        base: &PreHirExpr,
        offset: u32,
        ty: &NirType,
    ) -> MemoryAccessDescriptor {
        let mut decomp = AddressDecomposition::default();
        decomp.via_structured_field_or_index = true;
        decomp.const_offset = i128::from(offset);
        self.decompose_address(base, 1, &mut decomp);
        self.finish_descriptor(decomp, access_type_byte_size(ty, self.pointer_bytes))
    }

    pub fn describe_index_access(
        &self,
        base: &PreHirExpr,
        index: &PreHirExpr,
        elem_ty: &NirType,
    ) -> MemoryAccessDescriptor {
        let width_bytes = access_type_byte_size(elem_ty, self.pointer_bytes);
        let mut decomp = AddressDecomposition::default();
        decomp.via_structured_field_or_index = true;
        if let Some(stride) = width_bytes {
            self.decompose_address(base, 1, &mut decomp);
            if let PreHirExpr::Const(idx, _) = index {
                if let Some(scaled) = i128::from(*idx).checked_mul(i128::from(stride))
                    && let Some(sum) = decomp.const_offset.checked_add(scaled)
                {
                    decomp.const_offset = sum;
                } else {
                    decomp.invalid = true;
                }
            } else if !expr_has_side_effects(index) && decomp.stride.is_none() {
                decomp.stride = Some(i64::from(stride));
            } else {
                decomp.invalid = true;
            }
        } else {
            decomp.invalid = true;
        }
        self.finish_descriptor(decomp, width_bytes)
    }

    pub fn describe_aggregate_copy(&self, src: &PreHirExpr, size: u32) -> MemoryAccessDescriptor {
        self.describe_pointer_access(src, (size > 0).then_some(size))
    }

    /// Translate an SSA [`SsaMemoryStorageKey`] into the canonical descriptor
    /// space only after validating matching pointer width and non-wrapping size.
    pub fn descriptor_from_ssa_memory_storage(
        &self,
        key: &SsaMemoryStorageKey,
        ssa_pointer_bytes: u32,
    ) -> Option<MemoryAccessDescriptor> {
        if ssa_pointer_bytes != self.pointer_bytes || key.size == 0 {
            return None;
        }
        let interval = ByteInterval::from_offset_width(key.offset, key.size)?;
        let (address_space, object, escape) = match key.region {
            SsaMemoryRegion::Stack => {
                if !fits_symbolic_offset_bounds(interval, self.pointer_bytes) {
                    return None;
                }
                (
                    MemoryAddressSpace::StackFrame,
                    MemoryObjectId::StackFrame,
                    EscapeStatus::NonEscaping,
                )
            }
            SsaMemoryRegion::Ram => {
                if !fits_ram_bounds(interval, self.pointer_bytes) {
                    return None;
                }
                (
                    MemoryAddressSpace::GlobalStatic,
                    MemoryObjectId::ConstantRam,
                    EscapeStatus::Escaped,
                )
            }
        };
        Some(MemoryAccessDescriptor {
            revision: self.revision,
            address_space,
            object,
            evidence: ProvenanceEvidence::SsaMemoryFact,
            interval: Some(interval),
            width_bytes: Some(key.size),
            precision: OffsetPrecision::Exact,
            escape,
            through_pointer_value: false,
            assumptions: AliasAssumptions::conservative(self.pointer_bytes),
        })
    }

    /// Query alias against a builder [`SsaDynamicGuard`] under validated
    /// correspondence (matching revision, pointer width, bounded precision, and region).
    pub fn alias_with_ssa_dynamic_guard(
        &self,
        access: &MemoryAccessDescriptor,
        guard: &SsaDynamicGuard,
        ssa_pointer_bytes: u32,
    ) -> AliasResult {
        if ssa_pointer_bytes != self.pointer_bytes
            || access.revision != self.revision
            || matches!(guard.precision, SsaGuardRangePrecision::Unknown)
            || access.precision != OffsetPrecision::Exact
        {
            return AliasResult::MayAlias;
        }
        let Some(access_interval) = access.interval else {
            return AliasResult::MayAlias;
        };
        let Some(guard_end) = guard.maximum_offset_exclusive else {
            return AliasResult::MayAlias;
        };
        let guard_interval = ByteInterval {
            start: guard.minimum_offset,
            end_exclusive: guard_end,
        };
        if !guard_interval.is_non_empty() || !access_interval.is_non_empty() {
            return AliasResult::MayAlias;
        }
        let region_matches = match (guard.region, &access.object) {
            (Some(SsaMemoryRegion::Stack), MemoryObjectId::StackFrame) => {
                fits_symbolic_offset_bounds(guard_interval, self.pointer_bytes)
            }
            (Some(SsaMemoryRegion::Ram), MemoryObjectId::ConstantRam) => {
                fits_ram_bounds(guard_interval, self.pointer_bytes)
            }
            _ => false,
        };
        if !region_matches {
            return AliasResult::MayAlias;
        }
        if !access_interval.overlaps(guard_interval) {
            AliasResult::NoAlias
        } else if guard.precision == SsaGuardRangePrecision::Exact
            && access_interval == guard_interval
        {
            AliasResult::MustAlias
        } else {
            AliasResult::PartialAlias
        }
    }

    /// Revision-checked canonical alias query between two descriptors.
    pub fn try_alias(
        &self,
        lhs: &MemoryAccessDescriptor,
        rhs: &MemoryAccessDescriptor,
    ) -> Result<AliasResult, AliasRevisionMismatch> {
        if lhs.revision != self.revision
            || rhs.revision != self.revision
            || lhs.revision != rhs.revision
        {
            return Err(AliasRevisionMismatch {
                expected_revision: self.revision,
                lhs_revision: lhs.revision,
                rhs_revision: rhs.revision,
            });
        }
        if lhs.assumptions.pointer_bytes != self.pointer_bytes
            || rhs.assumptions.pointer_bytes != self.pointer_bytes
        {
            return Ok(AliasResult::MayAlias);
        }
        if matches!(lhs.object, MemoryObjectId::Unknown)
            || matches!(rhs.object, MemoryObjectId::Unknown)
            || lhs.address_space == MemoryAddressSpace::Unknown
            || rhs.address_space == MemoryAddressSpace::Unknown
        {
            return Ok(AliasResult::MayAlias);
        }

        // Cross-object disjointness rules justified only by proven storage
        // identity and non-escape — never variable spelling or strict aliasing.
        if lhs.object != rhs.object {
            return Ok(cross_object_alias(lhs, rhs));
        }

        // Same proven MemoryObjectId: require exact, non-empty intervals on both sides.
        if lhs.precision != OffsetPrecision::Exact || rhs.precision != OffsetPrecision::Exact {
            return Ok(AliasResult::MayAlias);
        }
        let (Some(li), Some(ri)) = (lhs.interval, rhs.interval) else {
            return Ok(AliasResult::MayAlias);
        };
        if !li.is_non_empty() || !ri.is_non_empty() {
            return Ok(AliasResult::MayAlias);
        }
        if li == ri {
            Ok(AliasResult::MustAlias)
        } else if li.overlaps(ri) {
            Ok(AliasResult::PartialAlias)
        } else {
            Ok(AliasResult::NoAlias)
        }
    }

    /// Conservative alias query collapsing revision mismatch to `MayAlias`.
    pub fn alias(&self, lhs: &MemoryAccessDescriptor, rhs: &MemoryAccessDescriptor) -> AliasResult {
        self.try_alias(lhs, rhs).unwrap_or(AliasResult::MayAlias)
    }

    /// Alias query recording precision/unknown-rate metrics into `stats`.
    pub fn alias_with_stats(
        &self,
        lhs: &MemoryAccessDescriptor,
        rhs: &MemoryAccessDescriptor,
        stats: &mut AliasQueryStats,
    ) -> AliasResult {
        let res = self.try_alias(lhs, rhs);
        stats.record_result(lhs, rhs, res);
        res.unwrap_or(AliasResult::MayAlias)
    }

    fn describe_pointer_access(
        &self,
        ptr: &PreHirExpr,
        width_bytes: Option<u32>,
    ) -> MemoryAccessDescriptor {
        let mut decomp = AddressDecomposition::default();
        self.decompose_address(ptr, 1, &mut decomp);
        self.finish_descriptor(decomp, width_bytes)
    }

    fn finish_descriptor(
        &self,
        decomp: AddressDecomposition,
        width_bytes: Option<u32>,
    ) -> MemoryAccessDescriptor {
        if decomp.invalid {
            return self.unknown_descriptor(
                width_bytes,
                decomp
                    .stride
                    .map_or(OffsetPrecision::Unknown, |s| OffsetPrecision::Strided {
                        stride: s,
                    }),
                true,
                ProvenanceEvidence::Unproven,
            );
        }

        let Some(base) = decomp.base else {
            if !decomp.saw_const {
                return self.unknown_descriptor(
                    width_bytes,
                    OffsetPrecision::Unknown,
                    false,
                    ProvenanceEvidence::Unproven,
                );
            }
            let addr = mask_guest_address(decomp.const_offset, self.pointer_bytes);
            if decomp.stride.is_some() {
                return MemoryAccessDescriptor {
                    revision: self.revision,
                    address_space: MemoryAddressSpace::GlobalStatic,
                    object: MemoryObjectId::ConstantRam,
                    evidence: ProvenanceEvidence::ConstantGuestAddress,
                    interval: None,
                    width_bytes,
                    precision: OffsetPrecision::Strided {
                        stride: decomp.stride.unwrap_or(0),
                    },
                    escape: EscapeStatus::Escaped,
                    through_pointer_value: false,
                    assumptions: AliasAssumptions::conservative(self.pointer_bytes),
                };
            }
            let (precision, interval) = match width_bytes
                .and_then(|w| ByteInterval::from_offset_width(addr, w))
                .filter(|iv| iv.is_non_empty() && fits_ram_bounds(*iv, self.pointer_bytes))
            {
                Some(iv) => (OffsetPrecision::Exact, Some(iv)),
                None => (OffsetPrecision::Unknown, None),
            };
            return MemoryAccessDescriptor {
                revision: self.revision,
                address_space: MemoryAddressSpace::GlobalStatic,
                object: MemoryObjectId::ConstantRam,
                evidence: ProvenanceEvidence::ConstantGuestAddress,
                interval,
                width_bytes,
                precision,
                escape: EscapeStatus::Escaped,
                through_pointer_value: false,
                assumptions: AliasAssumptions::conservative(self.pointer_bytes),
            };
        };

        let mut visited = HashSet::default();
        self.resolve_base(
            &base,
            decomp.const_offset,
            decomp.stride,
            decomp.came_from_binary_add_sub,
            decomp.via_ptr_offset,
            decomp.via_structured_field_or_index,
            false,
            ProvenanceEvidence::Unproven,
            width_bytes,
            0,
            &mut visited,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_base(
        &self,
        base: &PreHirExpr,
        const_offset: i128,
        stride: Option<i64>,
        came_from_binary_add_sub: bool,
        via_ptr_offset: bool,
        via_structured_field_or_index: bool,
        through_pointer_value: bool,
        inherited_evidence: ProvenanceEvidence,
        width_bytes: Option<u32>,
        depth: usize,
        visited: &mut HashSet<String>,
    ) -> MemoryAccessDescriptor {
        if depth > MAX_PROVENANCE_DEPTH {
            return self.unknown_descriptor(
                width_bytes,
                OffsetPrecision::Unknown,
                true,
                inherited_evidence,
            );
        }

        match base {
            PreHirExpr::AddressOfLocal(name) => {
                let (address_space, object, base_off, escape) =
                    if let Some(local) = self.locals.get(name.as_str()) {
                        let escape = self.local_escape_status(name.as_str());
                        match local.origin {
                            Some(
                                NirBindingOrigin::StackOffset(off)
                                | NirBindingOrigin::DerivedFromStackOffset(off)
                                | NirBindingOrigin::HomeSlot(off),
                            ) => (
                                MemoryAddressSpace::StackFrame,
                                MemoryObjectId::StackFrame,
                                i128::from(off),
                                escape,
                            ),
                            Some(NirBindingOrigin::OutgoingArgSlot(off)) => (
                                MemoryAddressSpace::StackFrame,
                                MemoryObjectId::OutgoingArgFrame,
                                i128::from(off),
                                escape,
                            ),
                            Some(NirBindingOrigin::ReturnScaffold) => (
                                MemoryAddressSpace::StackFrame,
                                MemoryObjectId::ReturnScaffold,
                                0,
                                escape,
                            ),
                            Some(NirBindingOrigin::VaRegion) => (
                                MemoryAddressSpace::StackFrame,
                                MemoryObjectId::VaRegion,
                                0,
                                escape,
                            ),
                            _ => (
                                MemoryAddressSpace::StackFrame,
                                MemoryObjectId::LocalAllocation {
                                    binding_index: local.index,
                                },
                                0,
                                escape,
                            ),
                        }
                    } else {
                        (
                            MemoryAddressSpace::StackFrame,
                            MemoryObjectId::UndeclaredLocal { name: name.clone() },
                            0,
                            self.local_escape_status(name.as_str()),
                        )
                    };
                let evidence = match inherited_evidence {
                    ProvenanceEvidence::Unproven => ProvenanceEvidence::AddressOfLocal,
                    other => other,
                };
                self.build_symbolic_descriptor(
                    address_space,
                    object,
                    evidence,
                    base_off,
                    const_offset,
                    stride,
                    width_bytes,
                    escape,
                    through_pointer_value,
                )
            }
            PreHirExpr::AddressOfGlobal(sym) => {
                let evidence = match inherited_evidence {
                    ProvenanceEvidence::Unproven => ProvenanceEvidence::AddressOfGlobal,
                    other => other,
                };
                self.build_symbolic_descriptor(
                    MemoryAddressSpace::GlobalStatic,
                    MemoryObjectId::GlobalSymbol {
                        symbol: sym.clone(),
                    },
                    evidence,
                    0,
                    const_offset,
                    stride,
                    width_bytes,
                    EscapeStatus::Escaped,
                    through_pointer_value,
                )
            }
            PreHirExpr::Var(name) => {
                if self.multi_def_vars.contains(name.as_str()) {
                    return self.unknown_descriptor(
                        width_bytes,
                        OffsetPrecision::Unknown,
                        true,
                        ProvenanceEvidence::PointerCopy {
                            source_var: name.clone(),
                        },
                    );
                }
                if let Some(rhs) = self.single_def_expr.get(name.as_str()) {
                    if !visited.insert(name.clone()) {
                        return self.unknown_descriptor(
                            width_bytes,
                            OffsetPrecision::Unknown,
                            true,
                            ProvenanceEvidence::PointerCopy {
                                source_var: name.clone(),
                            },
                        );
                    }
                    let mut sub = AddressDecomposition::default();
                    sub.const_offset = const_offset;
                    sub.stride = stride;
                    self.decompose_address(rhs, 1, &mut sub);
                    if sub.invalid {
                        return self.unknown_descriptor(
                            width_bytes,
                            OffsetPrecision::Unknown,
                            true,
                            ProvenanceEvidence::PointerCopy {
                                source_var: name.clone(),
                            },
                        );
                    }
                    let evidence = ProvenanceEvidence::PointerCopy {
                        source_var: name.clone(),
                    };
                    let res = match sub.base {
                        Some(ref sub_base) => self.resolve_base(
                            sub_base,
                            sub.const_offset,
                            sub.stride,
                            sub.came_from_binary_add_sub,
                            sub.via_ptr_offset,
                            sub.via_structured_field_or_index,
                            true,
                            evidence,
                            width_bytes,
                            depth + 1,
                            visited,
                        ),
                        None if sub.saw_const => {
                            let addr = mask_guest_address(sub.const_offset, self.pointer_bytes);
                            let (precision, interval) = if sub.stride.is_some() {
                                (
                                    OffsetPrecision::Strided {
                                        stride: sub.stride.unwrap_or(0),
                                    },
                                    None,
                                )
                            } else {
                                match width_bytes
                                    .and_then(|w| ByteInterval::from_offset_width(addr, w))
                                    .filter(|iv| {
                                        iv.is_non_empty()
                                            && fits_ram_bounds(*iv, self.pointer_bytes)
                                    }) {
                                    Some(iv) => (OffsetPrecision::Exact, Some(iv)),
                                    None => (OffsetPrecision::Unknown, None),
                                }
                            };
                            MemoryAccessDescriptor {
                                revision: self.revision,
                                address_space: MemoryAddressSpace::GlobalStatic,
                                object: MemoryObjectId::ConstantRam,
                                evidence,
                                interval,
                                width_bytes,
                                precision,
                                escape: EscapeStatus::Escaped,
                                through_pointer_value: true,
                                assumptions: AliasAssumptions::conservative(self.pointer_bytes),
                            }
                        }
                        None => self.unknown_descriptor(
                            width_bytes,
                            OffsetPrecision::Unknown,
                            true,
                            evidence,
                        ),
                    };
                    visited.remove(name.as_str());
                    return res;
                }

                if let Some(param) = self.params.get(name.as_str()) {
                    let param_index = match param.origin {
                        Some(NirBindingOrigin::ParamIndex(idx)) => idx,
                        _ => param.index,
                    };
                    let evidence = match inherited_evidence {
                        ProvenanceEvidence::Unproven => {
                            if let Some(origin) = param.origin {
                                ProvenanceEvidence::BindingOrigin(origin)
                            } else {
                                ProvenanceEvidence::Unproven
                            }
                        }
                        other => other,
                    };
                    return self.build_symbolic_descriptor(
                        MemoryAddressSpace::HeapOrExternal,
                        MemoryObjectId::ParameterBase { param_index },
                        evidence,
                        0,
                        const_offset,
                        stride,
                        width_bytes,
                        EscapeStatus::Escaped,
                        true,
                    );
                }

                if let Some(local) = self.locals.get(name.as_str()) {
                    let escape = self.local_escape_status(name.as_str());
                    match local.origin {
                        Some(NirBindingOrigin::ParamIndex(param_index)) => {
                            let evidence = match inherited_evidence {
                                ProvenanceEvidence::Unproven => ProvenanceEvidence::BindingOrigin(
                                    NirBindingOrigin::ParamIndex(param_index),
                                ),
                                other => other,
                            };
                            return self.build_symbolic_descriptor(
                                MemoryAddressSpace::HeapOrExternal,
                                MemoryObjectId::ParameterBase { param_index },
                                evidence,
                                0,
                                const_offset,
                                stride,
                                width_bytes,
                                EscapeStatus::Escaped,
                                true,
                            );
                        }
                        // A bare `Var` stands for the value the local *holds*, never
                        // for the slot itself: only `AddressOfLocal` denotes the slot.
                        // This must not depend on the recovered type (`Ptr` vs int),
                        // so every frame-backed origin is an unknown pointee here.
                        Some(
                            origin @ (NirBindingOrigin::StackOffset(_)
                            | NirBindingOrigin::DerivedFromStackOffset(_)
                            | NirBindingOrigin::HomeSlot(_)
                            | NirBindingOrigin::OutgoingArgSlot(_)
                            | NirBindingOrigin::ReturnScaffold
                            | NirBindingOrigin::VaRegion),
                        ) => {
                            return self.unknown_descriptor(
                                width_bytes,
                                OffsetPrecision::Unknown,
                                true,
                                ProvenanceEvidence::BindingOrigin(origin),
                            );
                        }
                        Some(
                            NirBindingOrigin::Temp
                            | NirBindingOrigin::TempPreserved
                            | NirBindingOrigin::EntryFloatRegister { .. },
                        )
                        | None => {
                            return self.unknown_descriptor(
                                width_bytes,
                                OffsetPrecision::Unknown,
                                true,
                                ProvenanceEvidence::Unproven,
                            );
                        }
                    }
                }

                self.unknown_descriptor(
                    width_bytes,
                    OffsetPrecision::Unknown,
                    true,
                    inherited_evidence,
                )
            }
            _ => self.unknown_descriptor(
                width_bytes,
                OffsetPrecision::Unknown,
                true,
                inherited_evidence,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_symbolic_descriptor(
        &self,
        address_space: MemoryAddressSpace,
        object: MemoryObjectId,
        evidence: ProvenanceEvidence,
        base_off: i128,
        const_offset: i128,
        stride: Option<i64>,
        width_bytes: Option<u32>,
        escape: EscapeStatus,
        through_pointer_value: bool,
    ) -> MemoryAccessDescriptor {
        if let Some(s) = stride {
            return MemoryAccessDescriptor {
                revision: self.revision,
                address_space,
                object,
                evidence,
                interval: None,
                width_bytes,
                precision: OffsetPrecision::Strided { stride: s },
                escape,
                through_pointer_value,
                assumptions: AliasAssumptions::conservative(self.pointer_bytes),
            };
        }
        let interval = base_off
            .checked_add(const_offset)
            .and_then(|start| width_bytes.and_then(|w| ByteInterval::from_offset_width(start, w)))
            .filter(|iv| iv.is_non_empty() && fits_symbolic_offset_bounds(*iv, self.pointer_bytes));
        let precision = if interval.is_some() {
            OffsetPrecision::Exact
        } else {
            OffsetPrecision::Unknown
        };
        MemoryAccessDescriptor {
            revision: self.revision,
            address_space,
            object,
            evidence,
            interval,
            width_bytes,
            precision,
            escape,
            through_pointer_value,
            assumptions: AliasAssumptions::conservative(self.pointer_bytes),
        }
    }

    fn unknown_descriptor(
        &self,
        width_bytes: Option<u32>,
        precision: OffsetPrecision,
        through_pointer_value: bool,
        evidence: ProvenanceEvidence,
    ) -> MemoryAccessDescriptor {
        MemoryAccessDescriptor {
            revision: self.revision,
            address_space: MemoryAddressSpace::Unknown,
            object: MemoryObjectId::Unknown,
            evidence,
            interval: None,
            width_bytes,
            precision: if matches!(precision, OffsetPrecision::Strided { .. }) {
                precision
            } else {
                OffsetPrecision::Unknown
            },
            escape: EscapeStatus::Escaped,
            through_pointer_value,
            assumptions: AliasAssumptions::conservative(self.pointer_bytes),
        }
    }

    fn local_escape_status(&self, name: &str) -> EscapeStatus {
        if self.escaped_vars.contains(name) {
            EscapeStatus::Escaped
        } else if self.address_taken_vars.contains(name) {
            EscapeStatus::AddressTakenLocal
        } else {
            EscapeStatus::NonEscaping
        }
    }

    fn decompose_address(&self, expr: &PreHirExpr, sign: i128, parts: &mut AddressDecomposition) {
        if parts.invalid {
            return;
        }
        match expr {
            PreHirExpr::Const(value, _) => {
                parts.saw_const = true;
                let Some(delta) = i128::from(*value).checked_mul(sign) else {
                    parts.invalid = true;
                    return;
                };
                match parts.const_offset.checked_add(delta) {
                    Some(sum) => parts.const_offset = sum,
                    None => parts.invalid = true,
                }
            }
            PreHirExpr::Cast { ty, expr: inner } => {
                if !cast_preserves_pointer_width(ty, self.pointer_bytes) {
                    parts.invalid = true;
                    return;
                }
                self.decompose_address(inner, sign, parts);
            }
            PreHirExpr::PtrOffset { base, offset } => {
                parts.via_ptr_offset = true;
                let Some(delta) = i128::from(*offset).checked_mul(sign) else {
                    parts.invalid = true;
                    return;
                };
                match parts.const_offset.checked_add(delta) {
                    Some(sum) => parts.const_offset = sum,
                    None => {
                        parts.invalid = true;
                        return;
                    }
                }
                self.decompose_address(base, sign, parts);
            }
            PreHirExpr::FieldAccess { base, offset, .. } => {
                parts.via_structured_field_or_index = true;
                let Some(delta) = i128::from(*offset).checked_mul(sign) else {
                    parts.invalid = true;
                    return;
                };
                match parts.const_offset.checked_add(delta) {
                    Some(sum) => parts.const_offset = sum,
                    None => {
                        parts.invalid = true;
                        return;
                    }
                }
                self.decompose_address(base, sign, parts);
            }
            PreHirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                parts.via_structured_field_or_index = true;
                let Some(stride) = access_type_byte_size(elem_ty, self.pointer_bytes) else {
                    parts.invalid = true;
                    return;
                };
                self.decompose_address(base, sign, parts);
                if let PreHirExpr::Const(idx, _) = index.as_ref() {
                    if let Some(scaled) = i128::from(*idx)
                        .checked_mul(i128::from(stride))
                        .and_then(|v| v.checked_mul(sign))
                        && let Some(sum) = parts.const_offset.checked_add(scaled)
                    {
                        parts.const_offset = sum;
                    } else {
                        parts.invalid = true;
                    }
                } else {
                    let Some(signed_stride) = i64::try_from(stride)
                        .ok()
                        .and_then(|s| i64::try_from(sign).ok().and_then(|sg| sg.checked_mul(s)))
                    else {
                        parts.invalid = true;
                        return;
                    };
                    add_dynamic_stride(parts, index.as_ref(), signed_stride);
                }
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs,
                rhs,
                ty,
            } => {
                parts.came_from_binary_add_sub = true;
                if let NirType::Ptr(elem_ty) = ty
                    && let Some(elem_sz) =
                        access_type_byte_size(elem_ty, self.pointer_bytes).filter(|&sz| sz > 1)
                {
                    let elem_sz_i = i128::from(elem_sz);
                    if let PreHirExpr::Const(val, _) = rhs.as_ref() {
                        self.decompose_address(lhs, sign, parts);
                        match i128::from(*val)
                            .checked_mul(elem_sz_i)
                            .and_then(|v| v.checked_mul(sign))
                            .and_then(|d| parts.const_offset.checked_add(d))
                        {
                            Some(sum) => parts.const_offset = sum,
                            None => parts.invalid = true,
                        }
                        return;
                    }
                    if let PreHirExpr::Const(val, _) = lhs.as_ref() {
                        self.decompose_address(rhs, sign, parts);
                        match i128::from(*val)
                            .checked_mul(elem_sz_i)
                            .and_then(|v| v.checked_mul(sign))
                            .and_then(|d| parts.const_offset.checked_add(d))
                        {
                            Some(sum) => parts.const_offset = sum,
                            None => parts.invalid = true,
                        }
                        return;
                    }
                }
                self.decompose_address(lhs, sign, parts);
                self.decompose_address(rhs, sign, parts);
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs,
                rhs,
                ty,
            } => {
                parts.came_from_binary_add_sub = true;
                if let NirType::Ptr(elem_ty) = ty
                    && let Some(elem_sz) =
                        access_type_byte_size(elem_ty, self.pointer_bytes).filter(|&sz| sz > 1)
                {
                    let elem_sz_i = i128::from(elem_sz);
                    if let PreHirExpr::Const(val, _) = rhs.as_ref() {
                        self.decompose_address(lhs, sign, parts);
                        match i128::from(*val)
                            .checked_mul(elem_sz_i)
                            .and_then(|v| v.checked_mul(-sign))
                            .and_then(|d| parts.const_offset.checked_add(d))
                        {
                            Some(sum) => parts.const_offset = sum,
                            None => parts.invalid = true,
                        }
                        return;
                    }
                }
                self.decompose_address(lhs, sign, parts);
                self.decompose_address(rhs, -sign, parts);
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Mul,
                lhs,
                rhs,
                ..
            } => {
                if let PreHirExpr::Const(scale, _) = lhs.as_ref()
                    && let Some(signed_stride) = i64::try_from(sign)
                        .ok()
                        .and_then(|sg| sg.checked_mul(*scale))
                {
                    add_dynamic_stride(parts, rhs, signed_stride);
                    return;
                }
                if let PreHirExpr::Const(scale, _) = rhs.as_ref()
                    && let Some(signed_stride) = i64::try_from(sign)
                        .ok()
                        .and_then(|sg| sg.checked_mul(*scale))
                {
                    add_dynamic_stride(parts, lhs, signed_stride);
                    return;
                }
                add_symbolic_base(parts, expr, sign);
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs,
                rhs,
                ..
            } => {
                if let PreHirExpr::Const(shift, _) = rhs.as_ref()
                    && (0..=30).contains(shift)
                    && let Some(signed_stride) = i64::try_from(sign)
                        .ok()
                        .and_then(|sg| sg.checked_mul(1_i64 << shift))
                {
                    add_dynamic_stride(parts, lhs, signed_stride);
                    return;
                }
                add_symbolic_base(parts, expr, sign);
            }
            _ => add_symbolic_base(parts, expr, sign),
        }
    }
}

fn cross_object_alias(lhs: &MemoryAccessDescriptor, rhs: &MemoryAccessDescriptor) -> AliasResult {
    match (&lhs.object, &rhs.object) {
        // Two distinct declared local allocations cannot overlap as long as
        // neither escaped (if either escaped, another object pointer could have
        // been constructed/aliased through external code, though stack frame
        // allocations without explicit frame offsets cannot cross each other's
        // address spaces unless one escapes). Even more conservatively, require
        // both NonEscaping or AddressTakenLocal vs NonEscaping: actually if one
        // is LocalAllocation and the other is another LocalAllocation, `&a`
        // existing as a local pointer copy doesn't make `a` equal `b`, only an
        // unproven indirect access would be `Unknown`! Still keep `Escaped`
        // conservative if desired, or non-Escaped:
        (
            MemoryObjectId::LocalAllocation { binding_index: a },
            MemoryObjectId::LocalAllocation { binding_index: b },
        ) if a != b
            && lhs.escape != EscapeStatus::Escaped
            && rhs.escape != EscapeStatus::Escaped =>
        {
            AliasResult::NoAlias
        }
        // Proven non-escaped function frame storage (`StackFrame`,
        // `OutgoingArgFrame`, `ReturnScaffold`, `VaRegion`, `LocalAllocation`)
        // cannot alias a symbolic static global unless either frame object
        // escaped and a global pointer could point into the frame or vice versa
        // — wait: static globals reside in global memory, never in an active
        // function's private non-escaping stack frame.
        (a, b)
            if is_disjoint_frame_storage(a)
                && lhs.escape == EscapeStatus::NonEscaping
                && matches!(
                    b,
                    MemoryObjectId::GlobalSymbol { .. } | MemoryObjectId::ConstantRam
                ) =>
        {
            AliasResult::NoAlias
        }
        (a, b)
            if is_disjoint_frame_storage(b)
                && rhs.escape == EscapeStatus::NonEscaping
                && matches!(
                    a,
                    MemoryObjectId::GlobalSymbol { .. } | MemoryObjectId::ConstantRam
                ) =>
        {
            AliasResult::NoAlias
        }
        // Distinct private non-escaping frame sub-regions with explicit origins
        // (`StackFrame` vs `OutgoingArgFrame` / `ReturnScaffold` / `VaRegion`).
        (a, b)
            if is_partitioned_frame_region(a)
                && is_partitioned_frame_region(b)
                && lhs.escape == EscapeStatus::NonEscaping
                && rhs.escape == EscapeStatus::NonEscaping =>
        {
            AliasResult::NoAlias
        }
        // Everything else — distinct ParameterBase, distinct GlobalSymbol,
        // ConstantRam vs GlobalSymbol, ParameterBase vs StackFrame — MayAlias.
        _ => AliasResult::MayAlias,
    }
}

fn is_disjoint_frame_storage(obj: &MemoryObjectId) -> bool {
    matches!(
        obj,
        MemoryObjectId::StackFrame
            | MemoryObjectId::OutgoingArgFrame
            | MemoryObjectId::ReturnScaffold
            | MemoryObjectId::VaRegion
            | MemoryObjectId::LocalAllocation { .. }
    )
}

fn is_partitioned_frame_region(obj: &MemoryObjectId) -> bool {
    matches!(
        obj,
        MemoryObjectId::StackFrame
            | MemoryObjectId::OutgoingArgFrame
            | MemoryObjectId::ReturnScaffold
            | MemoryObjectId::VaRegion
    )
}

pub(crate) fn access_type_byte_size(ty: &NirType, pointer_bytes: u32) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } | NirType::Float { bits } => {
            (*bits > 0).then(|| bits.div_ceil(8))
        }
        NirType::Ptr(_) => Some(pointer_bytes),
        NirType::Aggregate { size, .. } => (*size > 0).then_some(*size),
        NirType::Vector(shape) => Some(shape.bytes() as u32),
        NirType::Unknown => None,
    }
}

fn cast_preserves_pointer_width(ty: &NirType, pointer_bytes: u32) -> bool {
    match ty {
        NirType::Ptr(_) => true,
        NirType::Int { bits, .. } => *bits >= pointer_bytes * 8,
        NirType::Bool
        | NirType::Float { .. }
        | NirType::Vector(_)
        | NirType::Aggregate { .. }
        | NirType::Unknown => false,
    }
}

fn mask_guest_address(raw: i128, pointer_bytes: u32) -> i128 {
    if pointer_bytes <= 4 {
        i128::from((raw as i64 as u64) as u32)
    } else {
        i128::from(raw as i64 as u64)
    }
}

fn fits_ram_bounds(interval: ByteInterval, pointer_bytes: u32) -> bool {
    let limit = if pointer_bytes <= 4 {
        1i128 << 32
    } else {
        1i128 << 64
    };
    interval.start >= 0 && interval.end_exclusive <= limit && interval.is_non_empty()
}

fn fits_symbolic_offset_bounds(interval: ByteInterval, pointer_bytes: u32) -> bool {
    if !interval.is_non_empty() {
        return false;
    }
    if pointer_bytes <= 4 {
        interval.start >= i128::from(i32::MIN) && interval.end_exclusive <= i128::from(i32::MAX) + 1
    } else {
        interval.start >= i128::from(i64::MIN) && interval.end_exclusive <= i128::from(i64::MAX) + 1
    }
}

fn add_symbolic_base(parts: &mut AddressDecomposition, expr: &PreHirExpr, sign: i128) {
    if sign != 1 || matches!(expr, PreHirExpr::Const(_, _)) || expr_has_side_effects(expr) {
        parts.invalid = true;
        return;
    }
    match &parts.base {
        Some(existing) if existing == expr => {}
        Some(_) => parts.invalid = true,
        None => parts.base = Some(expr.clone()),
    }
}

fn add_dynamic_stride(parts: &mut AddressDecomposition, index_expr: &PreHirExpr, stride: i64) {
    if stride <= 0 || expr_has_side_effects(index_expr) || parts.stride.is_some() {
        parts.invalid = true;
        return;
    }
    parts.stride = Some(stride);
}

fn peel_provenance_offset(mut expr: &PreHirExpr) -> &PreHirExpr {
    loop {
        match expr {
            PreHirExpr::Cast { expr: inner, .. } | PreHirExpr::PtrOffset { base: inner, .. } => {
                expr = inner;
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs,
                rhs,
                ..
            } if matches!(rhs.as_ref(), PreHirExpr::Const(_, _)) => {
                expr = lhs;
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs,
                rhs,
                ..
            } if matches!(lhs.as_ref(), PreHirExpr::Const(_, _)) => {
                expr = rhs;
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs,
                rhs,
                ..
            } if matches!(rhs.as_ref(), PreHirExpr::Const(_, _)) => {
                expr = lhs;
            }
            _ => return expr,
        }
    }
}

fn record_assign_provenance(
    dst: &str,
    rhs: &PreHirExpr,
    assign_edges: &mut HashMap<String, Vec<String>>,
    directly_address_taken: &mut HashSet<String>,
    directly_escaped: &mut HashSet<String>,
) {
    match peel_provenance_offset(rhs) {
        PreHirExpr::AddressOfLocal(local_name) => {
            directly_address_taken.insert(local_name.clone());
            assign_edges
                .entry(dst.to_string())
                .or_default()
                .push(local_name.clone());
        }
        PreHirExpr::Var(src_name) => {
            assign_edges
                .entry(dst.to_string())
                .or_default()
                .push(src_name.clone());
        }
        _ => {}
    }
    collect_address_escapes_in_expr(rhs, true, directly_address_taken, directly_escaped);
}

fn collect_address_escapes_in_expr(
    expr: &PreHirExpr,
    in_deref_or_copy_base: bool,
    directly_address_taken: &mut HashSet<String>,
    directly_escaped: &mut HashSet<String>,
) {
    match expr {
        PreHirExpr::AddressOfLocal(name) => {
            directly_address_taken.insert(name.clone());
            if !in_deref_or_copy_base {
                directly_escaped.insert(name.clone());
            }
        }
        PreHirExpr::Cast { expr: inner, .. } | PreHirExpr::PtrOffset { base: inner, .. } => {
            collect_address_escapes_in_expr(
                inner,
                in_deref_or_copy_base,
                directly_address_taken,
                directly_escaped,
            );
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add | PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        } if in_deref_or_copy_base
            && (matches!(rhs.as_ref(), PreHirExpr::Const(_, _))
                || matches!(lhs.as_ref(), PreHirExpr::Const(_, _))) =>
        {
            if matches!(rhs.as_ref(), PreHirExpr::Const(_, _)) {
                collect_address_escapes_in_expr(
                    lhs,
                    true,
                    directly_address_taken,
                    directly_escaped,
                );
            } else {
                collect_address_escapes_in_expr(
                    rhs,
                    true,
                    directly_address_taken,
                    directly_escaped,
                );
            }
        }
        PreHirExpr::Load { ptr, .. } => {
            collect_address_escapes_in_expr(ptr, true, directly_address_taken, directly_escaped);
        }
        PreHirExpr::FieldAccess { base, .. } | PreHirExpr::AggregateCopy { src: base, .. } => {
            collect_address_escapes_in_expr(base, true, directly_address_taken, directly_escaped);
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_address_escapes_in_expr(base, true, directly_address_taken, directly_escaped);
            collect_address_escapes_in_expr(index, false, directly_address_taken, directly_escaped);
        }
        PreHirExpr::Unary { expr: inner, .. } => {
            collect_address_escapes_in_expr(inner, false, directly_address_taken, directly_escaped);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_address_escapes_in_expr(lhs, false, directly_address_taken, directly_escaped);
            collect_address_escapes_in_expr(rhs, false, directly_address_taken, directly_escaped);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_vars(arg, directly_escaped);
                collect_address_escapes_in_expr(
                    arg,
                    false,
                    directly_address_taken,
                    directly_escaped,
                );
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_address_escapes_in_expr(cond, false, directly_address_taken, directly_escaped);
            collect_address_escapes_in_expr(
                then_expr,
                false,
                directly_address_taken,
                directly_escaped,
            );
            collect_address_escapes_in_expr(
                else_expr,
                false,
                directly_address_taken,
                directly_escaped,
            );
        }
        PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
    }
}

fn mark_all_local_refs_escaped(
    expr: &PreHirExpr,
    directly_address_taken: &mut HashSet<String>,
    directly_escaped: &mut HashSet<String>,
) {
    match expr {
        PreHirExpr::AddressOfLocal(name) => {
            directly_address_taken.insert(name.clone());
            directly_escaped.insert(name.clone());
        }
        PreHirExpr::Var(name) => {
            directly_escaped.insert(name.clone());
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. } => {
            mark_all_local_refs_escaped(inner, directly_address_taken, directly_escaped);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            mark_all_local_refs_escaped(lhs, directly_address_taken, directly_escaped);
            mark_all_local_refs_escaped(rhs, directly_address_taken, directly_escaped);
        }
        PreHirExpr::Index { base, index, .. } => {
            mark_all_local_refs_escaped(base, directly_address_taken, directly_escaped);
            mark_all_local_refs_escaped(index, directly_address_taken, directly_escaped);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                mark_all_local_refs_escaped(arg, directly_address_taken, directly_escaped);
            }
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            mark_all_local_refs_escaped(cond, directly_address_taken, directly_escaped);
            mark_all_local_refs_escaped(then_expr, directly_address_taken, directly_escaped);
            mark_all_local_refs_escaped(else_expr, directly_address_taken, directly_escaped);
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
    }
}

fn collect_stmt_provenance(
    stmts: &[PreHirStmt],
    def_counts: &mut HashMap<String, usize>,
    single_def: &mut HashMap<String, PreHirExpr>,
    assign_edges: &mut HashMap<String, Vec<String>>,
    directly_address_taken: &mut HashSet<String>,
    directly_escaped: &mut HashSet<String>,
) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => match lhs {
                PreHirLValue::Var(name) => {
                    *def_counts.entry(name.clone()).or_insert(0) += 1;
                    single_def.insert(name.clone(), rhs.clone());
                    record_assign_provenance(
                        name.as_str(),
                        rhs,
                        assign_edges,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
                PreHirLValue::Deref { ptr, .. } => {
                    collect_address_escapes_in_expr(
                        ptr,
                        true,
                        directly_address_taken,
                        directly_escaped,
                    );
                    // Storing a pointer into memory escapes its pointee.
                    mark_pointer_escape_from_stored_rhs(
                        rhs,
                        directly_address_taken,
                        directly_escaped,
                    );
                    collect_address_escapes_in_expr(
                        rhs,
                        false,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    collect_address_escapes_in_expr(
                        base,
                        true,
                        directly_address_taken,
                        directly_escaped,
                    );
                    mark_pointer_escape_from_stored_rhs(
                        rhs,
                        directly_address_taken,
                        directly_escaped,
                    );
                    collect_address_escapes_in_expr(
                        rhs,
                        false,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
                PreHirLValue::Index { base, index, .. } => {
                    collect_address_escapes_in_expr(
                        base,
                        true,
                        directly_address_taken,
                        directly_escaped,
                    );
                    collect_address_escapes_in_expr(
                        index,
                        false,
                        directly_address_taken,
                        directly_escaped,
                    );
                    mark_pointer_escape_from_stored_rhs(
                        rhs,
                        directly_address_taken,
                        directly_escaped,
                    );
                    collect_address_escapes_in_expr(
                        rhs,
                        false,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
            },
            PreHirStmt::VaStart { va_list, .. } => {
                mark_all_local_refs_escaped(va_list, directly_address_taken, directly_escaped);
            }
            PreHirStmt::Return(Some(expr), _) => {
                mark_pointer_escape_from_stored_rhs(expr, directly_address_taken, directly_escaped);
                collect_address_escapes_in_expr(
                    expr,
                    false,
                    directly_address_taken,
                    directly_escaped,
                );
            }
            PreHirStmt::Expr(expr, _) => {
                collect_address_escapes_in_expr(
                    expr,
                    false,
                    directly_address_taken,
                    directly_escaped,
                );
            }
            PreHirStmt::Block(body) => collect_stmt_provenance(
                body,
                def_counts,
                single_def,
                assign_edges,
                directly_address_taken,
                directly_escaped,
            ),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_address_escapes_in_expr(
                    cond,
                    false,
                    directly_address_taken,
                    directly_escaped,
                );
                collect_stmt_provenance(
                    then_body,
                    def_counts,
                    single_def,
                    assign_edges,
                    directly_address_taken,
                    directly_escaped,
                );
                collect_stmt_provenance(
                    else_body,
                    def_counts,
                    single_def,
                    assign_edges,
                    directly_address_taken,
                    directly_escaped,
                );
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                collect_address_escapes_in_expr(
                    cond,
                    false,
                    directly_address_taken,
                    directly_escaped,
                );
                collect_stmt_provenance(
                    body,
                    def_counts,
                    single_def,
                    assign_edges,
                    directly_address_taken,
                    directly_escaped,
                );
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    collect_stmt_provenance(
                        std::slice::from_ref(init.as_ref()),
                        def_counts,
                        single_def,
                        assign_edges,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
                if let Some(cond) = cond {
                    collect_address_escapes_in_expr(
                        cond,
                        false,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
                collect_stmt_provenance(
                    body,
                    def_counts,
                    single_def,
                    assign_edges,
                    directly_address_taken,
                    directly_escaped,
                );
                if let Some(update) = update {
                    collect_stmt_provenance(
                        std::slice::from_ref(update.as_ref()),
                        def_counts,
                        single_def,
                        assign_edges,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_address_escapes_in_expr(
                    expr,
                    false,
                    directly_address_taken,
                    directly_escaped,
                );
                for case in cases {
                    collect_stmt_provenance(
                        &case.body,
                        def_counts,
                        single_def,
                        assign_edges,
                        directly_address_taken,
                        directly_escaped,
                    );
                }
                collect_stmt_provenance(
                    default,
                    def_counts,
                    single_def,
                    assign_edges,
                    directly_address_taken,
                    directly_escaped,
                );
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn mark_pointer_escape_from_stored_rhs(
    expr: &PreHirExpr,
    directly_address_taken: &mut HashSet<String>,
    directly_escaped: &mut HashSet<String>,
) {
    match peel_provenance_offset(expr) {
        PreHirExpr::AddressOfLocal(name) => {
            directly_address_taken.insert(name.clone());
            directly_escaped.insert(name.clone());
        }
        PreHirExpr::Var(name) => {
            directly_escaped.insert(name.clone());
        }
        _ => {}
    }
}

fn reaches_escaped_var(
    start: &str,
    reverse_edges: &HashMap<String, Vec<String>>,
    escaped: &HashSet<String>,
) -> bool {
    let mut stack = vec![start];
    let mut seen = HashSet::default();
    while let Some(curr) = stack.pop() {
        if !seen.insert(curr) {
            continue;
        }
        if escaped.contains(curr) {
            return true;
        }
        if let Some(nexts) = reverse_edges.get(curr) {
            for next in nexts {
                stack.push(next.as_str());
            }
        }
    }
    false
}

struct Fnv1a64(u64);

impl Fnv1a64 {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn write_u8(&mut self, v: u8) {
        self.write_bytes(&[v]);
    }

    fn write_u32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_str(&mut self, s: &str) {
        self.write_u32(s.len() as u32);
        self.write_bytes(s.as_bytes());
    }
}

fn hash_type(h: &mut Fnv1a64, ty: &NirType) {
    match ty {
        NirType::Unknown => h.write_u8(0),
        NirType::Bool => h.write_u8(1),
        NirType::Int { bits, signed } => {
            h.write_u8(2);
            h.write_u32(*bits);
            h.write_u8(u8::from(*signed));
        }
        NirType::Vector(shape) => {
            h.write_u8(6);
            h.write_u8(shape.lane().tag());
            h.write_u32(shape.lanes() as u32);
        }
        NirType::Float { bits } => {
            h.write_u8(3);
            h.write_u32(*bits);
        }
        NirType::Ptr(inner) => {
            h.write_u8(4);
            hash_type(h, inner);
        }
        NirType::Aggregate { size, fields } => {
            h.write_u8(5);
            h.write_u32(*size);
            h.write_u32(fields.len() as u32);
            for field in fields {
                h.write_u32(field.offset);
                h.write_str(&field.name);
                hash_type(h, &field.ty);
            }
        }
    }
}

fn hash_origin(h: &mut Fnv1a64, origin: Option<NirBindingOrigin>) {
    match origin {
        None => h.write_u8(0),
        Some(NirBindingOrigin::ParamIndex(i)) => {
            h.write_u8(1);
            h.write_u64(i as u64);
        }
        Some(NirBindingOrigin::StackOffset(o)) => {
            h.write_u8(2);
            h.write_i64(o);
        }
        Some(NirBindingOrigin::HomeSlot(o)) => {
            h.write_u8(3);
            h.write_i64(o);
        }
        Some(NirBindingOrigin::OutgoingArgSlot(o)) => {
            h.write_u8(4);
            h.write_i64(o);
        }
        Some(NirBindingOrigin::VaRegion) => h.write_u8(5),
        Some(NirBindingOrigin::ReturnScaffold) => h.write_u8(6),
        Some(NirBindingOrigin::DerivedFromStackOffset(o)) => {
            h.write_u8(7);
            h.write_i64(o);
        }
        Some(NirBindingOrigin::Temp) => h.write_u8(8),
        Some(NirBindingOrigin::TempPreserved) => h.write_u8(9),
        Some(NirBindingOrigin::EntryFloatRegister { position, bits }) => {
            h.write_u8(10);
            h.write_u64(position as u64);
            h.write_u64(u64::from(bits));
        }
    }
}

fn hash_binding(h: &mut Fnv1a64, b: &PreHirBinding) {
    h.write_str(&b.name);
    hash_type(h, &b.ty);
    hash_origin(h, b.origin);
    match &b.initializer {
        None => h.write_u8(0),
        Some(e) => {
            h.write_u8(1);
            hash_expr(h, e);
        }
    }
}

fn hash_expr(h: &mut Fnv1a64, expr: &PreHirExpr) {
    match expr {
        PreHirExpr::Var(s) => {
            h.write_u8(1);
            h.write_str(s);
        }
        PreHirExpr::AddressOfGlobal(s) => {
            h.write_u8(2);
            h.write_str(s);
        }
        PreHirExpr::AddressOfLocal(s) => {
            h.write_u8(3);
            h.write_str(s);
        }
        PreHirExpr::Const(v, ty) => {
            h.write_u8(4);
            h.write_i64(*v);
            hash_type(h, ty);
        }
        PreHirExpr::Cast { ty, expr } => {
            h.write_u8(5);
            hash_type(h, ty);
            hash_expr(h, expr);
        }
        PreHirExpr::Unary { op, expr, ty } => {
            h.write_u8(6);
            h.write_u8(*op as u8);
            hash_type(h, ty);
            hash_expr(h, expr);
        }
        PreHirExpr::Binary { op, lhs, rhs, ty } => {
            h.write_u8(7);
            h.write_u8(*op as u8);
            hash_type(h, ty);
            hash_expr(h, lhs);
            hash_expr(h, rhs);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty,
        } => {
            h.write_u8(8);
            hash_type(h, ty);
            hash_expr(h, cond);
            hash_expr(h, then_expr);
            hash_expr(h, else_expr);
        }
        PreHirExpr::Call {
            target, args, ty, ..
        } => {
            h.write_u8(9);
            h.write_str(target);
            hash_type(h, ty);
            h.write_u32(args.len() as u32);
            for arg in args {
                hash_expr(h, arg);
            }
        }
        PreHirExpr::Load { ptr, ty } => {
            h.write_u8(10);
            hash_type(h, ty);
            hash_expr(h, ptr);
        }
        PreHirExpr::PtrOffset { base, offset } => {
            h.write_u8(11);
            h.write_i64(*offset);
            hash_expr(h, base);
        }
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            h.write_u8(12);
            hash_type(h, elem_ty);
            hash_expr(h, base);
            hash_expr(h, index);
        }
        PreHirExpr::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            h.write_u8(13);
            h.write_str(field_name);
            h.write_u32(*offset);
            hash_type(h, ty);
            hash_expr(h, base);
        }
        PreHirExpr::AggregateCopy { src, size } => {
            h.write_u8(14);
            h.write_u32(*size);
            hash_expr(h, src);
        }
    }
}

fn hash_lvalue(h: &mut Fnv1a64, lhs: &PreHirLValue) {
    match lhs {
        PreHirLValue::Var(s) => {
            h.write_u8(1);
            h.write_str(s);
        }
        PreHirLValue::Deref { ptr, ty } => {
            h.write_u8(2);
            hash_type(h, ty);
            hash_expr(h, ptr);
        }
        PreHirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            h.write_u8(3);
            hash_type(h, elem_ty);
            hash_expr(h, base);
            hash_expr(h, index);
        }
        PreHirLValue::FieldAccess {
            base,
            field_name,
            offset,
            ty,
        } => {
            h.write_u8(4);
            h.write_str(field_name);
            h.write_u32(*offset);
            hash_type(h, ty);
            hash_expr(h, base);
        }
    }
}

fn hash_stmts(h: &mut Fnv1a64, stmts: &[PreHirStmt]) {
    h.write_u32(stmts.len() as u32);
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                h.write_u8(1);
                hash_lvalue(h, lhs);
                hash_expr(h, rhs);
            }
            PreHirStmt::Expr(e, _) => {
                h.write_u8(2);
                hash_expr(h, e);
            }
            PreHirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                h.write_u8(3);
                h.write_str(last_named_param);
                hash_expr(h, va_list);
            }
            PreHirStmt::Block(b) => {
                h.write_u8(4);
                hash_stmts(h, b);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                h.write_u8(5);
                hash_expr(h, expr);
                h.write_u32(cases.len() as u32);
                for c in cases {
                    h.write_u32(c.values.len() as u32);
                    for &v in &c.values {
                        h.write_i64(v);
                    }
                    hash_stmts(h, &c.body);
                }
                hash_stmts(h, default);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                h.write_u8(6);
                hash_expr(h, cond);
                hash_stmts(h, then_body);
                hash_stmts(h, else_body);
            }
            PreHirStmt::While { cond, body, .. } => {
                h.write_u8(7);
                hash_expr(h, cond);
                hash_stmts(h, body);
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                h.write_u8(8);
                hash_stmts(h, body);
                hash_expr(h, cond);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                h.write_u8(9);
                if let Some(s) = init {
                    h.write_u8(1);
                    hash_stmts(h, std::slice::from_ref(s.as_ref()));
                } else {
                    h.write_u8(0);
                }
                if let Some(e) = cond {
                    h.write_u8(1);
                    hash_expr(h, e);
                } else {
                    h.write_u8(0);
                }
                if let Some(s) = update {
                    h.write_u8(1);
                    hash_stmts(h, std::slice::from_ref(s.as_ref()));
                } else {
                    h.write_u8(0);
                }
                hash_stmts(h, body);
            }
            PreHirStmt::Label(l) => {
                h.write_u8(10);
                h.write_str(l);
            }
            PreHirStmt::Goto(l) => {
                h.write_u8(11);
                h.write_str(l);
            }
            PreHirStmt::Return(Some(e), _) => {
                h.write_u8(12);
                hash_expr(h, e);
            }
            PreHirStmt::Return(None, _) => h.write_u8(13),
            PreHirStmt::Break => h.write_u8(14),
            PreHirStmt::Continue => h.write_u8(15),
        }
    }
}

fn compute_function_revision(func: &PreHirFunction) -> u64 {
    let mut h = Fnv1a64::new();
    h.write_u8(u8::from(func.is_64bit));
    h.write_u32(func.params.len() as u32);
    for p in &func.params {
        hash_binding(&mut h, p);
    }
    h.write_u32(func.locals.len() as u32);
    for l in &func.locals {
        hash_binding(&mut h, l);
    }
    hash_stmts(&mut h, &func.body);
    h.0
}
