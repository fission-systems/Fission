//! Name/type/debug queries, cache operations, and fact merging helpers.

use super::*;
use crate::analysis::callgraph::CallGraph;
use crate::analysis::control_flow_facts::{decode_memory_context_for, function_max_bytes};
use crate::analysis::runtime_callback::{
    entry_register_namer, is_libc_start_main_symbol, runtime_callback_from_entry_pcode,
};
use crate::analysis::xrefs::XrefDatabase;
use fission_analysis_db::{
    CheckedProgramView, FactSource, ProgramJoinError, ProgramSnapshot, RejectedRow,
    SnapshotIntegrityIssue, SnapshotPublication, SymbolKind,
};
use fission_cspec::{infer_entry_register_param_arity, register_model_for_language};
use fission_knowledge::provenance::knowledge_provenance_enabled;
use fission_knowledge::{
    FKB_SOURCE, FissionKnowledge, KnowledgeKind, KnowledgeProvenance, KnowledgeRecord,
    KnowledgeStatus, LEGACY_FUNCTIONDB_SOURCE,
};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::types::{
    DwarfFrameBase, DwarfFunctionInfo, InferredFieldInfo, InferredTypeInfo, PdbFunctionInfo,
};
use fission_signatures::fidbf::{FidRelationContext, FidbfDatabase};
use fission_signatures::functiondb::{FunctionDatabase, discover_function_databases};
use fission_signatures::{FidDatabaseSet, fid::FidDatabase};
use fission_sleigh::runtime::{
    DecodeContract, DecodeStopReason, DecodedPcodeFunction, RuntimeSleighFrontend,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

impl FactStore {
    /// Whether every name fact held for `func` is the loader's address-made
    /// name (or the store holds none): nothing a FLIRT name could contradict.
    pub(super) fn name_facts_are_all_generic(&self, func: &fission_loader::FunctionInfo) -> bool {
        self.learned
            .name_facts
            .get(&func.address)
            .is_none_or(|facts| {
                facts.iter().all(|fact| {
                    fact.provenance == FactProvenance::BinarySymbol && {
                        let name = fact.name.trim();
                        name.is_empty()
                            || name == fission_loader::FunctionInfo::generic_name(func.address)
                            || name == fission_loader::FunctionInfo::pdata_name(func.address)
                    }
                })
            })
    }

    /// Give `address` a FLIRT name in place of the address-made one. The
    /// caller has checked [`Self::name_facts_are_all_generic`].
    pub(super) fn replace_generic_name_facts(&mut self, address: u64, name: String) {
        self.learned.name_facts.remove(&address);
        self.ingest_name_fact(address, name, FactProvenance::Flirt);
    }

    /// Monotonically increasing revision stamped on creation and bumped whenever
    /// any non-decode-cache fact in this store mutates.
    pub fn cache_revision(&self) -> u64 {
        self.cache_revision
    }

    pub fn ingest_calling_convention(&mut self, address: u64, cc: fission_core::CallingConvention) {
        self.learned.calling_conventions.insert(address, cc);
        self.cache_revision = next_fact_store_revision();
    }

    /// Returns a previously-cached full raw p-code decode for `address`, if
    /// one exists. Every cached entry is guaranteed
    /// `DecodeStopReason::TerminalControlFlow` (see
    /// `cache_decoded_function_if_complete`), so it's safe for a caller to
    /// reuse regardless of what instruction/byte budget *it* would have
    /// used -- a terminal-control-flow decode already explored every
    /// reachable path to completion, so it can only be a superset of what a
    /// smaller budget would have found. It is **not** safe to reuse across a
    /// `stop_at_indirect_branch` mismatch (`DecodeContract::strict_function`
    /// vs `decomp_function`) -- callers wanting the strict contract must not
    /// consult this cache, since indirect-branch continuation genuinely
    /// changes what's reachable, not just how much budget was spent finding
    /// it.
    pub fn get_cached_decoded_function(&self, address: u64) -> Option<Arc<DecodedPcodeFunction>> {
        self.decode_cache.get(address)
    }

    pub fn get_cached_decoded_function_with_context(
        &self,
        address: u64,
        context_override: Option<fission_sleigh::runtime::PackedContextOverride>,
    ) -> Option<Arc<DecodedPcodeFunction>> {
        self.decode_cache
            .get_with_context(address, context_override)
    }

    /// Caches `decoded` for `address` if (and only if) it reached
    /// `DecodeStopReason::TerminalControlFlow` -- see
    /// `get_cached_decoded_function` for why that's the safety bar for
    /// reuse across callers with different budgets.
    pub fn cache_decoded_function_if_complete(
        &self,
        address: u64,
        decoded: &Arc<DecodedPcodeFunction>,
    ) {
        self.decode_cache.insert_if_complete(address, decoded);
    }

    pub fn cache_decoded_function_if_complete_with_context(
        &self,
        address: u64,
        context_override: Option<fission_sleigh::runtime::PackedContextOverride>,
        decoded: &Arc<DecodedPcodeFunction>,
    ) {
        self.decode_cache
            .insert_if_complete_with_context(address, context_override, decoded);
    }

    pub fn ingest_name_fact(&mut self, address: u64, name: String, provenance: FactProvenance) {
        self.ingest_name_fact_with_provenance(address, name, provenance, None);
    }

    pub fn ingest_name_fact_with_provenance(
        &mut self,
        address: u64,
        name: String,
        provenance: FactProvenance,
        knowledge_provenance: Option<KnowledgeProvenance>,
    ) {
        let knowledge_provenance = knowledge_provenance.filter(|_| knowledge_provenance_enabled());
        self.learned
            .ingest_name_fact(address, name, provenance, knowledge_provenance);
        self.cache_revision = next_fact_store_revision();
    }

    pub fn push_knowledge_record(&mut self, record: KnowledgeRecord) {
        if !knowledge_provenance_enabled() {
            return;
        }
        let Some(address) = record.target_address else {
            return;
        };
        self.learned
            .knowledge_records
            .entry(address)
            .or_default()
            .push(record);
    }

    pub fn knowledge_records_for(&self, address: u64) -> Vec<KnowledgeRecord> {
        self.learned
            .knowledge_records
            .get(&address)
            .cloned()
            .unwrap_or_default()
    }

    pub fn knowledge_records(&self) -> impl Iterator<Item = &KnowledgeRecord> {
        self.learned.knowledge_records.values().flatten()
    }

    pub fn clear_name_facts_by_provenance(&mut self, address: u64, provenance: FactProvenance) {
        let Some(facts) = self.learned.name_facts.get_mut(&address) else {
            return;
        };
        facts.retain(|fact| fact.provenance != provenance);
        if facts.is_empty() {
            self.learned.name_facts.remove(&address);
        }
        self.cache_revision = next_fact_store_revision();
    }

    pub fn ingest_native_function_types(&mut self, address: u64, types: Vec<InferredTypeInfo>) {
        if types.is_empty() {
            return;
        }
        self.learned.native_type_facts.insert(address, types);
        self.cache_revision = next_fact_store_revision();
    }

    pub fn resolved_name(&self, address: u64) -> Option<&str> {
        self.chosen_name_fact(address)
            .map(|fact| fact.name.as_str())
    }

    pub fn chosen_name_fact(&self, address: u64) -> Option<&NameFact> {
        self.learned
            .name_facts
            .get(&address)?
            .iter()
            .max_by_key(|fact| name_fact_priority(fact.provenance))
    }

    pub fn iter_resolved_name_facts(&self) -> impl Iterator<Item = (u64, &NameFact)> + '_ {
        self.learned
            .name_facts
            .iter()
            .filter_map(|(address, _)| self.chosen_name_fact(*address).map(|fact| (*address, fact)))
    }

    pub fn merged_inferred_types(&self, address: u64) -> Vec<InferredTypeInfo> {
        merge_type_fact_layers(
            self.learned
                .native_type_facts
                .get(&address)
                .cloned()
                .unwrap_or_default(),
            self.loader_type_facts.as_ref().clone(),
        )
    }

    pub fn loader_type_facts(&self) -> &[InferredTypeInfo] {
        self.loader_type_facts.as_slice()
    }

    pub fn dwarf_function(&self, address: u64) -> Option<&DwarfFunctionInfo> {
        self.dwarf_functions.get(&address)
    }

    pub fn pdb_function(&self, address: u64) -> Option<&PdbFunctionInfo> {
        self.pdb_functions.get(&address)
    }

    pub fn preferred_debug_function(&self, address: u64) -> Option<&DwarfFunctionInfo> {
        self.dwarf_functions
            .get(&address)
            .or_else(|| self.pdb_functions.get(&address))
    }

    /// Record function-level hints discovered during structuring or normalize.
    ///
    /// Called by NIR structuring passes when they discover parameter count,
    /// local layout, or return information from the CFG. Analysis-produced
    /// hints stay in their own overlay and never impersonate DWARF/PDB records.
    ///
    /// ## Invariant
    /// Only call this when the hints represent a structural invariant (e.g.
    /// dominance-based parameter detection), not a function-specific heuristic.
    /// See the anti-overfitting architecture contract in `nir/pass/manager.rs`.
    pub fn record_structuring_hints(
        &mut self,
        address: u64,
        hints: fission_midend_core::NirFunctionHints,
    ) {
        self.learned
            .structuring_hints
            .entry(address)
            .and_modify(|current| merge_structuring_hints(current, &hints))
            .or_insert(hints);
        self.cache_revision = next_fact_store_revision();
    }

    pub fn structuring_hints(
        &self,
        address: u64,
    ) -> Option<&fission_midend_core::NirFunctionHints> {
        self.learned.structuring_hints.get(&address)
    }

    pub fn function_facts_snapshot(&self, address: u64) -> FunctionFacts {
        let mut type_facts = self
            .learned
            .native_type_facts
            .get(&address)
            .into_iter()
            .flatten()
            .cloned()
            .map(|info| TypeFact {
                info,
                provenance: FactProvenance::NativeMetadata,
            })
            .collect::<Vec<_>>();
        type_facts.extend(self.loader_type_facts.iter().cloned().map(|info| TypeFact {
            info,
            provenance: FactProvenance::LoaderMetadata,
        }));

        FunctionFacts {
            address,
            chosen_name: self.chosen_name_fact(address).cloned(),
            name_facts: self
                .learned
                .name_facts
                .get(&address)
                .cloned()
                .unwrap_or_default(),
            type_facts,
            dwarf_info: self.dwarf_functions.get(&address).cloned(),
            pdb_info: self.pdb_functions.get(&address).cloned(),
            structuring_hints: self.learned.structuring_hints.get(&address).cloned(),
            calling_convention: self.learned.calling_conventions.get(&address).cloned(),
        }
    }
}

pub(super) fn merge_structuring_hints(
    current: &mut fission_midend_core::NirFunctionHints,
    incoming: &fission_midend_core::NirFunctionHints,
) {
    if current.param_names.len() < incoming.param_names.len() {
        current
            .param_names
            .resize(incoming.param_names.len(), String::new());
    }
    for (index, name) in incoming.param_names.iter().enumerate() {
        if current.param_names[index].is_empty() && !name.is_empty() {
            current.param_names[index] = name.clone();
        }
    }
    for (index, type_name) in &incoming.param_type_names {
        current
            .param_type_names
            .entry(*index)
            .or_insert_with(|| type_name.clone());
    }
    for (offset, name) in &incoming.stack_local_names {
        current
            .stack_local_names
            .entry(*offset)
            .or_insert_with(|| name.clone());
    }
    for (offset, type_name) in &incoming.stack_local_type_names {
        current
            .stack_local_type_names
            .entry(*offset)
            .or_insert_with(|| type_name.clone());
    }
    for (offset, name) in &incoming.register_local_names {
        current
            .register_local_names
            .entry(*offset)
            .or_insert_with(|| name.clone());
    }
    for (offset, type_name) in &incoming.register_local_type_names {
        current
            .register_local_type_names
            .entry(*offset)
            .or_insert_with(|| type_name.clone());
    }
    if current.return_type_name.is_none() {
        current
            .return_type_name
            .clone_from(&incoming.return_type_name);
    }
}

pub fn log_type_diag(
    address: u64,
    function_types: &[InferredTypeInfo],
    loader_types: &[InferredTypeInfo],
    merged_types: &[InferredTypeInfo],
) {
    if std::env::var_os("FISSION_TYPE_DIAG").is_none() {
        return;
    }

    let count_fields =
        |items: &[InferredTypeInfo]| -> usize { items.iter().map(|ty| ty.fields.len()).sum() };
    let sample_names = |items: &[InferredTypeInfo]| -> String {
        items
            .iter()
            .take(5)
            .map(|ty| ty.name.as_str())
            .filter(|name| !name.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    };

    eprintln!(
        "[TYPE-DIAG] addr=0x{:x} function_types={} function_fields={} loader_types={} loader_fields={} merged_types={} merged_fields={} samples=[{}]",
        address,
        function_types.len(),
        count_fields(function_types),
        loader_types.len(),
        count_fields(loader_types),
        merged_types.len(),
        count_fields(merged_types),
        sample_names(merged_types),
    );
}

pub(super) fn name_fact_priority(provenance: FactProvenance) -> u8 {
    match provenance {
        FactProvenance::UserRename => 100,
        FactProvenance::ImportExport => 90,
        FactProvenance::PdbMetadata => 85,
        FactProvenance::StrongFid => 82,
        FactProvenance::StrongFunctionDb => 81,
        FactProvenance::BinarySymbol => 80,
        // The libc start-up `main` recovery is the only NativeMetadata name
        // fact; it must outrank an autogenerated name for the same entry.
        FactProvenance::NativeMetadata => 70,
        FactProvenance::Flirt => 60,
        FactProvenance::WeakAutogenerated => 10,
        FactProvenance::LoaderMetadata | FactProvenance::DebugInfo => 0,
    }
}

pub(super) fn inferred_type_identity(ty: &InferredTypeInfo) -> (&str, u64, &str) {
    (&ty.name, ty.metadata_address, &ty.mangled_name)
}

pub(super) fn merge_type_fields(
    existing: &mut Vec<InferredFieldInfo>,
    incoming: Vec<InferredFieldInfo>,
    is_union: bool,
) {
    let original_len = existing.len();
    for field in incoming {
        let match_idx = existing.iter().position(|current| {
            if current.offset != field.offset {
                return false;
            }
            if is_union {
                if !current.name.is_empty() && !field.name.is_empty() {
                    current.name == field.name
                } else if !current.type_name.is_empty() && !field.type_name.is_empty() {
                    current.type_name == field.type_name
                } else {
                    true
                }
            } else if !current.name.is_empty() && !field.name.is_empty() {
                current.name == field.name
            } else {
                true
            }
        });

        let slot_occupied = !is_union
            && existing[..original_len]
                .iter()
                .any(|c| c.offset == field.offset);

        if let Some(idx) = match_idx {
            let current = &mut existing[idx];
            if current.name.is_empty() && !field.name.is_empty() {
                current.name = field.name;
            }
            if current.type_name.is_empty() && !field.type_name.is_empty() {
                current.type_name = field.type_name;
            }
            if current.size == 0 && field.size != 0 {
                current.size = field.size;
            }
            continue;
        } else if slot_occupied {
            continue;
        }
        existing.push(field);
    }
    existing.sort_by(|a, b| a.offset.cmp(&b.offset).then_with(|| a.name.cmp(&b.name)));
}

pub(super) fn merge_type_fact_layers(
    function_types: Vec<InferredTypeInfo>,
    loader_types: Vec<InferredTypeInfo>,
) -> Vec<InferredTypeInfo> {
    let mut merged = Vec::new();

    for ty in function_types.into_iter().chain(loader_types.into_iter()) {
        if let Some(existing) = merged.iter_mut().find(|current| {
            let (name, metadata_address, mangled_name) = inferred_type_identity(current);
            let (incoming_name, incoming_metadata, incoming_mangled) = inferred_type_identity(&ty);
            metadata_address != 0 && incoming_metadata != 0 && metadata_address == incoming_metadata
                || (!mangled_name.is_empty()
                    && !incoming_mangled.is_empty()
                    && mangled_name == incoming_mangled)
                || (!name.is_empty() && !incoming_name.is_empty() && name == incoming_name)
        }) {
            if existing.kind.is_empty() && !ty.kind.is_empty() {
                existing.kind = ty.kind.clone();
            }
            if existing.mangled_name.is_empty() && !ty.mangled_name.is_empty() {
                existing.mangled_name = ty.mangled_name.clone();
            }
            if existing.metadata_address == 0 && ty.metadata_address != 0 {
                existing.metadata_address = ty.metadata_address;
            }
            if existing.size == 0 && ty.size != 0 {
                existing.size = ty.size;
            }
            if existing.vtables.is_empty() {
                existing.vtables = ty.vtables.clone();
            }
            if existing.bases.is_empty() {
                existing.bases = ty.bases.clone();
            }
            let is_union = existing.kind.eq_ignore_ascii_case("union")
                || ty.kind.eq_ignore_ascii_case("union");
            merge_type_fields(&mut existing.fields, ty.fields, is_union);
            continue;
        }
        merged.push(ty);
    }

    merged
}
