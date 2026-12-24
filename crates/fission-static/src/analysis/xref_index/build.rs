//! [`XrefIndex`] construction and queries.

use fission_loader::loader::function_view::canonical_exports_sorted;
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_sleigh::runtime::DecodedFlowKind;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;

use super::model::{
    FunctionXrefsSummary, XrefEvidence, XrefId, XrefIndexSummary, XrefKind, XrefRecord, XrefSource,
    XrefSourceCategory, XrefSourceLayer, XrefTarget,
};
use crate::analysis::xref_coverage::{
    XrefAnalysisLayer, XrefAnalysisReport, XrefCoverageUnit, XrefLayerCoverage,
};
use crate::analysis::xrefs::{XrefDatabase, XrefType};

#[derive(Debug, Default)]
pub struct XrefIndexBuilder {
    pending: Vec<XrefRecordDraft>,
    analysis: Vec<XrefLayerCoverage>,
}

#[derive(Debug, Clone)]
struct XrefRecordDraft {
    source: XrefSource,
    target: XrefTarget,
    kind: XrefKind,
    confidence: fission_loader::Confidence,
    evidence: XrefEvidence,
}

/// Canonical merged cross-reference index (loader + disassembly + optional p-code layers).
#[derive(Debug, Clone)]
pub struct XrefIndex {
    pub refs: Vec<XrefRecord>,
    pub analysis: XrefAnalysisReport,
    by_source: FxHashMap<u64, Vec<XrefId>>,
    by_target: BTreeMap<u64, Vec<XrefId>>,
}

impl XrefIndexBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_record(
        &mut self,
        source: XrefSource,
        target: XrefTarget,
        kind: XrefKind,
        confidence: fission_loader::Confidence,
        evidence: XrefEvidence,
    ) {
        self.pending.push(XrefRecordDraft {
            source,
            target,
            kind,
            confidence,
            evidence,
        });
    }

    pub fn push_layer_coverage(&mut self, coverage: XrefLayerCoverage) {
        self.analysis.push(coverage);
    }

    pub(crate) fn pending_layer_count(&self, layer: XrefSourceLayer) -> usize {
        self.pending
            .iter()
            .filter(|record| record.evidence.layer == layer)
            .count()
    }

    pub fn finish(mut self) -> XrefIndex {
        // Records arrive in whatever order the maps they were gathered from
        // iterate in, so two runs over the same binary emitted the same set in
        // a different order -- and `id` is the position, so the ids moved with
        // it. Output nothing downstream can diff, cache or regression-test.
        //
        // Sorted before ids are assigned, so an id still indexes `refs` and
        // the summaries that hold ids stay correct.
        self.pending.sort_by(|left, right| {
            left.source
                .address
                .cmp(&right.source.address)
                .then_with(|| left.target.address.cmp(&right.target.address))
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.target.symbol.cmp(&right.target.symbol))
                .then_with(|| left.evidence.symbol_name.cmp(&right.evidence.symbol_name))
                .then_with(|| left.evidence.pcode_op.cmp(&right.evidence.pcode_op))
                .then_with(|| left.evidence.note.cmp(&right.evidence.note))
        });
        self.analysis.sort_by_key(|coverage| coverage.layer);
        let mut refs = Vec::with_capacity(self.pending.len());
        let mut by_source: FxHashMap<u64, Vec<XrefId>> =
            FxHashMap::with_capacity_and_hasher(self.pending.len() / 2, Default::default());
        let mut by_target: BTreeMap<u64, Vec<XrefId>> = BTreeMap::new();

        for (idx, draft) in self.pending.into_iter().enumerate() {
            let id = idx as XrefId;
            let rec = XrefRecord {
                id,
                source: draft.source,
                target: draft.target,
                kind: draft.kind,
                confidence: draft.confidence,
                evidence: draft.evidence,
            };

            by_source.entry(rec.source.address).or_default().push(id);
            if let Some(va) = rec.target.address {
                by_target.entry(va).or_default().push(id);
            }

            refs.push(rec);
        }

        XrefIndex {
            refs,
            analysis: XrefAnalysisReport {
                layers: self.analysis,
            },
            by_source,
            by_target,
        }
    }
}

fn xref_kind_snake(kind: XrefKind) -> &'static str {
    match kind {
        XrefKind::Call => "call",
        XrefKind::Jump => "jump",
        XrefKind::ConditionalJump => "conditional_jump",
        XrefKind::DataRead => "data_read",
        XrefKind::DataWrite => "data_write",
        XrefKind::StringRef => "string_ref",
        XrefKind::ImportRef => "import_ref",
        XrefKind::ExportRef => "export_ref",
        XrefKind::GlobalSymbol => "global_symbol",
        XrefKind::Relocation => "relocation",
        XrefKind::Unknown => "unknown",
    }
}

fn xref_layer_snake(layer: XrefSourceLayer) -> &'static str {
    match layer {
        XrefSourceLayer::Loader => "loader",
        XrefSourceLayer::Relocation => "relocation",
        XrefSourceLayer::SymbolTable => "symbol_table",
        XrefSourceLayer::Disassembly => "disassembly",
        XrefSourceLayer::Pcode => "pcode",
        XrefSourceLayer::JumpTable => "jump_table",
        XrefSourceLayer::StaticAnalyzer => "static_analyzer",
        XrefSourceLayer::DebugInfo => "debug_info",
        XrefSourceLayer::Manual => "manual",
    }
}

impl XrefIndex {
    #[must_use]
    pub fn refs_to_address(&self, va: u64) -> Vec<&XrefRecord> {
        self.by_target
            .get(&va)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.refs.get(*id as usize))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// References into a byte span, including suffix pointers. Zero length
    /// matches nothing; a span past the address-space end never wraps. Results
    /// retain canonical record order and IDs, independently of target order.
    #[must_use]
    pub fn refs_to_span(&self, start: u64, byte_len: u64) -> Vec<&XrefRecord> {
        if byte_len == 0 {
            return Vec::new();
        }
        let end = start.saturating_add(byte_len - 1);
        let mut ids: Vec<_> = self
            .by_target
            .range(start..=end)
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect();
        ids.sort_unstable();
        ids.into_iter()
            .filter_map(|id| self.refs.get(id as usize))
            .collect()
    }

    #[must_use]
    pub fn refs_from_address(&self, va: u64) -> Vec<&XrefRecord> {
        self.by_source
            .get(&va)
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| self.refs.get(*id as usize))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn summary(&self) -> XrefIndexSummary {
        let mut s = XrefIndexSummary {
            total: self.refs.len(),
            relocation_note: None,
            ..Default::default()
        };

        let mut kind_counts = [0usize; 11];
        let mut layer_counts = [0usize; 9];

        for r in &self.refs {
            let kind_idx = match r.kind {
                XrefKind::Call => {
                    s.calls += 1;
                    0
                }
                XrefKind::Jump => {
                    s.jumps += 1;
                    1
                }
                XrefKind::ConditionalJump => {
                    s.jumps += 1;
                    2
                }
                XrefKind::DataRead => {
                    s.data += 1;
                    3
                }
                XrefKind::DataWrite => {
                    s.data += 1;
                    4
                }
                XrefKind::StringRef => {
                    s.strings += 1;
                    5
                }
                XrefKind::ImportRef => {
                    s.imports += 1;
                    6
                }
                XrefKind::ExportRef => {
                    s.exports += 1;
                    7
                }
                XrefKind::GlobalSymbol => {
                    s.globals += 1;
                    8
                }
                XrefKind::Relocation => {
                    s.relocations += 1;
                    9
                }
                XrefKind::Unknown => 10,
            };
            kind_counts[kind_idx] += 1;

            let layer_idx = match r.evidence.layer {
                XrefSourceLayer::Loader => 0,
                XrefSourceLayer::Relocation => 1,
                XrefSourceLayer::SymbolTable => 2,
                XrefSourceLayer::Disassembly => 3,
                XrefSourceLayer::Pcode => 4,
                XrefSourceLayer::StaticAnalyzer => 5,
                XrefSourceLayer::DebugInfo => 6,
                XrefSourceLayer::Manual => 7,
                XrefSourceLayer::JumpTable => 8,
            };
            layer_counts[layer_idx] += 1;
        }

        const KIND_NAMES: [&str; 11] = [
            "call",
            "jump",
            "conditional_jump",
            "data_read",
            "data_write",
            "string_ref",
            "import_ref",
            "export_ref",
            "global_symbol",
            "relocation",
            "unknown",
        ];
        const LAYER_NAMES: [&str; 9] = [
            "loader",
            "relocation",
            "symbol_table",
            "disassembly",
            "pcode",
            "static_analyzer",
            "debug_info",
            "manual",
            "jump_table",
        ];
        for (name, count) in KIND_NAMES.into_iter().zip(kind_counts) {
            if count > 0 {
                s.by_kind.insert(name.to_string(), count);
            }
        }
        for (name, count) in LAYER_NAMES.into_iter().zip(layer_counts) {
            if count > 0 {
                s.by_layer.insert(name.to_string(), count);
            }
        }
        s
    }

    /// Bucket outgoing / incoming xref ids per function entry VA (`fallback_range` mirrors callgraph).
    #[must_use]
    pub fn function_summaries(
        &self,
        binary: &LoadedBinary,
        fallback_range: u64,
    ) -> FxHashMap<u64, FunctionXrefsSummary> {
        let func_ranges = sorted_function_ranges(&binary.functions);
        let mut map: FxHashMap<u64, FunctionXrefsSummary> =
            FxHashMap::with_capacity_and_hasher(func_ranges.len(), Default::default());
        for &(addr, _) in &func_ranges {
            map.insert(
                addr,
                FunctionXrefsSummary {
                    function_address: addr,
                    ..Default::default()
                },
            );
        }

        for rec in &self.refs {
            let src_fn = match rec.source.category {
                XrefSourceCategory::Instruction { .. } => resolve_enclosing_function_ranges(
                    &func_ranges,
                    rec.source.address,
                    fallback_range,
                ),
                _ => None,
            };
            let tgt_va = rec.target.address;
            let tgt_fn = tgt_va
                .and_then(|va| resolve_enclosing_function_ranges(&func_ranges, va, fallback_range));

            match rec.kind {
                XrefKind::Call => {
                    if let Some(fa) = src_fn {
                        map.entry(fa).or_default().calls_out.push(rec.id);
                    }
                    if let Some(tfa) = tgt_fn {
                        map.entry(tfa).or_default().callers.push(rec.id);
                    }
                    if let Some(va) = tgt_va {
                        if binary.iat_symbols.contains_key(&va) {
                            if let Some(fa) = src_fn {
                                let v = map.entry(fa).or_default();
                                if !v.imports_used.contains(&rec.id) {
                                    v.imports_used.push(rec.id);
                                }
                            }
                        }
                    }
                }
                XrefKind::Jump | XrefKind::ConditionalJump => {
                    if let Some(fa) = src_fn {
                        map.entry(fa).or_default().jumps_out.push(rec.id);
                    }
                    if let Some(va) = tgt_va {
                        if binary.iat_symbols.contains_key(&va) {
                            if let Some(fa) = src_fn {
                                let v = map.entry(fa).or_default();
                                if !v.imports_used.contains(&rec.id) {
                                    v.imports_used.push(rec.id);
                                }
                            }
                        }
                    }
                }
                XrefKind::DataRead => {
                    if let Some(fa) = src_fn {
                        if let Some(va) = tgt_va {
                            if binary.string_map.contains_key(&va) {
                                map.entry(fa).or_default().strings.push(rec.id);
                                continue;
                            }
                            if binary.iat_symbols.contains_key(&va) {
                                let v = map.entry(fa).or_default();
                                if !v.imports_used.contains(&rec.id) {
                                    v.imports_used.push(rec.id);
                                }
                            }
                        }
                        map.entry(fa).or_default().globals_read.push(rec.id);
                    }
                }
                XrefKind::DataWrite => {
                    if let Some(fa) = src_fn {
                        map.entry(fa).or_default().globals_written.push(rec.id);
                    }
                }
                XrefKind::StringRef => {
                    if let Some(fa) = src_fn {
                        map.entry(fa).or_default().strings.push(rec.id);
                    }
                }
                XrefKind::ImportRef => {
                    if let Some(fa) = src_fn {
                        let v = map.entry(fa).or_default();
                        if !v.imports_used.contains(&rec.id) {
                            v.imports_used.push(rec.id);
                        }
                    }
                }
                _ => {}
            }
        }

        map
    }

    #[must_use]
    pub fn function_summary_for(
        &self,
        binary: &LoadedBinary,
        function_entry: u64,
        fallback_range: u64,
    ) -> Option<FunctionXrefsSummary> {
        self.function_summaries(binary, fallback_range)
            .remove(&function_entry)
    }
}

pub(crate) fn sorted_function_ranges(functions: &[FunctionInfo]) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = functions.iter().map(|f| (f.address, f.size)).collect();
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    ranges.dedup_by(|a, b| a.0 == b.0);
    ranges
}

/// Like [`sorted_function_ranges`], but a function whose size is unknown (0)
/// gets an explicit extent that stops at the next function entry **and** at
/// the end of the section holding its entry. Without the section bound a
/// size-0 symbol such as `_init` swallows the following `.plt` stubs and every
/// call to one is attributed to it.
pub(crate) fn sorted_function_ranges_in_sections(binary: &LoadedBinary) -> Vec<(u64, u64)> {
    let mut ranges = sorted_function_ranges(&binary.functions);
    for i in 0..ranges.len() {
        let (addr, size) = ranges[i];
        if size != 0 {
            continue;
        }
        let Some(section_end) = binary
            .sections
            .iter()
            .filter(|s| addr >= s.virtual_address)
            .filter_map(|s| {
                let end = s.virtual_address.saturating_add(s.virtual_size);
                (addr < end).then_some(end)
            })
            .min()
        else {
            continue;
        };
        let mut end = section_end;
        if let Some(&(next, _)) = ranges.get(i + 1) {
            end = end.min(next);
        }
        ranges[i].1 = end.saturating_sub(addr);
    }
    ranges
}

pub(crate) fn resolve_enclosing_function_ranges(
    ranges: &[(u64, u64)],
    addr: u64,
    fallback_range: u64,
) -> Option<u64> {
    if ranges.is_empty() {
        return None;
    }
    let fallback_range = fallback_range.max(1);
    let idx = match ranges.binary_search_by_key(&addr, |&(address, _)| address) {
        Ok(i) => i,
        Err(i) => i.checked_sub(1)?,
    };

    let (fn_addr, fn_size) = ranges[idx];
    const MAX_FUNCTION_EXTENT: u64 = 1024 * 1024; // 1 MB cap
    let size = if fn_size > 0 {
        fn_size
    } else {
        match ranges.get(idx + 1).map(|&(next, _)| next) {
            Some(next) => next
                .saturating_sub(fn_addr)
                .min(MAX_FUNCTION_EXTENT)
                .max(fallback_range),
            None => fallback_range,
        }
    };
    let end = fn_addr.saturating_add(size);
    if addr >= fn_addr && addr < end {
        Some(fn_addr)
    } else {
        None
    }
}

#[must_use]
pub fn resolve_enclosing_function(
    functions: &[FunctionInfo],
    addr: u64,
    fallback_range: u64,
) -> Option<u64> {
    if functions.is_empty() {
        return None;
    }
    let fallback_range = fallback_range.max(1);
    let idx = match functions.binary_search_by_key(&addr, |f| f.address) {
        Ok(i) => i,
        Err(i) => i.checked_sub(1)?,
    };

    // If duplicate entries exist at the same address, prefer the one with size > 0.
    let mut best_idx = idx;
    let mut cur = idx;
    while cur > 0 && functions[cur - 1].address == functions[idx].address {
        cur -= 1;
        if functions[cur].size > functions[best_idx].size {
            best_idx = cur;
        }
    }
    cur = idx + 1;
    while cur < functions.len() && functions[cur].address == functions[idx].address {
        if functions[cur].size > functions[best_idx].size {
            best_idx = cur;
        }
        cur += 1;
    }

    let func = &functions[best_idx];
    const MAX_FUNCTION_EXTENT: u64 = 1024 * 1024; // 1 MB cap
    let size = if func.size > 0 {
        func.size
    } else {
        let next_addr = functions[best_idx..]
            .iter()
            .find(|f| f.address > func.address)
            .map(|f| f.address);
        match next_addr {
            Some(next) => next
                .saturating_sub(func.address)
                .min(MAX_FUNCTION_EXTENT)
                .max(fallback_range),
            None => fallback_range,
        }
    };
    let end = func.address.saturating_add(size);
    if addr >= func.address && addr < end {
        Some(func.address)
    } else {
        None
    }
}

#[must_use]
fn section_containing_va(binary: &LoadedBinary, va: u64) -> Option<String> {
    binary.sections.iter().find_map(|sec| {
        let end = sec.virtual_address.saturating_add(sec.virtual_size);
        if va >= sec.virtual_address && va < end {
            Some(sec.name.clone())
        } else {
            None
        }
    })
}

/// Loader-derived xref seeds (imports/exports/strings/globals).
pub fn push_loader_seeds(builder: &mut XrefIndexBuilder, binary: &LoadedBinary) {
    let func_ranges = sorted_function_ranges(&binary.functions);

    for (&slot_va, name) in binary.iat_symbols.iter() {
        let section = section_containing_va(binary, slot_va).unwrap_or_else(|| "unknown".into());
        builder.push_record(
            XrefSource {
                address: slot_va,
                category: XrefSourceCategory::Data { section },
            },
            XrefTarget {
                address: Some(slot_va),
                symbol: Some(name.clone()),
            },
            XrefKind::ImportRef,
            fission_loader::Confidence::High,
            XrefEvidence {
                layer: XrefSourceLayer::Loader,
                instruction_mnemonic: None,
                pcode_op: None,
                relocation_kind: None,
                relocation_type: None,
                relocation_size: None,
                relocation_addend: None,
                symbol_name: Some(name.clone()),
                note: Some("IAT/import thunk slot".into()),
            },
        );
    }

    for export in canonical_exports_sorted(binary) {
        builder.push_record(
            XrefSource {
                address: export.address,
                category: XrefSourceCategory::LoaderMetadata {
                    label: "export_entry".into(),
                },
            },
            XrefTarget {
                address: Some(export.address),
                symbol: Some(export.name.clone()),
            },
            XrefKind::ExportRef,
            fission_loader::Confidence::High,
            XrefEvidence {
                layer: XrefSourceLayer::Loader,
                instruction_mnemonic: None,
                pcode_op: None,
                relocation_kind: None,
                relocation_type: None,
                relocation_size: None,
                relocation_addend: None,
                symbol_name: Some(export.name.clone()),
                note: Some("Exported symbol".into()),
            },
        );
    }

    for (&addr, content) in binary.string_map.iter() {
        let section = section_containing_va(binary, addr).unwrap_or_else(|| "unknown".into());
        let preview: String = content.chars().take(48).collect();
        builder.push_record(
            XrefSource {
                address: addr,
                category: XrefSourceCategory::LoaderMetadata {
                    label: "string_literal".into(),
                },
            },
            XrefTarget {
                address: Some(addr),
                symbol: None,
            },
            XrefKind::StringRef,
            fission_loader::Confidence::Medium,
            XrefEvidence {
                layer: XrefSourceLayer::Loader,
                instruction_mnemonic: None,
                pcode_op: None,
                relocation_kind: None,
                relocation_type: None,
                relocation_size: None,
                relocation_addend: None,
                symbol_name: None,
                note: Some(format!("section={section}; preview={preview:?}")),
            },
        );
    }

    for (&addr, name) in binary.global_symbols.iter() {
        let section = section_containing_va(binary, addr).unwrap_or_else(|| "unknown".into());
        builder.push_record(
            XrefSource {
                address: addr,
                category: XrefSourceCategory::Data { section },
            },
            XrefTarget {
                address: Some(addr),
                symbol: Some(name.clone()),
            },
            XrefKind::GlobalSymbol,
            fission_loader::Confidence::High,
            XrefEvidence {
                layer: XrefSourceLayer::SymbolTable,
                instruction_mnemonic: None,
                pcode_op: None,
                relocation_kind: None,
                relocation_type: None,
                relocation_size: None,
                relocation_addend: None,
                symbol_name: Some(name.clone()),
                note: Some("global_symbols map".into()),
            },
        );
    }

    let mut structured_relocation_sites = FxHashSet::default();
    for relocation in &binary.relocations {
        structured_relocation_sites.insert(relocation.address);
        let table_symbol = relocation
            .symbol_name
            .as_deref()
            .filter(|name| !name.is_empty());
        let mapped_symbol = binary
            .inner()
            .relocation_symbols
            .get(&relocation.address)
            .map(String::as_str)
            .filter(|name| !name.is_empty());
        let symbol = mapped_symbol.or(table_symbol).map(str::to_owned);
        let mut note = format!(
            "relocation_table; size={}; addend={}",
            relocation.size, relocation.addend
        );
        if let (Some(mapped_symbol), Some(table_symbol)) = (mapped_symbol, table_symbol) {
            if mapped_symbol != table_symbol {
                note.push_str(&format!("; table_symbol={table_symbol}"));
            }
        }

        builder.push_record(
            XrefSource {
                address: relocation.address,
                category: relocation_source_category(binary, &func_ranges, relocation.address),
            },
            XrefTarget {
                address: None,
                symbol: symbol.clone(),
            },
            XrefKind::Relocation,
            fission_loader::Confidence::High,
            XrefEvidence {
                layer: XrefSourceLayer::Relocation,
                instruction_mnemonic: None,
                pcode_op: None,
                relocation_kind: Some(format!(
                    "r_type={}; size={}",
                    relocation.r_type, relocation.size
                )),
                relocation_type: Some(relocation.r_type),
                relocation_size: Some(relocation.size),
                relocation_addend: Some(relocation.addend),
                symbol_name: symbol,
                note: Some(note),
            },
        );
    }

    // Keep legacy symbol use-sites that do not have a structured table row.
    // Empty names are meaningful only as unresolved relocation markers, not as
    // symbols; retain the site but never expose an empty target name.
    for (&addr, name) in binary.inner().relocation_symbols.iter() {
        if structured_relocation_sites.contains(&addr) {
            continue;
        }
        let symbol = (!name.is_empty()).then(|| name.clone());
        builder.push_record(
            XrefSource {
                address: addr,
                category: relocation_source_category(binary, &func_ranges, addr),
            },
            XrefTarget {
                address: None,
                symbol: symbol.clone(),
            },
            XrefKind::Relocation,
            fission_loader::Confidence::High,
            XrefEvidence {
                layer: XrefSourceLayer::Relocation,
                instruction_mnemonic: None,
                pcode_op: None,
                relocation_kind: None,
                relocation_type: None,
                relocation_size: None,
                relocation_addend: None,
                symbol_name: symbol,
                note: Some(if name.is_empty() {
                    "relocation symbol use-site; symbol unresolved".into()
                } else {
                    "relocation symbol use-site".into()
                }),
            },
        );
    }
}

fn source_category_for_address(
    binary: &LoadedBinary,
    func_ranges: &[(u64, u64)],
    address: u64,
    fallback_range: u64,
) -> XrefSourceCategory {
    if let Some(section) = binary.sections.iter().find(|section| {
        let end = section
            .virtual_address
            .saturating_add(section.virtual_size.max(section.file_size));
        address >= section.virtual_address && address < end
    }) {
        if !section.is_executable {
            return XrefSourceCategory::Data {
                section: section.name.clone(),
            };
        }
    }

    XrefSourceCategory::Instruction {
        enclosing_function: resolve_enclosing_function_ranges(func_ranges, address, fallback_range),
    }
}

fn relocation_source_category(
    binary: &LoadedBinary,
    func_ranges: &[(u64, u64)],
    address: u64,
) -> XrefSourceCategory {
    source_category_for_address(binary, func_ranges, address, 0x40)
}

/// Maps [`XrefDatabase`] rows into canonical records (`XrefSourceLayer::Disassembly`).
pub fn push_disassembly_layer(
    builder: &mut XrefIndexBuilder,
    binary: &LoadedBinary,
    db: &XrefDatabase,
) {
    let func_ranges = sorted_function_ranges(&binary.functions);

    for x in db.iter() {
        let category = source_category_for_address(binary, &func_ranges, x.from_addr, 0x100);

        let (kind, note_suffix) = match x.xref_type {
            XrefType::Call => (XrefKind::Call, "call"),
            XrefType::Jump => {
                if matches!(x.flow_kind, Some(DecodedFlowKind::ConditionalJump)) {
                    (XrefKind::ConditionalJump, "conditional_jump")
                } else {
                    (XrefKind::Jump, "jump")
                }
            }
            XrefType::Data => (XrefKind::DataRead, "data"), // fallback
            XrefType::DataRead => (XrefKind::DataRead, "read"),
            XrefType::DataWrite => (XrefKind::DataWrite, "write"),
        };

        let mut note = format!("operand_index={}; {note_suffix}", x.operand_index);
        if let Some(sk) = x.sleigh_kind {
            note.push_str(&format!("; sleigh_kind={sk:?}"));
        }

        builder.push_record(
            XrefSource {
                address: x.from_addr,
                category,
            },
            XrefTarget {
                address: Some(x.to_addr),
                symbol: None,
            },
            kind,
            fission_loader::Confidence::Medium,
            XrefEvidence {
                layer: XrefSourceLayer::Disassembly,
                instruction_mnemonic: None,
                pcode_op: None,
                relocation_kind: None,
                relocation_type: None,
                relocation_size: None,
                relocation_addend: None,
                symbol_name: None,
                note: Some(note),
            },
        );
    }
}

/// Build full index: loader seeds + optional disassembly (`include_disassembly` requires load_spec).
#[must_use]
pub fn build_xref_index(binary: &LoadedBinary, include_disassembly: bool) -> XrefIndex {
    build_xref_index_with_options(binary, include_disassembly, false)
}

/// Build loader, optional disassembly, and optional p-code xref layers.
#[must_use]
pub fn build_xref_index_with_options(
    binary: &LoadedBinary,
    include_disassembly: bool,
    include_pcode: bool,
) -> XrefIndex {
    let mut b = XrefIndexBuilder::new();
    let first_loader_record = b.pending.len();
    push_loader_seeds(&mut b, binary);
    let metadata_coverage = [
        (
            XrefAnalysisLayer::Loader,
            XrefSourceLayer::Loader,
            "imports, exports, and strings already exposed by LoadedBinary",
        ),
        (
            XrefAnalysisLayer::SymbolTable,
            XrefSourceLayer::SymbolTable,
            "global symbols already exposed by LoadedBinary",
        ),
        (
            XrefAnalysisLayer::Relocation,
            XrefSourceLayer::Relocation,
            "structured relocation rows and legacy relocation use-sites already exposed by LoadedBinary",
        ),
    ]
    .into_iter()
    .map(|(analysis_layer, source_layer, scope)| {
        let count = b.pending[first_loader_record..]
            .iter()
            .filter(|record| record.evidence.layer == source_layer)
            .count();
        let mut coverage = XrefLayerCoverage::requested(
            analysis_layer,
            scope,
            XrefCoverageUnit::LoaderFact,
        );
        coverage.candidate_units = count;
        coverage.completed_units = count;
        coverage.records_emitted = count;
        coverage.finalize();
        coverage
    })
    .collect::<Vec<_>>();
    for coverage in metadata_coverage {
        b.push_layer_coverage(coverage);
    }

    if include_disassembly {
        // The jump-table layer lifts every function and the disassembly layer
        // decodes the same bytes once more, section by section. The scan runs
        // first, so that the sweep takes the instructions it lifted; the
        // layers are pushed in the order they always were.
        let (jump_tables, lifted) = crate::analysis::jump_tables::jump_table_scan_recording(binary);
        let (db, mut coverage) =
            XrefDatabase::build_from_binary_with_coverage_reusing(binary, lifted.as_ref());
        drop(lifted);
        push_disassembly_layer(&mut b, binary, &db);
        coverage.records_emitted = b.pending_layer_count(XrefSourceLayer::Disassembly);
        b.push_layer_coverage(coverage);
        let jump_table_coverage =
            super::jump_table::push_jump_table_layer(&mut b, binary, &jump_tables);
        b.push_layer_coverage(jump_table_coverage);
    } else {
        b.push_layer_coverage(XrefLayerCoverage::not_requested(
            XrefAnalysisLayer::JumpTable,
            "case targets of table-driven dispatches in discovered non-import functions",
            XrefCoverageUnit::DiscoveredFunction,
        ));
        b.push_layer_coverage(XrefLayerCoverage::not_requested(
            XrefAnalysisLayer::Disassembly,
            "file-backed executable sections and pointer-sized slots in readable non-executable sections",
            XrefCoverageUnit::ExecutableOrPointerDataSection,
        ));
    }
    if include_pcode {
        let coverage = super::pcode::push_pcode_layer_with_coverage(&mut b, binary);
        b.push_layer_coverage(coverage);
    } else {
        b.push_layer_coverage(XrefLayerCoverage::not_requested(
            XrefAnalysisLayer::Pcode,
            "all discovered non-import functions; completion requires a nonzero complete file-backed extent, a bounded terminal p-code lift, and successful value-set analysis",
            XrefCoverageUnit::DiscoveredFunction,
        ));
    }
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::xref_coverage::{
        XrefAnalysisLayer, XrefAnalysisState, XrefOmissionReason, XrefUnsupportedReason,
    };
    use crate::analysis::xref_index::model::XrefKind;
    use fission_loader::loader::{
        DataBuffer, FunctionInfo, LoadedBinaryBuilder, RelocationEntry, SectionInfo,
    };
    use fission_pcode_ir::PcodeOpcode;
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    #[test]
    fn empty_builder_finishes() {
        let idx = XrefIndexBuilder::new().finish();
        assert_eq!(idx.refs.len(), 0);
        assert_eq!(idx.summary().total, 0);
        assert!(idx.analysis.layers.is_empty());
    }

    #[test]
    fn xref_analysis_distinguishes_empty_complete_unrequested_and_unsupported() {
        let binary =
            LoadedBinaryBuilder::new("coverage_raw.bin".to_string(), DataBuffer::Heap(Vec::new()))
                .format("RAW")
                .build()
                .expect("build raw binary without architecture metadata");

        let unrequested = build_xref_index_with_options(&binary, false, false);
        let disassembly = unrequested
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Disassembly)
            .expect("disassembly layer status");
        let pcode = unrequested
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Pcode)
            .expect("p-code layer status");
        let loader = unrequested
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Loader)
            .expect("loader layer status");
        assert_eq!(disassembly.status, XrefAnalysisState::NotRequested);
        assert_eq!(pcode.status, XrefAnalysisState::NotRequested);
        assert_eq!(loader.status, XrefAnalysisState::CompleteForScope);
        assert_eq!(loader.candidate_units, 0);

        let requested = build_xref_index_with_options(&binary, true, true);
        assert_eq!(requested.summary().total, 0);
        let disassembly = requested
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Disassembly)
            .expect("disassembly layer status");
        let pcode = requested
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Pcode)
            .expect("p-code layer status");
        assert_eq!(disassembly.status, XrefAnalysisState::Unsupported);
        assert_eq!(pcode.status, XrefAnalysisState::Unsupported);
        assert_eq!(disassembly.candidate_units, 0);
        assert_eq!(disassembly.omitted_units, 0);
        assert_eq!(
            disassembly.unsupported_reason,
            Some(XrefUnsupportedReason::LoadSpecUnavailable)
        );
        assert_eq!(
            pcode.unsupported_reason,
            Some(XrefUnsupportedReason::LoadSpecUnavailable)
        );
        assert!(disassembly.omissions.is_empty());
        assert!(pcode.omissions.is_empty());

        let binary_with_candidates = LoadedBinaryBuilder::new(
            "coverage_raw_with_candidates.bin".to_string(),
            DataBuffer::Heap(vec![0]),
        )
        .format("RAW")
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 1,
            file_offset: 0,
            file_size: 1,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_function(FunctionInfo {
            address: 0x1000,
            size: 1,
            ..Default::default()
        })
        .build()
        .expect("build raw binary with coverage candidates");
        let requested = build_xref_index_with_options(&binary_with_candidates, true, true);
        let disassembly = requested
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Disassembly)
            .expect("disassembly layer status");
        let pcode = requested
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Pcode)
            .expect("p-code layer status");
        assert_eq!(disassembly.status, XrefAnalysisState::Unsupported);
        assert_eq!(pcode.status, XrefAnalysisState::Unsupported);
        assert_eq!(disassembly.candidate_units, 1);
        assert_eq!(disassembly.omitted_units, 1);
        assert_eq!(pcode.candidate_units, 1);
        assert_eq!(pcode.omitted_units, 1);
    }

    #[test]
    fn pcode_coverage_marks_unprocessed_candidates_partial() {
        let binary = LoadedBinaryBuilder::new(
            "missing_extent.bin".to_string(),
            DataBuffer::Heap(Vec::new()),
        )
        .format("ELF64")
        .is_64bit(true)
        .arch_spec("x86:LE:64:default")
        .add_function(FunctionInfo {
            address: 0x1000,
            size: 0,
            ..Default::default()
        })
        .build()
        .expect("build binary with discovered function without an extent");

        let index = build_xref_index_with_options(&binary, false, true);
        let pcode = index
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Pcode)
            .expect("p-code layer status");
        assert_eq!(pcode.status, XrefAnalysisState::Partial);
        assert_eq!(pcode.candidate_units, 1);
        assert_eq!(pcode.completed_units, 0);
        assert_eq!(pcode.omitted_units, 1);
        assert_eq!(
            pcode
                .omissions
                .get(&XrefOmissionReason::MissingFunctionExtent),
            Some(&1)
        );
    }

    #[test]
    fn loader_seeds_iat_and_export() {
        let bin = LoadedBinaryBuilder::new("t.exe".to_string(), DataBuffer::Heap(vec![0u8; 256]))
            .format("PE64")
            .entry_point(0x1000)
            .image_base(0x140000000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x140001000,
                virtual_size: 128,
                file_offset: 0,
                file_size: 128,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_iat_symbol(0x140002000, "KERNEL32.ExitProcess".into())
            .add_function(FunctionInfo {
                name: "exported_main".into(),
                address: 0x140001000,
                size: 32,
                is_export: true,
                is_import: false,
                ..Default::default()
            })
            .build()
            .expect("build");

        let idx = build_xref_index(&bin, false);
        let sum = idx.summary();
        assert!(sum.imports >= 1);
        assert!(sum.exports >= 1);
        assert!(idx.refs.iter().any(|r| {
            r.kind == XrefKind::ImportRef && r.confidence == fission_loader::Confidence::High
        }));
    }

    #[test]
    fn pcode_layer_records_rip_relative_load_with_operation_evidence() {
        let mut image = vec![0x8b, 0x05, 0xfa, 0x0f, 0, 0, 0xc3];
        image.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let binary = LoadedBinaryBuilder::new("rip_load.bin".to_string(), DataBuffer::Heap(image))
            .format("ELF64")
            .entry_point(0x401000)
            .image_base(0x400000)
            .is_64bit(true)
            .arch_spec("x86:LE:64:default")
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x401000,
                virtual_size: 7,
                file_offset: 0,
                file_size: 7,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".rodata".to_string(),
                virtual_address: 0x402000,
                virtual_size: 4,
                file_offset: 7,
                file_size: 4,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .add_function(FunctionInfo {
                name: "read_global".into(),
                address: 0x401000,
                size: 7,
                ..Default::default()
            })
            .build()
            .expect("build");

        let index = build_xref_index_with_options(&binary, false, true);
        let pcode_read = index
            .refs
            .iter()
            .find(|record| {
                record.source.address == 0x401000
                    && record.target.address == Some(0x402000)
                    && record.kind == XrefKind::DataRead
                    && record.evidence.layer == XrefSourceLayer::Pcode
            })
            .expect("p-code should recover the absolute load target");

        assert_eq!(pcode_read.evidence.pcode_op.as_deref(), Some("COPY"));
        let pcode_coverage = index
            .analysis
            .layers
            .iter()
            .find(|layer| layer.layer == XrefAnalysisLayer::Pcode)
            .expect("p-code coverage");
        assert_eq!(pcode_coverage.status, XrefAnalysisState::CompleteForScope);
        assert_eq!(pcode_coverage.candidate_units, 1);
        assert_eq!(pcode_coverage.completed_units, 1);
        assert_eq!(pcode_coverage.records_emitted, 1);
    }

    #[test]
    fn pcode_layer_does_not_promote_cmov_semantics_to_machine_flow() {
        let binary = LoadedBinaryBuilder::new(
            "cmov.bin".to_string(),
            DataBuffer::Heap(vec![0x0f, 0x4e, 0xd7, 0xc3]),
        )
        .format("ELF64")
        .entry_point(0x401000)
        .image_base(0x400000)
        .is_64bit(true)
        .arch_spec("x86:LE:64:default")
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x401000,
            virtual_size: 4,
            file_offset: 0,
            file_size: 4,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_function(FunctionInfo {
            name: "select_value".into(),
            address: 0x401000,
            size: 4,
            ..Default::default()
        })
        .build()
        .expect("build");

        let frontend =
            RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().expect("load spec"))
                .expect("frontend");
        let code = binary
            .view_executable_bytes(0x401000, 4)
            .expect("fixture code");
        let decoded = frontend
            .lift_raw_pcode_function_with_contract(code, 0x401000, 64)
            .expect("lift fixture");
        let cmov_branch = decoded
            .function
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .find(|op| op.address == 0x401000 && op.opcode == PcodeOpcode::CBranch)
            .expect("Sleigh models CMOV with an internal conditional p-code branch");
        assert_eq!(cmov_branch.inputs[0].offset, 0x401003);

        let index = build_xref_index_with_options(&binary, false, true);
        assert!(!index.refs.iter().any(|record| {
            record.source.address == 0x401000
                && record.evidence.layer == XrefSourceLayer::Pcode
                && matches!(
                    record.kind,
                    XrefKind::Call | XrefKind::Jump | XrefKind::ConditionalJump
                )
        }));
    }

    #[test]
    fn loader_seeds_relocation_symbols() {
        let mut relocation_symbols = std::collections::HashMap::new();
        relocation_symbols.insert(0x10003a8, "control_sink".to_string());

        let bin = LoadedBinaryBuilder::new("reloc.o".to_string(), DataBuffer::Heap(vec![0u8; 256]))
            .format("ELF64")
            .entry_point(0x100000)
            .image_base(0x100000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x100000,
                virtual_size: 0x400,
                file_offset: 0,
                file_size: 0x100,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_function(FunctionInfo {
                name: "run_control_flow".into(),
                address: 0x100140,
                size: 0x300,
                is_export: true,
                is_import: false,
                ..Default::default()
            })
            .add_relocation_symbols(relocation_symbols)
            .build()
            .expect("build");

        let idx = build_xref_index(&bin, false);
        let sum = idx.summary();
        assert_eq!(sum.relocations, 1);
        assert_eq!(sum.by_kind.get("relocation"), Some(&1));
        assert!(idx.refs.iter().any(|r| {
            r.kind == XrefKind::Relocation
                && r.source.address == 0x10003a8
                && r.target.symbol.as_deref() == Some("control_sink")
                && r.evidence.layer == XrefSourceLayer::Relocation
        }));
    }

    #[test]
    fn structured_relocations_preserve_typed_evidence_and_merge_symbol_sites() {
        let mut relocation_symbols = std::collections::HashMap::new();
        relocation_symbols.insert(0x100020, "control_sink".to_string());
        relocation_symbols.insert(0x100040, "legacy_target".to_string());
        relocation_symbols.insert(0x100048, String::new());

        let bin = LoadedBinaryBuilder::new("reloc.o".to_string(), DataBuffer::Heap(vec![0u8; 256]))
            .format("ELF64")
            .entry_point(0x100000)
            .image_base(0x100000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x100000,
                virtual_size: 0x100,
                file_offset: 0,
                file_size: 0x100,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".data".to_string(),
                virtual_address: 0x100100,
                virtual_size: 0x100,
                file_offset: 0x100,
                file_size: 0x100,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            })
            .add_function(FunctionInfo {
                name: "run_control_flow".into(),
                address: 0x100000,
                size: 0x80,
                is_export: true,
                is_import: false,
                ..Default::default()
            })
            .add_relocations([
                RelocationEntry {
                    address: 0x100020,
                    r_type: 42,
                    size: 8,
                    addend: -4,
                    symbol_name: Some("raw_control_sink".into()),
                    symbol_address: None,
                },
                RelocationEntry {
                    address: 0x100130,
                    r_type: 10,
                    size: 8,
                    addend: 8,
                    symbol_name: None,
                    symbol_address: None,
                },
            ])
            .add_relocation_symbols(relocation_symbols)
            .build()
            .expect("build");

        let idx = build_xref_index(&bin, false);
        let relocations: Vec<_> = idx
            .refs
            .iter()
            .filter(|record| record.kind == XrefKind::Relocation)
            .collect();

        assert_eq!(relocations.len(), 4);

        let merged = relocations
            .iter()
            .find(|record| record.source.address == 0x100020)
            .expect("typed relocation with symbol use-site");
        assert_eq!(merged.target.symbol.as_deref(), Some("control_sink"));
        assert_eq!(merged.evidence.symbol_name.as_deref(), Some("control_sink"));
        assert_eq!(
            merged.evidence.relocation_kind.as_deref(),
            Some("r_type=42; size=8")
        );
        assert_eq!(merged.evidence.relocation_type, Some(42));
        assert_eq!(merged.evidence.relocation_size, Some(8));
        assert_eq!(merged.evidence.relocation_addend, Some(-4));
        assert!(
            merged
                .evidence
                .note
                .as_deref()
                .unwrap()
                .contains("addend=-4")
        );
        assert!(
            merged
                .evidence
                .note
                .as_deref()
                .unwrap()
                .contains("table_symbol=raw_control_sink")
        );

        let unresolved = relocations
            .iter()
            .find(|record| record.source.address == 0x100130)
            .expect("structured relocation without symbol");
        assert!(unresolved.target.symbol.is_none());
        assert!(matches!(
            unresolved.source.category,
            XrefSourceCategory::Data { ref section } if section == ".data"
        ));
        assert_eq!(
            unresolved.evidence.relocation_kind.as_deref(),
            Some("r_type=10; size=8")
        );
        assert_eq!(unresolved.evidence.relocation_type, Some(10));
        assert_eq!(unresolved.evidence.relocation_size, Some(8));
        assert_eq!(unresolved.evidence.relocation_addend, Some(8));
        assert!(
            unresolved
                .evidence
                .note
                .as_deref()
                .unwrap()
                .contains("addend=8")
        );

        let legacy_unresolved = relocations
            .iter()
            .find(|record| record.source.address == 0x100048)
            .expect("unresolved legacy marker");
        assert!(legacy_unresolved.target.symbol.is_none());
        assert!(legacy_unresolved.evidence.symbol_name.is_none());

        assert!(relocations.iter().any(|record| {
            record.source.address == 0x100040
                && record.target.symbol.as_deref() == Some("legacy_target")
                && record.evidence.relocation_kind.is_none()
        }));
    }

    #[test]
    fn function_summaries_segregates_data_writes_and_recognizes_jump_and_data_iat_uses() {
        use crate::analysis::xrefs::Xref;

        let bin = LoadedBinaryBuilder::new("t.exe".to_string(), DataBuffer::Heap(vec![0u8; 512]))
            .format("PE64")
            .entry_point(0x140001000)
            .image_base(0x140000000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x140001000,
                virtual_size: 0x80,
                file_offset: 0,
                file_size: 0x80,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".rdata".to_string(),
                virtual_address: 0x140001080,
                virtual_size: 0x80,
                file_offset: 0x80,
                file_size: 0x80,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".data".to_string(),
                virtual_address: 0x140001100,
                virtual_size: 0x80,
                file_offset: 0x100,
                file_size: 0x80,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            })
            .add_iat_symbol(0x140001080, "KERNEL32.ExitProcess".into())
            .add_iat_symbol(0x140001088, "KERNEL32.GetProcAddress".into())
            .add_function(FunctionInfo {
                name: "worker".into(),
                address: 0x140001000,
                size: 0x60,
                ..Default::default()
            })
            .build()
            .expect("build");

        let mut db = XrefDatabase::new();
        // Read global variable at 0x140001100
        db.add_xref(Xref {
            from_addr: 0x140001010,
            to_addr: 0x140001100,
            xref_type: XrefType::DataRead,
            operand_index: 1,
            sleigh_kind: None,
            flow_kind: None,
        });
        // Write global variable at 0x140001108
        db.add_xref(Xref {
            from_addr: 0x140001020,
            to_addr: 0x140001108,
            xref_type: XrefType::DataWrite,
            operand_index: 0,
            sleigh_kind: None,
            flow_kind: None,
        });
        // Tail-call jump to IAT slot 0x140001080
        db.add_xref(Xref {
            from_addr: 0x140001030,
            to_addr: 0x140001080,
            xref_type: XrefType::Jump,
            operand_index: 0,
            sleigh_kind: None,
            flow_kind: None,
        });
        // Address load from IAT slot 0x140001088
        db.add_xref(Xref {
            from_addr: 0x140001040,
            to_addr: 0x140001088,
            xref_type: XrefType::DataRead,
            operand_index: 1,
            sleigh_kind: None,
            flow_kind: None,
        });
        // Pointer sweep entry in .data (0x140001110) within 0x100 of function boundary
        db.add_xref(Xref {
            from_addr: 0x140001110,
            to_addr: 0x140001120,
            xref_type: XrefType::DataRead,
            operand_index: -1,
            sleigh_kind: None,
            flow_kind: None,
        });

        let mut builder = XrefIndexBuilder::new();
        push_loader_seeds(&mut builder, &bin);
        push_disassembly_layer(&mut builder, &bin, &db);
        let idx = builder.finish();

        // IAT seeds must be categorized as Data, not Instruction
        for iat_rec in idx.refs.iter().filter(|r| {
            r.kind == XrefKind::ImportRef && r.evidence.layer == XrefSourceLayer::Loader
        }) {
            assert!(
                matches!(iat_rec.source.category, XrefSourceCategory::Data { ref section } if section == ".rdata"),
                "expected IAT seed category Data(.rdata), got {:?}",
                iat_rec.source.category
            );
        }

        // Pointer sweep in .data must be categorized as Data, not Instruction
        let data_ptr_rec = idx
            .refs
            .iter()
            .find(|r| r.source.address == 0x140001110)
            .expect("pointer sweep record");
        assert!(
            matches!(data_ptr_rec.source.category, XrefSourceCategory::Data { ref section } if section == ".data"),
            "expected pointer sweep category Data(.data), got {:?}",
            data_ptr_rec.source.category
        );

        let fs = idx
            .function_summary_for(&bin, 0x140001000, 0x200)
            .expect("worker summary");

        // globals_written has the DataWrite record (0x140001020 -> 0x140001108)
        assert_eq!(fs.globals_written.len(), 1);
        let written_rec = &idx.refs[fs.globals_written[0] as usize];
        assert_eq!(written_rec.source.address, 0x140001020);
        assert_eq!(written_rec.target.address, Some(0x140001108));

        // globals_read has 0x140001010 and 0x140001040, NOT the DataWrite and NOT the .data pointer sweep
        let read_sources: Vec<u64> = fs
            .globals_read
            .iter()
            .map(|&id| idx.refs[id as usize].source.address)
            .collect();
        assert_eq!(read_sources, vec![0x140001010, 0x140001040]);

        // imports_used includes both the tail-call Jump to 0x140001080 and DataRead of 0x140001088
        let import_targets: Vec<Option<u64>> = fs
            .imports_used
            .iter()
            .map(|&id| idx.refs[id as usize].target.address)
            .collect();
        assert!(import_targets.contains(&Some(0x140001080)));
        assert!(import_targets.contains(&Some(0x140001088)));
        assert_eq!(fs.imports_used.len(), 2);
    }
}
