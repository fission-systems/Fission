//! Call graph analysis built from cross-references.
//!
//! Edges are aggregated from [`super::xrefs::XrefDatabase`] entries whose [`super::xrefs::XrefType`]
//! is [`super::xrefs::XrefType::Call`]. This includes conditional calls (`call` on conditional
//! flow) when Sleigh classifies them as call targets; jump-only tail edges are excluded.

use rustc_hash::{FxHashMap, FxHashSet};

use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_signatures::CallGraphView;

use super::external_symbol::ExternalSymbolIndex;
use super::xref_index::{
    XrefIndex, XrefKind, resolve_enclosing_function_ranges, sorted_function_ranges,
    sorted_function_ranges_in_sections,
};
use super::xrefs::{XrefDatabase, XrefType};
use fission_sleigh::runtime::DecodedFlowKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallEdge {
    pub addr: u64,
    pub count: usize,
}

/// One call instruction behind a [`CallEdge`]: where it is and which
/// function it sits in. Edges aggregate call sites by count; consumers that
/// need per-instruction evidence (argument provenance, call-site counting)
/// read these instead of re-deriving them from the xref index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallSiteRef {
    /// Address of the call instruction.
    pub site: u64,
    /// Entry of the function containing `site`.
    pub caller: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    callers: FxHashMap<u64, Vec<CallEdge>>,
    callees: FxHashMap<u64, Vec<CallEdge>>,
    /// Callee -> its call sites, sorted by `(site, caller)`.
    call_sites: FxHashMap<u64, Vec<CallSiteRef>>,
    total_call_sites: usize,
    /// Tail-call edges: an unconditional jump from one function to the exact
    /// entry of another. Kept apart from `callers`/`callees`/`call_sites` so
    /// consumers that count call *instructions* (argument provenance, call-site
    /// totals) never see a jump.
    tail_callers: FxHashMap<u64, Vec<CallEdge>>,
    tail_callees: FxHashMap<u64, Vec<CallEdge>>,
}

/// Name-aware view over the canonical static-analysis call graph.
///
/// The graph owns only address edges. Function names remain owned by the
/// loader/program metadata, so relation matching receives a short-lived view
/// instead of making the graph responsible for a second name table.
pub struct NamedCallGraphView<'a> {
    graph: &'a CallGraph,
    names: FxHashMap<u64, &'a str>,
    external_symbols: Option<&'a ExternalSymbolIndex>,
}

impl<'a> NamedCallGraphView<'a> {
    pub fn new(graph: &'a CallGraph, functions: &'a [FunctionInfo]) -> Self {
        Self::with_externals(graph, functions, None)
    }

    pub fn with_externals(
        graph: &'a CallGraph,
        functions: &'a [FunctionInfo],
        external_symbols: Option<&'a ExternalSymbolIndex>,
    ) -> Self {
        let mut names = FxHashMap::default();
        names.reserve(functions.len());
        for function in functions {
            if !function.name.is_empty() {
                names.insert(function.address, function.name.as_str());
            }
        }
        Self {
            graph,
            names,
            external_symbols,
        }
    }

    pub fn from_binary(
        graph: &'a CallGraph,
        binary: &'a LoadedBinary,
        external_symbols: Option<&'a ExternalSymbolIndex>,
    ) -> Self {
        let mut names = FxHashMap::default();
        names.reserve(
            binary.functions.len()
                + binary.iat_symbols.len()
                + binary.global_symbols.len()
                + binary.relocation_symbols.len(),
        );
        for function in &binary.functions {
            if !function.name.is_empty() {
                names.insert(function.address, function.name.as_str());
            }
        }
        for (&va, name) in &binary.iat_symbols {
            if !name.is_empty() {
                names.entry(va).or_insert(name.as_str());
            }
        }
        for (&va, name) in &binary.global_symbols {
            if !name.is_empty() {
                names.entry(va).or_insert(name.as_str());
            }
        }
        for (&va, name) in &binary.relocation_symbols {
            if !name.is_empty() {
                names.entry(va).or_insert(name.as_str());
            }
        }
        Self {
            graph,
            names,
            external_symbols,
        }
    }

    pub fn name_at(&self, address: u64) -> Option<&str> {
        if let Some(&name) = self.names.get(&address) {
            return Some(name);
        }
        if let Some(ext) = self.external_symbols {
            if let Some(identity) = ext.identity_for_va(address) {
                if !identity.symbol_key.is_empty() {
                    return Some(identity.symbol_key.as_str());
                }
            }
        }
        None
    }

    fn matches_name(&self, address: u64, name: &str) -> bool {
        if let Some(target) = self.name_at(address) {
            if target == name {
                return true;
            }
            if let Some((_, sym)) = target.split_once('!') {
                if sym.trim() == name {
                    return true;
                }
            }
            if let Some(sym) = target.strip_prefix("__imp_") {
                let trimmed = sym.strip_prefix('_').unwrap_or(sym);
                if trimmed == name {
                    return true;
                }
            }
            if target.strip_prefix('_') == Some(name) || name.strip_prefix('_') == Some(target) {
                return true;
            }
        }
        if let Some(ext) = self.external_symbols {
            if let Some(id) = ext.identity_for_va(address) {
                if id.symbol_key == name
                    || id.symbol_key.strip_prefix('_') == Some(name)
                    || name.strip_prefix('_') == Some(id.symbol_key.as_str())
                {
                    return true;
                }
            }
        }
        false
    }
}

impl CallGraphView for NamedCallGraphView<'_> {
    fn has_callee_named(&self, function: u64, name: &str) -> bool {
        self.graph
            .callees_of(function)
            .iter()
            .any(|edge| self.matches_name(edge.addr, name))
    }

    fn has_caller_named(&self, function: u64, name: &str) -> bool {
        self.graph
            .callers_of(function)
            .iter()
            .any(|edge| self.matches_name(edge.addr, name))
    }
}

impl CallGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn callers_of(&self, addr: u64) -> &[CallEdge] {
        self.callers.get(&addr).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn callees_of(&self, addr: u64) -> &[CallEdge] {
        self.callees.get(&addr).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Functions that reach `addr` by an unconditional jump to its entry.
    pub fn tail_callers_of(&self, addr: u64) -> &[CallEdge] {
        self.tail_callers
            .get(&addr)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Functions whose entry `addr` jumps to unconditionally.
    pub fn tail_callees_of(&self, addr: u64) -> &[CallEdge] {
        self.tail_callees
            .get(&addr)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn total_call_sites(&self) -> usize {
        self.total_call_sites
    }

    /// Every indexed call instruction whose target resolves to `callee`,
    /// sorted by call-site address. Empty means no *indexed* call site, not
    /// proof that nothing calls `callee`.
    pub fn call_sites_to(&self, callee: u64) -> &[CallSiteRef] {
        self.call_sites
            .get(&callee)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn build_from_xrefs(
        functions: &[FunctionInfo],
        xref_db: &XrefDatabase,
        fallback_range: u64,
    ) -> Self {
        Self::build_from_xrefs_in(sorted_function_ranges(functions), xref_db, fallback_range)
    }

    /// [`Self::build_from_xrefs`] with function extents bounded by the
    /// binary's sections (see `sorted_function_ranges_in_sections`).
    pub fn build_from_binary_xrefs(
        binary: &LoadedBinary,
        xref_db: &XrefDatabase,
        fallback_range: u64,
    ) -> Self {
        Self::build_from_xrefs_in(
            sorted_function_ranges_in_sections(binary),
            xref_db,
            fallback_range,
        )
    }

    fn build_from_xrefs_in(
        func_ranges: Vec<(u64, u64)>,
        xref_db: &XrefDatabase,
        fallback_range: u64,
    ) -> Self {
        let fallback_range = fallback_range.max(1);
        let mut edge_counts: FxHashMap<(u64, u64), usize> = FxHashMap::default();
        let mut call_sites: FxHashMap<u64, Vec<CallSiteRef>> = FxHashMap::default();
        let mut total_call_sites = 0usize;

        let mut tail_counts: FxHashMap<(u64, u64), usize> = FxHashMap::default();
        let mut seen_tail: FxHashSet<(u64, u64)> = FxHashSet::default();

        for xref in xref_db.iter() {
            if xref.xref_type == XrefType::Jump
                && xref.flow_kind == Some(DecodedFlowKind::Jump)
                && seen_tail.insert((xref.from_addr, xref.to_addr))
            {
                record_tail_call(
                    &func_ranges,
                    fallback_range,
                    xref.from_addr,
                    xref.to_addr,
                    &mut tail_counts,
                );
            }
            if xref.xref_type != XrefType::Call {
                continue;
            }

            let Some(caller) =
                resolve_enclosing_function_ranges(&func_ranges, xref.from_addr, fallback_range)
            else {
                continue;
            };
            let callee =
                resolve_enclosing_function_ranges(&func_ranges, xref.to_addr, fallback_range)
                    .unwrap_or(xref.to_addr);
            call_sites.entry(callee).or_default().push(CallSiteRef {
                site: xref.from_addr,
                caller,
            });

            *edge_counts.entry((caller, callee)).or_default() += 1;
            total_call_sites += 1;
        }

        let (callers, callees) = finalize_pair_edges(edge_counts);
        let (tail_callers, tail_callees) = finalize_pair_edges(tail_counts);

        Self {
            callers,
            callees,
            call_sites: finalize_call_sites(call_sites),
            total_call_sites,
            tail_callers,
            tail_callees,
        }
    }

    /// Same aggregation as [`Self::build_from_xrefs`], but from an
    /// already-computed [`XrefIndex`] (the canonical merged loader +
    /// disassembly index the Xrefs panel/API builds and caches) instead of
    /// a raw [`XrefDatabase`]. Building a fresh `XrefDatabase` here would
    /// mean a second whole-binary disassembly pass identical to the one
    /// `XrefIndex` already paid for -- this reuses that result instead.
    pub fn build_from_xref_index(
        functions: &[FunctionInfo],
        index: &XrefIndex,
        fallback_range: u64,
    ) -> Self {
        Self::build_from_index_in(sorted_function_ranges(functions), index, fallback_range)
    }

    /// [`Self::build_from_xref_index`] with function extents bounded by the
    /// binary's sections (see `sorted_function_ranges_in_sections`).
    pub fn build_from_binary_index(
        binary: &LoadedBinary,
        index: &XrefIndex,
        fallback_range: u64,
    ) -> Self {
        Self::build_from_index_in(
            sorted_function_ranges_in_sections(binary),
            index,
            fallback_range,
        )
    }

    fn build_from_index_in(
        func_ranges: Vec<(u64, u64)>,
        index: &XrefIndex,
        fallback_range: u64,
    ) -> Self {
        let fallback_range = fallback_range.max(1);
        let mut edge_counts: FxHashMap<(u64, u64), usize> = FxHashMap::default();
        let mut seen_call_sites: FxHashSet<(u64, u64)> = FxHashSet::default();
        let mut call_sites: FxHashMap<u64, Vec<CallSiteRef>> = FxHashMap::default();
        let mut total_call_sites = 0usize;

        let mut tail_counts: FxHashMap<(u64, u64), usize> = FxHashMap::default();
        let mut seen_tail: FxHashSet<(u64, u64)> = FxHashSet::default();

        for record in &index.refs {
            if record.kind == XrefKind::Jump
                && let Some(to_addr) = record.target.address
                && seen_tail.insert((record.source.address, to_addr))
            {
                record_tail_call(
                    &func_ranges,
                    fallback_range,
                    record.source.address,
                    to_addr,
                    &mut tail_counts,
                );
            }
            if record.kind != XrefKind::Call {
                continue;
            }
            let Some(to_addr) = record.target.address else {
                continue;
            };
            if !seen_call_sites.insert((record.source.address, to_addr)) {
                continue;
            }

            let Some(caller) = resolve_enclosing_function_ranges(
                &func_ranges,
                record.source.address,
                fallback_range,
            ) else {
                continue;
            };
            let callee = resolve_enclosing_function_ranges(&func_ranges, to_addr, fallback_range)
                .unwrap_or(to_addr);
            call_sites.entry(callee).or_default().push(CallSiteRef {
                site: record.source.address,
                caller,
            });

            *edge_counts.entry((caller, callee)).or_default() += 1;
            total_call_sites += 1;
        }

        let (callers, callees) = finalize_pair_edges(edge_counts);
        let (tail_callers, tail_callees) = finalize_pair_edges(tail_counts);

        Self {
            callers,
            callees,
            call_sites: finalize_call_sites(call_sites),
            total_call_sites,
            tail_callers,
            tail_callees,
        }
    }
}

/// Records `site -> target` as a tail call when `target` is exactly the entry
/// of a function other than the one containing `site`. A jump inside the
/// caller, or to an address that is not a function entry, is not one.
fn record_tail_call(
    ranges: &[(u64, u64)],
    fallback_range: u64,
    site: u64,
    target: u64,
    tail_counts: &mut FxHashMap<(u64, u64), usize>,
) {
    if ranges.binary_search_by_key(&target, |&(a, _)| a).is_err() {
        return;
    }
    let Some(caller) = resolve_enclosing_function_ranges(ranges, site, fallback_range) else {
        return;
    };
    if caller != target {
        *tail_counts.entry((caller, target)).or_default() += 1;
    }
}

fn finalize_pair_edges(
    edge_counts: FxHashMap<(u64, u64), usize>,
) -> (FxHashMap<u64, Vec<CallEdge>>, FxHashMap<u64, Vec<CallEdge>>) {
    let mut callers: FxHashMap<u64, Vec<CallEdge>> = FxHashMap::default();
    let mut callees: FxHashMap<u64, Vec<CallEdge>> = FxHashMap::default();
    for ((caller, callee), count) in edge_counts {
        callers.entry(callee).or_default().push(CallEdge {
            addr: caller,
            count,
        });
        callees.entry(caller).or_default().push(CallEdge {
            addr: callee,
            count,
        });
    }
    for list in callers.values_mut() {
        list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.addr.cmp(&b.addr)));
    }
    for list in callees.values_mut() {
        list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.addr.cmp(&b.addr)));
    }
    (callers, callees)
}

fn finalize_call_sites(
    mut map: FxHashMap<u64, Vec<CallSiteRef>>,
) -> FxHashMap<u64, Vec<CallSiteRef>> {
    for sites in map.values_mut() {
        sites.sort_unstable();
        sites.dedup();
    }
    map
}

#[cfg(test)]
fn find_function_addr(functions: &[FunctionInfo], addr: u64, fallback_range: u64) -> Option<u64> {
    super::xref_index::resolve_enclosing_function(functions, addr, fallback_range)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::FunctionInfo;
    use crate::analysis::xrefs::{OPERAND_INDEX_MNEMONIC, Xref, XrefDatabase, XrefType};
    use fission_sleigh::runtime::DecodedFlowKind;

    fn sample_functions() -> Vec<FunctionInfo> {
        vec![
            FunctionInfo {
                name: "caller".into(),
                address: 0x1000,
                size: 0x100,
                is_export: false,
                is_import: false,
                ..Default::default()
            },
            FunctionInfo {
                name: "callee".into(),
                address: 0x2000,
                size: 0x50,
                is_export: false,
                is_import: false,
                ..Default::default()
            },
        ]
    }

    #[test]
    fn callgraph_counts_only_call_xrefs() {
        let mut db = XrefDatabase::new();
        db.add_xref(Xref {
            from_addr: 0x1004,
            to_addr: 0x2000,
            xref_type: XrefType::Call,
            operand_index: OPERAND_INDEX_MNEMONIC,
            sleigh_kind: None,
            flow_kind: Some(DecodedFlowKind::Call),
        });
        db.add_xref(Xref {
            from_addr: 0x1008,
            to_addr: 0x2050,
            xref_type: XrefType::Jump,
            operand_index: OPERAND_INDEX_MNEMONIC,
            sleigh_kind: None,
            flow_kind: Some(DecodedFlowKind::Jump),
        });

        let functions = sample_functions();
        let g = CallGraph::build_from_xrefs(&functions, &db, 0x40);
        assert_eq!(g.total_call_sites(), 1);
        let callees = g.callees_of(0x1000);
        assert_eq!(callees.len(), 1);
        assert_eq!(callees[0].addr, 0x2000);

        let view = NamedCallGraphView::new(&g, &functions);
        let signature = fission_signatures::FunctionSignature::from_hex("caller", "e8 ?? ?? ?? ??")
            .with_callees(&["callee"]);
        let validation = fission_signatures::validate_relation(&signature, 0x1000, &view);
        assert!(validation.passed);
        assert_eq!(validation.matched_callees, vec!["callee"]);
    }

    #[test]
    fn call_sites_to_keeps_every_call_instruction() {
        let mut db = XrefDatabase::new();
        for from_addr in [0x1010, 0x1004] {
            db.add_xref(Xref {
                from_addr,
                to_addr: 0x2000,
                xref_type: XrefType::Call,
                operand_index: OPERAND_INDEX_MNEMONIC,
                sleigh_kind: None,
                flow_kind: Some(DecodedFlowKind::Call),
            });
        }
        let g = CallGraph::build_from_xrefs(&sample_functions(), &db, 0x40);
        // The edge aggregates both calls; the sites stay individually addressable.
        assert_eq!(g.callees_of(0x1000)[0].count, 2);
        assert_eq!(
            g.call_sites_to(0x2000),
            &[
                CallSiteRef {
                    site: 0x1004,
                    caller: 0x1000
                },
                CallSiteRef {
                    site: 0x1010,
                    caller: 0x1000
                },
            ]
        );
        assert!(g.call_sites_to(0x1000).is_empty());
    }

    #[test]
    fn named_callgraph_view_resolves_external_import_callees() {
        let mut db = XrefDatabase::new();
        // Call from 0x1004 inside function at 0x1000 to external IAT slot 0x3000
        db.add_xref(Xref {
            from_addr: 0x1004,
            to_addr: 0x3000,
            xref_type: XrefType::Call,
            operand_index: OPERAND_INDEX_MNEMONIC,
            sleigh_kind: None,
            flow_kind: Some(DecodedFlowKind::Call),
        });

        let functions = sample_functions();
        let g = CallGraph::build_from_xrefs(&functions, &db, 0x40);

        let binary = fission_loader::loader::LoadedBinaryBuilder::new(
            "test_bin".to_string(),
            fission_loader::loader::DataBuffer::Heap(vec![0u8; 0x1000]),
        )
        .add_iat_symbol(0x3000, "msvcrt.dll!malloc".to_string())
        .build()
        .expect("build binary");

        let view = NamedCallGraphView::from_binary(&g, &binary, None);
        assert!(view.has_callee_named(0x1000, "malloc"));
        assert!(view.has_callee_named(0x1000, "msvcrt.dll!malloc"));

        let ext = crate::analysis::external_symbol::build_external_symbol_index(&binary);
        let view_with_ext = NamedCallGraphView::with_externals(&g, &functions, Some(&ext));
        assert!(view_with_ext.has_callee_named(0x1000, "malloc"));
    }

    #[test]
    fn find_function_addr_unsized_function_bounded_by_next_function() {
        let functions = vec![
            FunctionInfo {
                name: "unsized_func".into(),
                address: 0x1000,
                size: 0,
                is_export: false,
                is_import: false,
                ..Default::default()
            },
            FunctionInfo {
                name: "next_func".into(),
                address: 0x1500,
                size: 0x100,
                is_export: false,
                is_import: false,
                ..Default::default()
            },
        ];

        // Address beyond 64-byte cap but within unsized function bounds
        assert_eq!(find_function_addr(&functions, 0x1080, 0x40), Some(0x1000));
        assert_eq!(find_function_addr(&functions, 0x14ff, 0x40), Some(0x1000));
        // Address at next function
        assert_eq!(find_function_addr(&functions, 0x1500, 0x40), Some(0x1500));
    }

    #[test]
    fn find_function_addr_duplicate_entry_prefers_sized() {
        let functions = vec![
            FunctionInfo {
                name: "unsized_dup".into(),
                address: 0x1000,
                size: 0,
                ..Default::default()
            },
            FunctionInfo {
                name: "sized_dup".into(),
                address: 0x1000,
                size: 0x200,
                ..Default::default()
            },
        ];

        assert_eq!(find_function_addr(&functions, 0x1100, 0x40), Some(0x1000));
    }

    #[test]
    fn build_from_xref_index_deduplicates_call_sites_across_layers() {
        use crate::analysis::xref_index::{
            XrefEvidence, XrefIndexBuilder, XrefSource, XrefSourceCategory, XrefSourceLayer,
            XrefTarget,
        };

        let functions = sample_functions();
        let mut builder = XrefIndexBuilder::new();
        for layer in [XrefSourceLayer::Disassembly, XrefSourceLayer::Pcode] {
            builder.push_record(
                XrefSource {
                    address: 0x1004,
                    category: XrefSourceCategory::Instruction {
                        enclosing_function: Some(0x1000),
                    },
                },
                XrefTarget {
                    address: Some(0x2000),
                    symbol: Some("callee".to_string()),
                },
                XrefKind::Call,
                fission_loader::Confidence::High,
                XrefEvidence {
                    layer,
                    instruction_mnemonic: Some("call".to_string()),
                    pcode_op: None,
                    relocation_kind: None,
                    relocation_type: None,
                    relocation_size: None,
                    relocation_addend: None,
                    symbol_name: Some("callee".to_string()),
                    note: None,
                },
            );
        }

        let index = builder.finish();
        let g = CallGraph::build_from_xref_index(&functions, &index, 0x40);
        assert_eq!(g.total_call_sites(), 1);
        assert_eq!(g.callees_of(0x1000)[0].count, 1);
        assert_eq!(g.callers_of(0x2000)[0].count, 1);
    }

    fn two_section_binary() -> LoadedBinary {
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        let sec = |name: &str, va: u64, size: u64| SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        };
        LoadedBinaryBuilder::new("unit.bin".to_string(), DataBuffer::Heap(vec![0; 0x3000]))
            .format("ELF")
            .image_base(0x1000)
            .add_section(sec(".init", 0x1000, 0x20))
            .add_section(sec(".plt", 0x1020, 0x40))
            .add_section(sec(".text", 0x2000, 0x100))
            .build()
            .expect("synthetic binary")
    }

    /// A size-0 symbol (`_init`) must not claim the stubs of the section
    /// behind it: a call into `.plt` is not a call to `_init`.
    #[test]
    fn size_zero_function_does_not_extend_past_its_section() {
        use crate::analysis::xrefs::Xref;

        let mut binary = two_section_binary();
        binary.functions = vec![
            FunctionInfo {
                name: "_init".into(),
                address: 0x1000,
                size: 0,
                ..Default::default()
            },
            FunctionInfo {
                name: "caller".into(),
                address: 0x2000,
                size: 0x20,
                ..Default::default()
            },
        ];
        let mut db = XrefDatabase::new();
        db.add_xref(Xref {
            from_addr: 0x2004,
            to_addr: 0x1030,
            xref_type: XrefType::Call,
            operand_index: 0,
            sleigh_kind: None,
            flow_kind: None,
        });
        let g = CallGraph::build_from_binary_xrefs(&binary, &db, 0x40);
        assert_eq!(g.callees_of(0x2000)[0].addr, 0x1030);
        assert!(g.callers_of(0x1000).is_empty());

        // Control: the section-blind builder keeps the old attribution.
        let blind = CallGraph::build_from_xrefs(&binary.functions, &db, 0x40);
        assert_eq!(blind.callees_of(0x2000)[0].addr, 0x1000);
    }

    #[test]
    fn tail_calls_are_jumps_to_another_function_entry_and_never_call_sites() {
        use crate::analysis::xrefs::Xref;

        let mut binary = two_section_binary();
        binary.functions = vec![
            FunctionInfo {
                name: "a".into(),
                address: 0x2000,
                size: 0x20,
                ..Default::default()
            },
            FunctionInfo {
                name: "b".into(),
                address: 0x2020,
                size: 0x20,
                ..Default::default()
            },
        ];
        let jump = |from, to, flow| Xref {
            from_addr: from,
            to_addr: to,
            xref_type: XrefType::Jump,
            operand_index: 0,
            sleigh_kind: None,
            flow_kind: Some(flow),
        };
        let mut db = XrefDatabase::new();
        db.add_xref(jump(0x2010, 0x2020, DecodedFlowKind::Jump)); // a -> b entry: tail call
        db.add_xref(jump(0x2012, 0x2008, DecodedFlowKind::Jump)); // inside a: not one
        db.add_xref(jump(0x2014, 0x2024, DecodedFlowKind::Jump)); // into b's body: not an entry
        db.add_xref(jump(0x2016, 0x2020, DecodedFlowKind::ConditionalJump)); // conditional
        let g = CallGraph::build_from_binary_xrefs(&binary, &db, 0x40);
        assert_eq!(g.tail_callees_of(0x2000).len(), 1);
        assert_eq!(g.tail_callees_of(0x2000)[0].addr, 0x2020);
        assert_eq!(g.tail_callees_of(0x2000)[0].count, 1);
        assert_eq!(g.tail_callers_of(0x2020)[0].addr, 0x2000);
        // A tail call is not a call instruction.
        assert!(g.callees_of(0x2000).is_empty());
        assert_eq!(g.total_call_sites(), 0);
        assert!(g.call_sites_to(0x2020).is_empty());
    }

    #[test]
    fn resolve_enclosing_function_ranges_matches_full_scan() {
        use super::super::xref_index::resolve_enclosing_function;

        let funcs = vec![
            FunctionInfo {
                name: "dup_unsized".into(),
                address: 0x2000,
                size: 0,
                ..Default::default()
            },
            FunctionInfo {
                name: "unsized_mid".into(),
                address: 0x1500,
                size: 0,
                ..Default::default()
            },
            FunctionInfo {
                name: "dup_sized".into(),
                address: 0x2000,
                size: 0x30,
                ..Default::default()
            },
            FunctionInfo {
                name: "tail".into(),
                address: 0x3000,
                size: 0,
                ..Default::default()
            },
        ];
        let mut sorted = funcs.clone();
        sorted.sort_by_key(|f| f.address);
        let ranges = sorted_function_ranges(&funcs);

        for probe in [
            0x1000, 0x1500, 0x1520, 0x1fff, 0x2000, 0x202f, 0x2030, 0x2500, 0x3000, 0x303f, 0x3040,
        ] {
            assert_eq!(
                resolve_enclosing_function_ranges(&ranges, probe, 0x40),
                resolve_enclosing_function(&sorted, probe, 0x40),
                "mismatch at probe {probe:#x}"
            );
        }
    }

    #[test]
    fn xref_index_summary_counts_all_kinds_and_layers() {
        use super::super::xref_index::{
            XrefEvidence, XrefIndexBuilder, XrefKind, XrefSource, XrefSourceCategory,
            XrefSourceLayer, XrefTarget,
        };

        let mut builder = XrefIndexBuilder::new();
        let cases = [
            (XrefKind::Call, XrefSourceLayer::Disassembly),
            (XrefKind::Jump, XrefSourceLayer::Disassembly),
            (XrefKind::ConditionalJump, XrefSourceLayer::Pcode),
            (XrefKind::DataRead, XrefSourceLayer::Pcode),
            (XrefKind::DataWrite, XrefSourceLayer::StaticAnalyzer),
            (XrefKind::StringRef, XrefSourceLayer::Loader),
            (XrefKind::ImportRef, XrefSourceLayer::Loader),
            (XrefKind::ExportRef, XrefSourceLayer::SymbolTable),
            (XrefKind::GlobalSymbol, XrefSourceLayer::DebugInfo),
            (XrefKind::Relocation, XrefSourceLayer::Relocation),
            (XrefKind::Unknown, XrefSourceLayer::Manual),
        ];
        for (i, (kind, layer)) in cases.into_iter().enumerate() {
            builder.push_record(
                XrefSource {
                    address: 0x1000 + i as u64,
                    category: XrefSourceCategory::Instruction {
                        enclosing_function: Some(0x1000),
                    },
                },
                XrefTarget {
                    address: Some(0x2000),
                    symbol: None,
                },
                kind,
                fission_loader::Confidence::High,
                XrefEvidence {
                    layer,
                    instruction_mnemonic: None,
                    pcode_op: None,
                    relocation_kind: None,
                    relocation_type: None,
                    relocation_size: None,
                    relocation_addend: None,
                    symbol_name: None,
                    note: None,
                },
            );
        }

        let summary = builder.finish().summary();
        assert_eq!(summary.total, 11);
        assert_eq!(summary.calls, 1);
        assert_eq!(summary.jumps, 2);
        assert_eq!(summary.data, 2);
        assert_eq!(summary.strings, 1);
        assert_eq!(summary.imports, 1);
        assert_eq!(summary.exports, 1);
        assert_eq!(summary.globals, 1);
        assert_eq!(summary.relocations, 1);
        assert_eq!(summary.by_kind.get("conditional_jump"), Some(&1));
        assert_eq!(summary.by_kind.get("unknown"), Some(&1));
        assert_eq!(summary.by_layer.get("disassembly"), Some(&2));
        assert_eq!(summary.by_layer.get("pcode"), Some(&2));
        assert_eq!(summary.by_layer.get("manual"), Some(&1));
    }
}
