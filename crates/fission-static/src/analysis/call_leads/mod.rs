//! Source → sink call leads with per-call-site argument provenance (#1737).
//!
//! For every call (or tail jump) to a sink import, report where each
//! relevant argument came from, then follow parameters to their callers and
//! local buffers to the calls that filled them, until an input source, a
//! constant, or an explicit `unknown`/`truncated` end. Call-graph-only
//! source→sink paths are reported alongside as weaker evidence.
//!
//! Built on the canonical owners: call sites from the xref index, callers
//! from [`CallGraph`], names from [`NamedCallGraphView`], p-code from the
//! same raw lift the p-code xref layer uses, argument slots from the cspec.
//! The output is a lead list, never a vulnerability verdict.

mod abi;
mod catalog;
mod model;
mod provenance;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_sleigh::runtime::{DecodeContract, RuntimeSleighFrontend};
use rustc_hash::{FxHashMap, FxHashSet};

pub use catalog::{
    SinkSpec, SourceSpec, canonical_import_name, default_sinks, default_sources, merge_sinks,
    merge_sources,
};
pub use model::*;

use self::abi::ArgumentAbi;
use self::catalog::{printf_conversions, propagator};
use self::provenance::{CallOp, EvalCtx, Evaluator, LiftedFunction, Sym, SymSet, section_at};
use super::callgraph::{CallGraph, NamedCallGraphView};
use super::control_flow_facts::{decode_memory_context_for, function_max_bytes};
use super::xref_index::{XrefKind, build_xref_index, resolve_enclosing_function};

/// Instructions lifted per function.
const LIFT_INSTRUCTION_LIMIT: usize = 4096;
/// Bytes decoded per function when its extent is unknown.
const LIFT_FALLBACK_BYTES: usize = 4096;
/// How far a call instruction may sit past a function's recorded extent and
/// still be attributed to it (the call graph uses the same window).
const ENCLOSING_FALLBACK_RANGE: u64 = 0x40;
/// Nodes the call-path search may visit in total.
const CALL_PATH_SEARCH_BUDGET: usize = 200_000;
/// Longest string literal text reported.
const MAX_LITERAL_TEXT: usize = 200;

#[derive(Debug, Clone)]
pub struct LeadsQuery {
    pub sinks: Vec<SinkSpec>,
    pub sources: Vec<SourceSpec>,
    pub budgets: LeadsBudgets,
}

impl Default for LeadsQuery {
    fn default() -> Self {
        Self {
            sinks: default_sinks(),
            sources: default_sources(),
            budgets: LeadsBudgets::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeadsError {
    /// The binary carries no SLEIGH language/compiler pair.
    NoLoadSpec,
    /// No SLEIGH frontend could be built for the language.
    NoFrontend,
    /// The language has no `ram` space.
    NoRamSpace,
    /// The language's cspec has no default prototype with argument slots.
    NoCallingConvention,
}

impl std::fmt::Display for LeadsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoLoadSpec => "the binary has no SLEIGH language/compiler pair",
            Self::NoFrontend => "no SLEIGH frontend could be built for this language",
            Self::NoRamSpace => "the SLEIGH language has no `ram` space",
            Self::NoCallingConvention => {
                "the compiler spec has no default prototype to place arguments"
            }
        })
    }
}

impl std::error::Error for LeadsError {}

/// Stack for the analysis thread: the backward walk recurses once per
/// definition or block hop, up to `provenance::MAX_DEF_DEPTH`.
const ANALYSIS_STACK_BYTES: usize = 256 << 20;

/// Run the `leads` query over `binary`.
pub fn analyze_call_leads(
    binary: &LoadedBinary,
    query: &LeadsQuery,
) -> Result<LeadsReport, LeadsError> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("fission-leads".to_string())
            .stack_size(ANALYSIS_STACK_BYTES)
            .spawn_scoped(scope, || {
                analyze_call_leads_on_current_thread(binary, query)
            })
            .expect("spawn leads analysis thread")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn analyze_call_leads_on_current_thread(
    binary: &LoadedBinary,
    query: &LeadsQuery,
) -> Result<LeadsReport, LeadsError> {
    let load_spec = binary.load_spec().ok_or(LeadsError::NoLoadSpec)?;
    let frontend =
        RuntimeSleighFrontend::new_for_load_spec(load_spec).map_err(|_| LeadsError::NoFrontend)?;
    let compiled = frontend.compiled_frontend().ok_or(LeadsError::NoFrontend)?;
    let ram_space = compiled
        .sla_spaces
        .values()
        .find(|space| space.name.eq_ignore_ascii_case("ram"))
        .ok_or(LeadsError::NoRamSpace)?
        .index;
    let register_space = compiled.sla_register_space_index;
    let abi = ArgumentAbi::for_binary(binary, register_space, ram_space)
        .ok_or(LeadsError::NoCallingConvention)?;

    let index = build_xref_index(binary, true);
    let graph = CallGraph::build_from_binary_index(binary, &index, ENCLOSING_FALLBACK_RANGE);
    let names = NamedCallGraphView::from_binary(&graph, binary, None);

    let mut owners: Vec<FunctionInfo> = binary
        .functions
        .iter()
        .filter(|function| !function.is_import)
        .cloned()
        .collect();
    owners.sort_by_key(|function| function.address);
    owners.dedup_by_key(|function| function.address);

    // Resolve every call/jump target once.
    let mut targets: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for record in &index.refs {
        if !matches!(record.kind, XrefKind::Call | XrefKind::Jump) {
            continue;
        }
        let Some(target) = record.target.address else {
            continue;
        };
        targets.entry(target).or_insert_with(|| {
            names
                .name_at(target)
                .or(record.target.symbol.as_deref())
                .map(|name| canonical_import_name(name).to_string())
                .filter(|name| !name.is_empty())
        });
    }
    let addresses_named = |name: &str| -> Vec<u64> {
        targets
            .iter()
            .filter(|(_, target_name)| target_name.as_deref() == Some(name))
            .map(|(&address, _)| address)
            .collect()
    };
    let sink_matches: Vec<CatalogMatch> = query
        .sinks
        .iter()
        .map(|spec| CatalogMatch {
            name: spec.name.clone(),
            slots: spec.slots.clone(),
            taints: None,
            addresses: addresses_named(&spec.name),
        })
        .collect();
    let source_matches: Vec<CatalogMatch> = query
        .sources
        .iter()
        .map(|spec| CatalogMatch {
            name: spec.name.clone(),
            slots: Vec::new(),
            taints: Some(spec.taint),
            addresses: addresses_named(&spec.name),
        })
        .collect();
    let mut all_functions: Vec<FunctionInfo> = binary.functions.clone();
    all_functions.sort_by_key(|function| function.address);
    let stub_entries: FxHashSet<u64> = binary
        .functions
        .iter()
        .filter(|function| function.is_import)
        .map(|function| function.address)
        .collect();
    let catalog_addresses: FxHashSet<u64> = sink_matches
        .iter()
        .chain(&source_matches)
        .flat_map(|matched| matched.addresses.iter().copied())
        .collect();

    let mut engine = Engine {
        binary,
        abi: &abi,
        frontend: &frontend,
        ram_space,
        graph: &graph,
        names: &names,
        query,
        functions: FxHashMap::default(),
        coverage: LeadsCoverage {
            functions: owners.len(),
            ..LeadsCoverage::default()
        },
    };

    // Sink and source call sites: (call site, target) once each.
    let mut sink_sites: BTreeSet<(u64, u64, u64, CallKind)> = BTreeSet::new();
    let mut source_sites: BTreeMap<u64, BTreeSet<(u64, String)>> = BTreeMap::new();
    for record in &index.refs {
        let kind = match record.kind {
            XrefKind::Call => CallKind::Call,
            XrefKind::Jump => CallKind::TailJump,
            _ => continue,
        };
        let Some(target) = record.target.address else {
            continue;
        };
        let Some(Some(name)) = targets.get(&target) else {
            continue;
        };
        let is_sink = query.sinks.iter().any(|spec| &spec.name == name);
        let is_source = query.sources.iter().any(|spec| &spec.name == name);
        if !is_sink && !is_source {
            continue;
        }
        let site = record.source.address;
        // A jump inside an import stub (PLT entry, thunk) is the stub
        // itself, not a use of the import.
        if resolve_enclosing_function(&all_functions, site, ENCLOSING_FALLBACK_RANGE)
            .is_some_and(|stub| stub_entries.contains(&stub) || catalog_addresses.contains(&stub))
        {
            continue;
        }
        let owner = resolve_enclosing_function(&owners, site, ENCLOSING_FALLBACK_RANGE);
        let Some(owner) = owner else {
            if is_sink {
                engine.coverage.sites_without_function += 1;
            }
            continue;
        };
        if is_source {
            source_sites
                .entry(owner)
                .or_default()
                .insert((site, name.clone()));
        }
        if is_sink {
            sink_sites.insert((site, target, owner, kind));
        }
    }

    let mut sites = Vec::with_capacity(sink_sites.len());
    let mut sink_callers: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for (site, target, owner, kind) in sink_sites {
        let Some(Some(name)) = targets.get(&target) else {
            continue;
        };
        let Some(spec) = query.sinks.iter().find(|spec| &spec.name == name) else {
            continue;
        };
        let report = engine.analyze_site(spec, site, target, owner, kind);
        if report.function.is_some() {
            sink_callers.entry(owner).or_default().insert(name.clone());
        }
        engine.coverage.sink_sites += 1;
        if report.source_reached {
            engine.coverage.sites_with_source += 1;
        }
        if report.unanalyzed.is_some() {
            engine.coverage.sites_unanalyzed += 1;
        }
        sites.push(report);
    }

    // A source call outside every discovered function is not credited to
    // the preceding entry either (same rule as sink sites).
    let mut credited_sources: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for (owner, sites) in source_sites {
        for (site, name) in sites {
            if engine.transfer_at(owner, site).is_ok() {
                credited_sources.entry(owner).or_default().insert(name);
            }
        }
    }
    let source_callers = credited_sources;

    let internal: FxHashSet<u64> = owners
        .iter()
        .map(|function| function.address)
        .filter(|address| !catalog_addresses.contains(address))
        .collect();
    let (call_paths, call_paths_truncated, call_paths_complete) = enumerate_call_paths(
        &graph,
        &internal,
        &source_callers,
        &sink_callers,
        &query.budgets,
    );

    Ok(LeadsReport {
        schema: LEADS_SCHEMA,
        nature: "leads",
        abi: abi.summary().clone(),
        budgets: query.budgets,
        sinks: sink_matches,
        sources: source_matches,
        sites,
        call_paths,
        call_paths_truncated,
        call_paths_complete,
        coverage: engine.coverage,
        analysis: index.analysis.clone(),
    })
}

/// Simple call-graph paths from a function that calls a source to one that
/// calls a sink, at most `max_depth` hops, in deterministic DFS order.
fn enumerate_call_paths(
    graph: &CallGraph,
    internal: &FxHashSet<u64>,
    source_callers: &BTreeMap<u64, BTreeSet<String>>,
    sink_callers: &BTreeMap<u64, BTreeSet<String>>,
    budgets: &LeadsBudgets,
) -> (Vec<CallPath>, usize, bool) {
    let mut paths = Vec::new();
    let mut truncated = 0usize;
    let mut visited = 0usize;
    for (&start, sources) in source_callers {
        let mut stack: Vec<(Vec<u64>, usize)> = vec![(vec![start], 0)];
        while let Some((path, depth)) = stack.pop() {
            visited += 1;
            if visited > CALL_PATH_SEARCH_BUDGET {
                return (paths, truncated, false);
            }
            let node = *path.last().expect("non-empty path");
            if let Some(sinks) = sink_callers.get(&node) {
                for source in sources {
                    for sink in sinks {
                        if paths.len() < budgets.max_call_paths {
                            paths.push(CallPath {
                                source: source.clone(),
                                sink: sink.clone(),
                                functions: path.clone(),
                            });
                        } else {
                            truncated += 1;
                        }
                    }
                }
            }
            if depth >= budgets.max_depth {
                continue;
            }
            let mut callees: Vec<u64> = graph
                .callees_of(node)
                .iter()
                .map(|edge| edge.addr)
                .filter(|callee| internal.contains(callee) && !path.contains(callee))
                .collect();
            callees.sort_unstable();
            // Reverse so the lowest address is explored first.
            for callee in callees.into_iter().rev() {
                let mut next = path.clone();
                next.push(callee);
                stack.push((next, depth + 1));
            }
        }
    }
    (paths, truncated, true)
}

struct FunctionState {
    lifted: LiftedFunction,
    evaluator: Evaluator,
    arguments: FxHashMap<(usize, usize, usize), SymSet>,
}

/// Where a symbolic value is observed: before op `op` of block `block` in
/// the function entered at `function`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UsePoint {
    function: u64,
    block: usize,
    op: usize,
}

/// Per-site flow expansion state.
struct FlowWalk {
    flows: Vec<Flow>,
    steps: Vec<FlowStep>,
    visited: usize,
    /// `(function, parameter)` pairs and `(use, frame offset)` buffers on
    /// the current path, to cut recursion.
    active_params: Vec<(u64, usize)>,
    active_buffers: Vec<(UsePoint, i64)>,
}

impl FlowWalk {
    fn end(&mut self, end: FlowEnd) {
        self.flows.push(Flow {
            steps: self.steps.clone(),
            end,
        });
    }
}

enum ConstClass {
    StringLiteral { address: u64, text: String },
    DataAddress { address: u64, section: String },
    CodeAddress(u64),
    Constant(u64),
}

struct Engine<'a> {
    binary: &'a LoadedBinary,
    abi: &'a ArgumentAbi,
    frontend: &'a RuntimeSleighFrontend,
    ram_space: u64,
    graph: &'a CallGraph,
    names: &'a NamedCallGraphView<'a>,
    query: &'a LeadsQuery,
    functions: FxHashMap<u64, Option<FunctionState>>,
    coverage: LeadsCoverage,
}

impl Engine<'_> {
    fn name_of(&self, address: u64) -> Option<String> {
        self.names
            .name_at(address)
            .map(|name| canonical_import_name(name).to_string())
            .filter(|name| !name.is_empty())
    }

    fn function_ref(&self, address: u64) -> FunctionRef {
        FunctionRef {
            address,
            name: self
                .binary
                .function_at_exact(address)
                .map(|function| function.name.clone())
                .filter(|name| !name.is_empty()),
        }
    }

    fn source_named(&self, name: &str) -> Option<&SourceSpec> {
        self.query.sources.iter().find(|spec| spec.name == name)
    }

    fn lift(&self, entry: u64) -> Option<LiftedFunction> {
        let address_state = self.frontend.normalize_low_bit_code_address(entry);
        let context_override = super::decode_context_for_address(
            self.binary,
            self.frontend,
            entry,
            address_state.context_override,
        );
        let max_bytes = function_max_bytes(self.binary, address_state.address, LIFT_FALLBACK_BYTES);
        let bytes = self.binary.view_bytes(address_state.address, max_bytes)?;
        let memory_context =
            decode_memory_context_for(self.binary, address_state.address, max_bytes);
        let decoded = self
            .frontend
            .lift_raw_pcode_function_with_context_and_memory_context(
                bytes,
                address_state.address,
                DecodeContract::decomp_function(LIFT_INSTRUCTION_LIMIT),
                &memory_context,
                context_override,
            )
            .ok()?;
        Some(LiftedFunction::new(
            entry,
            address_state.address,
            decoded.function,
            self.ram_space,
        ))
    }

    fn ensure_lifted(&mut self, entry: u64) -> bool {
        if !self.functions.contains_key(&entry) {
            let state = self.lift(entry).map(|lifted| FunctionState {
                lifted,
                evaluator: Evaluator::default(),
                arguments: FxHashMap::default(),
            });
            if state.is_some() {
                self.coverage.lifted += 1;
            } else {
                self.coverage.lift_failed += 1;
            }
            self.functions.insert(entry, state);
        }
        self.functions.get(&entry).is_some_and(Option::is_some)
    }

    fn transfer_at(&mut self, function: u64, site: u64) -> Result<CallOp, UnknownReason> {
        if !self.ensure_lifted(function) {
            return Err(UnknownReason::LiftIncomplete);
        }
        let state = self.functions[&function].as_ref().expect("lifted");
        if let Some(call) = state.lifted.transfer_at(site) {
            return Ok(call);
        }
        // Attribution came from "nearest preceding entry". Inside a known
        // extent the lift merely missed the call; otherwise the call belongs
        // to a function discovery never found, and naming the preceding
        // entry as its owner would be a false fact.
        let inside_known_extent = self
            .binary
            .function_at_exact(function)
            .is_some_and(|info| info.size > 0 && site < function.saturating_add(info.size));
        Err(if inside_known_extent {
            UnknownReason::CallNotLifted
        } else {
            UnknownReason::OutsideDiscoveredFunction
        })
    }

    fn argument(&mut self, function: u64, call: &CallOp, slot: usize) -> SymSet {
        let (binary, abi) = (self.binary, self.abi);
        let Some(Some(state)) = self.functions.get_mut(&function) else {
            return vec![Sym::Unknown(UnknownReason::LiftIncomplete)];
        };
        let key = (call.block, call.op, slot);
        if let Some(cached) = state.arguments.get(&key) {
            return cached.clone();
        }
        let ctx = EvalCtx {
            function: &state.lifted,
            abi,
            binary,
        };
        let values = state.evaluator.argument(&ctx, call, slot);
        state.arguments.insert(key, values.clone());
        values
    }

    fn classify(&self, value: u64, allow_code: bool) -> ConstClass {
        let Some(section) = section_at(self.binary, value) else {
            return ConstClass::Constant(value);
        };
        if section.is_executable {
            return if allow_code {
                ConstClass::CodeAddress(value)
            } else {
                ConstClass::Constant(value)
            };
        }
        if !section.is_writable {
            if let Some(text) = self.string_at(value) {
                return ConstClass::StringLiteral {
                    address: value,
                    text,
                };
            }
        }
        ConstClass::DataAddress {
            address: value,
            section: section.name.clone(),
        }
    }

    /// A non-empty NUL-terminated run of printable ASCII at `address`.
    fn string_at(&self, address: u64) -> Option<String> {
        let bytes = self.binary.view_bytes(address, 4096)?;
        let end = bytes.iter().position(|&byte| byte == 0)?;
        if end == 0
            || !bytes[..end]
                .iter()
                .all(|&byte| (0x20..0x7f).contains(&byte) || matches!(byte, b'\t' | b'\n' | b'\r'))
        {
            return None;
        }
        let mut text = String::from_utf8_lossy(&bytes[..end]).into_owned();
        if text.len() > MAX_LITERAL_TEXT {
            text.truncate(MAX_LITERAL_TEXT);
            text.push('…');
        }
        Some(text)
    }

    fn origin(&self, sym: &Sym) -> ArgumentOrigin {
        let plain = |kind| ArgumentOrigin {
            kind,
            offset: None,
            adjusted: false,
        };
        let with_offset = |kind, add: i64| ArgumentOrigin {
            kind,
            offset: (add != 0).then_some(add),
            adjusted: false,
        };
        match sym {
            Sym::Const(value) => plain(match self.classify(*value, true) {
                ConstClass::StringLiteral { address, text } => {
                    OriginKind::StringLiteral { address, text }
                }
                ConstClass::DataAddress { address, section } => {
                    OriginKind::DataAddress { address, section }
                }
                ConstClass::CodeAddress(address) => OriginKind::CodeAddress { address },
                ConstClass::Constant(value) => OriginKind::Constant { value },
            }),
            Sym::IntConst(value) => plain(match self.classify(*value, false) {
                ConstClass::StringLiteral { address, text } => {
                    OriginKind::StringLiteral { address, text }
                }
                ConstClass::DataAddress { address, section } => {
                    OriginKind::DataAddress { address, section }
                }
                ConstClass::CodeAddress(address) => OriginKind::CodeAddress { address },
                ConstClass::Constant(value) => OriginKind::Constant { value },
            }),
            Sym::Frame(offset) => plain(OriginKind::FrameAddress { offset: *offset }),
            Sym::Param { index, add } => with_offset(OriginKind::Parameter { index: *index }, *add),
            Sym::CallRet { site, callee, add } => with_offset(
                OriginKind::CallReturn {
                    call_site: *site,
                    callee: *callee,
                    callee_name: callee.and_then(|callee| self.name_of(callee)),
                },
                *add,
            ),
            Sym::Global(address) => plain(OriginKind::Global { address: *address }),
            Sym::Memory(base) => plain(OriginKind::Memory {
                base: Box::new(self.origin(base)),
            }),
            Sym::Adjusted(inner) => ArgumentOrigin {
                adjusted: true,
                ..self.origin(inner)
            },
            Sym::Unknown(reason) => plain(OriginKind::Unknown { reason: *reason }),
            Sym::Cycle { .. } => plain(OriginKind::Unknown {
                reason: UnknownReason::LoopCarried,
            }),
        }
    }

    /// Literal format text at `slot`, when every alternative is a literal.
    fn literal_format(&mut self, function: u64, call: &CallOp, slot: usize) -> Option<String> {
        let values = self.argument(function, call, slot);
        let mut longest: Option<String> = None;
        for value in &values {
            let (Sym::Const(address) | Sym::IntConst(address)) = value else {
                return None;
            };
            let ConstClass::StringLiteral { text, .. } = self.classify(*address, true) else {
                return None;
            };
            if longest
                .as_ref()
                .is_none_or(|known| text.len() > known.len())
            {
                longest = Some(text);
            }
        }
        longest
    }

    /// Slots followed for a format routine: the format, then one slot per
    /// conversion of its literal (with the conversion), else nothing more.
    fn format_slots(
        &mut self,
        function: u64,
        call: &CallOp,
        format_slot: usize,
    ) -> Vec<(usize, Option<String>)> {
        let mut slots = vec![(format_slot, None)];
        if let Some(format) = self.literal_format(function, call, format_slot) {
            slots.extend(
                printf_conversions(&format)
                    .into_iter()
                    .enumerate()
                    .map(|(index, conversion)| (format_slot + 1 + index, Some(conversion))),
            );
        }
        slots
    }

    fn analyze_site(
        &mut self,
        spec: &SinkSpec,
        site: u64,
        target: u64,
        owner: u64,
        call_kind: CallKind,
    ) -> SinkSite {
        let mut report = SinkSite {
            sink: spec.name.clone(),
            sink_address: target,
            call_site: site,
            function: Some(self.function_ref(owner)),
            call_kind,
            unanalyzed: None,
            arguments: Vec::new(),
            flows: Vec::new(),
            flows_truncated: 0,
            source_reached: false,
        };
        let call = match self.transfer_at(owner, site) {
            Ok(call) => call,
            Err(reason) => {
                if reason == UnknownReason::OutsideDiscoveredFunction {
                    report.function = None;
                    self.coverage.sites_without_function += 1;
                }
                report.unanalyzed = Some(reason);
                return report;
            }
        };
        let mut slots: Vec<(usize, Option<String>)> =
            spec.slots.iter().map(|&slot| (slot, None)).collect();
        if let Some(format_slot) = spec.format_slot {
            for (slot, conversion) in self.format_slots(owner, &call, format_slot) {
                if !slots.iter().any(|(known, _)| *known == slot) {
                    slots.push((slot, conversion));
                }
            }
        }
        slots.sort();

        let mut walk = FlowWalk {
            flows: Vec::new(),
            steps: Vec::new(),
            visited: 0,
            active_params: Vec::new(),
            active_buffers: Vec::new(),
        };
        let at = UsePoint {
            function: owner,
            block: call.block,
            op: call.op,
        };
        for (slot, conversion) in slots {
            let values = self.argument(owner, &call, slot);
            report.arguments.push(SiteArgument {
                slot,
                storage: self.abi.storage_name(slot),
                conversion: conversion.clone(),
                origins: {
                    let mut origins: Vec<_> = values.iter().map(|sym| self.origin(sym)).collect();
                    origins.sort();
                    origins.dedup();
                    origins
                },
            });
            walk.steps.push(FlowStep::SinkArgument { slot, conversion });
            for value in values {
                self.expand(at, value, 0, &mut walk);
            }
            walk.steps.pop();
        }

        let mut flows = walk.flows;
        flows.sort_by(|a, b| {
            b.end
                .is_source()
                .cmp(&a.end.is_source())
                .then_with(|| a.cmp(b))
        });
        flows.dedup();
        report.source_reached = flows.iter().any(|flow| flow.end.is_source());
        if flows.len() > self.query.budgets.max_flows {
            report.flows_truncated = flows.len() - self.query.budgets.max_flows;
            flows.truncate(self.query.budgets.max_flows);
        }
        report.flows = flows;
        report
    }

    fn expand(&mut self, at: UsePoint, value: Sym, depth: usize, walk: &mut FlowWalk) {
        walk.visited += 1;
        if walk.visited > self.query.budgets.max_visited {
            walk.end(FlowEnd::Truncated {
                reason: TruncationReason::Visited,
            });
            return;
        }
        match value {
            Sym::Const(value) => walk.end(match self.classify(value, true) {
                ConstClass::StringLiteral { address, text } => {
                    FlowEnd::StringLiteral { address, text }
                }
                ConstClass::DataAddress { address, section } => {
                    FlowEnd::DataAddress { address, section }
                }
                ConstClass::CodeAddress(address) => FlowEnd::CodeAddress { address },
                ConstClass::Constant(value) => FlowEnd::Constant { value },
            }),
            Sym::IntConst(value) => walk.end(match self.classify(value, false) {
                ConstClass::StringLiteral { address, text } => {
                    FlowEnd::StringLiteral { address, text }
                }
                ConstClass::DataAddress { address, section } => {
                    FlowEnd::DataAddress { address, section }
                }
                ConstClass::CodeAddress(address) => FlowEnd::CodeAddress { address },
                ConstClass::Constant(value) => FlowEnd::Constant { value },
            }),
            Sym::Frame(offset) => self.expand_buffer(at, offset, depth, walk),
            Sym::Param { index, .. } => self.expand_parameter(at.function, index, depth, walk),
            Sym::CallRet { site, callee, .. } => {
                let name = callee.and_then(|callee| self.name_of(callee));
                let source = name
                    .as_deref()
                    .and_then(|name| self.source_named(name))
                    .filter(|spec| spec.taint == SourceTaint::Return)
                    .cloned();
                walk.end(match source {
                    Some(spec) => FlowEnd::Source {
                        name: spec.name,
                        function: at.function,
                        call_site: site,
                        taint: spec.taint,
                    },
                    None => FlowEnd::ReturnOfFunction {
                        call_site: site,
                        callee,
                        name,
                    },
                });
            }
            Sym::Global(address) => walk.end(FlowEnd::Global { address }),
            Sym::Memory(base) => {
                walk.steps.push(FlowStep::Dereference);
                self.expand(at, *base, depth, walk);
                walk.steps.pop();
            }
            Sym::Adjusted(inner) => self.expand(at, *inner, depth, walk),
            Sym::Unknown(reason) => walk.end(FlowEnd::Unknown { reason }),
            Sym::Cycle { .. } => walk.end(FlowEnd::Unknown {
                reason: UnknownReason::LoopCarried,
            }),
        }
    }

    fn expand_parameter(&mut self, function: u64, index: usize, depth: usize, walk: &mut FlowWalk) {
        let callers = self.graph.call_sites_to(function).to_vec();
        if callers.is_empty() {
            walk.end(FlowEnd::EntryParameter { function, index });
            return;
        }
        walk.steps.push(FlowStep::Parameter { function, index });
        if walk.active_params.contains(&(function, index)) {
            walk.end(FlowEnd::Truncated {
                reason: TruncationReason::Cycle,
            });
            walk.steps.pop();
            return;
        }
        if depth >= self.query.budgets.max_depth {
            walk.end(FlowEnd::Truncated {
                reason: TruncationReason::Depth,
            });
            walk.steps.pop();
            return;
        }
        walk.active_params.push((function, index));
        let max_callers = self.query.budgets.max_callers;
        for caller in callers.iter().take(max_callers) {
            walk.steps.push(FlowStep::CallerArgument {
                function: caller.caller,
                call_site: caller.site,
                slot: index,
            });
            match self.transfer_at(caller.caller, caller.site) {
                Ok(call) => {
                    let at = UsePoint {
                        function: caller.caller,
                        block: call.block,
                        op: call.op,
                    };
                    for value in self.argument(caller.caller, &call, index) {
                        self.expand(at, value, depth + 1, walk);
                    }
                }
                Err(reason) => walk.end(FlowEnd::Unknown { reason }),
            }
            walk.steps.pop();
        }
        if callers.len() > max_callers {
            walk.end(FlowEnd::Truncated {
                reason: TruncationReason::Callers,
            });
        }
        walk.active_params.pop();
        walk.steps.pop();
    }

    /// Candidate slots through which `callee` could receive a buffer it
    /// writes: the catalog's out/destination slot, else the first register
    /// slots (stack slots only on an ABI without register arguments).
    fn writer_slots(&self, callee: Option<&str>) -> Vec<usize> {
        if let Some(name) = callee {
            if let Some(spec) = self.source_named(name) {
                if let SourceTaint::OutSlot(slot) = spec.taint {
                    return vec![slot];
                }
            }
            if let Some(spec) = propagator(name) {
                return vec![spec.dest_slot];
            }
        }
        let count = if self.abi.int_params.is_empty() {
            4
        } else {
            self.abi.int_params.len().min(4)
        };
        (0..count).collect()
    }

    fn expand_buffer(&mut self, at: UsePoint, offset: i64, depth: usize, walk: &mut FlowWalk) {
        if walk.active_buffers.contains(&(at, offset)) {
            walk.end(FlowEnd::Truncated {
                reason: TruncationReason::Cycle,
            });
            return;
        }
        let function = at.function;
        let calls: Vec<CallOp> = match self.functions.get(&function) {
            Some(Some(state)) => state
                .lifted
                .calls
                .iter()
                .filter(|call| state.lifted.is_real_call(call))
                .copied()
                .collect(),
            _ => Vec::new(),
        };
        let mut writers = Vec::new();
        for call in calls {
            if (call.block, call.op) == (at.block, at.op) {
                continue;
            }
            let reaches = match self.functions.get_mut(&function) {
                Some(Some(state)) => state.lifted.reaches(call.block, call.op, at.block, at.op),
                _ => false,
            };
            if !reaches {
                continue;
            }
            let name = call.target.and_then(|target| self.name_of(target));
            for slot in self.writer_slots(name.as_deref()) {
                let values = self.argument(function, &call, slot);
                let passes_buffer = values.iter().any(|value| match value {
                    Sym::Frame(frame) => *frame == offset,
                    Sym::Adjusted(inner) => **inner == Sym::Frame(offset),
                    _ => false,
                });
                if passes_buffer {
                    writers.push((call, slot, name.clone()));
                }
            }
        }
        if writers.is_empty() {
            walk.end(FlowEnd::LocalBuffer { function, offset });
            return;
        }
        walk.active_buffers.push((at, offset));
        for (call, slot, name) in writers {
            walk.steps.push(FlowStep::BufferWriter {
                function,
                call_site: call.address,
                callee: name.clone().unwrap_or_else(|| {
                    call.target
                        .map_or_else(|| "?".to_string(), |t| format!("0x{t:x}"))
                }),
                slot,
            });
            let source = name
                .as_deref()
                .and_then(|name| self.source_named(name))
                .filter(|spec| spec.taint == SourceTaint::OutSlot(slot))
                .cloned();
            let copier = name
                .as_deref()
                .and_then(propagator)
                .filter(|spec| spec.dest_slot == slot);
            if let Some(spec) = source {
                walk.end(FlowEnd::Source {
                    name: spec.name,
                    function,
                    call_site: call.address,
                    taint: spec.taint,
                });
            } else if let Some(spec) = copier {
                let mut data: Vec<(usize, Option<String>)> =
                    spec.data_slots.iter().map(|&slot| (slot, None)).collect();
                if let Some(format_slot) = spec.format_slot {
                    data.extend(self.format_slots(function, &call, format_slot));
                }
                let writer_at = UsePoint {
                    function,
                    block: call.block,
                    op: call.op,
                };
                for (data_slot, conversion) in data {
                    walk.steps.push(FlowStep::CopiedFrom {
                        call_site: call.address,
                        slot: data_slot,
                        conversion,
                    });
                    for value in self.argument(function, &call, data_slot) {
                        self.expand(writer_at, value, depth, walk);
                    }
                    walk.steps.pop();
                }
            } else {
                walk.end(FlowEnd::PassedToFunction {
                    call_site: call.address,
                    callee: call.target,
                    name,
                    slot,
                });
            }
            walk.steps.pop();
        }
        walk.active_buffers.pop();
    }
}
