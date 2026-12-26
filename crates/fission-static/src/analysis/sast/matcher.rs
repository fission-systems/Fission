//! L2: Structural source ↔ binary function matching.
//!
//! Matches parsed source functions (`ir::Function`) against binary functions
//! (`LoadedBinary`) using normalized symbol names when available and invariant
//! structural features otherwise (canonical callees, string literals,
//! non-trivial integer constants, and CFG shape). Even when two functions
//! match by symbol, their feature delta is still computed so modified,
//! patched, or tampered bodies stand out.

use std::collections::{BTreeMap, BTreeSet};

use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_sleigh::runtime::DecodedFlowKind;
use serde::Serialize;

use crate::analysis::call_leads::canonical_import_name;
use crate::analysis::callgraph::{CallGraph, NamedCallGraphView};
use crate::analysis::control_flow_facts::function_control_flow_facts_batch;
use crate::analysis::string_xrefs::analyze_string_xrefs;
use crate::analysis::xref_index::resolve_enclosing_function;
use crate::analysis::xrefs::XrefDatabase;

use super::ir::{Expr, ExprKind, Function, Language, Stmt, Unit};

/// Minimum length for extracted string literals used in cross-matching.
const MIN_MATCH_STRING_LEN: usize = 4;
/// Fallback extent (in bytes) when associating xrefs with a function whose
/// recorded size is zero (matches the call-graph convention).
const ENCLOSING_FALLBACK_RANGE: u64 = 0x40;
/// Minimum structural score (in basis points, 0..=10_000) required to accept
/// a symbol-less match.
const MIN_STRUCTURAL_SCORE_BPS: u32 = 3_500;
/// Gap (in basis points) below which a runner-up candidate marks a match as
/// ambiguous.
const AMBIGUITY_MARGIN_BPS: u32 = 800;
/// Maximum runner-up candidates recorded per matched function.
const MAX_TOP_CANDIDATES: usize = 3;

/// Integer constants inside this range are generic loop counters/flags and
/// carry too little signal to distinguish functions.
const TRIVIAL_CONST_ABS: i64 = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FunctionFeatureSummary {
    pub callees: Vec<String>,
    pub strings: Vec<String>,
    pub constants: Vec<i64>,
    pub branches: usize,
    pub loops: usize,
    pub calls: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param_count: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FeatureDelta {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added_callees: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed_callees: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added_strings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed_strings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added_constants: Vec<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed_constants: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_delta: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_delta: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_delta: Option<i64>,
}

impl FeatureDelta {
    pub fn is_empty(&self) -> bool {
        self.added_callees.is_empty()
            && self.removed_callees.is_empty()
            && self.added_strings.is_empty()
            && self.removed_strings.is_empty()
            && self.added_constants.is_empty()
            && self.removed_constants.is_empty()
            && self.branch_delta.unwrap_or(0) == 0
            && self.loop_delta.unwrap_or(0) == 0
            && self.call_delta.unwrap_or(0) == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    Symbol,
    Structural,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchStatus {
    ExactFeatures,
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchCandidate {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Similarity score in basis points (`0..=10_000`).
    pub score_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionMatch {
    pub source_file: String,
    pub source_name: String,
    pub source_line: u32,
    pub binary_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_name: Option<String>,
    pub match_kind: MatchKind,
    pub status: MatchStatus,
    pub score_bps: u32,
    pub ambiguous: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_candidates: Vec<MatchCandidate>,
    pub delta: FeatureDelta,
    pub source_features: FunctionFeatureSummary,
    pub binary_features: FunctionFeatureSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmatchedSourceFunction {
    pub file: String,
    pub name: String,
    pub line: u32,
    pub features: FunctionFeatureSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmatchedBinaryFunction {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub is_stripped: bool,
    pub features: FunctionFeatureSummary,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FunctionMatchSummary {
    pub matched: usize,
    pub symbol_matched: usize,
    pub structural_matched: usize,
    pub changed: usize,
    pub source_only: usize,
    pub binary_only: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FunctionMatchReport {
    pub matched: Vec<FunctionMatch>,
    pub source_only: Vec<UnmatchedSourceFunction>,
    pub binary_only: Vec<UnmatchedBinaryFunction>,
    pub summary: FunctionMatchSummary,
}

/// Source-side extracted function record used by matching and diffing.
#[derive(Debug, Clone)]
pub struct SourceFunctionRecord {
    pub file: String,
    pub name: String,
    pub plain_name: String,
    pub line: u32,
    pub language: Language,
    pub features: FunctionFeatureSummary,
    pub call_counts: BTreeMap<String, usize>,
}

/// Binary-side extracted function record used by matching and diffing.
#[derive(Debug, Clone)]
pub struct BinaryFunctionRecord {
    pub address: u64,
    pub name: Option<String>,
    pub is_stripped: bool,
    pub features: FunctionFeatureSummary,
    pub call_counts: BTreeMap<String, usize>,
}

/// Extract structural features for every function across `units`.
pub fn extract_source_functions(units: &[Unit]) -> Vec<SourceFunctionRecord> {
    let mut out = Vec::new();
    for unit in units {
        for function in &unit.functions {
            let (features, call_counts) = extract_source_features(function, unit.language);
            out.push(SourceFunctionRecord {
                file: unit.path.clone(),
                name: function.name.clone(),
                plain_name: function.plain_name().to_string(),
                line: function.span.start_line,
                language: unit.language,
                features,
                call_counts,
            });
        }
    }
    out.sort_by(|a, b| (&a.file, a.line, &a.name).cmp(&(&b.file, b.line, &b.name)));
    out
}

/// Extract structural features for one parsed source function.
pub fn extract_source_features(
    function: &Function,
    language: Language,
) -> (FunctionFeatureSummary, BTreeMap<String, usize>) {
    let mut callees = BTreeSet::new();
    let mut strings = BTreeSet::new();
    let mut constants = BTreeSet::new();
    let mut call_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut branches = 0usize;
    let mut loops = 0usize;
    let mut calls = 0usize;

    for stmt in &function.body {
        walk_stmt(
            stmt,
            language,
            &mut callees,
            &mut strings,
            &mut constants,
            &mut call_counts,
            &mut branches,
            &mut loops,
            &mut calls,
        );
    }

    (
        FunctionFeatureSummary {
            callees: callees.into_iter().collect(),
            strings: strings.into_iter().collect(),
            constants: constants.into_iter().collect(),
            branches,
            loops,
            calls,
            param_count: Some(function.params.len()),
        },
        call_counts,
    )
}

/// Extract structural features for every non-import function in `binary`.
pub fn extract_binary_functions(binary: &LoadedBinary) -> Vec<BinaryFunctionRecord> {
    let xref_db = XrefDatabase::build_from_binary(binary);
    let callgraph = CallGraph::build_from_binary_xrefs(binary, &xref_db, ENCLOSING_FALLBACK_RANGE);
    let named = NamedCallGraphView::from_binary(&callgraph, binary, None);
    let string_xrefs = analyze_string_xrefs(binary, MIN_MATCH_STRING_LEN);

    let mut dedup_by_addr: BTreeMap<u64, FunctionInfo> = BTreeMap::new();
    for func in binary.functions.iter().filter(|func| !func.is_import) {
        dedup_by_addr
            .entry(func.address)
            .and_modify(|existing| {
                let existing_stripped =
                    existing.name.is_empty() || is_synthetic_binary_name(&existing.name);
                let new_stripped = func.name.is_empty() || is_synthetic_binary_name(&func.name);
                if (existing_stripped && !new_stripped)
                    || (existing_stripped == new_stripped && func.size > existing.size)
                {
                    *existing = func.clone();
                }
            })
            .or_insert_with(|| func.clone());
    }
    let sorted_funcs: Vec<FunctionInfo> = dedup_by_addr.into_values().collect();

    // Map string literals to enclosing functions using string xref sources.
    let mut strings_by_func: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for entry in &string_xrefs.strings {
        if entry.xrefs.is_empty() {
            continue;
        }
        let normalized = normalize_match_string(&entry.string.content);
        if normalized.len() < MIN_MATCH_STRING_LEN {
            continue;
        }
        for xref in &entry.xrefs {
            if let Some(func_addr) =
                resolve_enclosing_function(&sorted_funcs, xref.from_addr, ENCLOSING_FALLBACK_RANGE)
            {
                strings_by_func
                    .entry(func_addr)
                    .or_default()
                    .insert(normalized.clone());
            }
        }
    }

    // Count conditional branch xrefs per function directly (ControlFlowFacts
    // omits fallthrough edges, so out-degree >= 2 misses standard `jcc` nodes).
    let mut cond_branches_by_func: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for xref in xref_db.iter() {
        if xref.flow_kind == Some(DecodedFlowKind::ConditionalJump)
            && let Some(func_addr) =
                resolve_enclosing_function(&sorted_funcs, xref.from_addr, ENCLOSING_FALLBACK_RANGE)
        {
            cond_branches_by_func
                .entry(func_addr)
                .or_default()
                .insert(xref.from_addr);
        }
    }

    // Batch CFG facts for loop summaries (and fallback branch counts).
    let func_addrs: Vec<u64> = sorted_funcs.iter().map(|func| func.address).collect();
    let cfg_by_func: BTreeMap<u64, (usize, usize)> =
        function_control_flow_facts_batch(binary, &func_addrs, 0x1000)
            .into_iter()
            .map(|facts| {
                let (edge_branches, loops) =
                    summarize_cfg_edges(facts.function_address, &facts.flow_edges);
                let cond_branches = cond_branches_by_func
                    .get(&facts.function_address)
                    .map_or(0, BTreeSet::len);
                let branches = cond_branches.max(edge_branches);
                (facts.function_address, (branches, loops))
            })
            .collect();

    let mut out = Vec::with_capacity(sorted_funcs.len());
    for func in &sorted_funcs {
        let mut callees = BTreeSet::new();
        let mut call_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut calls = 0usize;
        for edge in callgraph
            .callees_of(func.address)
            .iter()
            .chain(callgraph.tail_callees_of(func.address).iter())
        {
            calls += edge.count;
            if let Some(raw_name) = named.name_at(edge.addr) {
                let canonical = normalize_symbol_name(raw_name);
                if !canonical.is_empty() {
                    callees.insert(canonical.clone());
                    *call_counts.entry(canonical).or_default() += edge.count;
                }
            }
        }
        let strings = strings_by_func
            .remove(&func.address)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let (branches, loops) = cfg_by_func.get(&func.address).copied().unwrap_or((0, 0));
        let is_stripped = func.name.is_empty() || is_synthetic_binary_name(&func.name);
        let display_name = if func.name.is_empty() {
            None
        } else {
            Some(func.name.clone())
        };
        out.push(BinaryFunctionRecord {
            address: func.address,
            name: display_name,
            is_stripped,
            features: FunctionFeatureSummary {
                callees: callees.into_iter().collect(),
                strings,
                constants: Vec::new(),
                branches,
                loops,
                calls,
                param_count: None,
            },
            call_counts,
        });
    }
    out
}

/// Match source functions to binary functions using symbol names first and
/// structural feature similarity for remaining (e.g. stripped) functions.
pub fn match_functions(
    source_funcs: &[SourceFunctionRecord],
    binary_funcs: &[BinaryFunctionRecord],
) -> FunctionMatchReport {
    let mut matched = Vec::new();
    let mut used_source = BTreeSet::new();
    let mut used_binary = BTreeSet::new();

    // Index binary functions by normalized name for exact symbol matching.
    let mut bin_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, bfunc) in binary_funcs.iter().enumerate() {
        if bfunc.is_stripped {
            continue;
        }
        if let Some(name) = &bfunc.name {
            bin_by_name
                .entry(normalize_symbol_name(name))
                .or_default()
                .push(idx);
        }
    }

    // Pass 1: exact normalized symbol matches.
    for (s_idx, sfunc) in source_funcs.iter().enumerate() {
        let keys = [
            normalize_symbol_name(&sfunc.name),
            normalize_symbol_name(&sfunc.plain_name),
        ];
        let mut found = None;
        for key in &keys {
            if key.is_empty() {
                continue;
            }
            if let Some(indices) = bin_by_name.get(key)
                && let Some(&b_idx) = indices.iter().find(|&&idx| !used_binary.contains(&idx))
            {
                found = Some(b_idx);
                break;
            }
        }
        if let Some(b_idx) = found {
            used_source.insert(s_idx);
            used_binary.insert(b_idx);
            let bfunc = &binary_funcs[b_idx];
            let score = feature_similarity_bps(&sfunc.features, &bfunc.features);
            let delta = compute_delta(&sfunc.features, &bfunc.features);
            let status = if delta.is_empty() {
                MatchStatus::ExactFeatures
            } else {
                MatchStatus::Changed
            };
            matched.push(FunctionMatch {
                source_file: sfunc.file.clone(),
                source_name: sfunc.name.clone(),
                source_line: sfunc.line,
                binary_address: format!("0x{:x}", bfunc.address),
                binary_name: bfunc.name.clone(),
                match_kind: MatchKind::Symbol,
                status,
                score_bps: score,
                ambiguous: false,
                top_candidates: Vec::new(),
                delta,
                source_features: sfunc.features.clone(),
                binary_features: bfunc.features.clone(),
            });
        }
    }

    // Pass 2: greedy deterministic structural matching on unmatched pairs.
    let mut scored_pairs: Vec<(u32, usize, usize)> = Vec::new();
    for (s_idx, sfunc) in source_funcs.iter().enumerate() {
        if used_source.contains(&s_idx) {
            continue;
        }
        if !has_discriminating_features(&sfunc.features) {
            continue;
        }
        for (b_idx, bfunc) in binary_funcs.iter().enumerate() {
            if used_binary.contains(&b_idx) {
                continue;
            }
            if !has_discriminating_features(&bfunc.features) {
                continue;
            }
            let score = feature_similarity_bps(&sfunc.features, &bfunc.features);
            if score >= MIN_STRUCTURAL_SCORE_BPS {
                scored_pairs.push((score, s_idx, b_idx));
            }
        }
    }
    scored_pairs.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| source_funcs[a.1].file.cmp(&source_funcs[b.1].file))
            .then_with(|| source_funcs[a.1].name.cmp(&source_funcs[b.1].name))
            .then_with(|| binary_funcs[a.2].address.cmp(&binary_funcs[b.2].address))
    });

    // Keep per-source candidate lists before greedily consuming pairs.
    let mut candidates_by_source: BTreeMap<usize, Vec<(u32, usize)>> = BTreeMap::new();
    for &(score, s_idx, b_idx) in &scored_pairs {
        candidates_by_source
            .entry(s_idx)
            .or_default()
            .push((score, b_idx));
    }

    for &(score, s_idx, b_idx) in &scored_pairs {
        if used_source.contains(&s_idx) || used_binary.contains(&b_idx) {
            continue;
        }
        used_source.insert(s_idx);
        used_binary.insert(b_idx);
        let sfunc = &source_funcs[s_idx];
        let bfunc = &binary_funcs[b_idx];
        let delta = compute_delta(&sfunc.features, &bfunc.features);
        let status = if delta.is_empty() {
            MatchStatus::ExactFeatures
        } else {
            MatchStatus::Changed
        };
        let mut ambiguous = false;
        let mut top_candidates = Vec::new();
        if let Some(cands) = candidates_by_source.get(&s_idx) {
            if let Some(&(second_score, _)) = cands.get(1)
                && score.saturating_sub(second_score) < AMBIGUITY_MARGIN_BPS
            {
                ambiguous = true;
            }
            for &(cand_score, cand_b_idx) in cands.iter().take(MAX_TOP_CANDIDATES) {
                let cand = &binary_funcs[cand_b_idx];
                top_candidates.push(MatchCandidate {
                    address: format!("0x{:x}", cand.address),
                    name: cand.name.clone(),
                    score_bps: cand_score,
                });
            }
        }
        matched.push(FunctionMatch {
            source_file: sfunc.file.clone(),
            source_name: sfunc.name.clone(),
            source_line: sfunc.line,
            binary_address: format!("0x{:x}", bfunc.address),
            binary_name: bfunc.name.clone(),
            match_kind: MatchKind::Structural,
            status,
            score_bps: score,
            ambiguous,
            top_candidates,
            delta,
            source_features: sfunc.features.clone(),
            binary_features: bfunc.features.clone(),
        });
    }

    matched.sort_by(|a, b| {
        (
            &a.source_file,
            a.source_line,
            &a.source_name,
            &a.binary_address,
        )
            .cmp(&(
                &b.source_file,
                b.source_line,
                &b.source_name,
                &b.binary_address,
            ))
    });

    let source_only: Vec<UnmatchedSourceFunction> = source_funcs
        .iter()
        .enumerate()
        .filter(|(idx, _)| !used_source.contains(idx))
        .map(|(_, sfunc)| UnmatchedSourceFunction {
            file: sfunc.file.clone(),
            name: sfunc.name.clone(),
            line: sfunc.line,
            features: sfunc.features.clone(),
        })
        .collect();

    let binary_only: Vec<UnmatchedBinaryFunction> = binary_funcs
        .iter()
        .enumerate()
        .filter(|(idx, _)| !used_binary.contains(idx))
        .map(|(_, bfunc)| UnmatchedBinaryFunction {
            address: format!("0x{:x}", bfunc.address),
            name: bfunc.name.clone(),
            is_stripped: bfunc.is_stripped,
            features: bfunc.features.clone(),
        })
        .collect();

    let summary = FunctionMatchSummary {
        matched: matched.len(),
        symbol_matched: matched
            .iter()
            .filter(|m| m.match_kind == MatchKind::Symbol)
            .count(),
        structural_matched: matched
            .iter()
            .filter(|m| m.match_kind == MatchKind::Structural)
            .count(),
        changed: matched
            .iter()
            .filter(|m| m.status == MatchStatus::Changed)
            .count(),
        source_only: source_only.len(),
        binary_only: binary_only.len(),
    };

    FunctionMatchReport {
        matched,
        source_only,
        binary_only,
        summary,
    }
}

/// Normalize a string literal for cross-matching (compilers rewrite
/// `printf("msg\n")` to `puts("msg")`, dropping trailing line terminators).
pub fn normalize_match_string(text: &str) -> String {
    text.trim_end_matches(['\r', '\n']).to_string()
}

/// Normalize a symbol or source function name for cross-matching.
pub fn normalize_symbol_name(raw: &str) -> String {
    let last = raw
        .rsplit("->")
        .next()
        .unwrap_or(raw)
        .rsplit('.')
        .next()
        .unwrap_or(raw)
        .rsplit("::")
        .next()
        .unwrap_or(raw);
    canonical_import_name(last).to_string()
}

/// Compute a deterministic similarity score in basis points (`0..=10_000`)
/// over callees (weight 45), strings (weight 35), constants (weight 10), and
/// CFG shape (weight 10). Only feature families present on at least one side
/// contribute to the denominator.
pub fn feature_similarity_bps(
    source: &FunctionFeatureSummary,
    binary: &FunctionFeatureSummary,
) -> u32 {
    let mut weighted_sum: u64 = 0;
    let mut weight_total: u64 = 0;

    if !source.callees.is_empty() || !binary.callees.is_empty() {
        weighted_sum += u64::from(jaccard_bps_str(&source.callees, &binary.callees)) * 45;
        weight_total += 45;
    }
    if !source.strings.is_empty() || !binary.strings.is_empty() {
        weighted_sum += u64::from(jaccard_bps_str(&source.strings, &binary.strings)) * 35;
        weight_total += 35;
    }
    // Constants are only compared when both sides have extracted constants
    // (binary constant extraction may be omitted when unavailable).
    if !source.constants.is_empty() && !binary.constants.is_empty() {
        weighted_sum += u64::from(jaccard_bps_i64(&source.constants, &binary.constants)) * 10;
        weight_total += 10;
    }
    if source.branches > 0
        || binary.branches > 0
        || source.loops > 0
        || binary.loops > 0
        || source.calls > 0
        || binary.calls > 0
    {
        let branch_sim = ratio_sim_bps(source.branches, binary.branches);
        let loop_sim = ratio_sim_bps(source.loops, binary.loops);
        let call_sim = ratio_sim_bps(source.calls, binary.calls);
        let cfg_sim = (u64::from(branch_sim) + u64::from(loop_sim) + u64::from(call_sim)) / 3;
        weighted_sum += cfg_sim * 10;
        weight_total += 10;
    }

    if weight_total == 0 {
        return 0;
    }
    (weighted_sum / weight_total) as u32
}

pub fn compute_delta(
    source: &FunctionFeatureSummary,
    binary: &FunctionFeatureSummary,
) -> FeatureDelta {
    let s_callees: BTreeSet<&str> = source.callees.iter().map(String::as_str).collect();
    let b_callees: BTreeSet<&str> = binary.callees.iter().map(String::as_str).collect();
    let s_strings: BTreeSet<&str> = source.strings.iter().map(String::as_str).collect();
    let b_strings: BTreeSet<&str> = binary.strings.iter().map(String::as_str).collect();

    let added_callees = b_callees
        .difference(&s_callees)
        .map(|s| (*s).to_string())
        .collect();
    let removed_callees = s_callees
        .difference(&b_callees)
        .map(|s| (*s).to_string())
        .collect();
    let added_strings = b_strings
        .difference(&s_strings)
        .map(|s| (*s).to_string())
        .collect();
    let removed_strings = s_strings
        .difference(&b_strings)
        .map(|s| (*s).to_string())
        .collect();

    let (added_constants, removed_constants) =
        if !source.constants.is_empty() && !binary.constants.is_empty() {
            let s_consts: BTreeSet<i64> = source.constants.iter().copied().collect();
            let b_consts: BTreeSet<i64> = binary.constants.iter().copied().collect();
            (
                b_consts.difference(&s_consts).copied().collect(),
                s_consts.difference(&b_consts).copied().collect(),
            )
        } else {
            (Vec::new(), Vec::new())
        };

    let branch_delta = non_zero_delta(binary.branches, source.branches);
    let loop_delta = non_zero_delta(binary.loops, source.loops);
    let call_delta = non_zero_delta(binary.calls, source.calls);

    FeatureDelta {
        added_callees,
        removed_callees,
        added_strings,
        removed_strings,
        added_constants,
        removed_constants,
        branch_delta,
        loop_delta,
        call_delta,
    }
}

fn non_zero_delta(binary: usize, source: usize) -> Option<i64> {
    let delta = binary as i64 - source as i64;
    if delta == 0 { None } else { Some(delta) }
}

fn has_discriminating_features(features: &FunctionFeatureSummary) -> bool {
    !features.callees.is_empty() || !features.strings.is_empty() || !features.constants.is_empty()
}

fn jaccard_bps_str(a: &[String], b: &[String]) -> u32 {
    let sa: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    let sb: BTreeSet<&str> = b.iter().map(String::as_str).collect();
    let union = sa.union(&sb).count();
    if union == 0 {
        return 10_000;
    }
    let inter = sa.intersection(&sb).count();
    ((inter as u64 * 10_000) / union as u64) as u32
}

fn jaccard_bps_i64(a: &[i64], b: &[i64]) -> u32 {
    let sa: BTreeSet<i64> = a.iter().copied().collect();
    let sb: BTreeSet<i64> = b.iter().copied().collect();
    let union = sa.union(&sb).count();
    if union == 0 {
        return 10_000;
    }
    let inter = sa.intersection(&sb).count();
    ((inter as u64 * 10_000) / union as u64) as u32
}

fn ratio_sim_bps(a: usize, b: usize) -> u32 {
    let hi = a.max(b);
    if hi == 0 {
        return 10_000;
    }
    let lo = a.min(b);
    ((lo as u64 * 10_000) / hi as u64) as u32
}

fn is_synthetic_binary_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    for prefix in ["sub_", "fcn.", "func_", "fun_"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}

/// Count branch nodes (out-degree >= 2) and back-edges via deterministic DFS.
fn summarize_cfg_edges(entry: u64, edges: &[(u64, u64)]) -> (usize, usize) {
    let mut adj: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for &(src, dst) in edges {
        adj.entry(src).or_default().push(dst);
    }
    for targets in adj.values_mut() {
        targets.sort_unstable();
        targets.dedup();
    }
    let branches = adj.values().filter(|targets| targets.len() >= 2).count();
    let mut state: BTreeMap<u64, u8> = BTreeMap::new(); // 0=unvisited, 1=stack, 2=done
    let mut loops = 0usize;
    let mut stack: Vec<(u64, usize)> = Vec::new();
    state.insert(entry, 1);
    stack.push((entry, 0));
    while let Some((node, idx)) = stack.pop() {
        let targets = adj.get(&node).map(Vec::as_slice).unwrap_or(&[]);
        if idx < targets.len() {
            stack.push((node, idx + 1));
            let next = targets[idx];
            match state.get(&next).copied().unwrap_or(0) {
                0 => {
                    state.insert(next, 1);
                    stack.push((next, 0));
                }
                1 => {
                    loops += 1;
                }
                _ => {}
            }
        } else {
            state.insert(node, 2);
        }
    }
    (branches, loops)
}

#[allow(clippy::too_many_arguments)]
fn walk_stmt(
    stmt: &Stmt,
    language: Language,
    callees: &mut BTreeSet<String>,
    strings: &mut BTreeSet<String>,
    constants: &mut BTreeSet<i64>,
    call_counts: &mut BTreeMap<String, usize>,
    branches: &mut usize,
    loops: &mut usize,
    calls: &mut usize,
) {
    match stmt {
        Stmt::Block(items) => {
            for item in items {
                walk_stmt(
                    item,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    branches,
                    loops,
                    calls,
                );
            }
        }
        Stmt::Decl { init, .. } => {
            if let Some(init) = init {
                walk_expr(
                    init,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    calls,
                );
            }
        }
        Stmt::Assign { target, value, .. } => {
            walk_expr(
                target,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_expr(
                value,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
        }
        Stmt::Expr { expr, .. } => walk_expr(
            expr,
            language,
            callees,
            strings,
            constants,
            call_counts,
            calls,
        ),
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                walk_expr(
                    value,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    calls,
                );
            }
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
            ..
        } => {
            *branches += 1;
            walk_expr(
                cond,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_stmt(
                then_branch,
                language,
                callees,
                strings,
                constants,
                call_counts,
                branches,
                loops,
                calls,
            );
            if let Some(else_branch) = else_branch {
                walk_stmt(
                    else_branch,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    branches,
                    loops,
                    calls,
                );
            }
        }
        Stmt::While { cond, body, .. } => {
            *loops += 1;
            walk_expr(
                cond,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_stmt(
                body,
                language,
                callees,
                strings,
                constants,
                call_counts,
                branches,
                loops,
                calls,
            );
        }
        Stmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            *loops += 1;
            if let Some(init) = init {
                walk_stmt(
                    init,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    branches,
                    loops,
                    calls,
                );
            }
            if let Some(cond) = cond {
                walk_expr(
                    cond,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    calls,
                );
            }
            if let Some(update) = update {
                walk_stmt(
                    update,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    branches,
                    loops,
                    calls,
                );
            }
            walk_stmt(
                body,
                language,
                callees,
                strings,
                constants,
                call_counts,
                branches,
                loops,
                calls,
            );
        }
        Stmt::Switch { expr, body, .. } => {
            *branches += 1;
            walk_expr(
                expr,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_stmt(
                body,
                language,
                callees,
                strings,
                constants,
                call_counts,
                branches,
                loops,
                calls,
            );
        }
        Stmt::Break(_) | Stmt::Continue(_) | Stmt::Empty(_) | Stmt::Unparsed(_) => {}
    }
}

fn walk_expr(
    expr: &Expr,
    language: Language,
    callees: &mut BTreeSet<String>,
    strings: &mut BTreeSet<String>,
    constants: &mut BTreeSet<i64>,
    call_counts: &mut BTreeMap<String, usize>,
    calls: &mut usize,
) {
    match &expr.kind {
        ExprKind::StringLiteral(text) => {
            let normalized = normalize_match_string(text);
            if normalized.len() >= MIN_MATCH_STRING_LEN {
                strings.insert(normalized);
            }
        }
        ExprKind::Number(value) => {
            if value.saturating_abs() > TRIVIAL_CONST_ABS {
                constants.insert(*value);
            }
        }
        ExprKind::Call {
            callee,
            args,
            receiver,
        } => {
            *calls += 1;
            let norm = if language == Language::Python {
                normalize_symbol_name(&callee.to_ascii_lowercase())
            } else {
                normalize_symbol_name(callee)
            };
            if !norm.is_empty() {
                callees.insert(norm.clone());
                *call_counts.entry(norm).or_default() += 1;
            }
            if let Some(receiver) = receiver {
                walk_expr(
                    receiver,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    calls,
                );
            }
            for arg in args {
                walk_expr(
                    arg,
                    language,
                    callees,
                    strings,
                    constants,
                    call_counts,
                    calls,
                );
            }
        }
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => {
            walk_expr(
                expr,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
        }
        ExprKind::Binary { left, right, .. } => {
            walk_expr(
                left,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_expr(
                right,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
        }
        ExprKind::Member { base, .. } => {
            walk_expr(
                base,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
        }
        ExprKind::Index { base, index } => {
            walk_expr(
                base,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_expr(
                index,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
        }
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            walk_expr(
                cond,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_expr(
                then_expr,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
            walk_expr(
                else_expr,
                language,
                callees,
                strings,
                constants,
                call_counts,
                calls,
            );
        }
        ExprKind::InterpolatedString(_)
        | ExprKind::CharLiteral(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Ident(_)
        | ExprKind::Unknown => {}
    }
}
