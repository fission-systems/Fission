//! L1: Source ↔ binary finding and call-site diff.
//!
//! Compares source SAST findings and call counts against binary SAST findings
//! and call-graph call counts using the L2 [`FunctionMatchReport`] mapping so
//! stripped binaries also participate. Every item lands in one of three
//! buckets: `matched`, `source_only`, or `binary_only`, with a factual reason
//! string describing what differed.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::matcher::{
    BinaryFunctionRecord, FunctionMatchReport, SourceFunctionRecord, normalize_symbol_name,
};
use super::model::{CheckResult, ResultLocation};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchedFinding {
    pub check: String,
    pub cwe: String,
    pub sink: String,
    pub slots: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_function: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_function: Option<String>,
    pub source_location: ResultLocation,
    pub binary_location: ResultLocation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmatchedFinding {
    pub check: String,
    pub cwe: String,
    pub sink: String,
    pub slots: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub location: ResultLocation,
    /// Factual reason why no counterpart matched (never a speculative verdict).
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallDiffEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_function: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_name: Option<String>,
    pub callee: String,
    pub source_count: usize,
    pub binary_count: usize,
    pub status: CallDiffStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDiffStatus {
    Matched,
    SourceOnly,
    BinaryOnly,
    CountChanged,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FindingDiffSummary {
    pub matched: usize,
    pub source_only: usize,
    pub binary_only: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CallDiffSummary {
    pub matched: usize,
    pub source_only: usize,
    pub binary_only: usize,
    pub count_changed: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SourceBinaryDiff {
    pub findings_matched: Vec<MatchedFinding>,
    pub findings_source_only: Vec<UnmatchedFinding>,
    pub findings_binary_only: Vec<UnmatchedFinding>,
    pub findings_summary: FindingDiffSummary,
    pub calls: Vec<CallDiffEntry>,
    pub calls_summary: CallDiffSummary,
}

/// Build the L1 finding + call-site diff from source findings, binary
/// findings, L2 function matches, and extracted per-function call counts.
pub fn diff_source_and_binary(
    source_results: &[CheckResult],
    binary_results: &[CheckResult],
    matches: &FunctionMatchReport,
    source_funcs: &[SourceFunctionRecord],
    binary_funcs: &[BinaryFunctionRecord],
) -> SourceBinaryDiff {
    // Map normalized binary address -> matched source function name, and vice
    // versa, so findings pair across stripped binaries too.
    let mut bin_addr_to_src: BTreeMap<String, String> = BTreeMap::new();
    let mut src_to_bin_addr: BTreeMap<String, String> = BTreeMap::new();
    let mut src_name_to_bin_addr: BTreeMap<String, String> = BTreeMap::new();
    for m in &matches.matched {
        let key = format!("{}:{}", m.source_file, m.source_name);
        bin_addr_to_src.insert(m.binary_address.clone(), m.source_name.clone());
        src_to_bin_addr.insert(key, m.binary_address.clone());
        src_name_to_bin_addr.insert(m.source_name.clone(), m.binary_address.clone());
        src_name_to_bin_addr.insert(
            normalize_symbol_name(&m.source_name),
            m.binary_address.clone(),
        );
    }

    // Group binary findings by (canonical_fn_key, check, sink, slots).
    let mut bin_buckets: BTreeMap<(String, String, String, Vec<usize>), Vec<usize>> =
        BTreeMap::new();
    for (idx, res) in binary_results.iter().enumerate() {
        let fn_key = binary_fn_key(res, &bin_addr_to_src);
        bin_buckets
            .entry((
                fn_key,
                res.check.clone(),
                res.sink.clone(),
                res.slots.clone(),
            ))
            .or_default()
            .push(idx);
    }

    // Group source-side known callees per matched binary address for reasons.
    let mut src_callees_by_bin: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut bin_callees_by_addr: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for sfunc in source_funcs {
        let key = format!("{}:{}", sfunc.file, sfunc.name);
        if let Some(addr) = src_to_bin_addr.get(&key) {
            src_callees_by_bin
                .entry(addr.clone())
                .or_default()
                .extend(sfunc.features.callees.iter().cloned());
        }
    }
    for bfunc in binary_funcs {
        bin_callees_by_addr.insert(
            format!("0x{:x}", bfunc.address),
            bfunc.features.callees.iter().cloned().collect(),
        );
    }

    let mut matched_findings = Vec::new();
    let mut source_only = Vec::new();
    let mut consumed_binary = BTreeSet::new();

    for sres in source_results {
        let fn_key = source_fn_key(sres, &src_to_bin_addr, &src_name_to_bin_addr);
        let bucket_key = (
            fn_key.clone(),
            sres.check.clone(),
            sres.sink.clone(),
            sres.slots.clone(),
        );
        let matched_idx = bin_buckets.get_mut(&bucket_key).and_then(|indices| {
            let pos = indices
                .iter()
                .position(|idx| !consumed_binary.contains(idx))?;
            Some(indices.remove(pos))
        });
        if let Some(b_idx) = matched_idx {
            consumed_binary.insert(b_idx);
            let bres = &binary_results[b_idx];
            matched_findings.push(MatchedFinding {
                check: sres.check.clone(),
                cwe: sres.cwe.clone(),
                sink: sres.sink.clone(),
                slots: sres.slots.clone(),
                source_function: sres.function.clone(),
                binary_function: bres.function.clone(),
                source_location: sres.location.clone(),
                binary_location: bres.location.clone(),
            });
        } else {
            let reason = explain_source_only(
                sres,
                &src_to_bin_addr,
                &src_name_to_bin_addr,
                &bin_callees_by_addr,
                binary_results,
            );
            source_only.push(UnmatchedFinding {
                check: sres.check.clone(),
                cwe: sres.cwe.clone(),
                sink: sres.sink.clone(),
                slots: sres.slots.clone(),
                function: sres.function.clone(),
                location: sres.location.clone(),
                reason,
            });
        }
    }

    let mut binary_only = Vec::new();
    for (idx, bres) in binary_results.iter().enumerate() {
        if consumed_binary.contains(&idx) {
            continue;
        }
        let reason =
            explain_binary_only(bres, &bin_addr_to_src, &src_callees_by_bin, source_results);
        binary_only.push(UnmatchedFinding {
            check: bres.check.clone(),
            cwe: bres.cwe.clone(),
            sink: bres.sink.clone(),
            slots: bres.slots.clone(),
            function: bres.function.clone(),
            location: bres.location.clone(),
            reason,
        });
    }

    matched_findings.sort_by(|a, b| {
        (
            &a.source_location.file,
            a.source_location.line,
            &a.binary_location.address,
            &a.check,
            &a.sink,
        )
            .cmp(&(
                &b.source_location.file,
                b.source_location.line,
                &b.binary_location.address,
                &b.check,
                &b.sink,
            ))
    });
    source_only.sort_by(|a, b| {
        (&a.location.file, a.location.line, &a.check, &a.sink).cmp(&(
            &b.location.file,
            b.location.line,
            &b.check,
            &b.sink,
        ))
    });
    binary_only.sort_by(|a, b| {
        (&a.location.address, &a.check, &a.sink).cmp(&(&b.location.address, &b.check, &b.sink))
    });

    // Build call-site count diff across matched functions.
    let mut src_by_key: BTreeMap<(&str, &str), &SourceFunctionRecord> = BTreeMap::new();
    for sf in source_funcs {
        src_by_key.insert((sf.file.as_str(), sf.name.as_str()), sf);
    }
    let mut bin_by_addr: BTreeMap<String, &BinaryFunctionRecord> = BTreeMap::new();
    for bf in binary_funcs {
        bin_by_addr.insert(format!("0x{:x}", bf.address), bf);
    }

    let mut calls = Vec::new();
    for m in &matches.matched {
        let sf = src_by_key.get(&(m.source_file.as_str(), m.source_name.as_str()));
        let bf = bin_by_addr.get(&m.binary_address);
        let mut all_callees = BTreeSet::new();
        if let Some(sf) = sf {
            all_callees.extend(sf.call_counts.keys().cloned());
        }
        if let Some(bf) = bf {
            all_callees.extend(bf.call_counts.keys().cloned());
        }
        for callee in all_callees {
            let source_count = sf
                .and_then(|sf| sf.call_counts.get(&callee).copied())
                .unwrap_or(0);
            let binary_count = bf
                .and_then(|bf| bf.call_counts.get(&callee).copied())
                .unwrap_or(0);
            let (status, reason) = match (source_count, binary_count) {
                (s, b) if s == b => (CallDiffStatus::Matched, None),
                (_, 0) => (
                    CallDiffStatus::SourceOnly,
                    Some("call_not_found_in_binary (inlined, DCE, conditional compile, or alias)".to_string()),
                ),
                (0, _) => (
                    CallDiffStatus::BinaryOnly,
                    Some("call_not_found_in_source (macro expansion, compiler helper, or extra code)".to_string()),
                ),
                _ => (
                    CallDiffStatus::CountChanged,
                    Some(format!("source={source_count}, binary={binary_count}")),
                ),
            };
            calls.push(CallDiffEntry {
                source_function: Some(m.source_name.clone()),
                binary_address: Some(m.binary_address.clone()),
                binary_name: m.binary_name.clone(),
                callee,
                source_count,
                binary_count,
                status,
                reason,
            });
        }
    }

    calls.sort_by(|a, b| {
        (&a.source_function, &a.binary_address, &a.callee).cmp(&(
            &b.source_function,
            &b.binary_address,
            &b.callee,
        ))
    });

    let findings_summary = FindingDiffSummary {
        matched: matched_findings.len(),
        source_only: source_only.len(),
        binary_only: binary_only.len(),
    };
    let calls_summary = CallDiffSummary {
        matched: calls
            .iter()
            .filter(|c| c.status == CallDiffStatus::Matched)
            .count(),
        source_only: calls
            .iter()
            .filter(|c| c.status == CallDiffStatus::SourceOnly)
            .count(),
        binary_only: calls
            .iter()
            .filter(|c| c.status == CallDiffStatus::BinaryOnly)
            .count(),
        count_changed: calls
            .iter()
            .filter(|c| c.status == CallDiffStatus::CountChanged)
            .count(),
    };

    SourceBinaryDiff {
        findings_matched: matched_findings,
        findings_source_only: source_only,
        findings_binary_only: binary_only,
        findings_summary,
        calls,
        calls_summary,
    }
}

fn source_fn_key(
    result: &CheckResult,
    src_to_bin_addr: &BTreeMap<String, String>,
    src_name_to_bin_addr: &BTreeMap<String, String>,
) -> String {
    if let (Some(file), Some(name)) = (&result.location.file, &result.function) {
        let key = format!("{file}:{name}");
        if let Some(addr) = src_to_bin_addr.get(&key) {
            return addr.clone();
        }
    }
    if let Some(name) = &result.function {
        if let Some(addr) = src_name_to_bin_addr
            .get(name)
            .or_else(|| src_name_to_bin_addr.get(&normalize_symbol_name(name)))
        {
            return addr.clone();
        }
        return normalize_symbol_name(name);
    }
    String::new()
}

fn binary_fn_key(result: &CheckResult, bin_addr_to_src: &BTreeMap<String, String>) -> String {
    if let Some(fn_addr) = &result.location.function_address {
        if bin_addr_to_src.contains_key(fn_addr) {
            return fn_addr.clone();
        }
    }
    result
        .function
        .as_deref()
        .map(normalize_symbol_name)
        .unwrap_or_default()
}

fn explain_source_only(
    sres: &CheckResult,
    src_to_bin_addr: &BTreeMap<String, String>,
    src_name_to_bin_addr: &BTreeMap<String, String>,
    bin_callees_by_addr: &BTreeMap<String, BTreeSet<String>>,
    binary_results: &[CheckResult],
) -> String {
    let matched_addr = sres
        .location
        .file
        .as_ref()
        .zip(sres.function.as_ref())
        .and_then(|(file, name)| src_to_bin_addr.get(&format!("{file}:{name}")))
        .or_else(|| {
            sres.function.as_ref().and_then(|name| {
                src_name_to_bin_addr
                    .get(name)
                    .or_else(|| src_name_to_bin_addr.get(&normalize_symbol_name(name)))
            })
        });
    let Some(addr) = matched_addr else {
        return "function_not_matched_in_binary".to_string();
    };
    let same_fn_bin_results: Vec<_> = binary_results
        .iter()
        .filter(|b| b.location.function_address.as_deref() == Some(addr.as_str()))
        .collect();
    if same_fn_bin_results
        .iter()
        .any(|b| b.check == sres.check && b.sink == sres.sink && b.slots != sres.slots)
    {
        return "different_slots".to_string();
    }
    if bin_callees_by_addr
        .get(addr)
        .is_some_and(|callees| callees.contains(&sres.sink))
    {
        return "binary_call_present_but_check_did_not_fire".to_string();
    }
    "call_not_found_in_binary".to_string()
}

fn explain_binary_only(
    bres: &CheckResult,
    bin_addr_to_src: &BTreeMap<String, String>,
    src_callees_by_bin: &BTreeMap<String, BTreeSet<String>>,
    source_results: &[CheckResult],
) -> String {
    let Some(addr) = &bres.location.function_address else {
        return "function_not_matched_in_source".to_string();
    };
    let Some(src_name) = bin_addr_to_src.get(addr) else {
        return "function_not_matched_in_source".to_string();
    };
    if source_results.iter().any(|s| {
        s.function.as_deref() == Some(src_name.as_str())
            && s.check == bres.check
            && s.sink == bres.sink
            && s.slots != bres.slots
    }) {
        return "different_slots".to_string();
    }
    if src_callees_by_bin
        .get(addr)
        .is_some_and(|callees| callees.contains(&bres.sink))
    {
        return "source_call_present_but_check_did_not_fire".to_string();
    }
    "call_not_in_source".to_string()
}
