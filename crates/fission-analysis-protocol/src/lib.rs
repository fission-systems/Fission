//! Result shapes that `fission_cli` prints as JSON (`list`, `callgraph`,
//! `disasm`).
//!
//! This crate deliberately contains no loader, decompiler, or filesystem
//! dependencies, so the shapes can be shared without pulling in analysis code.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// A function entry returned by `list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnEntry {
    /// Address of the function.
    pub addr: u64,
    /// Name of the function.
    pub name: String,
    /// Whether the function is an import.
    pub is_import: bool,
    /// Whether the function is an export.
    pub is_export: bool,
    /// Whether the function is a thunk.
    pub is_thunk: bool,
    /// Size of the function.
    pub size: u64,
    /// Calling convention of the function, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calling_convention: Option<String>,
    /// Return type of the function, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    /// Parameter types of the function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameter_types: Vec<String>,
    /// Source of the function's symbol, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_source: Option<String>,
}

/// Response containing discovered functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionsResponse {
    /// Discovered functions.
    pub functions: Vec<FnEntry>,
    /// Always `false` from the CLI, which finishes discovery before printing.
    /// Kept so `list --json` keeps the key it has always carried.
    #[serde(default)]
    pub analyzing: bool,
}

/// How a [`CallGraphEdge`] transfers control.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallGraphEdgeKind {
    /// A call instruction.
    #[default]
    Call,
    /// An unconditional jump to the entry of another function.
    TailCall,
}

/// An edge in the call graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphEdge {
    /// Address of the caller.
    pub caller_addr: u64,
    /// Address of the called function.
    pub callee_addr: u64,
    /// Address of the call instruction.
    #[serde(default)]
    pub call_site: u64,
    /// Whether the call is indirect.
    #[serde(default)]
    pub is_indirect: bool,
    /// Call or tail call; absent in older payloads, which only had calls.
    #[serde(default)]
    pub kind: CallGraphEdgeKind,
}

/// A function in the call graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphNode {
    /// Address of the function.
    pub address: u64,
    /// Name of the function.
    pub name: String,
    /// Number of functions that call this one.
    pub caller_count: usize,
    /// Number of functions this one calls.
    pub callee_count: usize,
}

/// The call graph result shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphResponse {
    /// The functions in the graph.
    pub nodes: Vec<CallGraphNode>,
    /// The call edges between functions.
    #[serde(default)]
    pub edges: Vec<CallGraphEdge>,
    /// Total number of call sites in the graph.
    pub total_call_sites: usize,
}

/// One disassembled instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmRow {
    /// Address of the instruction.
    pub address: u64,
    /// The instruction bytes, hex-encoded.
    pub bytes_hex: String,
    /// Disassembly text for the instruction.
    pub text: String,
    /// Optional target address referenced by the instruction.
    pub target_addr: Option<u64>,
    /// What the addresses in this instruction name -- an import's symbol, a
    /// function's name, the string at that address. Without it a listing shows
    /// `call 0x140002870` and leaves the reader to look it up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refers_to: Option<String>,
}

/// Response containing disassembled instruction rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmResponse {
    /// Disassembled instruction rows.
    pub rows: Vec<DisasmRow>,
}

/// Schema identifier for indirect targets views.
pub const INDIRECT_TARGETS_SCHEMA: &str = "fission-indirect-targets-v1";

/// Whether the targets listed for a site are all it can reach.
///
/// There is one answer: neither a static lift nor observed runs establish that
/// no other target exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSetCompleteness {
    /// The target set is open (not proven complete).
    Open,
}

/// A function's indirect calls and jumps with every candidate target and where
/// each came from (`evidence explain --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndirectTargetsView {
    /// Schema identifier for this view.
    pub schema: String,
    /// Content digest of the analysed image.
    pub image: String,
    /// Address of the function analysed.
    pub function_address: u64,
    /// Name of the function, if known.
    pub function_name: Option<String>,
    /// Indirect call and jump sites in the function.
    pub sites: Vec<IndirectSite>,
    /// Claims about this function that do not apply to the image as it is.
    pub excluded: Vec<ExcludedEvidence>,
    /// Claims in the ledger about other images.
    pub other_image_claims: usize,
    /// Why the static lift holds only part of the function, when it does:
    /// sites in the missing part are not listed as `in_static_lift`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_lift: Option<String>,
}

/// Kind of indirect transfer site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndirectSiteKind {
    /// An indirect call site.
    Call,
    /// An indirect jump site.
    Jump,
}

/// An indirect call or jump site with candidate targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndirectSite {
    /// Address of the indirect transfer site.
    pub address: u64,
    pub kind: IndirectSiteKind,
    /// `false` when only evidence names this site: the default lift of the
    /// function did not reach an indirect transfer there.
    pub in_static_lift: bool,
    pub target_set: TargetSetCompleteness,
    /// Targets the lift itself connected (for example a recovered jump table).
    pub static_candidates: Vec<StaticCandidate>,
    pub observed_candidates: Vec<ObservedCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticCandidate {
    pub address: u64,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetAttribution {
    /// Validated code of the analysed image.
    Image,
    /// Code that existed only in a run: generated, or patched at run time.
    RuntimeCode,
    /// Code of another image.
    OtherImage,
    /// An address that could not be attributed to code.
    Unattributed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedCandidate {
    pub attribution: TargetAttribution,
    /// For `image`, the address in the analysed image; otherwise the address as
    /// observed in its run, which means nothing outside it.
    pub address: u64,
    /// Function entered at `address`, for `image` targets only.
    pub name: Option<String>,
    /// Why the target is not image code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub observations: Vec<Observation>,
}

/// One claim behind a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub evidence_id: String,
    pub source: String,
    pub verification: String,
    pub producer: String,
    pub producer_version: String,
    pub run: Option<String>,
    /// Process the observation was made in, if recorded.
    pub process: Option<u32>,
    /// Thread the observation was made on, if recorded.
    pub thread: Option<u32>,
    /// Epoch of the observation, if recorded.
    pub epoch: Option<u64>,
    /// Artifact records the claim was read from, as `schema digest#record`.
    pub artifacts: Vec<String>,
    /// Assumptions the observation depends on.
    pub assumptions: Vec<String>,
}

/// A claim about a function that does not apply to the image as it is
/// (listed in `IndirectTargetsView::excluded`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedEvidence {
    /// Identifier of the excluded claim.
    pub evidence_id: String,
    /// Address of the site the claim is about.
    pub site_address: u64,
    /// Why the claim does not apply.
    pub reason: String,
}

/// What `evidence import` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceImport {
    /// Claims in the evidence file afterwards.
    pub claims: usize,
    /// Traces included in the import result.
    pub traces: Vec<EvidenceImportedTrace>,
}

/// Summary of one trace included in an evidence import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceImportedTrace {
    /// Path of the trace file that was imported.
    pub trace: String,
    /// Run the trace was recorded in.
    pub run: String,
    /// Claims from the trace that were new to the evidence file.
    pub added: usize,
    /// Claims from the trace that the evidence file already held.
    pub duplicate: usize,
    /// Transfer sites in the trace that could not be attributed to the image
    /// or to runtime code; no claim is made for them.
    pub unattributed_sites: usize,
    /// Whether the trace recorded every transfer up to the guest's exit.
    pub complete: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_kind_defaults_to_call_and_serializes_snake_case() {
        let old: CallGraphEdge =
            serde_json::from_str(r#"{"caller_addr":1,"callee_addr":2}"#).unwrap();
        assert_eq!(old.kind, CallGraphEdgeKind::Call);
        let tail = CallGraphEdge {
            kind: CallGraphEdgeKind::TailCall,
            ..old
        };
        let json = serde_json::to_value(&tail).unwrap();
        assert_eq!(json["kind"], "tail_call");
    }

    #[test]
    fn callgraph_contract_includes_edges_and_roundtrips() {
        let resp = CallGraphResponse {
            nodes: vec![
                CallGraphNode {
                    address: 0x1000,
                    name: "main".to_string(),
                    caller_count: 0,
                    callee_count: 1,
                },
                CallGraphNode {
                    address: 0x2000,
                    name: "helper".to_string(),
                    caller_count: 1,
                    callee_count: 0,
                },
            ],
            edges: vec![CallGraphEdge {
                caller_addr: 0x1000,
                callee_addr: 0x2000,
                call_site: 0x1020,
                is_indirect: false,
                kind: Default::default(),
            }],
            total_call_sites: 1,
        };

        let json = serde_json::to_string(&resp).expect("serialize callgraph");
        let decoded: CallGraphResponse =
            serde_json::from_str(&json).expect("deserialize callgraph");
        assert_eq!(decoded, resp);
        assert_eq!(decoded.edges.len(), 1);
        assert_eq!(decoded.edges[0].call_site, 0x1020);

        // Backwards compatibility test: edges field omitted in older JSON
        let legacy_json = r#"{"nodes":[],"total_call_sites":0}"#;
        let legacy: CallGraphResponse =
            serde_json::from_str(legacy_json).expect("deserialize legacy callgraph");
        assert!(legacy.edges.is_empty());
    }

    #[test]
    fn fn_entry_includes_signatures_and_provenance() {
        let entry = FnEntry {
            addr: 0x401000,
            name: "calculate".to_string(),
            is_import: false,
            is_export: true,
            is_thunk: false,
            size: 48,
            calling_convention: Some("cdecl".to_string()),
            return_type: Some("int".to_string()),
            parameter_types: vec!["int".to_string(), "char*".to_string()],
            symbol_source: Some("export".to_string()),
        };

        let json = serde_json::to_string(&entry).expect("serialize fn_entry");
        let decoded: FnEntry = serde_json::from_str(&json).expect("deserialize fn_entry");
        assert_eq!(decoded, entry);

        // Backwards compatibility test: legacy JSON without prototype fields
        let legacy_json = r#"{"addr":4198400,"name":"legacy","is_import":false,"is_export":false,"is_thunk":false,"size":16}"#;
        let legacy: FnEntry = serde_json::from_str(legacy_json).expect("deserialize legacy fn");
        assert_eq!(legacy.calling_convention, None);
        assert_eq!(legacy.return_type, None);
        assert!(legacy.parameter_types.is_empty());
    }
}
