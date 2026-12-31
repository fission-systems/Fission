//! Address-based evidence for auditing reconstruction coverage.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use fission_loader::{Confidence, FunctionInfo, LoadedBinary};
use fission_sleigh::runtime::{DecodedFlowKind, DecodedInstruction, RuntimeSleighFrontend};
use fission_util::hex::to_hex;
use serde::Serialize;

use super::function_discovery::targets::normalize_target;
use super::xref_coverage::{XrefLayerCoverage, XrefOmissionReason};
use super::xref_index::{XrefIndexBuilder, XrefKind, push_pcode_layer_with_coverage};
use super::xrefs::{
    pointer_sweep::{PointerSweepCoverage, PointerSweeper},
    scan_executable_code_with_gaps,
};
use super::{decode_context_for_address, function_discovery::ranges::runtime_load_spec_for};

const MAX_FUNCTION_BYTES: usize = 64 * 1024;
const MAX_DISASSEMBLY_INSTRUCTIONS: usize = 4096;

#[derive(Serialize)]
pub struct ReconstructionLedger {
    loaded_bytes_sha256: String,
    direct_call_gaps: Vec<DirectCallGap>,
    indirect_calls: Vec<IndirectCall>,
    data_pointers_into_code: Vec<CodePointer>,
    undecoded_ranges: Vec<DecodeGap>,
    indirect_analysis: XrefLayerCoverage,
    pointer_sections_scanned: usize,
    pointer_sections_omitted: usize,
    functions: Vec<FunctionEvidence>,
}

#[derive(Serialize)]
struct InstructionEvidence {
    address: u64,
    bytes_hex: String,
    disassembly: String,
}

impl From<&DecodedInstruction> for InstructionEvidence {
    fn from(inst: &DecodedInstruction) -> Self {
        Self {
            address: inst.address,
            bytes_hex: to_hex(&inst.bytes),
            disassembly: inst.instruction_text(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum TargetClassification {
    ExactEntry,
    InteriorOfSizedFunction,
    NoExactEntry,
    ImportSlot,
    OutsideExecutableCode,
}

#[derive(Serialize)]
struct TargetEvidence {
    address: u64,
    classification: TargetClassification,
    confidence: Confidence,
}

#[derive(Serialize)]
struct DirectCallGap {
    instruction: InstructionEvidence,
    target: TargetEvidence,
}

#[derive(Serialize)]
struct IndirectCall {
    address: u64,
    instruction: Option<InstructionEvidence>,
    /// Empty means the bounded analysis did not recover a target.
    value_set_candidates: Vec<TargetEvidence>,
}

#[derive(Serialize)]
struct CodePointer {
    source_address: u64,
    raw_pointer: u64,
    target: TargetEvidence,
}

#[derive(Serialize)]
struct DecodeGap {
    section: String,
    address: u64,
    length: u64,
    reason: XrefOmissionReason,
}

#[derive(Serialize)]
struct FunctionEvidence {
    address: u64,
    extent_size: Option<u64>,
    bytes_hex: Option<String>,
    disassembly: Vec<InstructionEvidence>,
    disassembly_covers_extent: bool,
    calling_convention: Option<String>,
    signature_evidence: Vec<SignatureEvidence>,
    verification_status: VerificationStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum VerificationStatus {
    Unverified,
}

#[derive(Serialize)]
struct SignatureEvidence {
    source: &'static str,
    return_type: Option<String>,
    parameter_types: Vec<String>,
}

/// Audit the discovered entry set against linear disassembly, aligned data
/// pointers and the existing bounded p-code value-set analysis.
pub fn reconstruction_ledger(binary: &LoadedBinary) -> anyhow::Result<ReconstructionLedger> {
    let load_spec = runtime_load_spec_for(binary)
        .ok_or_else(|| anyhow::anyhow!("no load specification for reconstruction evidence"))?;
    let frontend = RuntimeSleighFrontend::new_for_load_spec(load_spec)?;
    let targets = TargetLookup::new(binary);
    let (calls, undecoded_ranges) = scan_calls_and_gaps(&targets, &frontend);
    let (indirect_calls, indirect_analysis) =
        resolve_indirect_calls(&targets, &frontend, calls.indirect);
    let (data_pointers_into_code, pointer_coverage) = scan_code_pointers(&targets);
    let mut functions: Vec<_> = binary
        .functions
        .iter()
        .filter(|f| !f.is_import)
        .map(|f| function_evidence(binary, &frontend, f))
        .collect();
    functions.sort_by_key(|row| row.address);
    Ok(ReconstructionLedger {
        loaded_bytes_sha256: to_hex(&fission_util::sha256::sha256(binary.data.as_slice())),
        direct_call_gaps: calls.direct_gaps,
        indirect_calls,
        data_pointers_into_code,
        undecoded_ranges,
        indirect_analysis,
        pointer_sections_scanned: pointer_coverage.completed_sections,
        pointer_sections_omitted: pointer_coverage.omitted_sections,
        functions,
    })
}

struct TargetLookup<'a> {
    binary: &'a LoadedBinary,
    entries: HashSet<u64>,
    sized_ranges: Vec<(u64, u64)>,
}

impl<'a> TargetLookup<'a> {
    fn new(binary: &'a LoadedBinary) -> Self {
        let entries = binary
            .functions
            .iter()
            .filter(|f| !f.is_import)
            .map(|f| f.address)
            .collect();
        let mut sized_ranges: Vec<_> = binary
            .functions
            .iter()
            .filter(|f| !f.is_import && f.size > 0)
            .map(|f| (f.address, f.address.saturating_add(f.size)))
            .collect();
        sized_ranges.sort_unstable();
        // Prefix maxima keep an overlap from hiding an enclosing extent.
        let mut end = 0;
        for (_, range_end) in &mut sized_ranges {
            end = end.max(*range_end);
            *range_end = end;
        }
        Self {
            binary,
            entries,
            sized_ranges,
        }
    }

    fn describe(&self, raw_address: u64, confidence: Confidence) -> TargetEvidence {
        let address = normalize_target(self.binary, raw_address);
        TargetEvidence {
            address,
            classification: self.classify(address),
            confidence,
        }
    }

    fn classify(&self, address: u64) -> TargetClassification {
        if self.entries.contains(&address) {
            return TargetClassification::ExactEntry;
        }
        if self.binary.iat_symbols.contains_key(&address) {
            return TargetClassification::ImportSlot;
        }
        if self.binary.executable_section_containing(address).is_none() {
            return TargetClassification::OutsideExecutableCode;
        }
        let index = self
            .sized_ranges
            .partition_point(|&(start, _)| start < address);
        if index > 0 && address < self.sized_ranges[index - 1].1 {
            TargetClassification::InteriorOfSizedFunction
        } else {
            TargetClassification::NoExactEntry
        }
    }
}

#[derive(Default)]
struct SweptCalls {
    direct_gaps: Vec<DirectCallGap>,
    indirect: BTreeMap<u64, InstructionEvidence>,
}

impl SweptCalls {
    fn record(&mut self, lookup: &TargetLookup<'_>, inst: &DecodedInstruction) {
        if inst.flow_kind != DecodedFlowKind::Call {
            return;
        }
        let Some(address) = inst.direct_target else {
            self.indirect.insert(inst.address, inst.into());
            return;
        };
        let target = lookup.describe(address, Confidence::Medium);
        if !matches!(target.classification, TargetClassification::ExactEntry) {
            self.direct_gaps.push(DirectCallGap {
                instruction: inst.into(),
                target,
            });
        }
    }
}

fn scan_calls_and_gaps(
    lookup: &TargetLookup<'_>,
    frontend: &RuntimeSleighFrontend,
) -> (SweptCalls, Vec<DecodeGap>) {
    let mut calls = SweptCalls::default();
    let mut gaps = Vec::new();
    scan_executable_code_with_gaps(
        lookup.binary,
        frontend,
        None,
        |inst| calls.record(lookup, &inst),
        |section, address, length, reason| {
            gaps.push(DecodeGap {
                section: section.into(),
                address,
                length,
                reason,
            });
        },
    );
    calls
        .direct_gaps
        .sort_by_key(|row| (row.instruction.address, row.target.address));
    gaps.sort_by(|a, b| (a.address, &a.section).cmp(&(b.address, &b.section)));
    (calls, gaps)
}

fn resolve_indirect_calls(
    lookup: &TargetLookup<'_>,
    frontend: &RuntimeSleighFrontend,
    mut sites: BTreeMap<u64, InstructionEvidence>,
) -> (Vec<IndirectCall>, XrefLayerCoverage) {
    let binary = lookup.binary;
    let mut index = XrefIndexBuilder::new();
    let coverage = push_pcode_layer_with_coverage(&mut index, binary);
    let mut targets: BTreeMap<u64, BTreeSet<u64>> = sites
        .keys()
        .map(|&address| (address, BTreeSet::new()))
        .collect();
    let index = index.finish();
    let call_refs = index
        .refs
        .iter()
        .filter(|reference| reference.kind == XrefKind::Call);
    for reference in call_refs {
        if reference.evidence.pcode_op.as_deref() != Some("CALLIND") {
            continue;
        }
        if let Some(target) = reference.target.address {
            targets
                .entry(reference.source.address)
                .or_default()
                .insert(normalize_target(binary, target));
        }
    }
    let calls = targets
        .into_iter()
        .map(|(address, targets)| IndirectCall {
            address,
            instruction: sites
                .remove(&address)
                .or_else(|| decode_entry(binary, frontend, address)),
            value_set_candidates: targets
                .into_iter()
                .map(|target| lookup.describe(target, Confidence::Medium))
                .collect(),
        })
        .collect();
    (calls, coverage)
}

fn scan_code_pointers(lookup: &TargetLookup<'_>) -> (Vec<CodePointer>, PointerSweepCoverage) {
    let binary = lookup.binary;
    let scan = PointerSweeper::new(binary).sweep_with_coverage(binary);
    let mut pointers: Vec<_> = scan
        .xrefs
        .into_iter()
        .filter_map(|xref| {
            let target = lookup.describe(xref.to_addr, Confidence::Low);
            binary.executable_section_containing(target.address)?;
            Some(CodePointer {
                source_address: xref.from_addr,
                raw_pointer: xref.to_addr,
                target,
            })
        })
        .collect();
    pointers.sort_by_key(|row| (row.source_address, row.raw_pointer));
    (pointers, scan.coverage)
}

fn decode_entry(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
) -> Option<InstructionEvidence> {
    let bytes = binary.view_executable_bytes(address, 16)?;
    let context = decode_context_for_address(binary, frontend, address, None);
    let instructions = frontend
        .decode_window_with_context_override(bytes, address, 1, context)
        .ok()?;
    instructions.first().map(InstructionEvidence::from)
}

fn function_evidence(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    function: &FunctionInfo,
) -> FunctionEvidence {
    let address = function.address;
    let extent_size = (function.size > 0).then_some(function.size);
    let (bytes_hex, disassembly, disassembly_covers_extent) =
        function_disassembly(binary, frontend, address, extent_size).unwrap_or_default();
    FunctionEvidence {
        address,
        extent_size,
        bytes_hex,
        disassembly,
        disassembly_covers_extent,
        // A compiler specification is a program-level ABI assumption. A
        // particular function's calling convention still requires evidence.
        calling_convention: None,
        signature_evidence: signature_evidence(binary, address),
        verification_status: VerificationStatus::Unverified,
    }
}

fn function_disassembly(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
    extent_size: Option<u64>,
) -> Option<(Option<String>, Vec<InstructionEvidence>, bool)> {
    let size = extent_size.map_or(16, |size| size.min(MAX_FUNCTION_BYTES as u64) as usize);
    let bytes = binary.view_executable_bytes(address, size)?;
    let context = decode_context_for_address(binary, frontend, address, None);
    let limit = if extent_size.is_some() {
        MAX_DISASSEMBLY_INSTRUCTIONS
    } else {
        1
    };
    let instructions = frontend
        .decode_window_with_context_override(bytes, address, limit, context)
        .unwrap_or_default();
    let decoded_bytes = instructions.iter().map(|i| i.length as u64).sum::<u64>();
    let evidence_size = if extent_size.is_some() {
        bytes.len()
    } else {
        decoded_bytes as usize
    };
    Some((
        Some(to_hex(&bytes[..evidence_size])),
        instructions.iter().map(InstructionEvidence::from).collect(),
        extent_size == Some(decoded_bytes),
    ))
}

fn signature_evidence(binary: &LoadedBinary, address: u64) -> Vec<SignatureEvidence> {
    let user = binary
        .user_signatures
        .get(&address)
        .map(|signature| SignatureEvidence {
            source: "user",
            return_type: signature.return_type.clone(),
            parameter_types: signature.param_types.clone(),
        });
    let debug = [
        ("dwarf", binary.dwarf_functions.get(&address)),
        ("pdb", binary.pdb_functions.get(&address)),
    ]
    .into_iter()
    .filter_map(|(source, signature)| {
        let signature = signature?;
        Some(SignatureEvidence {
            source,
            return_type: signature.return_type.clone(),
            parameter_types: signature
                .params
                .iter()
                .map(|param| param.type_name.clone())
                .collect(),
        })
    });
    user.into_iter().chain(debug).collect()
}
