//! Executable-section xref scanning shared by the flow projection and full index.

use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, InstructionReuse,
    PackedContextOverride, RuntimeSleighFrontend,
};

/// What the executable-section scan covered.
#[derive(Debug, Default)]
pub(super) struct CodeScanCoverage {
    /// Sections decoded end to end with no undecodable bytes.
    pub(super) completed: usize,
    /// One reason per section that was not.
    pub(super) omitted: Vec<XrefOmissionReason>,
    /// Stretches of executable bytes the sweep stepped over undecoded.
    pub(super) undecoded_ranges: usize,
    pub(super) undecoded_bytes: u64,
}

use super::{OPERAND_INDEX_MNEMONIC, Xref, XrefType};
use crate::analysis::xref_coverage::XrefOmissionReason;

/// Project calls and jumps from the same executable-section decode as the xref index.
pub(in crate::analysis) fn visit_code_flow_xrefs(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    visit: impl FnMut(Xref),
) {
    visit_code_flow_xrefs_reusing(binary, frontend, None, visit);
}

/// [`visit_code_flow_xrefs`], taking already-lifted instructions from `reuse`
/// where it holds them. The xrefs are the same.
pub(in crate::analysis) fn visit_code_flow_xrefs_reusing(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    reuse: Option<&InstructionReuse>,
    mut visit: impl FnMut(Xref),
) {
    scan_executable_code_reusing(binary, frontend, reuse, |instruction| {
        visit_instruction_xrefs(&instruction, None, &mut visit);
    });
}

pub(super) fn scan_executable_code(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    visit: impl FnMut(DecodedInstruction),
) -> CodeScanCoverage {
    scan_executable_code_reusing(binary, frontend, None, visit)
}

fn scan_executable_code_reusing(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    reuse: Option<&InstructionReuse>,
    mut visit: impl FnMut(DecodedInstruction),
) -> CodeScanCoverage {
    let mut coverage = CodeScanCoverage::default();
    for section in binary.executable_sections() {
        if section.file_size == 0 {
            continue;
        }
        let Some(code) = usize::try_from(section.file_offset)
            .ok()
            .and_then(|start| {
                usize::try_from(section.file_size)
                    .ok()
                    .and_then(|sz| start.checked_add(sz))
                    .map(|end| (start, end))
            })
            .and_then(|(start, end)| binary.data.as_slice().get(start..end))
        else {
            coverage
                .omitted
                .push(XrefOmissionReason::SectionBytesUnavailable);
            continue;
        };
        let address_state = frontend.normalize_low_bit_code_address(section.virtual_address);
        let base_addr = address_state.address;
        let context_override = crate::analysis::decode_context_for_address(
            binary,
            frontend,
            section.virtual_address,
            address_state.context_override,
        );
        decode_code(
            frontend,
            code,
            base_addr,
            context_override,
            reuse,
            &mut visit,
            &mut coverage,
        );
    }
    coverage
}

/// Sweep one section, resyncing past bytes nothing decodes from: an ARM
/// literal pool after a function must not end the scan of every function
/// after it. The bytes stepped over are counted, not guessed at.
fn decode_code(
    frontend: &RuntimeSleighFrontend,
    code: &[u8],
    base_addr: u64,
    context_override: Option<PackedContextOverride>,
    reuse: Option<&InstructionReuse>,
    visit: &mut impl FnMut(DecodedInstruction),
    coverage: &mut CodeScanCoverage,
) {
    let Ok(sweep) = frontend.decode_window_resyncing(code, base_addr, context_override, reuse)
    else {
        coverage
            .omitted
            .push(XrefOmissionReason::InstructionDecodeFailed);
        return;
    };
    if sweep.instructions.is_empty() && !code.is_empty() {
        coverage
            .omitted
            .push(XrefOmissionReason::InstructionDecodeFailed);
    } else if sweep.undecoded.is_empty() {
        coverage.completed += 1;
    } else {
        coverage
            .omitted
            .push(XrefOmissionReason::UndecodedExecutableRanges);
    }
    coverage.undecoded_ranges += sweep.undecoded.len();
    coverage.undecoded_bytes += sweep
        .undecoded
        .iter()
        .map(|range| range.length)
        .sum::<u64>();
    sweep.instructions.into_iter().for_each(visit);
}

pub(super) fn visit_instruction_xrefs(
    instruction: &DecodedInstruction,
    mapped: Option<&[(u64, u64)]>,
    mut visit: impl FnMut(Xref),
) {
    let mut emitted_direct_target = false;
    for reference in &instruction.references {
        let xref_type = xref_type_from_sleigh_kind(reference.kind);
        let is_flow = matches!(xref_type, XrefType::Call | XrefType::Jump);
        // Keep data references into any mapped section, including .rodata and .data.
        if !is_flow
            && !mapped.is_some_and(|ranges| {
                ranges
                    .iter()
                    .any(|(start, end)| (*start..*end).contains(&reference.target))
            })
        {
            continue;
        }
        emitted_direct_target |= is_flow && Some(reference.target) == instruction.direct_target;
        visit(Xref {
            from_addr: instruction.address,
            to_addr: reference.target,
            xref_type,
            operand_index: usize_to_operand_index(reference.operand_index),
            sleigh_kind: Some(reference.kind),
            flow_kind: is_flow.then_some(instruction.flow_kind),
        });
    }

    if let Some(target) = instruction.direct_target
        && !emitted_direct_target
    {
        let xref_type = match instruction.flow_kind {
            DecodedFlowKind::Call => XrefType::Call,
            DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => XrefType::Jump,
            _ => return,
        };
        visit(Xref {
            from_addr: instruction.address,
            to_addr: target,
            xref_type,
            operand_index: OPERAND_INDEX_MNEMONIC,
            sleigh_kind: None,
            flow_kind: Some(instruction.flow_kind),
        });
    }
}

#[inline]
fn xref_type_from_sleigh_kind(kind: DecodedReferenceKind) -> XrefType {
    match kind {
        DecodedReferenceKind::CallTarget => XrefType::Call,
        DecodedReferenceKind::BranchTarget => XrefType::Jump,
        DecodedReferenceKind::MemoryAddress
        | DecodedReferenceKind::ImmediateAddress
        | DecodedReferenceKind::RipRelativeAddress => XrefType::Data,
    }
}

#[inline]
fn usize_to_operand_index(op: usize) -> i32 {
    i32::try_from(op).unwrap_or(i32::MAX)
}
