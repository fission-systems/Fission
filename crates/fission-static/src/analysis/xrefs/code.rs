//! Executable-section xref scanning shared by the flow projection and full index.

use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, InstructionReuse,
    PackedContextOverride, RuntimeSleighFrontend,
};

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
) -> (usize, Vec<XrefOmissionReason>) {
    scan_executable_code_reusing(binary, frontend, None, visit)
}

fn scan_executable_code_reusing(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    reuse: Option<&InstructionReuse>,
    mut visit: impl FnMut(DecodedInstruction),
) -> (usize, Vec<XrefOmissionReason>) {
    let mut completed = 0;
    let mut omitted = Vec::new();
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
            omitted.push(XrefOmissionReason::SectionBytesUnavailable);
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
        if let Some(reason) = decode_code(
            frontend,
            code,
            base_addr,
            context_override,
            reuse,
            &mut visit,
        ) {
            omitted.push(reason);
        } else {
            completed += 1;
        }
    }
    (completed, omitted)
}

fn decode_code(
    frontend: &RuntimeSleighFrontend,
    code: &[u8],
    base_addr: u64,
    context_override: Option<PackedContextOverride>,
    reuse: Option<&InstructionReuse>,
    visit: &mut impl FnMut(DecodedInstruction),
) -> Option<XrefOmissionReason> {
    let decode_result = if context_override.is_some() {
        frontend.decode_window_reusing(code, base_addr, usize::MAX, context_override, reuse)
    } else {
        frontend.decode_window_parallel_reusing(code, base_addr, reuse)
    };
    let Ok(instructions) = decode_result else {
        return Some(XrefOmissionReason::InstructionDecodeFailed);
    };
    let decoded_bytes = instructions
        .iter()
        .map(|instruction| usize::from(instruction.length))
        .sum::<usize>();
    let omission = if decoded_bytes < code.len() {
        Some(if instructions.is_empty() {
            XrefOmissionReason::InstructionDecodeFailed
        } else {
            XrefOmissionReason::UndecodedExecutableTail
        })
    } else {
        None
    };

    instructions.into_iter().for_each(visit);
    omission
}

pub(super) fn visit_instruction_xrefs(
    instruction: &DecodedInstruction,
    mapped: Option<&[(u64, u64)]>,
    visit: impl FnMut(Xref),
) {
    visit_instruction_xrefs_with(
        instruction,
        |target| {
            mapped.is_some_and(|ranges| {
                ranges
                    .iter()
                    .any(|(start, end)| (*start..*end).contains(&target))
            })
        },
        visit,
    );
}

pub(super) fn visit_instruction_xrefs_sorted(
    instruction: &DecodedInstruction,
    sorted_mapped: &[(u64, u64)],
    visit: impl FnMut(Xref),
) {
    visit_instruction_xrefs_with(
        instruction,
        |target| is_target_in_sorted_ranges(target, sorted_mapped),
        visit,
    );
}

#[inline]
fn is_target_in_sorted_ranges(target: u64, sorted_mapped: &[(u64, u64)]) -> bool {
    let idx = sorted_mapped.partition_point(|&(start, _)| start <= target);
    idx.checked_sub(1)
        .is_some_and(|i| target < sorted_mapped[i].1)
}

fn visit_instruction_xrefs_with(
    instruction: &DecodedInstruction,
    is_mapped: impl Fn(u64) -> bool,
    mut visit: impl FnMut(Xref),
) {
    let mut emitted_direct_target = false;
    for reference in &instruction.references {
        let xref_type = xref_type_from_sleigh_kind(reference.kind);
        let is_flow = matches!(xref_type, XrefType::Call | XrefType::Jump);
        // Keep data references into any mapped section, including .rodata and .data.
        if !is_flow && !is_mapped(reference.target) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_mapped_range_lookup_matches_linear_scan() {
        let sorted = [(0x1000, 0x2000), (0x4000, 0x4100), (0x8000, 0x9000)];
        for probe in [
            0x0, 0x0fff, 0x1000, 0x1fff, 0x2000, 0x3fff, 0x4000, 0x40ff, 0x4100, 0x8500, 0x9000,
        ] {
            let expected = sorted.iter().any(|(s, e)| (*s..*e).contains(&probe));
            assert_eq!(
                is_target_in_sorted_ranges(probe, &sorted),
                expected,
                "probe=0x{probe:x}"
            );
        }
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
