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

/// Every address an image maps, as sorted, disjoint ranges, so a data
/// reference can be judged by whether it lands *in the binary* rather than by
/// whether it lands in the code section being decoded.
pub(super) struct MappedRanges(Vec<(u64, u64)>);

impl MappedRanges {
    pub(super) fn from_binary(binary: &LoadedBinary) -> Self {
        Self::from_ranges(
            binary
                .sections
                .iter()
                .filter(|section| section.is_addressable())
                .filter_map(|section| {
                    let size = section.virtual_size.max(section.file_size);
                    let end = section.virtual_address.checked_add(size)?;
                    (size > 0).then_some((section.virtual_address, end))
                })
                .collect(),
        )
    }

    /// Sort and coalesce half-open `(start, end)` ranges. Coalescing keeps
    /// membership: an address is in the result exactly when it is in one of
    /// the inputs.
    fn from_ranges(mut ranges: Vec<(u64, u64)>) -> Self {
        ranges.retain(|&(start, end)| start < end);
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self(merged)
    }

    fn contains(&self, address: u64) -> bool {
        let after = self.0.partition_point(|&(start, _)| start <= address);
        after
            .checked_sub(1)
            .is_some_and(|index| address < self.0[index].1)
    }
}

pub(super) fn visit_instruction_xrefs(
    instruction: &DecodedInstruction,
    mapped: Option<&MappedRanges>,
    mut visit: impl FnMut(Xref),
) {
    let mut emitted_direct_target = false;
    for reference in &instruction.references {
        let xref_type = xref_type_from_sleigh_kind(reference.kind);
        let is_flow = matches!(xref_type, XrefType::Call | XrefType::Jump);
        // Keep data references into any mapped section, including .rodata and .data.
        if !is_flow && !mapped.is_some_and(|ranges| ranges.contains(reference.target)) {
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

#[cfg(test)]
mod tests {
    use super::MappedRanges;

    /// Membership must match a linear scan of the raw ranges, including for
    /// unsorted, overlapping, adjacent and empty ones.
    #[test]
    fn mapped_ranges_match_a_linear_scan_of_the_raw_ranges() {
        let raw = vec![
            (0x8000, 0x9000),
            (0x1000, 0x2000),
            (0x1800, 0x2400),
            (0x2400, 0x2500),
            (0x4000, 0x4000),
            (0x4000, 0x4100),
            (0x4080, 0x40c0),
        ];
        let mapped = MappedRanges::from_ranges(raw.clone());
        for probe in 0x0..0xa000u64 {
            let expected = raw
                .iter()
                .any(|(start, end)| (*start..*end).contains(&probe));
            assert_eq!(mapped.contains(probe), expected, "probe=0x{probe:x}");
        }
        assert!(!MappedRanges::from_ranges(Vec::new()).contains(0));
    }
}
