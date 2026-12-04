use fission_loader::LoadedBinary;
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, RuntimeSleighFrontend,
};

use super::coverage_decode::DecodeCache;
use super::thumb::decode_context_for_address;

pub(crate) fn normalize_target(binary: &LoadedBinary, target: u64) -> u64 {
    if binary.is_64bit {
        target
    } else {
        target & 0xffff_ffff
    }
}

/// Pre-sorted section range index eliminating repeated O(N_sections) sortedness
/// checks and linear scans when querying [`same_section`] in hot decode loops.
pub(super) struct SectionIndex {
    ranges: Vec<(u64, u64)>,
    overlapping: bool,
}

impl SectionIndex {
    pub(super) fn from_binary(binary: &LoadedBinary) -> Self {
        let mut ranges: Vec<(u64, u64)> = binary
            .sections
            .iter()
            .filter_map(|section| {
                let start = section.virtual_address;
                let end = start.saturating_add(section.virtual_size);
                (end > start).then_some((start, end))
            })
            .collect();
        ranges.sort_unstable_by_key(|&(start, end)| (start, end));
        let overlapping = ranges.windows(2).any(|w| w[0].1 > w[1].0);
        Self {
            ranges,
            overlapping,
        }
    }

    pub(super) fn same_section(&self, addr1: u64, addr2: u64) -> bool {
        if self.ranges.is_empty() {
            return false;
        }
        let idx = self.ranges.partition_point(|&(start, _)| start <= addr1);
        if idx == 0 {
            return false;
        }
        if !self.overlapping {
            let (start, end) = self.ranges[idx - 1];
            return addr1 < end && addr2 >= start && addr2 < end;
        }
        self.ranges[..idx]
            .iter()
            .any(|&(start, end)| addr1 >= start && addr1 < end && addr2 >= start && addr2 < end)
    }
}

pub(crate) fn same_section(binary: &LoadedBinary, addr1: u64, addr2: u64) -> bool {
    if binary.sections.is_empty() {
        return false;
    }
    if binary.sections.len() == 1 {
        let section = &binary.sections[0];
        let start = section.virtual_address;
        let end = start.saturating_add(section.virtual_size);
        return addr1 >= start && addr1 < end && addr2 >= start && addr2 < end;
    }

    // Fast path: check if binary sections are sorted by virtual_address.
    // PE/ELF/Mach-O sections are sorted by default.
    let is_sorted = binary
        .sections
        .windows(2)
        .all(|w| w[0].virtual_address <= w[1].virtual_address);
    if is_sorted {
        let idx1 = binary.sections.binary_search_by(|section| {
            let start = section.virtual_address;
            let end = start.saturating_add(section.virtual_size);
            if addr1 < start {
                std::cmp::Ordering::Greater
            } else if addr1 >= end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        });

        if let Ok(i1) = idx1 {
            let section = &binary.sections[i1];
            let start = section.virtual_address;
            let end = start.saturating_add(section.virtual_size);
            return addr2 >= start && addr2 < end;
        }
        return false;
    }

    // Fallback to sequential search if sections list is unsorted
    for section in &binary.sections {
        let start = section.virtual_address;
        let size = section.virtual_size;
        let end = start.saturating_add(size);
        if addr1 >= start && addr1 < end && addr2 >= start && addr2 < end {
            return true;
        }
    }
    false
}

/// Accumulate direct CFG targets from one decoded instruction (including PC-relative operands).
///
/// `jump_edges` receives (src_addr, dst_addr) pairs for unconditional far JMPs.
/// This enables G2 (SharedReturnAnalysis) which requires both src and dst to
/// determine whether a jump crosses a function boundary.
pub(crate) fn collect_instruction_targets(
    binary: &LoadedBinary,
    instruction: &DecodedInstruction,
    call_targets: &mut Vec<u64>,
    jump_targets: &mut Vec<u64>,
    jump_edges: &mut Vec<(u64, u64)>, // (src, dst) pairs for unconditional JMPs
) {
    collect_instruction_targets_with_sections(
        binary,
        None,
        instruction,
        call_targets,
        jump_targets,
        jump_edges,
    );
}

#[inline]
fn record_jump_target(
    binary: &LoadedBinary,
    sections: Option<&SectionIndex>,
    inst_addr: u64,
    raw_target: u64,
    jump_targets: &mut Vec<u64>,
    jump_edges: &mut Vec<(u64, u64)>,
) {
    let norm_target = normalize_target(binary, raw_target);
    let distance = inst_addr.abs_diff(norm_target);
    let is_long_or_cross = distance > 512
        || !sections.map_or_else(
            || same_section(binary, inst_addr, norm_target),
            |index| index.same_section(inst_addr, norm_target),
        );
    if inst_addr != norm_target {
        jump_edges.push((inst_addr, norm_target));
    }
    if is_long_or_cross {
        jump_targets.push(norm_target);
    }
}

pub(super) fn collect_instruction_targets_with_sections(
    binary: &LoadedBinary,
    sections: Option<&SectionIndex>,
    instruction: &DecodedInstruction,
    call_targets: &mut Vec<u64>,
    jump_targets: &mut Vec<u64>,
    jump_edges: &mut Vec<(u64, u64)>, // (src, dst) pairs for unconditional JMPs
) {
    let inst_addr = instruction.address;

    match instruction.flow_kind {
        DecodedFlowKind::Call => {
            if let Some(target) = instruction.direct_target {
                call_targets.push(normalize_target(binary, target));
            }
        }
        DecodedFlowKind::Jump => {
            if let Some(target) = instruction.direct_target {
                record_jump_target(
                    binary,
                    sections,
                    inst_addr,
                    target,
                    jump_targets,
                    jump_edges,
                );
            }
        }
        DecodedFlowKind::ConditionalJump => {}
        DecodedFlowKind::None
        | DecodedFlowKind::Return
        | DecodedFlowKind::Interrupt
        | DecodedFlowKind::Syscall => {}
    }

    for reference in &instruction.references {
        match reference.kind {
            DecodedReferenceKind::CallTarget => {
                call_targets.push(normalize_target(binary, reference.target));
            }
            DecodedReferenceKind::BranchTarget => {
                if instruction.flow_kind == DecodedFlowKind::Jump {
                    record_jump_target(
                        binary,
                        sections,
                        inst_addr,
                        reference.target,
                        jump_targets,
                        jump_edges,
                    );
                }
            }
            DecodedReferenceKind::RipRelativeAddress => match instruction.flow_kind {
                DecodedFlowKind::Call => {
                    call_targets.push(normalize_target(binary, reference.target));
                }
                DecodedFlowKind::Jump => {
                    record_jump_target(
                        binary,
                        sections,
                        inst_addr,
                        reference.target,
                        jump_targets,
                        jump_edges,
                    );
                }
                DecodedFlowKind::ConditionalJump => {}
                DecodedFlowKind::None if instruction.mnemonic.eq_ignore_ascii_case("jmp") => {
                    record_jump_target(
                        binary,
                        sections,
                        inst_addr,
                        reference.target,
                        jump_targets,
                        jump_edges,
                    );
                }
                _ => {}
            },
            DecodedReferenceKind::MemoryAddress | DecodedReferenceKind::ImmediateAddress => {}
        }
    }
}

pub(crate) fn discovery_candidate_targets(
    mut call_targets: Vec<u64>,
    _jump_targets: &[u64],
) -> Vec<u64> {
    // Jump targets are no longer blindly merged into call targets.
    // Jump targets reach discovery only through the scanners in discover.rs, which validate them.
    call_targets.sort_unstable();
    call_targets.dedup();
    call_targets
}

pub(super) fn terminal_import_thunk_target(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    address: u64,
    decodes: &DecodeCache,
) -> Option<u64> {
    let Some(bytes) = binary.view_bytes(address, 15) else {
        return None;
    };
    let context = decode_context_for_address(binary, frontend, address, None);
    // Every reference is read here, so the swept row (which keeps one) does
    // not serve; a few decodes per function, once each.
    let instruction = decodes.decode_one_checked(frontend, bytes, address, context)?;
    if instruction.flow_kind != DecodedFlowKind::Jump
        && !instruction.mnemonic.eq_ignore_ascii_case("jmp")
    {
        return None;
    }

    instruction
        .direct_target
        .into_iter()
        .chain(
            instruction
                .references
                .iter()
                .map(|reference| reference.target),
        )
        .map(|target| normalize_target(binary, target))
        .find(|target| binary.iat_symbols.contains_key(target))
}

pub(super) fn is_target_no_return(binary: &LoadedBinary, target: u64) -> bool {
    let fmt = fission_core::core::ghidra_no_return::binary_format_to_ghidra_format(&binary.format);
    let Some(fmt) = fmt else {
        return false;
    };
    let comp = binary.get_ghidra_compiler_id();
    let idx = fission_core::core::ghidra_no_return::ghidra_no_return_index();

    if let Some((name, lib)) =
        crate::analysis::control_flow_facts::resolve_call_target_name(binary, target)
    {
        if idx.is_no_return(fmt, comp.as_deref(), lib, &name) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    #[test]
    fn section_index_matches_same_section_for_unsorted_and_disjoint_sections() {
        let mut binary =
            LoadedBinaryBuilder::new("unit.bin".to_owned(), DataBuffer::Heap(vec![0u8; 0x3000]))
                .format("ELF")
                .image_base(0x1000)
                .is_64bit(true)
                .build()
                .expect("synthetic binary");
        binary.sections = vec![
            SectionInfo {
                name: ".data".to_owned(),
                virtual_address: 0x3000,
                virtual_size: 0x200,
                file_offset: 0,
                file_size: 0x200,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            },
            SectionInfo {
                name: ".text".to_owned(),
                virtual_address: 0x1000,
                virtual_size: 0x400,
                file_offset: 0,
                file_size: 0x400,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            },
        ];

        let index = SectionIndex::from_binary(&binary);
        for &(a, b) in &[
            (0x1000, 0x13ff),
            (0x1000, 0x1400),
            (0x1000, 0x3050),
            (0x3010, 0x31ff),
            (0x0fff, 0x1010),
        ] {
            assert_eq!(index.same_section(a, b), same_section(&binary, a, b));
        }
    }
}
