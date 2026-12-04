use fission_loader::LoadedBinary;
use fission_pcode_ir::PcodeOpcode;
use fission_sleigh::runtime::{
    DecodeContract, DecodeMemoryContext, DecodedFlowKind, DecodedInstruction, DecodedReferenceKind,
    RuntimeSleighFrontend,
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
    let inst_addr = instruction.address;

    match instruction.flow_kind {
        DecodedFlowKind::Call => {
            if let Some(target) = instruction.direct_target {
                call_targets.push(normalize_target(binary, target));
            }
        }
        DecodedFlowKind::Jump => {
            if let Some(target) = instruction.direct_target {
                let norm_target = normalize_target(binary, target);
                let distance = if inst_addr > norm_target {
                    inst_addr - norm_target
                } else {
                    norm_target - inst_addr
                };
                let is_long_or_cross =
                    distance > 512 || !same_section(binary, inst_addr, norm_target);
                if inst_addr != norm_target {
                    jump_edges.push((inst_addr, norm_target));
                }
                if is_long_or_cross {
                    jump_targets.push(norm_target);
                }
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
                let norm_target = normalize_target(binary, reference.target);
                if instruction.flow_kind == DecodedFlowKind::Jump {
                    let distance = if inst_addr > norm_target {
                        inst_addr - norm_target
                    } else {
                        norm_target - inst_addr
                    };
                    let is_long_or_cross =
                        distance > 512 || !same_section(binary, inst_addr, norm_target);
                    if inst_addr != norm_target {
                        jump_edges.push((inst_addr, norm_target));
                    }
                    if is_long_or_cross {
                        jump_targets.push(norm_target);
                    }
                }
            }
            DecodedReferenceKind::RipRelativeAddress => match instruction.flow_kind {
                DecodedFlowKind::Call => {
                    call_targets.push(normalize_target(binary, reference.target));
                }
                DecodedFlowKind::Jump => {
                    let norm_target = normalize_target(binary, reference.target);
                    let distance = if inst_addr > norm_target {
                        inst_addr - norm_target
                    } else {
                        norm_target - inst_addr
                    };
                    let is_long_or_cross =
                        distance > 512 || !same_section(binary, inst_addr, norm_target);
                    if inst_addr != norm_target {
                        jump_edges.push((inst_addr, norm_target));
                    }
                    if is_long_or_cross {
                        jump_targets.push(norm_target);
                    }
                }
                DecodedFlowKind::ConditionalJump => {}
                DecodedFlowKind::None if instruction.mnemonic.eq_ignore_ascii_case("jmp") => {
                    let norm_target = normalize_target(binary, reference.target);
                    let distance = if inst_addr > norm_target {
                        inst_addr - norm_target
                    } else {
                        norm_target - inst_addr
                    };
                    let is_long_or_cross =
                        distance > 512 || !same_section(binary, inst_addr, norm_target);
                    if inst_addr != norm_target {
                        jump_edges.push((inst_addr, norm_target));
                    }
                    if is_long_or_cross {
                        jump_targets.push(norm_target);
                    }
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

    let decoded_target = instruction
        .direct_target
        .into_iter()
        .chain(
            instruction
                .references
                .iter()
                .map(|reference| reference.target),
        )
        .map(|target| normalize_target(binary, target))
        .find(|target| binary.iat_symbols.contains_key(target));
    if decoded_target.is_some() {
        return decoded_target;
    }
    // An absolute slot (`jmp dword ptr [0x...]` in a 32-bit image) decodes as
    // a bare immediate with no reference, because a jump's immediate is not
    // taken for a branch target. The slot is still exact in the lifted
    // p-code, where the jump reads a RAM-space varnode.
    let length = instruction.length;
    indirect_jump_ram_slot(frontend, address, bytes.get(..length)?, context)
        .map(|slot| normalize_target(binary, slot))
        .filter(|slot| binary.iat_symbols.contains_key(slot))
}

/// The RAM address a lone indirect jump reads its destination from.
///
/// Lifts just this one instruction and accepts a `BRANCHIND` whose input is a
/// fixed RAM-space location. Nothing else is read: a register, a `LOAD`
/// through a computed pointer or a constant yields `None`.
fn indirect_jump_ram_slot(
    frontend: &RuntimeSleighFrontend,
    address: u64,
    instruction_bytes: &[u8],
    context: Option<fission_sleigh::runtime::PackedContextOverride>,
) -> Option<u64> {
    let ram = frontend
        .compiled_frontend()?
        .sla_spaces
        .values()
        .find(|space| space.name.eq_ignore_ascii_case("ram"))?;
    let unit = u64::from(ram.word_size);
    if unit == 0 {
        return None;
    }
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            instruction_bytes,
            address,
            DecodeContract::strict_function(1),
            &DecodeMemoryContext::default(),
            context,
        )
        .ok()?;
    lifted
        .function
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .filter(|op| op.opcode == PcodeOpcode::BranchInd && op.address == address)
        .find_map(|op| {
            let slot = op.inputs.first()?;
            (!slot.is_constant && slot.space_id == ram.index)
                .then(|| slot.offset.checked_mul(unit))
                .flatten()
        })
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
