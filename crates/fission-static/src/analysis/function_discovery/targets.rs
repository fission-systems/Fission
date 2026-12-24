use fission_loader::LoadedBinary;
use fission_pcode_ir::space::{RUST_SLEIGH_UNIQUE_SPACE_ID, is_register_space_id};
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{
    DecodedFlowKind, DecodedInstruction, DecodedReferenceKind, PackedContextOverride,
    RuntimeSleighFrontend,
};
use rustc_hash::FxHashMap;

use crate::analysis::value_set::{AbstractValue, ValueSetAnalyzer, ValueState, VarnodeKey};

use super::coverage_decode::{COVERAGE_WINDOW_BYTES, DecodeCache};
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

/// Most instructions an import thunk takes: x86's `endbr64; bnd jmp` is two,
/// ARM's PLT entry three (four for the long form), AArch64's and Thumb-2's
/// four. Past this a run is a function, not a thunk.
const MAX_IMPORT_THUNK_INSTRUCTIONS: usize = 4;

/// The registers a thunk must leave as it found them, from the calling
/// convention: every parameter register (a thunk that sets one passes its
/// own argument and is a wrapper, not the import), every callee-saved
/// register, and the stack pointer.
///
/// `None` when the convention is unknown: every register is then treated as
/// preserved, so only a thunk that writes nothing but its own jump target
/// (`jmp [slot]`) is recognized.
#[derive(Clone)]
pub(super) struct ThunkAbi {
    preserved: Option<Vec<(u64, u64)>>,
}

impl ThunkAbi {
    pub(super) fn for_binary(binary: &LoadedBinary) -> Self {
        let preserved = (|| {
            let spec = binary.load_spec()?;
            let language = spec.pair.language_id.as_str();
            let model = fission_cspec::register_model_for_language(language)?;
            let cspec = fission_cspec::loader::load_cspec_for_pair(
                &fission_cspec::apply::sleigh_languages_root(),
                language,
                spec.pair.compiler_spec_id.as_str(),
                &model.to_sla_register_map(),
            )?;
            let proto = cspec.default_proto.as_ref()?;
            // The prototype names offsets only; a register is taken to be one
            // pointer wide, which covers every partial write of it.
            let width = if binary.is_64bit { 8 } else { 4 };
            let mut preserved: Vec<(u64, u64)> = proto
                .int_param_offsets
                .iter()
                .chain(&proto.float_param_offsets)
                .chain(&proto.unaffected_offsets)
                .chain(proto.stack_pointer_offset.iter())
                .chain(cspec.stack_pointer_offset.iter())
                .map(|&offset| (offset, offset.saturating_add(width)))
                .collect();
            preserved.sort_unstable();
            preserved.dedup();
            Some(preserved)
        })();
        Self { preserved }
    }

    #[cfg(test)]
    pub(super) fn knows_convention(&self) -> bool {
        self.preserved.is_some()
    }

    /// Whether writing `output` may still leave the thunk equivalent to the
    /// import it jumps to.
    fn allows_register_write(&self, output: &Varnode) -> bool {
        let Some(preserved) = &self.preserved else {
            return false;
        };
        let start = output.offset;
        let end = start.saturating_add(u64::from(output.size));
        !preserved
            .iter()
            .any(|&(low, high)| start < high && low < end)
    }
}

/// The import slot the thunk at `address` jumps through, and the decode
/// context it is a thunk in.
///
/// A thunk here is a straight run of at most [`MAX_IMPORT_THUNK_INSTRUCTIONS`]
/// whose only effect is an indirect branch to the value loaded from a slot
/// the loader knows as an import slot (a `JUMP_SLOT`/`GLOB_DAT` GOT entry, a
/// PE IAT entry). The run is lifted and its values propagated as constants,
/// so the slot address comes out of the p-code the same way whether the
/// instruction set encodes it as one `jmp [rip+disp]` or builds it from the
/// program counter over several instructions (ARM's `add ip, pc; add ip, ip;
/// ldr pc, [ip]!`, AArch64's `adrp; ldr; add; br`).
///
/// Anything else in the run makes it not a thunk: a store, a call, another
/// branch, a write to a register the calling convention says a call
/// preserves or passes an argument in ([`ThunkAbi`]), or a user-defined op
/// outside the jumping instruction itself (ARM's `ldr pc` carries one that
/// records the target's ISA mode).
///
/// Each of the language's code modes is tried, the address's own first. The
/// mode a thunk runs in is set by the call that enters it -- a Thumb `blx`
/// enters ARM code -- which this address-only question cannot see, and an
/// image that is Thumb throughout says nothing about its ARM-mode PLT. The
/// shape above is what decides: bytes decoded in the wrong mode do not load
/// an import slot and jump through it.
///
/// Discovery asks about the same address at several stages: `decodes` keeps
/// each answer.
pub(super) fn import_thunk_slot(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    abi: &ThunkAbi,
    address: u64,
    decodes: &DecodeCache,
) -> Option<ThunkSlot> {
    if binary.iat_symbols.is_empty() {
        return None;
    }
    let lift = || lift_import_thunk_slot(binary, frontend, abi, address, decodes);
    // Where code runs in two modes, a start found meanwhile may settle in which
    // an address is read first.
    if frontend.low_bit_code_mode_override().is_some() {
        return lift();
    }
    decodes.thunk_slot(address, lift)
}

/// An import slot and the context the thunk to it is decoded in.
pub(super) type ThunkSlot = (u64, Option<PackedContextOverride>);

fn lift_import_thunk_slot(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    abi: &ThunkAbi,
    address: u64,
    decodes: &DecodeCache,
) -> Option<ThunkSlot> {
    let ram = RamSpace::of(frontend)?;
    let contexts = |at: u64| {
        let mut contexts = vec![decode_context_for_address(binary, frontend, at, None)];
        for mode in [false, true] {
            let context = frontend.isa_mode_override(mode);
            if context.is_some() && !contexts.contains(&context) {
                contexts.push(context);
            }
        }
        contexts
    };
    for context in contexts(address) {
        let run = import_thunk_slot_in(
            binary,
            frontend,
            abi,
            ram,
            address,
            context,
            MAX_IMPORT_THUNK_INSTRUCTIONS,
            decodes,
        );
        match run {
            Some(ThunkRun::Slot(slot)) => return Some((slot, context)),
            // A Thumb PLT entry is `bx pc; nop` into the ARM stub after it:
            // the run continues where the constant jump lands, in whichever
            // mode makes it a thunk, within the same instruction budget.
            Some(ThunkRun::Jump { target, used }) if target != address => {
                let budget = MAX_IMPORT_THUNK_INSTRUCTIONS - used;
                for next in contexts(target) {
                    if let Some(ThunkRun::Slot(slot)) = import_thunk_slot_in(
                        binary, frontend, abi, ram, target, next, budget, decodes,
                    ) {
                        return Some((slot, context));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// How a run that may be a thunk ends.
enum ThunkRun {
    /// An indirect branch through this import slot.
    Slot(u64),
    /// An indirect branch to a constant address, after `used` instructions.
    Jump { target: u64, used: usize },
}

fn import_thunk_slot_in(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    abi: &ThunkAbi,
    ram: RamSpace,
    address: u64,
    context: Option<PackedContextOverride>,
    budget: usize,
    decodes: &DecodeCache,
) -> Option<ThunkRun> {
    if !may_jump_within(binary, address, context, budget, decodes) {
        return None;
    }
    let mut values = ValueState::default();
    let mut vsa = ValueSetAnalyzer::new();
    // Varnodes holding (a constant-masked copy of) an import slot's contents.
    let mut slot_contents: FxHashMap<VarnodeKey, u64> = FxHashMap::default();
    // Preserved registers the run wrote. The one allowed is the register the
    // branch reads its target from: ARM's `ldr pc, [ip]` writes the program
    // counter (which the convention lists as preserved) as the jump itself.
    let mut preserved_writes: Vec<VarnodeKey> = Vec::new();
    let mut pc = address;
    for used in 1..=budget {
        let bytes = binary.view_bytes(pc, 16)?;
        let (ops, length) = decodes.lift_one(frontend, bytes, pc, context)?;
        let mut user_op = false;
        for op in &ops {
            match op.opcode {
                PcodeOpcode::BranchInd => {
                    let target = op.inputs.first()?;
                    let target_key = VarnodeKey::from(target);
                    if preserved_writes.iter().any(|key| *key != target_key) {
                        return None;
                    }
                    let slot = if let Some(slot) = ram.address_of(target) {
                        Some(slot)
                    } else {
                        slot_contents.get(&target_key).copied()
                    };
                    return match (slot, values.get_value(target)) {
                        (Some(slot), _) => {
                            let slot = normalize_target(binary, slot);
                            binary
                                .iat_symbols
                                .contains_key(&slot)
                                .then_some(ThunkRun::Slot(slot))
                        }
                        (None, AbstractValue::Constant(target)) => Some(ThunkRun::Jump {
                            target: normalize_target(binary, target),
                            used,
                        }),
                        _ => None,
                    };
                }
                // A direct jump to the slot's own address: where a loader
                // gives an import a synthetic address and patches the jump
                // to it (a relocatable object's external symbols).
                PcodeOpcode::Branch
                    if preserved_writes.is_empty()
                        && op.inputs.first().and_then(|v| ram.address_of(v)).is_some() =>
                {
                    let target = normalize_target(binary, ram.address_of(&op.inputs[0])?);
                    return binary
                        .iat_symbols
                        .contains_key(&target)
                        .then_some(ThunkRun::Slot(target));
                }
                PcodeOpcode::Store
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::Return => return None,
                PcodeOpcode::CallOther => user_op = true,
                _ => {}
            }
            if let Some(output) = &op.output {
                if is_memory_varnode(output) {
                    return None;
                }
                if is_register_space_id(output.space_id) && !abi.allows_register_write(output) {
                    preserved_writes.push(VarnodeKey::from(output));
                }
            }
            let carried = carried_slot(op, ram, &values, &slot_contents);
            vsa.evaluate_op(&mut values, op);
            if let Some(output) = &op.output {
                let key = VarnodeKey::from(output);
                match carried {
                    Some(slot) => {
                        slot_contents.insert(key, slot);
                    }
                    None => {
                        slot_contents.remove(&key);
                    }
                }
            }
        }
        if user_op || length == 0 {
            return None;
        }
        pc = pc.checked_add(length)?;
    }
    None
}

/// Whether the straight run of `budget` instructions at `address` may hold a
/// jump. Without one it is no thunk. What the sweep decoded says so without a
/// lift; an instruction it did not decode in `context` may be anything.
fn may_jump_within(
    binary: &LoadedBinary,
    address: u64,
    context: Option<PackedContextOverride>,
    budget: usize,
    decodes: &DecodeCache,
) -> bool {
    let mut at = address;
    for _ in 0..budget {
        let Some(instruction) = binary
            .view_bytes(at, COVERAGE_WINDOW_BYTES)
            .and_then(|window| decodes.get(at, window, context))
        else {
            return true;
        };
        match instruction.flow_kind {
            _ if instruction.mnemonic_rejected => return true,
            DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump => return true,
            DecodedFlowKind::Call | DecodedFlowKind::Return => return false,
            DecodedFlowKind::None | DecodedFlowKind::Interrupt | DecodedFlowKind::Syscall => {}
        }
        at = at.saturating_add(u64::from(instruction.length));
    }
    false
}

/// The import slot whose contents `op`'s output holds: a load from a
/// constant address, or a copy, extension, truncation or constant mask of a
/// value that already holds one (ARM clears the Thumb bit of the loaded
/// target before it jumps).
fn carried_slot(
    op: &PcodeOp,
    ram: RamSpace,
    values: &ValueState,
    slot_contents: &FxHashMap<VarnodeKey, u64>,
) -> Option<u64> {
    op.output.as_ref()?;
    if op.opcode == PcodeOpcode::Load {
        return match values.get_value(op.inputs.get(1)?) {
            AbstractValue::Constant(pointer) => pointer.checked_mul(ram.unit),
            _ => None,
        };
    }
    if !matches!(
        op.opcode,
        PcodeOpcode::Copy
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::SubPiece
            | PcodeOpcode::IntAnd
    ) {
        return None;
    }
    let mut slot = None;
    for input in &op.inputs {
        if let Some(&carried) = slot_contents.get(&VarnodeKey::from(input))
            && !input.is_constant
        {
            if slot.replace(carried).is_some() {
                return None;
            }
        } else if !matches!(values.get_value(input), AbstractValue::Constant(_)) {
            return None;
        }
    }
    slot
}

/// The language's RAM space: which varnodes name a fixed memory location, and
/// how many bytes one of its addressable units is.
#[derive(Clone, Copy)]
struct RamSpace {
    index: u64,
    unit: u64,
}

impl RamSpace {
    fn of(frontend: &RuntimeSleighFrontend) -> Option<Self> {
        let ram = frontend
            .compiled_frontend()?
            .sla_spaces
            .values()
            .find(|space| space.name.eq_ignore_ascii_case("ram"))?;
        let unit = u64::from(ram.word_size);
        (unit != 0).then_some(Self {
            index: ram.index,
            unit,
        })
    }

    /// The byte address `varnode` names in RAM: how `jmp [disp32]` and an
    /// i386 `jmp dword ptr [abs]` name their slot.
    fn address_of(self, varnode: &Varnode) -> Option<u64> {
        (!varnode.is_constant && varnode.space_id == self.index)
            .then(|| varnode.offset.checked_mul(self.unit))
            .flatten()
    }
}

/// A varnode naming a location in memory rather than a register, a
/// temporary or a constant: a write to one is an effect a thunk cannot have,
/// and a branch to one names its destination.
pub(super) fn is_memory_varnode(varnode: &Varnode) -> bool {
    !varnode.is_constant
        && varnode.space_id != 0
        && varnode.space_id != RUST_SLEIGH_UNIQUE_SPACE_ID
        && !is_register_space_id(varnode.space_id)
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
