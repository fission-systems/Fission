//! Instruction packets whose slots execute in parallel (FR-V VLIW packets, M32R `||` pairs).
//!
//! The SLEIGH specs lift each slot as an instruction of its own. Run one after the other, a
//! later slot reads what an earlier one wrote, and a branch in an earlier slot skips the rest.
//! The hardware reads every slot's sources as they were before the packet and transfers control
//! after the last slot, so a packet is lifted here into one [`crate::block::GuestInsn`]:
//!
//! - a register an earlier slot writes is copied to a temporary at the packet's start, and the
//!   later slots read the copy (not FR-V `sethi` and `setlo`, which share a register);
//! - a slot's `goto inst_next` (a false predicate) skips the rest of that slot only;
//! - M32R `sc || op` and `snc || op` (skip on condition) decide whether the right slot runs;
//! - a slot's branch, call or return is recorded where it stands and taken after the last slot,
//!   the first taken one winning;
//! - a call's return address is the end of the packet.
//!
//! Registers are what is deferred. A store is visible to a later slot's load at once; the
//! architectures' packing rules leave such a pair no defined result to differ from.

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

/// How a language marks the slots of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketRule {
    /// FR-V: bit 31 of an instruction word is clear when another follows in the packet.
    Frv,
    /// M32R: the second halfword of a word of two 16-bit instructions has bit 15 set when
    /// the two execute in parallel.
    M32r,
}

/// The widest packet of any FR-V implementation (FR550).
const MAX_SLOTS: usize = 8;

impl PacketRule {
    pub(crate) fn for_language(language: &str) -> Option<Self> {
        if language.starts_with("FRV:") {
            Some(Self::Frv)
        } else if language.starts_with("M32R:") {
            Some(Self::M32r)
        } else {
            None
        }
    }

    /// Whether the instruction at `pc`, whose bytes start `bytes`, is followed by another
    /// slot of its packet. `slots` is the number of slots already open before it.
    pub(crate) fn continues(self, pc: u64, bytes: &[u8], len: u64, slots: usize) -> bool {
        match self {
            Self::Frv => slots + 1 < MAX_SLOTS && bytes.first().is_some_and(|b| b & 0x80 == 0),
            Self::M32r => {
                slots == 0
                    && pc.is_multiple_of(4)
                    && len == 2
                    && bytes.len() >= 3
                    && bytes[0] & 0x80 == 0
                    && bytes[2] & 0x80 != 0
            }
        }
    }

    /// Whether the slot at `bytes` predicates the rest of its packet: its branch past the
    /// packet cancels the other slot instead of leaving after it (M32RX `SC` and `SNC`).
    pub(crate) fn skips_rest(self, bytes: &[u8]) -> bool {
        match self {
            Self::Frv => false,
            Self::M32r => matches!(bytes, [0x74 | 0x75, 0x01, ..]),
        }
    }

    /// Whether the slot at `bytes` reads what earlier slots of its packet wrote. Only FR-V
    /// `sethi` and `setlo` do. Each writes one half of its register, which the specification
    /// lifts as a merge into the whole, and reads nothing else; compilers load a 32-bit
    /// constant with the two in one packet (GCC `frv_pack_insn_p`).
    pub(crate) fn merges_into_packet(self, bytes: &[u8]) -> bool {
        match self {
            // Bits 24..16 of the word: 0x0f4 is `setlo`, 0x0f8 `sethi`.
            Self::Frv => matches!(bytes, [first, 0xf4 | 0xf8, ..] if first & 1 == 0),
            Self::M32r => false,
        }
    }
}

/// One lifted slot.
pub(crate) struct Slot {
    /// Address of the instruction after this one.
    pub(crate) next_pc: u64,
    /// [`PacketRule::skips_rest`].
    pub(crate) skips_rest: bool,
    /// [`PacketRule::merges_into_packet`].
    pub(crate) merges_into_packet: bool,
    pub(crate) ops: Vec<PcodeOp>,
}

fn overlaps(a: &Varnode, b: &Varnode) -> bool {
    a.offset < b.offset + u64::from(b.size) && b.offset < a.offset + u64::from(a.size)
}

fn op(opcode: PcodeOpcode, address: u64, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn relative(distance: usize) -> Varnode {
    Varnode::constant(distance as i64, 4)
}

/// Whether `op` produces the constant `address`.
fn is_next_address(op: &PcodeOp, address: u64) -> bool {
    if !op.inputs.iter().all(|input| input.is_constant) {
        return false;
    }
    match (op.opcode, op.inputs.as_slice()) {
        (PcodeOpcode::Copy, [value]) => value.offset == address,
        (PcodeOpcode::IntAdd, [a, b]) => a.offset.wrapping_add(b.offset) == address,
        _ => false,
    }
}

/// Combine the slots of the packet at `pc` into the p-code of one instruction.
pub(crate) fn combine(
    pc: u64,
    slots: Vec<Slot>,
    register_space: u64,
    unique_space: u64,
) -> Vec<PcodeOp> {
    let end_pc = slots.last().map_or(pc, |slot| slot.next_pc);
    // Temporaries of this packet go above every temporary the slots use.
    let mut free = slots
        .iter()
        .flat_map(|slot| &slot.ops)
        .flat_map(|op| op.inputs.iter().chain(op.output.iter()))
        .filter(|vn| !vn.is_constant && vn.space_id == unique_space)
        .map(|vn| vn.offset + u64::from(vn.size))
        .max()
        .unwrap_or(0)
        .next_multiple_of(16);
    let mut temporary = |size: u32| {
        let vn = varnode(unique_space, free, size);
        free += u64::from(size).next_multiple_of(16);
        vn
    };

    // (register as read, its copy from before the packet)
    let mut entry_values: Vec<(Varnode, Varnode)> = Vec::new();
    let mut written: Vec<Varnode> = Vec::new();
    let mut flags: Vec<Varnode> = Vec::new();
    let mut transfers: Vec<(Varnode, PcodeOp)> = Vec::new();
    let mut skips: Vec<usize> = Vec::new();
    let mut body: Vec<PcodeOp> = Vec::new();

    for slot in slots {
        let calls = slot
            .ops
            .iter()
            .any(|op| matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd));
        let count = slot.ops.len();
        // Where each of the slot's ops lands, so its own relative branches stay right.
        let mut starts = Vec::with_capacity(count + 1);
        let mut relative_branches = Vec::new();
        let mut written_here: Vec<Varnode> = Vec::new();
        for (index, mut lifted) in slot.ops.into_iter().enumerate() {
            starts.push(body.len());
            // The link value of a call is the address after the packet. The specs write it
            // as a constant, or as `inst_start + 4`.
            if calls && is_next_address(&lifted, slot.next_pc) {
                let size = lifted.inputs[0].size;
                lifted.opcode = PcodeOpcode::Copy;
                lifted.inputs = vec![Varnode::constant(end_pc as i64, size)];
            }
            let is_branch = matches!(lifted.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch);
            let inside = is_branch && lifted.inputs[0].is_constant;
            for (position, input) in lifted.inputs.iter_mut().enumerate() {
                if slot.merges_into_packet
                    || input.is_constant
                    || input.space_id != register_space
                    || (is_branch && position == 0)
                    || !written.iter().any(|w| overlaps(w, input))
                    || written_here.iter().any(|w| overlaps(w, input))
                {
                    continue;
                }
                let copy = match entry_values.iter().find(|(read, _)| read == input) {
                    Some((_, copy)) => copy.clone(),
                    None => {
                        let copy = temporary(input.size);
                        entry_values.push((input.clone(), copy.clone()));
                        copy
                    }
                };
                *input = copy;
            }
            if let Some(output) = &lifted.output
                && output.space_id == register_space
            {
                written_here.push(output.clone());
            }

            if inside {
                let distance = lifted.inputs[0].constant_val;
                let target = index.saturating_add_signed(distance as isize).min(count);
                relative_branches.push((body.len(), target));
                body.push(lifted);
            } else if is_branch && lifted.inputs[0].offset == slot.next_pc {
                relative_branches.push((body.len(), count));
                lifted.inputs[0] = relative(0);
                body.push(lifted);
            } else if slot.skips_rest && is_branch && lifted.inputs[0].offset == end_pc {
                skips.push(body.len());
                body.push(lifted);
            } else if matches!(
                lifted.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::Return
            ) {
                let taken = temporary(1);
                flags.push(taken.clone());
                let condition = if lifted.opcode == PcodeOpcode::CBranch {
                    lifted.inputs.pop().expect("CBRANCH condition")
                } else {
                    Varnode::constant(1, 1)
                };
                body.push(op(
                    PcodeOpcode::Copy,
                    pc,
                    Some(taken.clone()),
                    vec![condition],
                ));
                if matches!(
                    lifted.opcode,
                    PcodeOpcode::BranchInd | PcodeOpcode::CallInd | PcodeOpcode::Return
                ) {
                    let target = lifted.inputs[0].clone();
                    let saved = temporary(target.size);
                    body.push(op(PcodeOpcode::Copy, pc, Some(saved.clone()), vec![target]));
                    lifted.inputs[0] = saved;
                }
                if lifted.opcode == PcodeOpcode::CBranch {
                    lifted.opcode = PcodeOpcode::Branch;
                }
                transfers.push((taken, lifted));
            } else {
                body.push(lifted);
            }
        }
        starts.push(body.len());
        for (at, target) in relative_branches {
            body[at].inputs[0] = relative(starts[target] - at);
        }
        written.append(&mut written_here);
    }
    for at in skips {
        body[at].inputs[0] = relative(body.len() - at);
    }

    let mut ops = Vec::with_capacity(entry_values.len() + flags.len() + body.len() + 4);
    for (read, copy) in entry_values {
        ops.push(op(PcodeOpcode::Copy, pc, Some(copy), vec![read]));
    }
    for flag in flags {
        ops.push(op(
            PcodeOpcode::Copy,
            pc,
            Some(flag),
            vec![Varnode::constant(0, 1)],
        ));
    }
    ops.append(&mut body);
    for (taken, mut transfer) in transfers {
        match transfer.opcode {
            PcodeOpcode::Branch => {
                transfer.opcode = PcodeOpcode::CBranch;
                transfer.inputs.push(taken);
                ops.push(transfer);
            }
            _ => {
                let not_taken = temporary(1);
                ops.push(op(
                    PcodeOpcode::BoolNegate,
                    pc,
                    Some(not_taken.clone()),
                    vec![taken],
                ));
                ops.push(op(
                    PcodeOpcode::CBranch,
                    pc,
                    None,
                    vec![relative(2), not_taken],
                ));
                ops.push(transfer);
            }
        }
    }
    for (index, op) in ops.iter_mut().enumerate() {
        op.seq_num = index as u32;
        op.address = pc;
    }
    ops
}
