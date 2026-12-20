//! VM bytecode decoding and lowering to Fission's p-code surface.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_loader::loader::LoadedBinary;

use super::{VmAnalysis, VmDevirtError, VmHandlerOp};

// Runtime-SLEIGH p-code space ids used by the decompiler:
// unique/temporary space 2, RAM space 3. Kept beside the lowering that
// creates synthetic p-code; no new dependency is needed for two constants.
const UNIQUE_SPACE_ID: u64 = 2;
const RAM_SPACE_ID: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VmInstructionOp {
    PushImm {
        value: u64,
    },
    PushVreg,
    PopVreg,
    Add,
    Sub,
    Xor,
    Load64,
    Store64,
    /// Unconditional relative bytecode jump to `target`.
    JumpRel {
        target: u64,
    },
    /// Pop a condition; jump to `target` when it is zero, otherwise fall
    /// through to the next instruction.
    JumpIfZeroRel {
        target: u64,
    },
    /// Relative call to the guest address `target`; control continues at the
    /// next instruction after the call returns.
    CallRel {
        target: u64,
    },
    Return,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmInstruction {
    /// Byte offset in the VM bytecode stream.
    pub offset: u32,
    /// Virtual address of the first opcode/operand byte.
    pub address: u64,
    /// Encoded instruction length (opcode plus operand bytes).
    pub size: u8,
    pub opcode: u8,
    pub handler: u64,
    pub op: VmInstructionOp,
}

fn decode_imm(bytes: &[u8], at: usize, width: u8) -> Option<u64> {
    let width = usize::from(width);
    if width == 0 || width > 8 {
        return None;
    }
    let slice = bytes.get(at..at + width)?;
    let mut raw = [0u8; 8];
    raw[..width].copy_from_slice(slice);
    Some(u64::from_le_bytes(raw))
}

fn sign_extend(raw: u64, width: u8) -> i64 {
    if width >= 8 {
        raw as i64
    } else {
        let shift = 64 - u32::from(width) * 8;
        ((raw << shift) as i64) >> shift
    }
}

fn relative_target(next_address: u64, displacement: i64) -> Option<u64> {
    let target = i128::from(next_address) + i128::from(displacement);
    if target < 0 || target > i128::from(u64::MAX) {
        None
    } else {
        Some(target as u64)
    }
}

fn is_terminator(op: &VmInstructionOp) -> bool {
    matches!(
        op,
        VmInstructionOp::Return
            | VmInstructionOp::JumpRel { .. }
            | VmInstructionOp::JumpIfZeroRel { .. }
    )
}

fn decode_relative_operand(
    bytes: &[u8],
    offset: usize,
    width: u8,
    bytecode_address: u64,
    kind: &str,
) -> Result<(u64, usize), VmDevirtError> {
    let Some(raw) = decode_imm(bytes, offset + 1, width) else {
        return Err(VmDevirtError::UnsupportedBytecode {
            offset,
            reason: format!("{kind} {width}-byte operand is truncated or wider than 8 bytes"),
        });
    };
    let consumed = 1 + usize::from(width);
    let next_address = bytecode_address
        .checked_add((offset + consumed) as u64)
        .ok_or_else(|| VmDevirtError::UnsupportedBytecode {
            offset,
            reason: format!("{kind} next-instruction address overflows"),
        })?;
    let target = relative_target(next_address, sign_extend(raw, width)).ok_or_else(|| {
        VmDevirtError::UnsupportedBytecode {
            offset,
            reason: format!("{kind} relative target is outside the address space"),
        }
    })?;
    Ok((target, consumed))
}

fn bytecode_target_offset(
    target: u64,
    bytecode_address: u64,
    bytes_len: usize,
    offset: usize,
    kind: &str,
) -> Result<usize, VmDevirtError> {
    let Some(relative) = target.checked_sub(bytecode_address) else {
        return Err(VmDevirtError::UnsupportedBytecode {
            offset,
            reason: format!("{kind} target {target:#x} precedes the bytecode stream"),
        });
    };
    let relative = usize::try_from(relative).unwrap_or(usize::MAX);
    if relative >= bytes_len {
        return Err(VmDevirtError::UnsupportedBytecode {
            offset,
            reason: format!(
                "{kind} target {target:#x} is outside the {bytes_len}-byte bytecode stream"
            ),
        });
    }
    Ok(relative)
}

/// Decode the reachable VM control-flow graph starting at bytecode offset 0
/// using the extracted opcode-to-handler semantics. Instructions are returned
/// in ascending bytecode-offset order. Unknown opcodes, truncated operands,
/// overlapping decode ranges and control flow leaving the stream are typed
/// errors.
pub fn decode_vm_bytecode(
    analysis: &VmAnalysis,
    bytecode_address: u64,
    bytes: &[u8],
) -> Result<Vec<VmInstruction>, VmDevirtError> {
    let mut pending = VecDeque::new();
    pending.push_back(0usize);
    let mut decoded: BTreeMap<usize, VmInstruction> = BTreeMap::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();

    while let Some(offset) = pending.pop_front() {
        if decoded.contains_key(&offset) {
            continue;
        }
        if offset >= bytes.len() {
            return Err(VmDevirtError::UnsupportedBytecode {
                offset,
                reason: format!(
                    "control flow leaves the bytecode stream ({} bytes)",
                    bytes.len()
                ),
            });
        }
        let opcode = bytes[offset];
        let semantics = analysis.handlers.get(opcode as usize).ok_or_else(|| {
            VmDevirtError::UnsupportedBytecode {
                offset,
                reason: format!("opcode {opcode:#04x} is outside the handler table"),
            }
        })?;
        let address = bytecode_address.wrapping_add(offset as u64);
        let (op, consumed) = match semantics.op {
            VmHandlerOp::PushImm { width } => {
                let Some(value) = decode_imm(bytes, offset + 1, width) else {
                    return Err(VmDevirtError::UnsupportedBytecode {
                        offset,
                        reason: format!(
                            "PushImm {width}-byte operand is truncated or wider than 8 bytes"
                        ),
                    });
                };
                (VmInstructionOp::PushImm { value }, 1 + usize::from(width))
            }
            VmHandlerOp::PushVreg => (VmInstructionOp::PushVreg, 1),
            VmHandlerOp::PopVreg => (VmInstructionOp::PopVreg, 1),
            VmHandlerOp::Add => (VmInstructionOp::Add, 1),
            VmHandlerOp::Sub => (VmInstructionOp::Sub, 1),
            VmHandlerOp::Xor => (VmInstructionOp::Xor, 1),
            VmHandlerOp::Load64 => (VmInstructionOp::Load64, 1),
            VmHandlerOp::Store64 => (VmInstructionOp::Store64, 1),
            VmHandlerOp::JumpRel { width } => {
                let (target, consumed) =
                    decode_relative_operand(bytes, offset, width, bytecode_address, "JumpRel")?;
                bytecode_target_offset(target, bytecode_address, bytes.len(), offset, "JumpRel")?;
                (VmInstructionOp::JumpRel { target }, consumed)
            }
            VmHandlerOp::JumpIfZeroRel { width } => {
                let (target, consumed) = decode_relative_operand(
                    bytes,
                    offset,
                    width,
                    bytecode_address,
                    "JumpIfZeroRel",
                )?;
                bytecode_target_offset(
                    target,
                    bytecode_address,
                    bytes.len(),
                    offset,
                    "JumpIfZeroRel",
                )?;
                (VmInstructionOp::JumpIfZeroRel { target }, consumed)
            }
            VmHandlerOp::CallRel { width } => {
                let (target, consumed) =
                    decode_relative_operand(bytes, offset, width, bytecode_address, "CallRel")?;
                (VmInstructionOp::CallRel { target }, consumed)
            }
            VmHandlerOp::Return => (VmInstructionOp::Return, 1),
        };
        let end = offset + consumed;
        if end > bytes.len() {
            return Err(VmDevirtError::UnsupportedBytecode {
                offset,
                reason: "instruction operand extends past the bytecode stream".to_string(),
            });
        }
        for &(existing_start, existing_end) in &ranges {
            if offset < existing_end && end > existing_start {
                return Err(VmDevirtError::UnsupportedBytecode {
                    offset,
                    reason: format!(
                        "instruction range +{offset:#x}..+{end:#x} overlaps +{existing_start:#x}..+{existing_end:#x}"
                    ),
                });
            }
        }
        ranges.push((offset, end));
        let instruction = VmInstruction {
            offset: offset as u32,
            address,
            size: consumed as u8,
            opcode,
            handler: semantics.entry,
            op,
        };
        let schedule = match &instruction.op {
            VmInstructionOp::Return => Vec::new(),
            VmInstructionOp::JumpRel { target } => {
                vec![bytecode_target_offset(
                    *target,
                    bytecode_address,
                    bytes.len(),
                    offset,
                    "JumpRel",
                )?]
            }
            VmInstructionOp::JumpIfZeroRel { target } => {
                let target_offset = bytecode_target_offset(
                    *target,
                    bytecode_address,
                    bytes.len(),
                    offset,
                    "JumpIfZeroRel",
                )?;
                vec![target_offset, end]
            }
            VmInstructionOp::CallRel { .. } => vec![end],
            _ => vec![end],
        };
        decoded.insert(offset, instruction);
        for next in schedule {
            pending.push_back(next);
        }
    }
    Ok(decoded.into_values().collect())
}

struct LowerState {
    next_temp: u64,
    seq_num: u32,
}

impl LowerState {
    fn new() -> Self {
        Self {
            next_temp: 0x1000,
            seq_num: 0,
        }
    }
}

struct BlockLower<'a> {
    state: &'a mut LowerState,
    ops: Vec<PcodeOp>,
    stack: Vec<Varnode>,
}

impl<'a> BlockLower<'a> {
    fn new(state: &'a mut LowerState) -> Self {
        Self {
            state,
            ops: Vec::new(),
            stack: Vec::new(),
        }
    }

    fn temp(&mut self, size: u32) -> Varnode {
        let offset = self.state.next_temp;
        self.state.next_temp = self.state.next_temp.saturating_add(8);
        Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn emit(
        &mut self,
        opcode: PcodeOpcode,
        address: u64,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) {
        let seq_num = self.state.seq_num;
        self.state.seq_num = self.state.seq_num.saturating_add(1);
        self.ops.push(PcodeOp {
            seq_num,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        });
    }

    fn pop(&mut self, offset: u32) -> Result<Varnode, VmDevirtError> {
        self.stack
            .pop()
            .ok_or_else(|| VmDevirtError::UnsupportedBytecode {
                offset: offset as usize,
                reason: "VM stack underflow while lowering to p-code".to_string(),
            })
    }
}

fn register_key(
    map: &std::collections::HashMap<String, (u64, u64, u32)>,
    name: &str,
) -> Option<(u64, u64, u32)> {
    map.iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, slot)| *slot)
}

fn register_varnode(slot: (u64, u64, u32)) -> Varnode {
    Varnode {
        space_id: slot.0,
        offset: slot.1,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

/// Lower decoded VM instructions to a Fission `PcodeFunction`. Control flow
/// splits into basic blocks at branch targets and terminators; the VM stack is
/// eliminated into unique temporaries and must be balanced at each block
/// boundary. The VM scratch virtual register maps to RBX, the return value to
/// RAX, and relative calls to p-code `Call` operations at the decoded guest
/// target address.
pub fn lower_vm_instructions_to_pcode(
    binary: &LoadedBinary,
    instructions: &[VmInstruction],
) -> Result<PcodeFunction, VmDevirtError> {
    let Some(first) = instructions.first() else {
        return Err(VmDevirtError::InvalidPcode(
            "no instructions to lower".to_string(),
        ));
    };
    for pair in instructions.windows(2) {
        if pair[0].offset >= pair[1].offset {
            return Err(VmDevirtError::InvalidPcode(format!(
                "instructions are not in strictly increasing bytecode-offset order ({} then {})",
                pair[0].offset, pair[1].offset
            )));
        }
    }
    let load_spec = binary
        .load_spec()
        .ok_or_else(|| VmDevirtError::Unsupported("lowering requires a load spec".to_string()))?;
    let register_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .map_err(|e| VmDevirtError::Unsupported(format!("register map: {e}")))?
        .ok_or_else(|| {
            VmDevirtError::Unsupported("language has no compiled register map".to_string())
        })?;
    let rax_slot = register_key(&register_map, "RAX")
        .ok_or_else(|| VmDevirtError::Unsupported("RAX missing from register map".to_string()))?;
    let rbx_slot = register_key(&register_map, "RBX")
        .ok_or_else(|| VmDevirtError::Unsupported("RBX missing from register map".to_string()))?;
    let rax = register_varnode(rax_slot);
    let rbx = register_varnode(rbx_slot);
    let pointer_size = if binary.is_64bit { 8u32 } else { 4u32 };

    let address_to_index: BTreeMap<u64, usize> = instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| (instruction.address, index))
        .collect();
    let mut leaders = BTreeSet::new();
    leaders.insert(first.address);
    for instruction in instructions {
        match &instruction.op {
            VmInstructionOp::JumpRel { target } | VmInstructionOp::JumpIfZeroRel { target } => {
                if !address_to_index.contains_key(target) {
                    return Err(VmDevirtError::UnsupportedBytecode {
                        offset: instruction.offset as usize,
                        reason: format!(
                            "branch target {target:#x} does not start a decoded instruction"
                        ),
                    });
                }
                leaders.insert(*target);
            }
            _ => {}
        }
    }

    let mut blocks: Vec<(usize, usize)> = Vec::new();
    let mut block_start = 0usize;
    for index in 1..instructions.len() {
        if is_terminator(&instructions[index - 1].op)
            || leaders.contains(&instructions[index].address)
        {
            blocks.push((block_start, index));
            block_start = index;
        }
    }
    blocks.push((block_start, instructions.len()));
    let block_at: BTreeMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(index, (start, _))| (instructions[*start].address, index))
        .collect();

    let mut successors_per_block: Vec<Vec<u32>> = Vec::with_capacity(blocks.len());
    for (block_index, &(_, end)) in blocks.iter().enumerate() {
        let last = &instructions[end - 1];
        let successors = match &last.op {
            VmInstructionOp::Return => Vec::new(),
            VmInstructionOp::JumpRel { target } => {
                let target_block =
                    *block_at
                        .get(target)
                        .ok_or_else(|| VmDevirtError::UnsupportedBytecode {
                            offset: last.offset as usize,
                            reason: format!("jump target {target:#x} has no basic block"),
                        })?;
                vec![target_block as u32]
            }
            VmInstructionOp::JumpIfZeroRel { target } => {
                let target_block =
                    *block_at
                        .get(target)
                        .ok_or_else(|| VmDevirtError::UnsupportedBytecode {
                            offset: last.offset as usize,
                            reason: format!(
                                "conditional branch target {target:#x} has no basic block"
                            ),
                        })?;
                if end >= instructions.len() {
                    return Err(VmDevirtError::UnsupportedBytecode {
                        offset: last.offset as usize,
                        reason: "conditional branch falls through past the end of the bytecode"
                            .to_string(),
                    });
                }
                if instructions[end].offset != last.offset + u32::from(last.size) {
                    return Err(VmDevirtError::UnsupportedBytecode {
                        offset: last.offset as usize,
                        reason:
                            "conditional branch fallthrough is not the next decoded instruction"
                                .to_string(),
                    });
                }
                let fallthrough_block = block_index + 1;
                if target_block == fallthrough_block {
                    vec![target_block as u32]
                } else {
                    vec![target_block as u32, fallthrough_block as u32]
                }
            }
            _ => {
                if end >= instructions.len() {
                    return Err(VmDevirtError::UnsupportedBytecode {
                        offset: last.offset as usize,
                        reason: "bytecode block falls through past the end without a Return"
                            .to_string(),
                    });
                }
                if instructions[end].offset != last.offset + u32::from(last.size) {
                    return Err(VmDevirtError::UnsupportedBytecode {
                        offset: last.offset as usize,
                        reason: "block fallthrough is not the next decoded instruction".to_string(),
                    });
                }
                vec![(block_index + 1) as u32]
            }
        };
        successors_per_block.push(successors);
    }

    let mut state = LowerState::new();
    let mut pcode_blocks = Vec::with_capacity(blocks.len());
    for (block_index, &(start, end)) in blocks.iter().enumerate() {
        let last = &instructions[end - 1];
        let mut builder = BlockLower::new(&mut state);
        for instruction in &instructions[start..end] {
            let address = instruction.address;
            match instruction.op {
                VmInstructionOp::PushImm { value } => {
                    builder.stack.push(Varnode::constant(value as i64, 8));
                }
                VmInstructionOp::PushVreg => {
                    let temp = builder.temp(8);
                    builder.emit(
                        PcodeOpcode::Copy,
                        address,
                        Some(temp.clone()),
                        vec![rbx.clone()],
                    );
                    builder.stack.push(temp);
                }
                VmInstructionOp::PopVreg => {
                    let value = builder.pop(instruction.offset)?;
                    builder.emit(PcodeOpcode::Copy, address, Some(rbx.clone()), vec![value]);
                }
                VmInstructionOp::Add | VmInstructionOp::Sub | VmInstructionOp::Xor => {
                    let lhs = builder.pop(instruction.offset)?;
                    let rhs = builder.pop(instruction.offset)?;
                    let out = builder.temp(8);
                    let opcode = match instruction.op {
                        VmInstructionOp::Add => PcodeOpcode::IntAdd,
                        VmInstructionOp::Sub => PcodeOpcode::IntSub,
                        VmInstructionOp::Xor => PcodeOpcode::IntXor,
                        _ => unreachable!(),
                    };
                    builder.emit(opcode, address, Some(out.clone()), vec![lhs, rhs]);
                    builder.stack.push(out);
                }
                VmInstructionOp::Load64 => {
                    let addr = builder.pop(instruction.offset)?;
                    let out = builder.temp(8);
                    builder.emit(
                        PcodeOpcode::Load,
                        address,
                        Some(out.clone()),
                        vec![Varnode::constant(RAM_SPACE_ID as i64, 8), addr],
                    );
                    builder.stack.push(out);
                }
                VmInstructionOp::Store64 => {
                    let value = builder.pop(instruction.offset)?;
                    let addr = builder.pop(instruction.offset)?;
                    builder.emit(
                        PcodeOpcode::Store,
                        address,
                        None,
                        vec![Varnode::constant(RAM_SPACE_ID as i64, 8), addr, value],
                    );
                }
                VmInstructionOp::CallRel { target } => {
                    builder.emit(
                        PcodeOpcode::Call,
                        address,
                        None,
                        vec![Varnode::constant(target as i64, pointer_size)],
                    );
                }
                VmInstructionOp::JumpRel { target } => {
                    builder.emit(
                        PcodeOpcode::Branch,
                        address,
                        None,
                        vec![Varnode::constant(target as i64, pointer_size)],
                    );
                }
                VmInstructionOp::JumpIfZeroRel { target } => {
                    let condition = builder.pop(instruction.offset)?;
                    let is_zero = builder.temp(1);
                    builder.emit(
                        PcodeOpcode::IntEqual,
                        address,
                        Some(is_zero.clone()),
                        vec![condition, Varnode::constant(0, 8)],
                    );
                    builder.emit(
                        PcodeOpcode::CBranch,
                        address,
                        None,
                        vec![Varnode::constant(target as i64, pointer_size), is_zero],
                    );
                }
                VmInstructionOp::Return => {
                    let value = builder.pop(instruction.offset)?;
                    builder.emit(PcodeOpcode::Copy, address, Some(rax.clone()), vec![value]);
                    builder.emit(PcodeOpcode::Return, address, None, Vec::new());
                }
            }
        }
        if !builder.stack.is_empty() {
            return Err(VmDevirtError::UnsupportedBytecode {
                offset: last.offset as usize,
                reason: format!(
                    "{} VM stack value(s) cross the basic-block boundary; the stack must be balanced at block starts and ends",
                    builder.stack.len()
                ),
            });
        }
        let ops = builder.ops;
        pcode_blocks.push(PcodeBasicBlock {
            index: block_index as u32,
            start_address: instructions[start].address,
            successors: successors_per_block[block_index].clone(),
            ops,
        });
    }

    let pcode = PcodeFunction {
        blocks: pcode_blocks,
    };
    pcode
        .validate()
        .map_err(|error| VmDevirtError::InvalidPcode(error.to_string()))?;
    Ok(pcode)
}

/// Render a devirtualized p-code function through the canonical NIR surface.
pub fn render_vm_nir(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
) -> Result<String, VmDevirtError> {
    let options = crate::seed_nir_render_options(binary);
    crate::render_nir_with_binary_and_context(
        pcode,
        name,
        address,
        &options,
        Some(binary),
        None,
        None,
    )
    .map_err(|error| VmDevirtError::Render(error.to_string()))
}
