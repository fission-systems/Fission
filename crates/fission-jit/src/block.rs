//! A guest block the backends can compile, checked as it is built.
//!
//! Every rule about what the JIT accepts is here. The backends see [`Op`],
//! which cannot express anything they do not implement.

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use thiserror::Error;

use crate::context::{MAX_JIT_REGS, MAX_JIT_TEMPS, offset};
use crate::lower::host_counts_bits;

/// The most guest instructions one block holds.
pub const MAX_BLOCK_INSTRUCTIONS: u32 = 64;

/// The most operations one block holds. Bounds the size of its code, and so
/// the reach of the branches inside it.
const MAX_BLOCK_OPS: usize = 2048;

/// The p-code address spaces of the guest language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestSpaces {
    pub register: u64,
    pub unique: u64,
    pub ram: u64,
}

/// Why an instruction was refused.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum Unsupported {
    #[error("the JIT does not compile {0:?}")]
    Opcode(PcodeOpcode),
    #[error("the JIT does not compile this {opcode:?}: {reason}")]
    Operand {
        opcode: PcodeOpcode,
        reason: &'static str,
    },
    #[error("the block already ends in a branch or is full")]
    BlockComplete,
}

/// Bytes `disp .. disp + size` of the [`crate::JitContext`], `size` being 1,
/// 2, 4 or 8 and `disp` a multiple of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) disp: u16,
    pub(crate) size: u8,
}

/// A value of `size` bytes, zero-extended to 64 bits when it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operand {
    /// Already truncated to its size.
    Const {
        value: u64,
        size: u8,
    },
    Slot(Slot),
}

impl Operand {
    pub(crate) fn size(self) -> u8 {
        match self {
            Self::Const { size, .. } => size,
            Self::Slot(slot) => slot.size,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unary {
    /// `COPY` and `INT_ZEXT`: every value is held zero-extended.
    Copy,
    SignExtend,
    Not,
    Negate,
    BoolNot,
    PopCount,
    LeadingZeros,
    /// `SUBPIECE` by a constant: the value without its low bytes.
    DropBytes(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Binary {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    ShiftLeft,
    ShiftRight,
    ShiftRightSigned,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    LessSigned,
    LessEqualSigned,
    Carry,
    SignedCarry,
    SignedBorrow,
    BoolAnd,
    BoolOr,
    BoolXor,
    Piece,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Unary(Unary, Operand, Slot),
    Binary(Binary, Operand, Operand, Slot),
    /// Leave for `target` if the condition is not zero.
    BranchIf {
        condition: Operand,
        target: u64,
    },
    /// Leave for `target`. The last operation of its block.
    Branch {
        target: u64,
    },
}

/// A run of guest instructions with one entry, ending at the first direct
/// branch, or where the caller stops adding to it.
#[derive(Clone, Debug)]
pub struct GuestBlock {
    entry_pc: u64,
    next_pc: u64,
    instructions: u32,
    complete: bool,
    spaces: GuestSpaces,
    ops: Vec<Op>,
}

impl GuestBlock {
    pub fn new(entry_pc: u64, spaces: GuestSpaces) -> Self {
        Self {
            entry_pc,
            next_pc: entry_pc,
            instructions: 0,
            complete: false,
            spaces,
            ops: Vec::new(),
        }
    }

    /// Add one guest instruction: its lifted p-code, and the PC after it.
    ///
    /// On an error the block is unchanged, and is still a block that may be
    /// installed: control leaves it for the instruction that was refused.
    pub fn push_instruction(&mut self, ops: &[PcodeOp], next_pc: u64) -> Result<(), Unsupported> {
        if !self.has_room() {
            return Err(Unsupported::BlockComplete);
        }
        let mut decoder = Decoder {
            spaces: self.spaces,
            temps: Vec::new(),
        };
        let mut decoded = Vec::with_capacity(ops.len());
        let mut branches = false;
        for op in ops {
            let op = decoder.op(op)?;
            decoded.push(op);
            branches |= matches!(op, Op::Branch { .. } | Op::BranchIf { .. });
            if matches!(op, Op::Branch { .. }) {
                // Only a relative branch could reach what follows, and those
                // are refused.
                break;
            }
        }
        if self.ops.len() + decoded.len() > MAX_BLOCK_OPS {
            return Err(Unsupported::BlockComplete);
        }
        self.ops.append(&mut decoded);
        self.next_pc = next_pc;
        self.instructions += 1;
        self.complete = branches;
        Ok(())
    }

    /// Whether another instruction may be added.
    pub fn has_room(&self) -> bool {
        !self.complete && self.instructions < MAX_BLOCK_INSTRUCTIONS
    }

    pub fn entry_pc(&self) -> u64 {
        self.entry_pc
    }

    /// How many guest instructions the block retires, whichever way it is
    /// left. What one pass through it takes from the budget.
    pub fn instructions(&self) -> u32 {
        self.instructions
    }

    /// Where control goes when no branch is taken.
    pub(crate) fn next_pc(&self) -> u64 {
        self.next_pc
    }

    pub(crate) fn ops(&self) -> &[Op] {
        &self.ops
    }
}

/// Turns the p-code of one instruction into [`Op`]s.
struct Decoder {
    spaces: GuestSpaces,
    /// Eight-byte pieces of unique space in use, in slot order, each with a
    /// mask of the bytes written so far. Keyed by the piece rather than by
    /// the varnode, so that a temporary and a part of it share storage.
    temps: Vec<(u64, u8)>,
}

impl Decoder {
    fn op(&mut self, op: &PcodeOp) -> Result<Op, Unsupported> {
        use PcodeOpcode as P;
        let opcode = op.opcode;
        let refuse = |reason| Unsupported::Operand { opcode, reason };
        match opcode {
            P::Branch => {
                let [target] = &op.inputs[..] else {
                    return Err(refuse("wrong number of inputs"));
                };
                return Ok(Op::Branch {
                    target: self.target(opcode, target)?,
                });
            }
            P::CBranch => {
                let [target, condition] = &op.inputs[..] else {
                    return Err(refuse("wrong number of inputs"));
                };
                return Ok(Op::BranchIf {
                    target: self.target(opcode, target)?,
                    condition: self.input(opcode, condition)?,
                });
            }
            _ => {}
        }

        let (unary, binary) = (unary_op(opcode), binary_op(opcode));
        if unary.is_none() && binary.is_none() && opcode != P::SubPiece {
            return Err(Unsupported::Opcode(opcode));
        }
        let Some(output) = &op.output else {
            return Err(refuse("no output"));
        };
        // Inputs before the output: an operation may overwrite its input,
        // and may not be the one that defines it.
        if let Some(unary) = unary {
            let [a] = &op.inputs[..] else {
                return Err(refuse("wrong number of inputs"));
            };
            let a = self.input(opcode, a)?;
            return Ok(Op::Unary(unary, a, self.output(opcode, output)?));
        }
        let [a, b] = &op.inputs[..] else {
            return Err(refuse("wrong number of inputs"));
        };
        let a = self.input(opcode, a)?;
        let b = self.input(opcode, b)?;
        match (binary, b) {
            (Some(Binary::Carry | Binary::SignedCarry | Binary::SignedBorrow), _)
                if a.size() != b.size() =>
            {
                Err(refuse("operands of different sizes"))
            }
            (Some(binary), _) => Ok(Op::Binary(binary, a, b, self.output(opcode, output)?)),
            (None, Operand::Const { value, .. }) => {
                let output = self.output(opcode, output)?;
                Ok(Op::Unary(Unary::DropBytes(value), a, output))
            }
            (None, Operand::Slot(_)) => Err(refuse("the byte count is not a constant")),
        }
    }

    fn target(&self, opcode: PcodeOpcode, vn: &Varnode) -> Result<u64, Unsupported> {
        if vn.is_constant || vn.space_id != self.spaces.ram {
            return Err(Unsupported::Operand {
                opcode,
                reason: "the target is not a guest address",
            });
        }
        Ok(vn.offset)
    }

    fn input(&mut self, opcode: PcodeOpcode, vn: &Varnode) -> Result<Operand, Unsupported> {
        let refuse = |reason| Unsupported::Operand { opcode, reason };
        let size = operand_size(vn).ok_or_else(|| refuse("an operand size"))?;
        if vn.is_constant {
            return Ok(Operand::Const {
                value: vn.constant_val as u64 & (u64::MAX >> (64 - 8 * u32::from(size))),
                size,
            });
        }
        let (slot, unwritten) = self.slot(opcode, vn, size)?;
        if unwritten {
            // Temporaries do not outlive an instruction, so there is no
            // value it could have.
            return Err(refuse("a temporary is read before it is written"));
        }
        Ok(Operand::Slot(slot))
    }

    fn output(&mut self, opcode: PcodeOpcode, vn: &Varnode) -> Result<Slot, Unsupported> {
        let refuse = |reason| Unsupported::Operand { opcode, reason };
        if vn.is_constant {
            return Err(refuse("the output is a constant"));
        }
        let size = operand_size(vn).ok_or_else(|| refuse("an operand size"))?;
        let (slot, _) = self.slot(opcode, vn, size)?;
        if vn.space_id == self.spaces.unique
            && let Some((_, written)) = self.temps.iter_mut().find(|t| t.0 == vn.offset & !7)
        {
            *written |= byte_mask(vn.offset, size);
        }
        Ok(slot)
    }

    /// Where `vn` lives in the context, and whether it is a temporary with
    /// bytes nothing has written yet.
    fn slot(
        &mut self,
        opcode: PcodeOpcode,
        vn: &Varnode,
        size: u8,
    ) -> Result<(Slot, bool), Unsupported> {
        let refuse = |reason| Unsupported::Operand { opcode, reason };
        // So it lies in one slot, and every backend can address it.
        if !vn.offset.is_multiple_of(u64::from(size)) {
            return Err(refuse("an unaligned operand"));
        }
        if vn.space_id == self.spaces.register {
            if vn.offset >= (MAX_JIT_REGS * 8) as u64 {
                return Err(refuse("a register outside the context"));
            }
            let disp = offset::REGS + vn.offset as u16;
            return Ok((Slot { disp, size }, false));
        }
        if vn.space_id == self.spaces.unique {
            let piece = vn.offset & !7;
            let index = match self.temps.iter().position(|t| t.0 == piece) {
                Some(index) => index,
                None if self.temps.len() < MAX_JIT_TEMPS => {
                    self.temps.push((piece, 0));
                    self.temps.len() - 1
                }
                None => return Err(refuse("too many temporaries")),
            };
            let mask = byte_mask(vn.offset, size);
            let disp = offset::TEMPS + (index * 8) as u16 + (vn.offset & 7) as u16;
            let unwritten = self.temps[index].1 & mask != mask;
            return Ok((Slot { disp, size }, unwritten));
        }
        Err(refuse("an operand in memory"))
    }
}

fn unary_op(opcode: PcodeOpcode) -> Option<Unary> {
    use PcodeOpcode as P;
    Some(match opcode {
        P::Copy | P::IntZExt => Unary::Copy,
        P::IntSExt => Unary::SignExtend,
        P::IntNegate => Unary::Not,
        P::Int2Comp => Unary::Negate,
        P::BoolNegate => Unary::BoolNot,
        P::PopCount if host_counts_bits() => Unary::PopCount,
        P::LzCount if host_counts_bits() => Unary::LeadingZeros,
        _ => return None,
    })
}

fn binary_op(opcode: PcodeOpcode) -> Option<Binary> {
    use PcodeOpcode as P;
    Some(match opcode {
        P::IntAdd => Binary::Add,
        P::IntSub => Binary::Sub,
        P::IntMult => Binary::Mul,
        P::IntAnd => Binary::And,
        P::IntOr => Binary::Or,
        P::IntXor => Binary::Xor,
        P::IntLeft => Binary::ShiftLeft,
        P::IntRight => Binary::ShiftRight,
        P::IntSRight => Binary::ShiftRightSigned,
        P::IntEqual => Binary::Equal,
        P::IntNotEqual => Binary::NotEqual,
        P::IntLess => Binary::Less,
        P::IntLessEqual => Binary::LessEqual,
        P::IntSLess => Binary::LessSigned,
        P::IntSLessEqual => Binary::LessEqualSigned,
        P::IntCarry => Binary::Carry,
        P::IntSCarry => Binary::SignedCarry,
        P::IntSBorrow => Binary::SignedBorrow,
        P::BoolAnd => Binary::BoolAnd,
        P::BoolOr => Binary::BoolOr,
        P::BoolXor => Binary::BoolXor,
        P::Piece => Binary::Piece,
        _ => return None,
    })
}

fn operand_size(vn: &Varnode) -> Option<u8> {
    matches!(vn.size, 1 | 2 | 4 | 8).then_some(vn.size as u8)
}

/// The bytes of its eight-byte piece that a naturally aligned varnode covers.
fn byte_mask(offset: u64, size: u8) -> u8 {
    (0xFFu8 >> (8 - size)) << (offset & 7)
}
