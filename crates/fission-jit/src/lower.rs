//! What each operation means, in terms both backends implement.
//!
//! The meaning of every p-code operation the JIT accepts is written once,
//! here; a backend supplies 64-bit register instructions through
//! [`Assembler`]. Values are held zero-extended in 64-bit registers, and a
//! store keeps the low bytes.

use crate::block::{Binary, GuestBlock, Op, Operand, Slot, Unary};
use crate::context::JitExitReason;

#[cfg(target_arch = "x86_64")]
pub(crate) type HostAssembler = crate::x86_64::X64;
#[cfg(not(target_arch = "x86_64"))]
pub(crate) type HostAssembler = crate::aarch64::A64;

/// Whether the host can count bits the way `POPCOUNT` and `LZCOUNT` need.
///
/// `POPCNT` and `LZCNT` are optional on x86-64, and a processor without
/// `LZCNT` runs it as `BSR`, which answers something else.
pub(crate) fn host_counts_bits() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("popcnt")
            && std::arch::is_x86_feature_detected!("lzcnt")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        true
    }
}

/// The two registers a lowering works in. Results are left in `A`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reg {
    A,
    B,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arith {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shift {
    Left,
    Right,
    RightSigned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Condition {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    LessSigned,
    LessEqualSigned,
}

/// Which overflow of a 64-bit addition or subtraction to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Overflow {
    Carry,
    SignedAdd,
    SignedSub,
}

/// A forward branch waiting for its destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fixup(pub(crate) usize);

pub(crate) trait Assembler: Default {
    fn position(&self) -> usize;
    fn finish(self) -> Vec<u8>;

    /// Called with the context pointer, as the host's C ABI passes it.
    fn prologue(&mut self);
    /// Take `instructions` from the budget, or branch, leaving the budget as
    /// it is, when it has fewer.
    fn charge(&mut self, instructions: u32) -> Fixup;
    /// Record the exit and return to the caller.
    fn leave(&mut self, pc: u64, reason: JitExitReason);
    /// A jump to the next instruction, to be pointed at another block by
    /// writing [`Self::link_bytes`] at the offset returned.
    fn link_site(&mut self) -> usize;
    /// The four bytes that make the jump at `site` go to `target`, both
    /// offsets in one slab of at most [`crate::MAX_SLAB_BYTES`].
    fn link_bytes(site: usize, target: usize) -> [u8; 4];
    fn jump_if_nonzero(&mut self) -> Fixup;
    /// Make `fixup` branch to here.
    fn bind(&mut self, fixup: Fixup);

    fn load(&mut self, reg: Reg, from: Slot);
    fn load_const(&mut self, reg: Reg, value: u64);
    /// Store the low bytes of `A`.
    fn store(&mut self, to: Slot);

    /// `A = A op B`.
    fn arith(&mut self, op: Arith);
    fn not(&mut self);
    fn negate(&mut self);
    /// Sign-extend the low `bytes` (1, 2 or 4) of `reg`.
    fn sign_extend(&mut self, reg: Reg, bytes: u8);
    /// Shift `reg` by `count`, at most 63.
    fn shift_const(&mut self, reg: Reg, kind: Shift, count: u32);
    /// `A = A shifted by B`, for any `B`. A left or logical right shift by
    /// `width` or more gives zero; an arithmetic one by 63 or more gives the
    /// sign.
    fn shift(&mut self, kind: Shift, width: u32);
    /// `A = (A condition B)`, as 0 or 1.
    fn compare(&mut self, condition: Condition);
    /// `reg = (reg != 0)`, as 0 or 1.
    fn to_bool(&mut self, reg: Reg);
    /// `A = 1` if `A + B` or `A - B` overflows 64 bits, else 0.
    fn overflow(&mut self, kind: Overflow);
    fn pop_count(&mut self);
    fn leading_zeros(&mut self);
}

/// A block's code, before it has an address.
pub(crate) struct Compiled {
    pub(crate) code: Vec<u8>,
    /// Where another block enters: past the prologue.
    pub(crate) chain_entry: usize,
    /// Each direct exit: its guest PC, and the offset of its
    /// [`Assembler::link_site`].
    pub(crate) links: Vec<(u64, usize)>,
}

pub(crate) fn compile<A: Assembler>(block: &GuestBlock) -> Compiled {
    let mut asm = A::default();
    let mut links = Vec::new();
    let mut taken = Vec::new();
    asm.prologue();
    let chain_entry = asm.position();
    let over_budget = asm.charge(block.instructions());

    let mut next_pc = block.next_pc();
    for op in block.ops() {
        match *op {
            Op::Unary(unary, a, out) => {
                lower_unary(&mut asm, unary, a);
                asm.store(out);
            }
            Op::Binary(binary, a, b, out) => {
                lower_binary(&mut asm, binary, a, b);
                asm.store(out);
            }
            Op::BranchIf { condition, target } => {
                load(&mut asm, Reg::A, condition);
                taken.push((asm.jump_if_nonzero(), target));
            }
            Op::Branch { target } => next_pc = target,
        }
    }

    let mut exit = |asm: &mut A, pc| {
        links.push((pc, asm.link_site()));
        asm.leave(pc, JitExitReason::Branch);
    };
    exit(&mut asm, next_pc);
    for (fixup, target) in taken {
        asm.bind(fixup);
        exit(&mut asm, target);
    }
    asm.bind(over_budget);
    asm.leave(block.entry_pc(), JitExitReason::BudgetExhausted);

    Compiled {
        code: asm.finish(),
        chain_entry,
        links,
    }
}

fn load<A: Assembler>(asm: &mut A, reg: Reg, operand: Operand) {
    match operand {
        Operand::Const { value, .. } => asm.load_const(reg, value),
        Operand::Slot(slot) => asm.load(reg, slot),
    }
}

fn load_signed<A: Assembler>(asm: &mut A, reg: Reg, operand: Operand) {
    load(asm, reg, operand);
    if operand.size() < 8 {
        asm.sign_extend(reg, operand.size());
    }
}

fn lower_unary<A: Assembler>(asm: &mut A, unary: Unary, a: Operand) {
    match unary {
        Unary::Copy => load(asm, Reg::A, a),
        Unary::SignExtend => load_signed(asm, Reg::A, a),
        Unary::Not => {
            load(asm, Reg::A, a);
            asm.not();
        }
        Unary::Negate => {
            load(asm, Reg::A, a);
            asm.negate();
        }
        Unary::BoolNot => {
            load(asm, Reg::A, a);
            asm.load_const(Reg::B, 0);
            asm.compare(Condition::Equal);
        }
        Unary::PopCount => {
            load(asm, Reg::A, a);
            asm.pop_count();
        }
        Unary::LeadingZeros => {
            // At the top of the register, with a one below it, so that the
            // count stops at the operand's width when it is zero.
            load(asm, Reg::A, a);
            let spare = 64 - 8 * u32::from(a.size());
            if spare > 0 {
                asm.shift_const(Reg::A, Shift::Left, spare);
                asm.load_const(Reg::B, 1 << (spare - 1));
                asm.arith(Arith::Or);
            }
            asm.leading_zeros();
        }
        Unary::DropBytes(bytes) if bytes < 8 => {
            load(asm, Reg::A, a);
            asm.shift_const(Reg::A, Shift::Right, 8 * bytes as u32);
        }
        Unary::DropBytes(_) => asm.load_const(Reg::A, 0),
    }
}

fn lower_binary<A: Assembler>(asm: &mut A, binary: Binary, a: Operand, b: Operand) {
    let arith = |asm: &mut A, op| {
        load(asm, Reg::A, a);
        load(asm, Reg::B, b);
        asm.arith(op);
    };
    let compare = |asm: &mut A, condition| {
        load(asm, Reg::A, a);
        load(asm, Reg::B, b);
        asm.compare(condition);
    };
    let compare_signed = |asm: &mut A, condition| {
        load_signed(asm, Reg::A, a);
        load_signed(asm, Reg::B, b);
        asm.compare(condition);
    };
    // With both operands at the top of the register, a narrow addition
    // overflows exactly when the 64-bit one does.
    let overflow = |asm: &mut A, kind| {
        let spare = 64 - 8 * u32::from(a.size());
        for (reg, operand) in [(Reg::A, a), (Reg::B, b)] {
            load(asm, reg, operand);
            if spare > 0 {
                asm.shift_const(reg, Shift::Left, spare);
            }
        }
        asm.overflow(kind);
    };
    let boolean = |asm: &mut A, op| {
        for (reg, operand) in [(Reg::A, a), (Reg::B, b)] {
            load(asm, reg, operand);
            asm.to_bool(reg);
        }
        asm.arith(op);
    };
    match binary {
        Binary::Add => arith(asm, Arith::Add),
        Binary::Sub => arith(asm, Arith::Sub),
        Binary::Mul => arith(asm, Arith::Mul),
        Binary::And => arith(asm, Arith::And),
        Binary::Or => arith(asm, Arith::Or),
        Binary::Xor => arith(asm, Arith::Xor),
        Binary::ShiftLeft => lower_shift(asm, Shift::Left, a, b),
        Binary::ShiftRight => lower_shift(asm, Shift::Right, a, b),
        Binary::ShiftRightSigned => lower_shift(asm, Shift::RightSigned, a, b),
        Binary::Equal => compare(asm, Condition::Equal),
        Binary::NotEqual => compare(asm, Condition::NotEqual),
        Binary::Less => compare(asm, Condition::Less),
        Binary::LessEqual => compare(asm, Condition::LessEqual),
        Binary::LessSigned => compare_signed(asm, Condition::LessSigned),
        Binary::LessEqualSigned => compare_signed(asm, Condition::LessEqualSigned),
        Binary::Carry => overflow(asm, Overflow::Carry),
        Binary::SignedCarry => overflow(asm, Overflow::SignedAdd),
        Binary::SignedBorrow => overflow(asm, Overflow::SignedSub),
        Binary::BoolAnd => boolean(asm, Arith::And),
        Binary::BoolOr => boolean(asm, Arith::Or),
        Binary::BoolXor => boolean(asm, Arith::Xor),
        Binary::Piece => {
            // The first operand goes above the second.
            let low_bits = 8 * u32::from(b.size());
            if low_bits < 64 {
                load(asm, Reg::A, a);
                asm.shift_const(Reg::A, Shift::Left, low_bits);
                load(asm, Reg::B, b);
                asm.arith(Arith::Or);
            } else {
                load(asm, Reg::A, b);
            }
        }
    }
}

/// A count of the operand's width or more shifts everything out: zero, or
/// the sign for an arithmetic shift. The host would use the count's low bits.
fn lower_shift<A: Assembler>(asm: &mut A, kind: Shift, a: Operand, b: Operand) {
    let width = 8 * u32::from(a.size());
    if kind == Shift::RightSigned {
        load_signed(asm, Reg::A, a);
    } else {
        load(asm, Reg::A, a);
    }
    match b {
        Operand::Const { value, .. } if kind == Shift::RightSigned => {
            asm.shift_const(Reg::A, kind, value.min(63) as u32);
        }
        Operand::Const { value, .. } if value < u64::from(width) => {
            asm.shift_const(Reg::A, kind, value as u32);
        }
        Operand::Const { .. } => asm.load_const(Reg::A, 0),
        Operand::Slot(_) => {
            load(asm, Reg::B, b);
            asm.shift(kind, width);
        }
    }
}

#[cfg(test)]
mod tests {
    use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode as P, Varnode};

    use super::*;
    use crate::block::GuestSpaces;

    const SPACES: GuestSpaces = GuestSpaces {
        register: 4,
        unique: 2,
        ram: 3,
    };

    fn varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    /// Lowers every operation a block can hold, at every size, for the host
    /// this test does not run on too: that a backend has no hole shows
    /// without its hardware. What the code computes is the differential
    /// tests' business.
    #[test]
    fn both_backends_lower_every_operation() {
        let unary = [
            P::Copy,
            P::IntZExt,
            P::IntSExt,
            P::IntNegate,
            P::Int2Comp,
            P::BoolNegate,
            P::PopCount,
            P::LzCount,
        ];
        let binary = [
            P::IntAdd,
            P::IntSub,
            P::IntMult,
            P::IntAnd,
            P::IntOr,
            P::IntXor,
            P::IntLeft,
            P::IntRight,
            P::IntSRight,
            P::IntEqual,
            P::IntNotEqual,
            P::IntLess,
            P::IntLessEqual,
            P::IntSLess,
            P::IntSLessEqual,
            P::IntCarry,
            P::IntSCarry,
            P::IntSBorrow,
            P::BoolAnd,
            P::BoolOr,
            P::BoolXor,
            P::Piece,
            P::SubPiece,
        ];
        let op = |opcode, inputs: &[Varnode], output| PcodeOp {
            opcode,
            inputs: inputs.to_vec(),
            output,
            address: 0,
            seq_num: 0,
            asm_mnemonic: None,
        };
        for size in [1, 2, 4, 8] {
            let mut block = GuestBlock::new(0x1000, SPACES);
            let (a, b) = (varnode(4, 0, size), varnode(4, 8, size));
            for (index, opcode) in unary.into_iter().enumerate() {
                let counts = matches!(opcode, P::PopCount | P::LzCount);
                if counts && !host_counts_bits() {
                    continue;
                }
                let ops = [op(opcode, std::slice::from_ref(&a), Some(b.clone()))];
                block
                    .push_instruction(&ops, 0x1001 + index as u64)
                    .expect("a supported operation");
            }
            for opcode in binary {
                let mut ops = vec![op(
                    opcode,
                    &[a.clone(), Varnode::constant(3, size)],
                    Some(b.clone()),
                )];
                if opcode != P::SubPiece {
                    ops.push(op(opcode, &[a.clone(), b.clone()], Some(b.clone())));
                }
                block
                    .push_instruction(&ops, 0x1100)
                    .expect("a supported operation");
            }
            let branch = op(P::CBranch, &[varnode(3, 0x2000, 8), a], None);
            block
                .push_instruction(&[branch], 0x1200)
                .expect("a supported branch");

            let x86 = compile::<crate::x86_64::X64>(&block);
            let arm = compile::<crate::aarch64::A64>(&block);
            for compiled in [&x86, &arm] {
                let targets: Vec<_> = compiled.links.iter().map(|link| link.0).collect();
                assert_eq!(targets, [0x1200, 0x2000]);
                assert!(compiled.chain_entry < compiled.code.len());
            }
            assert_eq!(arm.code.len() % 4, 0);
            assert!(arm.links.iter().all(|link| link.1 % 4 == 0));
        }
    }
}
