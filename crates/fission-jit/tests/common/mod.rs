//! P-code builders, a deterministic random source, and a reference evaluator
//! written from the p-code reference manual, not from the code under test.

// Every test binary uses its own part of this.
#![allow(dead_code)]

use std::collections::BTreeMap;

use fission_jit::{GuestBlock, GuestSpaces, JitContext, JitEngine, JitError, MAX_JIT_REGS};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode as P, Varnode};

pub const SPACES: GuestSpaces = GuestSpaces {
    register: 4,
    unique: 2,
    ram: 3,
};

/// An engine, or `None` on a host the crate does not support, once it has
/// said so.
pub fn engine(slab_bytes: usize) -> Option<JitEngine> {
    if JitEngine::is_supported_host() {
        return Some(JitEngine::new(slab_bytes).expect("the host allocates executable memory"));
    }
    assert_eq!(
        JitEngine::new(slab_bytes).err(),
        Some(JitError::UnsupportedHost)
    );
    None
}

pub fn op(opcode: P, inputs: &[Varnode], output: Option<Varnode>) -> PcodeOp {
    PcodeOp {
        opcode,
        inputs: inputs.to_vec(),
        output,
        address: 0,
        seq_num: 0,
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

pub fn reg(offset: u64, size: u32) -> Varnode {
    varnode(SPACES.register, offset, size)
}

pub fn temp(offset: u64, size: u32) -> Varnode {
    varnode(SPACES.unique, offset, size)
}

pub fn ram(address: u64) -> Varnode {
    varnode(SPACES.ram, address, 8)
}

/// A constant as the lifter writes one: sign-extended from its size.
pub fn constant(value: u64, size: u32) -> Varnode {
    let spare = 64 - 8 * size;
    Varnode::constant((value << spare) as i64 >> spare, size)
}

pub fn branch(target: u64) -> PcodeOp {
    op(P::Branch, &[ram(target)], None)
}

pub fn branch_if(condition: Varnode, target: u64) -> PcodeOp {
    op(P::CBranch, &[ram(target), condition], None)
}

/// A block at `pc` of one instruction per entry of `instructions`, each four
/// bytes long.
pub fn block(pc: u64, instructions: &[Vec<PcodeOp>]) -> GuestBlock {
    let mut block = GuestBlock::new(pc, SPACES);
    for (index, ops) in instructions.iter().enumerate() {
        block
            .push_instruction(ops, pc + 4 * (index as u64 + 1))
            .unwrap_or_else(|refused| panic!("{refused}: {ops:?}"));
    }
    block
}

/// SplitMix64.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }

    /// Edge values as often as random ones.
    pub fn value(&mut self) -> u64 {
        match self.below(4) {
            0 => self.pick(&EDGES),
            1 => self.pick(&EDGES).wrapping_neg(),
            2 => self.below(70),
            _ => self.next(),
        }
    }
}

/// Values where some width's arithmetic, sign or shift count changes.
pub const EDGES: [u64; 22] = [
    0,
    1,
    2,
    7,
    8,
    15,
    16,
    31,
    32,
    63,
    64,
    65,
    0x7F,
    0x80,
    0xFF,
    0x7FFF,
    0x8000,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
    0x8000_0000_0000_0000,
];

pub const BINARY: [P; 23] = [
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

pub const UNARY: [P; 8] = [
    P::Copy,
    P::IntZExt,
    P::IntSExt,
    P::IntNegate,
    P::Int2Comp,
    P::BoolNegate,
    P::PopCount,
    P::LzCount,
];

/// The output size p-code gives the operation, or `None` if it does not take
/// operands of these sizes or the result does not fit eight bytes.
pub fn output_size(opcode: P, a: u32, b: u32) -> Option<u32> {
    match opcode {
        P::IntEqual
        | P::IntNotEqual
        | P::IntLess
        | P::IntLessEqual
        | P::IntSLess
        | P::IntSLessEqual
        | P::IntCarry
        | P::IntSCarry
        | P::IntSBorrow => (a == b).then_some(1),
        P::BoolAnd | P::BoolOr | P::BoolXor | P::BoolNegate => Some(1),
        P::IntLeft | P::IntRight | P::IntSRight => Some(a),
        P::IntZExt | P::IntSExt => Some(8),
        P::Piece => (a == b && a < 8).then_some(a + b),
        P::SubPiece => Some((a / 2).max(1)),
        P::PopCount | P::LzCount => Some(1),
        _ => (a == b).then_some(a),
    }
}

fn signed(value: u64, size: u32) -> i128 {
    let value = i128::from(value);
    let sign = 1i128 << (8 * size - 1);
    if value & sign != 0 {
        value - 2 * sign
    } else {
        value
    }
}

/// `opcode` on operands zero-extended from their sizes, before the result is
/// truncated to the output.
pub fn value(opcode: P, a: u64, a_size: u32, b: u64, b_size: u32) -> u64 {
    let bits = 8 * a_size;
    let flag = u64::from;
    let overflows = |exact: i128| {
        let limit = 1i128 << (bits - 1);
        flag(exact < -limit || exact >= limit)
    };
    match opcode {
        P::Copy | P::IntZExt => a,
        P::IntSExt => signed(a, a_size) as u64,
        P::IntNegate => u64::MAX - a,
        P::Int2Comp => 0u64.wrapping_sub(a),
        P::BoolNegate => flag(a == 0),
        P::PopCount => (0..bits).map(|bit| a >> bit & 1).sum(),
        P::LzCount => (0..bits).rev().take_while(|bit| a >> bit & 1 == 0).count() as u64,
        P::IntAdd => a.wrapping_add(b),
        P::IntSub => a.wrapping_sub(b),
        P::IntMult => (u128::from(a) * u128::from(b)) as u64,
        P::IntAnd => a & b,
        P::IntOr => a | b,
        P::IntXor => a ^ b,
        P::IntLeft if b < u64::from(bits) => a << b,
        P::IntRight if b < u64::from(bits) => a >> b,
        P::IntLeft | P::IntRight => 0,
        P::IntSRight => (signed(a, a_size) >> b.min(127)) as u64,
        P::IntEqual => flag(a == b),
        P::IntNotEqual => flag(a != b),
        P::IntLess => flag(a < b),
        P::IntLessEqual => flag(a <= b),
        P::IntSLess => flag(signed(a, a_size) < signed(b, b_size)),
        P::IntSLessEqual => flag(signed(a, a_size) <= signed(b, b_size)),
        P::IntCarry => flag((u128::from(a) + u128::from(b)) >> bits != 0),
        P::IntSCarry => overflows(signed(a, a_size) + signed(b, b_size)),
        P::IntSBorrow => overflows(signed(a, a_size) - signed(b, b_size)),
        P::BoolAnd => flag(a != 0 && b != 0),
        P::BoolOr => flag(a != 0 || b != 0),
        P::BoolXor => flag((a != 0) != (b != 0)),
        P::Piece => (u128::from(a) << (8 * b_size) | u128::from(b)) as u64,
        P::SubPiece => (u128::from(a) >> b.saturating_mul(8).min(127)) as u64,
        other => panic!("no reference for {other:?}"),
    }
}

/// The reference machine: the same registers, one byte at a time.
#[derive(Clone)]
pub struct Model {
    pub regs: [u64; MAX_JIT_REGS],
    temps: BTreeMap<u64, u8>,
}

impl Model {
    pub fn new(regs: [u64; MAX_JIT_REGS]) -> Self {
        Self {
            regs,
            temps: BTreeMap::new(),
        }
    }

    fn read(&self, vn: &Varnode) -> u64 {
        let byte = |i: u64| {
            if vn.is_constant {
                (vn.constant_val as u64).to_le_bytes()[i as usize]
            } else if vn.space_id == SPACES.register {
                let at = vn.offset + i;
                self.regs[(at / 8) as usize].to_le_bytes()[(at % 8) as usize]
            } else {
                self.temps[&(vn.offset + i)]
            }
        };
        (0..u64::from(vn.size)).fold(0, |value, i| value | u64::from(byte(i)) << (8 * i))
    }

    fn write(&mut self, vn: &Varnode, value: u64) {
        for i in 0..u64::from(vn.size) {
            let (at, byte) = (vn.offset + i, value.to_le_bytes()[i as usize]);
            if vn.space_id == SPACES.register {
                let slot = &mut self.regs[(at / 8) as usize];
                let mut bytes = slot.to_le_bytes();
                bytes[(at % 8) as usize] = byte;
                *slot = u64::from_le_bytes(bytes);
            } else {
                self.temps.insert(at, byte);
            }
        }
    }

    /// Run one instruction; the PC it branches to, if it does.
    pub fn instruction(&mut self, ops: &[PcodeOp]) -> Option<u64> {
        self.temps.clear();
        for op in ops {
            match op.opcode {
                P::Branch => return Some(op.inputs[0].offset),
                P::CBranch => {
                    if self.read(&op.inputs[1]) != 0 {
                        return Some(op.inputs[0].offset);
                    }
                }
                _ => {
                    let a = self.read(&op.inputs[0]);
                    let (b, b_size) = op
                        .inputs
                        .get(1)
                        .map_or((0, 1), |vn| (self.read(vn), vn.size));
                    let result = value(op.opcode, a, op.inputs[0].size, b, b_size);
                    self.write(op.output.as_ref().expect("a value has an output"), result);
                }
            }
        }
        None
    }
}

pub fn context(regs: &[u64; MAX_JIT_REGS], budget: u64) -> JitContext {
    let mut context = JitContext::new(budget);
    context.regs = *regs;
    context
}

pub fn random_regs(rng: &mut Rng) -> [u64; MAX_JIT_REGS] {
    let mut regs = [0; MAX_JIT_REGS];
    for slot in &mut regs {
        *slot = rng.value();
    }
    regs
}
