//! P-code fixture builders and a function generator for the builder's tests
//! over the scalar SSA: emission admission, input pieces, lane webs and
//! loop-carried merges.
//!
//! `fission-midend-ssa` has its own copy, with a reference interpreter beside
//! it, and keeps it private: that crate's public surface is what the builder
//! calls (ADR 0035). Nothing ties the two generators together. The floors in
//! the tests here count cases of the functions this one draws.

use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

const REG: u64 = RUST_SLEIGH_REGISTER_SPACE_ID;
const UNI: u64 = RUST_SLEIGH_UNIQUE_SPACE_ID;
const RAM: u64 = 3;
const BLOCK_BASE: u64 = 0x1000;
const BLOCK_STRIDE: u64 = 0x100;

// ---------------------------------------------------------------- builders

fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

pub(super) fn reg(offset: u64, size: u32) -> Varnode {
    vn(REG, offset, size)
}

pub(super) fn uni(offset: u64, size: u32) -> Varnode {
    vn(UNI, offset, size)
}

/// A directly named RAM cell (a global).
fn ram(offset: u64, size: u32) -> Varnode {
    vn(RAM, offset, size)
}

pub(super) fn c(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

fn block_addr(block: usize) -> u64 {
    BLOCK_BASE + BLOCK_STRIDE * block as u64
}

fn target(block: usize) -> Varnode {
    vn(RAM, block_addr(block), 8)
}

pub(super) fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

pub(super) fn set(out: Varnode, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> PcodeOp {
    op(opcode, Some(out), inputs)
}

pub(super) fn copy(out: Varnode, value: Varnode) -> PcodeOp {
    set(out, PcodeOpcode::Copy, vec![value])
}

pub(super) fn add(out: Varnode, a: Varnode, b: Varnode) -> PcodeOp {
    set(out, PcodeOpcode::IntAdd, vec![a, b])
}

pub(super) fn branch(block: usize) -> PcodeOp {
    op(PcodeOpcode::Branch, None, vec![target(block)])
}

pub(super) fn cbranch(block: usize, cond: Varnode) -> PcodeOp {
    op(PcodeOpcode::CBranch, None, vec![target(block), cond])
}

/// An instruction-local forward skip over the next `skipped` operations.
fn skip_if(cond: Varnode, skipped: i64) -> PcodeOp {
    op(PcodeOpcode::CBranch, None, vec![c(skipped + 1, 4), cond])
}

pub(super) fn call() -> PcodeOp {
    op(PcodeOpcode::Call, None, vec![vn(RAM, 0x9000, 8)])
}

pub(super) fn ret() -> PcodeOp {
    op(PcodeOpcode::Return, None, vec![])
}

pub(super) fn func(blocks: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(i, mut ops)| {
            for (k, o) in ops.iter_mut().enumerate() {
                o.seq_num = k as u32;
                // One machine instruction per block keeps instruction-local
                // skips local: their targets are resolved by sequence number.
                o.address = block_addr(i);
            }
            PcodeBasicBlock {
                index: i as u32,
                start_address: block_addr(i),
                successors: vec![],
                ops,
            }
        })
        .collect();
    let f = PcodeFunction { blocks };
    f.validate().expect("fixture must be valid p-code");
    f
}

// --------------------------------------------------------------- generator

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

/// A deliberately small operand pool, so the same expression recurs.
fn operand(rng: &mut Rng, size: u32) -> Varnode {
    match rng.below(12) {
        0 | 1 => c(*rng.pick(&[0i64, 1, 3, 0x7f, 0x80, 0xff]), size),
        2..=7 => {
            let offsets: &[u64] = match size {
                1 => &[0, 1, 4, 5],
                2 => &[0, 4],
                _ => &[0, 4],
            };
            reg(*rng.pick(offsets), size)
        }
        8..=10 => uni(0x100 + 8 * rng.below(3), size),
        _ => ram(0x10 + 8 * rng.below(2), size),
    }
}

fn dest(rng: &mut Rng, size: u32) -> Varnode {
    loop {
        let v = operand(rng, size);
        if !v.is_constant {
            return v;
        }
    }
}

fn random_op(rng: &mut Rng) -> PcodeOp {
    use PcodeOpcode::*;
    let size = *rng.pick(&[1u32, 2, 4, 4]);
    match rng.below(26) {
        0..=2 => set(dest(rng, size), Copy, vec![operand(rng, size)]),
        3..=11 => {
            let o = *rng.pick(&[
                IntAdd, IntAdd, IntSub, IntMult, IntAnd, IntOr, IntXor, IntDiv, IntSRem,
            ]);
            set(
                dest(rng, size),
                o,
                vec![operand(rng, size), operand(rng, size)],
            )
        }
        12 | 13 => {
            let o = *rng.pick(&[IntLeft, IntRight, IntSRight]);
            set(
                dest(rng, size),
                o,
                vec![operand(rng, size), operand(rng, 1)],
            )
        }
        14 | 15 => {
            let o = *rng.pick(&[
                IntEqual,
                IntNotEqual,
                IntLess,
                IntSLess,
                IntCarry,
                IntSCarry,
                IntSBorrow,
            ]);
            set(
                dest(rng, 1),
                o,
                vec![operand(rng, size), operand(rng, size)],
            )
        }
        16 => set(
            dest(rng, size),
            *rng.pick(&[IntNegate, Int2Comp]),
            vec![operand(rng, size)],
        ),
        17 => {
            let narrow = *rng.pick(&[1u32, 2]);
            set(
                dest(rng, narrow * 2),
                *rng.pick(&[IntZExt, IntSExt]),
                vec![operand(rng, narrow)],
            )
        }
        18 => {
            let drop = rng.below(2) as u32;
            set(
                dest(rng, 2),
                SubPiece,
                vec![operand(rng, 4), c(i64::from(drop), 4)],
            )
        }
        19 => set(dest(rng, 2), Piece, vec![operand(rng, 1), operand(rng, 1)]),
        20 => set(
            dest(rng, 1),
            *rng.pick(&[BoolAnd, BoolOr, BoolXor]),
            vec![operand(rng, 1), operand(rng, 1)],
        ),
        21 => call(),
        22 => set(
            dest(rng, size),
            Load,
            vec![c(RAM as i64, 4), operand(rng, 4)],
        ),
        23 => op(Store, None, vec![operand(rng, 4), operand(rng, size)]),
        _ => set(
            dest(rng, size),
            IntAdd,
            vec![operand(rng, size), operand(rng, size)],
        ),
    }
}

pub(super) fn random_function(seed: u64) -> PcodeFunction {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let blocks = 2 + rng.below(5) as usize;
    let mut bodies: Vec<Vec<PcodeOp>> = Vec::new();
    for b in 0..blocks {
        let mut ops: Vec<PcodeOp> = Vec::new();
        for _ in 0..2 + rng.below(7) {
            // Recompute an expression seen earlier (anywhere in the function so
            // far), sometimes with its operands swapped: the interesting case.
            let earlier: Vec<&PcodeOp> = bodies
                .iter()
                .flatten()
                .chain(ops.iter())
                .filter(|o: &&PcodeOp| {
                    o.output.is_some() && o.inputs.len() == 2 && o.opcode != PcodeOpcode::Load
                })
                .collect();
            if !earlier.is_empty() && rng.below(3) == 0 {
                let again = (*rng.pick(&earlier)).clone();
                let mut inputs = again.inputs.clone();
                if rng.below(3) == 0 {
                    inputs.swap(0, 1);
                }
                let out = dest(&mut rng, again.output.as_ref().unwrap().size);
                ops.push(set(out, again.opcode, inputs));
                continue;
            }
            if rng.below(14) == 0 {
                // cmov-style skip over the next one or two operations
                let skipped = 1 + rng.below(2) as i64;
                ops.push(skip_if(operand(&mut rng, 1), skipped));
                for _ in 0..=skipped {
                    ops.push(random_op(&mut rng));
                }
            } else {
                ops.push(random_op(&mut rng));
            }
        }
        match rng.below(6) {
            0..=2 => {
                let t = rng.below(blocks as u64) as usize;
                ops.push(cbranch(t, operand(&mut rng, 1)));
            }
            3 if b + 1 < blocks => ops.push(branch(rng.below(blocks as u64) as usize)),
            4 => ops.push(ret()),
            _ => {}
        }
        bodies.push(ops);
    }
    func(bodies)
}
