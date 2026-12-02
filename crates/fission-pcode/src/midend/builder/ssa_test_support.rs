//! Test support shared by the analyses over the scalar SSA: p-code fixture
//! builders, a function generator, and a concrete reference interpreter.
//!
//! The interpreter is the oracle. It executes lifted p-code over plain byte
//! arrays and knows nothing about SSA, dominance, classes or abstract
//! values; a test hands it an [`Observer`] that inspects the machine before
//! and after each operation. Its arithmetic is written independently of the
//! code under test (`u128`/`i128` with explicit modular reduction, shifts by
//! repeated single-bit steps).
//!
//! Calls scramble every register, temporary and RAM cell; stores scramble
//! RAM; loads produce arbitrary values; instruction-local branches (forward
//! and backward) are executed; division by zero ends the run.

use super::scalar_ssa::build_scalar_ssa_with_dominators;
use fission_midend_core::ir::{MlilPreviewOptions, NirScalarSsa};
use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map,
};
use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

pub(super) const REG: u64 = RUST_SLEIGH_REGISTER_SPACE_ID;
pub(super) const UNI: u64 = RUST_SLEIGH_UNIQUE_SPACE_ID;
pub(super) const RAM: u64 = 3;
pub(super) const BLOCK_BASE: u64 = 0x1000;
pub(super) const BLOCK_STRIDE: u64 = 0x100;

// ---------------------------------------------------------------- builders

pub(super) fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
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
pub(super) fn ram(offset: u64, size: u32) -> Varnode {
    vn(RAM, offset, size)
}

pub(super) fn c(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

pub(super) fn block_addr(block: usize) -> u64 {
    BLOCK_BASE + BLOCK_STRIDE * block as u64
}

pub(super) fn target(block: usize) -> Varnode {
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
pub(super) fn skip_if(cond: Varnode, skipped: i64) -> PcodeOp {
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

// ------------------------------------------------------- reference oracle

pub(super) fn rmod(size: u32) -> u128 {
    1u128 << (8 * size)
}

pub(super) fn rsigned(value: u64, size: u32) -> i128 {
    let v = u128::from(value) % rmod(size);
    if v >= rmod(size) / 2 {
        v as i128 - rmod(size) as i128
    } else {
        v as i128
    }
}

pub(super) fn rwrap(value: i128, size: u32) -> u64 {
    value.rem_euclid(rmod(size) as i128) as u64
}

/// Reference semantics; `None` is a fault (division by zero) or an op the
/// generator does not emit.
pub(super) fn ref_eval(opcode: PcodeOpcode, ins: &[(u64, u32)], out: u32) -> Option<u64> {
    use PcodeOpcode::*;
    let u = |i: usize| i128::from(ins[i].0);
    let s = |i: usize| rsigned(ins[i].0, ins[i].1);
    match opcode {
        Copy | IntZExt => Some(ins[0].0),
        IntSExt => Some(rwrap(s(0), out)),
        IntAdd => Some(rwrap(u(0) + u(1), out)),
        IntSub => Some(rwrap(u(0) - u(1), out)),
        IntMult => Some((u128::from(ins[0].0) * u128::from(ins[1].0) % rmod(out)) as u64),
        IntAnd => Some(ins[0].0 & ins[1].0),
        IntOr => Some(ins[0].0 | ins[1].0),
        IntXor => Some(ins[0].0 ^ ins[1].0),
        IntNegate => Some(rwrap(-u(0) - 1, out)),
        Int2Comp => Some(rwrap(-u(0), out)),
        IntDiv => (ins[1].0 != 0).then(|| ins[0].0 / ins[1].0),
        IntRem => (ins[1].0 != 0).then(|| ins[0].0 % ins[1].0),
        IntSDiv => (ins[1].0 != 0).then(|| rwrap(s(0) / s(1), out)),
        IntSRem => (ins[1].0 != 0).then(|| rwrap(s(0) % s(1), out)),
        IntLeft | IntRight | IntSRight => {
            let mut cur = ins[0].0;
            for _ in 0..ins[1].0.min(u64::from(8 * out)) {
                cur = match opcode {
                    IntLeft => rwrap(i128::from(cur) * 2, out),
                    IntRight => cur / 2,
                    _ => rwrap(rsigned(cur, out).div_euclid(2), out),
                };
            }
            Some(cur)
        }
        IntEqual => Some(u64::from(ins[0].0 == ins[1].0)),
        IntNotEqual => Some(u64::from(ins[0].0 != ins[1].0)),
        IntLess => Some(u64::from(ins[0].0 < ins[1].0)),
        IntLessEqual => Some(u64::from(ins[0].0 <= ins[1].0)),
        IntSLess => Some(u64::from(s(0) < s(1))),
        IntSLessEqual => Some(u64::from(s(0) <= s(1))),
        IntCarry => Some(u64::from(u(0) + u(1) >= rmod(ins[0].1) as i128)),
        IntSCarry | IntSBorrow => {
            let half = rmod(ins[0].1) as i128 / 2;
            let r = if opcode == IntSCarry {
                s(0) + s(1)
            } else {
                s(0) - s(1)
            };
            Some(u64::from(r < -half || r >= half))
        }
        BoolNegate => Some(ins[0].0 ^ 1),
        BoolAnd => Some(ins[0].0 & ins[1].0),
        BoolOr => Some(ins[0].0 | ins[1].0),
        BoolXor => Some(ins[0].0 ^ ins[1].0),
        SubPiece => Some(if ins[1].0 >= 16 {
            0
        } else {
            rwrap(u(0) >> (8 * ins[1].0), out)
        }),
        Piece => Some(rwrap(u(0) * rmod(ins[1].1) as i128 + u(1), out)),
        PopCount => Some((0..64).filter(|b| (ins[0].0 >> b) & 1 == 1).count() as u64),
        _ => None,
    }
}

pub(super) fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

/// Concrete state: three byte arrays, one per modelled space.
pub(super) struct Machine {
    regs: [u8; 64],
    uniq: [u8; 512],
    ram: [u8; 64],
    entropy: u64,
    big: bool,
}

impl Machine {
    pub(super) fn new(run: u64, big: bool) -> Self {
        let mut m = Machine {
            regs: [0; 64],
            uniq: [0; 512],
            ram: [0; 64],
            entropy: mix(run ^ 0xabcd_ef01),
            big,
        };
        m.scramble(true);
        m
    }

    pub(super) fn next(&mut self) -> u64 {
        self.entropy = mix(self.entropy.wrapping_add(0x9e37_79b9_7f4a_7c15));
        self.entropy
    }

    /// New arbitrary contents: everything for a call, RAM only for a store.
    pub(super) fn scramble(&mut self, everything: bool) {
        if everything {
            for i in 0..self.regs.len() {
                self.regs[i] = self.next() as u8;
            }
            for i in 0..self.uniq.len() {
                self.uniq[i] = self.next() as u8;
            }
        }
        for i in 0..self.ram.len() {
            self.ram[i] = self.next() as u8;
        }
    }

    pub(super) fn byte(&mut self, space: u64, offset: u64) -> &mut u8 {
        match space {
            REG => &mut self.regs[offset as usize],
            UNI => &mut self.uniq[offset as usize - 0x100],
            RAM => &mut self.ram[offset as usize],
            other => panic!("oracle does not model space {other}"),
        }
    }

    /// Raw storage bytes in address order; no byte-order interpretation.
    pub(super) fn bytes(&mut self, space: u64, offset: u64, size: u32) -> Vec<u8> {
        (0..u64::from(size))
            .map(|i| *self.byte(space, offset + i))
            .collect()
    }

    pub(super) fn position(&self, i: u32, size: u32) -> u64 {
        u64::from(if self.big { size - 1 - i } else { i })
    }

    pub(super) fn read(&mut self, v: &Varnode) -> u64 {
        if v.is_constant {
            let raw = v.constant_val as u64;
            return if v.size >= 8 {
                raw
            } else {
                raw & ((1u64 << (8 * v.size)) - 1)
            };
        }
        (0..v.size).fold(0u64, |acc, i| {
            let pos = self.position(i, v.size);
            acc | (u64::from(*self.byte(v.space_id, v.offset + pos)) << (8 * i))
        })
    }

    pub(super) fn write(&mut self, v: &Varnode, value: u64) {
        for i in 0..v.size {
            let pos = self.position(i, v.size);
            *self.byte(v.space_id, v.offset + pos) = (value >> (8 * i)) as u8;
        }
    }
}

#[derive(Debug)]
pub(super) struct Violation(pub(super) String);

pub(super) fn block_index_of(f: &PcodeFunction, v: &Varnode) -> usize {
    f.blocks
        .iter()
        .position(|b| b.start_address == v.offset)
        .expect("fixture branches target block starts")
}

// ------------------------------------------------- random differential run

pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub(super) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(super) fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

/// A deliberately small operand pool, so the same expression recurs.
pub(super) fn operand(rng: &mut Rng, size: u32) -> Varnode {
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

pub(super) fn dest(rng: &mut Rng, size: u32) -> Varnode {
    loop {
        let v = operand(rng, size);
        if !v.is_constant {
            return v;
        }
    }
}

pub(super) fn random_op(rng: &mut Rng) -> PcodeOp {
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

pub(super) fn describe(f: &PcodeFunction) -> String {
    let show = |v: &Varnode| {
        if v.is_constant {
            format!("#{:#x}:{}", v.constant_val, v.size)
        } else {
            format!("s{}@{:#x}:{}", v.space_id, v.offset, v.size)
        }
    };
    let mut s = String::new();
    for (i, b) in f.blocks.iter().enumerate() {
        s.push_str(&format!("block {i}:\n"));
        for (k, o) in b.ops.iter().enumerate() {
            let out = o.output.as_ref().map(&show).unwrap_or_default();
            let ins: Vec<String> = o.inputs.iter().map(&show).collect();
            s.push_str(&format!(
                "  {k}: {out} = {:?} {}\n",
                o.opcode,
                ins.join(", ")
            ));
        }
    }
    s
}

/// The scalar SSA of `f` with the CFG and immediate dominators it was built on.
pub(super) struct BuiltSsa {
    pub(super) ssa: NirScalarSsa,
    pub(super) successors: Vec<Vec<usize>>,
    pub(super) predecessors: Vec<Vec<usize>>,
    pub(super) idom: Vec<Option<usize>>,
}

pub(super) fn build_ssa(f: &PcodeFunction) -> BuiltSsa {
    let address_to_index = build_address_to_index_map(f);
    let layout = build_layout_fallthrough_map(f);
    let successors = build_successor_index_map(f, &address_to_index, &layout);
    let predecessors = build_predecessor_index_map(&successors);
    let (ssa, idom) = build_scalar_ssa_with_dominators(
        f,
        &successors,
        &predecessors,
        &MlilPreviewOptions::default(),
        None,
    );
    BuiltSsa {
        ssa,
        successors,
        predecessors,
        idom,
    }
}

/// What a test checks while the interpreter runs. Every hook may read (and
/// lazily materialise) machine state; returning an error ends the run.
pub(super) trait Observer {
    /// Control has just entered `block`.
    fn enter_block(&mut self, _m: &mut Machine, _block: usize) -> Result<(), Violation> {
        Ok(())
    }
    /// The operation at `(block, op)` is about to execute.
    fn before_op(&mut self, _m: &mut Machine, _block: usize, _op: usize) -> Result<(), Violation> {
        Ok(())
    }
    /// The operation at `(block, op)` has executed and control continues
    /// inside the block. Not called for a block terminator, a return, or an
    /// operation that faulted.
    fn after_op(&mut self, _m: &mut Machine, _block: usize, _op: usize) -> Result<(), Violation> {
        Ok(())
    }
}

/// Execute `f` once from block 0 with inputs derived from `run`.
pub(super) fn execute(
    f: &PcodeFunction,
    run: u64,
    big: bool,
    observer: &mut impl Observer,
) -> Result<(), Violation> {
    execute_bounded(f, run, big, 400, observer)
}

/// [`execute`] with an explicit bound on executed operations, for loops.
pub(super) fn execute_bounded(
    f: &PcodeFunction,
    run: u64,
    big: bool,
    max_steps: usize,
    observer: &mut impl Observer,
) -> Result<(), Violation> {
    let mut m = Machine::new(run, big);
    let mut block = 0usize;
    let mut steps = 0;
    loop {
        observer.enter_block(&mut m, block)?;
        let ops = &f.blocks[block].ops;
        let mut k = 0usize;
        let mut next = (block + 1 < f.blocks.len()).then_some(block + 1);
        while k < ops.len() {
            steps += 1;
            if steps > max_steps {
                return Ok(());
            }
            observer.before_op(&mut m, block, k)?;
            let o = &ops[k];
            let mut jump: Option<usize> = None;
            match o.opcode {
                PcodeOpcode::Return => return Ok(()),
                PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                    let taken = o.opcode == PcodeOpcode::Branch || m.read(&o.inputs[1]) != 0;
                    if o.inputs[0].is_constant {
                        // Instruction-local: relative to this op's position.
                        if taken {
                            jump = Some((k as i64 + o.inputs[0].constant_val) as usize);
                        }
                    } else {
                        if taken {
                            next = Some(block_index_of(f, &o.inputs[0]));
                        }
                        break;
                    }
                }
                PcodeOpcode::Call => m.scramble(true),
                PcodeOpcode::Store => m.scramble(false),
                PcodeOpcode::Load => {
                    let v = m.next();
                    m.write(o.output.as_ref().unwrap(), v);
                }
                opcode => {
                    let ins: Vec<(u64, u32)> =
                        o.inputs.iter().map(|i| (m.read(i), i.size)).collect();
                    let out = o.output.as_ref().unwrap();
                    match ref_eval(opcode, &ins, out.size) {
                        Some(v) => m.write(out, v),
                        None => return Ok(()), // fault: execution stops here
                    }
                }
            }
            observer.after_op(&mut m, block, k)?;
            k = jump.unwrap_or(k + 1);
        }
        match next {
            Some(n) => block = n,
            None => return Ok(()),
        }
    }
}
