//! Checks for SSA value numbering.
//!
//! The oracle is a concrete p-code interpreter written in this file. It knows
//! nothing about SSA, dominance or classes: it executes the function over byte
//! arrays and is asked one kind of question, "do these two storages contain the
//! same bytes right now?". Every published fact reduces to that question:
//!
//! * before each executed operation, every group from `equal_groups_before`
//!   must hold identical bytes;
//! * for each [`Redundancy`], the leader's bytes just before the operation must
//!   equal the bytes the operation then writes.
//!
//! Calls scramble all registers, temporaries and RAM; stores scramble RAM;
//! instruction-local branches are executed, not skipped over. Negative
//! controls tamper with correct facts and require the checker to notice.

use super::super::scalar_ssa::build_scalar_ssa_with_dominators;
use super::*;
use fission_midend_core::ir::MlilPreviewOptions;
use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map,
};
use fission_pcode_ir::pcode::optimizer::CommonSubexpressionEliminator;
use fission_pcode_ir::{PcodeBasicBlock, Varnode};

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

fn reg(offset: u64, size: u32) -> Varnode {
    vn(REG, offset, size)
}

fn uni(offset: u64, size: u32) -> Varnode {
    vn(UNI, offset, size)
}

/// A directly named RAM cell (a global).
fn ram(offset: u64, size: u32) -> Varnode {
    vn(RAM, offset, size)
}

fn c(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

fn block_addr(block: usize) -> u64 {
    BLOCK_BASE + BLOCK_STRIDE * block as u64
}

fn target(block: usize) -> Varnode {
    vn(RAM, block_addr(block), 8)
}

fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn set(out: Varnode, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> PcodeOp {
    op(opcode, Some(out), inputs)
}

fn copy(out: Varnode, value: Varnode) -> PcodeOp {
    set(out, PcodeOpcode::Copy, vec![value])
}

fn add(out: Varnode, a: Varnode, b: Varnode) -> PcodeOp {
    set(out, PcodeOpcode::IntAdd, vec![a, b])
}

fn branch(block: usize) -> PcodeOp {
    op(PcodeOpcode::Branch, None, vec![target(block)])
}

fn cbranch(block: usize, cond: Varnode) -> PcodeOp {
    op(PcodeOpcode::CBranch, None, vec![target(block), cond])
}

/// An instruction-local forward skip over the next `skipped` operations.
fn skip_if(cond: Varnode, skipped: i64) -> PcodeOp {
    op(PcodeOpcode::CBranch, None, vec![c(skipped + 1, 4), cond])
}

fn call() -> PcodeOp {
    op(PcodeOpcode::Call, None, vec![vn(RAM, 0x9000, 8)])
}

fn ret() -> PcodeOp {
    op(PcodeOpcode::Return, None, vec![])
}

fn func(blocks: Vec<Vec<PcodeOp>>) -> PcodeFunction {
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

struct Analysed {
    f: PcodeFunction,
    ssa: NirScalarSsa,
    facts: SsaValueNumbering,
}

fn analyse_with(f: PcodeFunction, config: &ValueNumberingConfig) -> Analysed {
    let address_to_index = build_address_to_index_map(&f);
    let layout = build_layout_fallthrough_map(&f);
    let successors = build_successor_index_map(&f, &address_to_index, &layout);
    let predecessors = build_predecessor_index_map(&successors);
    let (ssa, idom) = build_scalar_ssa_with_dominators(
        &f,
        &successors,
        &predecessors,
        &MlilPreviewOptions::default(),
        None,
    );
    let facts = number_ssa_values(&f, &ssa, &successors, &predecessors, &idom, config);
    Analysed { f, ssa, facts }
}

fn analyse(f: PcodeFunction) -> Analysed {
    analyse_with(f, &ValueNumberingConfig::default())
}

impl Analysed {
    fn site(block: u32, op: u32) -> SsaOpSite {
        SsaOpSite { block, op }
    }

    /// The single SSA value written by the op at `(block, op)`.
    fn out(&self, block: u32, op: u32) -> SsaValueId {
        let pieces = &self.ssa.operation_outputs[&Self::site(block, op)];
        assert_eq!(pieces.len(), 1, "fixture output is one piece");
        pieces[0].value
    }

    fn class(&self, block: u32, op: u32) -> ValueClassId {
        self.facts
            .class_of(self.out(block, op))
            .expect("numbered value")
    }

    fn redundant_at(&self, block: u32, op: u32) -> Option<SsaValueId> {
        self.facts
            .redundancies()
            .iter()
            .find(|r| r.site == Self::site(block, op))
            .map(|r| r.leader)
    }
}

// ------------------------------------------------------- reference oracle

fn rmod(size: u32) -> u128 {
    1u128 << (8 * size)
}

fn rsigned(value: u64, size: u32) -> i128 {
    let v = u128::from(value) % rmod(size);
    if v >= rmod(size) / 2 {
        v as i128 - rmod(size) as i128
    } else {
        v as i128
    }
}

fn rwrap(value: i128, size: u32) -> u64 {
    value.rem_euclid(rmod(size) as i128) as u64
}

/// Reference semantics; `None` is a fault (division by zero) or an op the
/// generator does not emit.
fn ref_eval(opcode: PcodeOpcode, ins: &[(u64, u32)], out: u32) -> Option<u64> {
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

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

/// Concrete state: three byte arrays, one per modelled space.
struct Machine {
    regs: [u8; 64],
    uniq: [u8; 512],
    ram: [u8; 64],
    entropy: u64,
    big: bool,
}

impl Machine {
    fn new(run: u64, big: bool) -> Self {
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

    fn next(&mut self) -> u64 {
        self.entropy = mix(self.entropy.wrapping_add(0x9e37_79b9_7f4a_7c15));
        self.entropy
    }

    /// New arbitrary contents: everything for a call, RAM only for a store.
    fn scramble(&mut self, everything: bool) {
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

    fn byte(&mut self, space: u64, offset: u64) -> &mut u8 {
        match space {
            REG => &mut self.regs[offset as usize],
            UNI => &mut self.uniq[offset as usize - 0x100],
            RAM => &mut self.ram[offset as usize],
            other => panic!("oracle does not model space {other}"),
        }
    }

    /// Raw storage bytes in address order; no byte-order interpretation.
    fn bytes(&mut self, space: u64, offset: u64, size: u32) -> Vec<u8> {
        (0..u64::from(size))
            .map(|i| *self.byte(space, offset + i))
            .collect()
    }

    fn position(&self, i: u32, size: u32) -> u64 {
        u64::from(if self.big { size - 1 - i } else { i })
    }

    fn read(&mut self, v: &Varnode) -> u64 {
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

    fn write(&mut self, v: &Varnode, value: u64) {
        for i in 0..v.size {
            let pos = self.position(i, v.size);
            *self.byte(v.space_id, v.offset + pos) = (value >> (8 * i)) as u8;
        }
    }
}

/// A claim that two byte ranges are equal at a site.
#[derive(Clone)]
struct Equal {
    a: (u64, u64, u32),
    b: (u64, u64, u32),
    what: String,
}

/// Everything the oracle checks, resolved to raw storage ranges up front so
/// the interpreter loop never consults the analysis.
#[derive(Default, Clone)]
struct Claims {
    /// Must hold immediately before the op at the site.
    before: BTreeMap<(u32, u32), Vec<Equal>>,
    /// `a` sampled before the op must equal `b` sampled after it.
    across: BTreeMap<(u32, u32), Vec<Equal>>,
}

fn storage_range(ssa: &NirScalarSsa, value: SsaValueId) -> (u64, u64, u32) {
    let s = ssa.values[value.0 as usize].storage;
    (s.space_id, s.offset, s.size)
}

fn claims_of(a: &Analysed) -> Claims {
    let mut claims = Claims::default();
    for (b, block) in a.f.blocks.iter().enumerate() {
        for k in 0..block.ops.len() {
            let site = SsaOpSite {
                block: b as u32,
                op: k as u32,
            };
            for group in a.facts.equal_groups_before(&a.f, &a.ssa, site) {
                for pair in group.windows(2) {
                    claims
                        .before
                        .entry((b as u32, k as u32))
                        .or_default()
                        .push(Equal {
                            a: storage_range(&a.ssa, pair[0]),
                            b: storage_range(&a.ssa, pair[1]),
                            what: format!(
                                "held values {:?} and {:?} share a class",
                                pair[0], pair[1]
                            ),
                        });
                }
            }
        }
    }
    for r in a.facts.redundancies() {
        claims
            .across
            .entry((r.site.block, r.site.op))
            .or_default()
            .push(Equal {
                a: storage_range(&a.ssa, r.leader),
                b: storage_range(&a.ssa, r.value),
                what: format!("redundancy {:?} == leader {:?}", r.value, r.leader),
            });
    }
    for r in a.facts.operation_redundancies() {
        let range = |site: SsaOpSite| {
            let out = a.f.blocks[site.block as usize].ops[site.op as usize]
                .output
                .as_ref()
                .unwrap();
            (out.space_id, out.offset, out.size)
        };
        claims
            .across
            .entry((r.site.block, r.site.op))
            .or_default()
            .push(Equal {
                a: range(r.leader),
                b: range(r.site),
                what: format!("operation recomputes the output of {:?}", r.leader),
            });
    }
    claims
}

#[derive(Debug)]
struct Violation(String);

fn block_index_of(f: &PcodeFunction, v: &Varnode) -> usize {
    f.blocks
        .iter()
        .position(|b| b.start_address == v.offset)
        .expect("fixture branches target block starts")
}

/// Execute `f` once, checking `claims` at every operation it reaches.
fn check_run(f: &PcodeFunction, claims: &Claims, run: u64, big: bool) -> Result<(), Violation> {
    let mut m = Machine::new(run, big);
    let mut block = 0usize;
    let mut steps = 0;
    loop {
        let ops = &f.blocks[block].ops;
        let mut k = 0usize;
        let mut next = (block + 1 < f.blocks.len()).then_some(block + 1);
        while k < ops.len() {
            steps += 1;
            if steps > 400 {
                return Ok(());
            }
            let key = (block as u32, k as u32);
            for eq in claims.before.get(&key).into_iter().flatten() {
                let (x, y) = (
                    m.bytes(eq.a.0, eq.a.1, eq.a.2),
                    m.bytes(eq.b.0, eq.b.1, eq.b.2),
                );
                if x != y {
                    return Err(Violation(format!(
                        "run {run}: before block {block} op {k}: {} but {x:02x?} != {y:02x?}",
                        eq.what
                    )));
                }
            }
            let sampled: Vec<Vec<u8>> = claims
                .across
                .get(&key)
                .into_iter()
                .flatten()
                .map(|eq| m.bytes(eq.a.0, eq.a.1, eq.a.2))
                .collect();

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
                        k = ops.len();
                        continue;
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

            for (eq, before) in claims.across.get(&key).into_iter().flatten().zip(&sampled) {
                let after = m.bytes(eq.b.0, eq.b.1, eq.b.2);
                if *before != after {
                    return Err(Violation(format!(
                        "run {run}: block {block} op {k}: {} but leader held {before:02x?}, op wrote {after:02x?}",
                        eq.what
                    )));
                }
            }
            k = jump.unwrap_or(k + 1);
        }
        match next {
            Some(n) => block = n,
            None => return Ok(()),
        }
    }
}

fn check(a: &Analysed, runs: u64) -> Result<(), Violation> {
    check_claims(&a.f, &claims_of(a), runs)
}

fn check_claims(f: &PcodeFunction, claims: &Claims, runs: u64) -> Result<(), Violation> {
    for run in 0..runs {
        check_run(f, claims, run, false)?;
        check_run(f, claims, run, true)?;
    }
    Ok(())
}

// --------------------------------------------------------- hand fixtures

const A: u64 = 0;
const B: u64 = 4;
const T1: u64 = 0x100;
const T2: u64 = 0x108;
const T3: u64 = 0x110;

#[test]
fn commutative_operands_share_a_class_and_the_second_is_redundant() {
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(uni(T2, 4), reg(B, 4), reg(A, 4)),
        ret(),
    ]]));
    assert_eq!(a.facts.outcome, NumberingOutcome::Converged);
    assert_eq!(a.class(0, 0), a.class(0, 1));
    assert_eq!(a.redundant_at(0, 1), Some(a.out(0, 0)));
    assert_eq!(a.redundant_at(0, 0), None);
    check(&a, 64).unwrap();
}

#[test]
fn non_commutative_operands_and_widths_are_not_conflated() {
    let a = analyse(func(vec![vec![
        set(uni(T1, 4), PcodeOpcode::IntSub, vec![reg(A, 4), reg(B, 4)]),
        set(uni(T2, 4), PcodeOpcode::IntSub, vec![reg(B, 4), reg(A, 4)]),
        set(uni(T3, 1), PcodeOpcode::IntLess, vec![reg(A, 4), reg(B, 4)]),
        set(
            uni(0x118, 1),
            PcodeOpcode::IntSLess,
            vec![reg(A, 4), reg(B, 4)],
        ),
        set(uni(0x120, 2), PcodeOpcode::IntZExt, vec![reg(A, 1)]),
        set(uni(0x128, 4), PcodeOpcode::IntZExt, vec![reg(A, 1)]),
        ret(),
    ]]));
    assert_ne!(a.class(0, 0), a.class(0, 1), "a-b vs b-a");
    assert_ne!(a.class(0, 2), a.class(0, 3), "unsigned vs signed compare");
    assert_ne!(
        a.class(0, 4),
        a.class(0, 5),
        "zero-extension to different widths"
    );
    assert!(a.facts.redundancies().is_empty());
    check(&a, 64).unwrap();
}

#[test]
fn redefining_an_operand_ends_the_equivalence() {
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(reg(A, 4), reg(A, 4), c(1, 4)),
        add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        ret(),
    ]]));
    assert_ne!(a.class(0, 0), a.class(0, 2));
    assert_eq!(a.redundant_at(0, 2), None);
    check(&a, 64).unwrap();
}

#[test]
fn a_dominating_computation_is_available_in_a_later_block() {
    // b0: t1 = a+b; if (r8) goto b2      b1: t2 = a+b      b2: t3 = a+b
    let a = analyse(func(vec![
        vec![add(uni(T1, 4), reg(A, 4), reg(B, 4)), cbranch(2, reg(8, 1))],
        vec![add(uni(T2, 4), reg(A, 4), reg(B, 4))],
        vec![add(uni(T3, 4), reg(A, 4), reg(B, 4)), ret()],
    ]));
    assert_eq!(a.redundant_at(1, 0), Some(a.out(0, 0)));
    assert_eq!(a.redundant_at(2, 0), Some(a.out(0, 0)));
    check(&a, 64).unwrap();
}

#[test]
fn a_computation_in_a_sibling_arm_is_congruent_but_not_available() {
    // b0: if (r8) goto b2   b1: t1 = a+b; goto b3   b2: t2 = a+b   b3: t3 = a+b
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![add(uni(T1, 4), reg(A, 4), reg(B, 4)), branch(3)],
        vec![add(uni(T2, 4), reg(A, 4), reg(B, 4))],
        vec![add(uni(T3, 4), reg(A, 4), reg(B, 4)), ret()],
    ]));
    assert_eq!(a.class(1, 0), a.class(2, 0), "same computation");
    assert_eq!(a.class(1, 0), a.class(3, 0));
    assert_eq!(a.redundant_at(2, 0), None, "b1 does not dominate b2");
    assert_eq!(
        a.redundant_at(3, 0),
        None,
        "neither arm's temporary is held on both paths into the join"
    );
    check(&a, 64).unwrap();
}

#[test]
fn both_arms_writing_one_storage_make_the_join_value_available() {
    // Both arms compute a+b into the same temporary: the phi at the join is
    // that value, so recomputing it there is redundant.
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![add(uni(T1, 4), reg(A, 4), reg(B, 4)), branch(3)],
        vec![add(uni(T1, 4), reg(B, 4), reg(A, 4))],
        vec![add(uni(T3, 4), reg(A, 4), reg(B, 4)), ret()],
    ]));
    let leader = a.redundant_at(3, 0).expect("join value is available");
    assert!(matches!(
        a.ssa.values[leader.0 as usize].definition,
        SsaValueDefinition::Phi { block: 3 }
    ));
    check(&a, 64).unwrap();
}

#[test]
fn phis_are_keyed_by_which_predecessor_brings_which_value() {
    // The arms assign the same two values to T1 and T2, but crossed:
    //   b1: T1 = a; T2 = b        b2: T1 = b; T2 = a
    // The two phis at the join see the same *set* of classes and must still
    // differ. T3 is assigned like T1 on both arms and must equal it.
    let a = analyse(func(vec![
        vec![cbranch(2, reg(8, 1))],
        vec![
            copy(uni(T1, 4), reg(A, 4)),
            copy(uni(T2, 4), reg(B, 4)),
            copy(uni(T3, 4), reg(A, 4)),
            branch(3),
        ],
        vec![
            copy(uni(T1, 4), reg(B, 4)),
            copy(uni(T2, 4), reg(A, 4)),
            copy(uni(T3, 4), reg(B, 4)),
        ],
        vec![
            copy(uni(0x118, 4), uni(T1, 4)),
            copy(uni(0x120, 4), uni(T2, 4)),
            copy(uni(0x128, 4), uni(T3, 4)),
            ret(),
        ],
    ]));
    assert_ne!(a.class(3, 0), a.class(3, 1), "crossed phis");
    assert_eq!(
        a.class(3, 0),
        a.class(3, 2),
        "phis fed alike per predecessor"
    );
    check(&a, 64).unwrap();
}

#[test]
fn a_call_is_a_barrier() {
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        call(),
        add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        add(uni(T3, 4), reg(A, 4), reg(B, 4)),
        ret(),
    ]]));
    assert_ne!(
        a.class(0, 0),
        a.class(0, 2),
        "operands may have been clobbered"
    );
    assert_eq!(a.redundant_at(0, 2), None);
    assert_eq!(
        a.class(0, 2),
        a.class(0, 3),
        "numbering resumes after the call"
    );
    assert_eq!(a.redundant_at(0, 3), Some(a.out(0, 2)));
    check(&a, 64).unwrap();
}

#[test]
fn values_written_after_a_call_are_numbered_again() {
    let a = analyse(func(vec![vec![
        call(),
        copy(reg(A, 4), reg(8, 4)),
        add(uni(T1, 4), reg(A, 4), c(1, 4)),
        add(uni(T2, 4), reg(A, 4), c(1, 4)),
        ret(),
    ]]));
    assert_eq!(a.redundant_at(0, 3), Some(a.out(0, 2)));
    check(&a, 64).unwrap();
}

#[test]
fn loads_are_never_numbered_equal() {
    let load = |out| set(out, PcodeOpcode::Load, vec![c(RAM as i64, 4), reg(A, 4)]);
    let a = analyse(func(vec![vec![load(uni(T1, 4)), load(uni(T2, 4)), ret()]]));
    assert_ne!(a.class(0, 0), a.class(0, 1));
    assert!(a.facts.redundancies().is_empty());
    check(&a, 64).unwrap();
}

#[test]
fn a_directly_named_ram_cell_is_not_trusted_across_a_store() {
    // Space 3 is RAM under this numbering even though the SSA builder gives it
    // versions like a temporary.
    let a = analyse(func(vec![vec![
        add(uni(T1, 4), ram(0x10, 4), c(1, 4)),
        op(PcodeOpcode::Store, None, vec![reg(A, 4), c(7, 4)]),
        add(uni(T2, 4), ram(0x10, 4), c(1, 4)),
        ret(),
    ]]));
    assert_ne!(a.class(0, 0), a.class(0, 2));
    check(&a, 64).unwrap();
}

#[test]
fn a_whole_register_read_back_after_a_whole_write_is_the_same_value() {
    // The 1-byte read of `a` splits its storage into pieces; the 4-byte write
    // and 4-byte read then go through slices and must reassemble.
    let a = analyse(func(vec![vec![
        add(reg(A, 4), reg(B, 4), c(3, 4)),
        copy(uni(T1, 4), reg(A, 4)),
        add(uni(T2, 4), reg(B, 4), c(3, 4)),
        copy(uni(T3, 1), reg(A, 1)),
        ret(),
    ]]));
    assert!(
        a.ssa.operation_outputs[&Analysed::site(0, 0)].len() > 1,
        "register is split"
    );
    assert_eq!(a.class(0, 1), a.class(0, 2));
    assert_eq!(a.redundant_at(0, 2), Some(a.out(0, 1)));
    check(&a, 64).unwrap();
}

#[test]
fn a_partial_write_changes_only_the_piece_it_touches() {
    let a = analyse(func(vec![vec![
        copy(uni(T1, 1), reg(A + 1, 1)),
        copy(reg(A, 1), c(0x55, 1)),
        copy(uni(T2, 1), reg(A + 1, 1)),
        copy(uni(T3, 2), reg(A, 2)),
        ret(),
    ]]));
    assert_eq!(
        a.class(0, 0),
        a.class(0, 2),
        "the untouched byte is unchanged"
    );
    check(&a, 64).unwrap();
}

#[test]
fn an_instruction_local_skip_makes_the_block_opaque() {
    // t1 = a+b is skipped when r8 != 0, so t2 = a+b must not point at it.
    let a = analyse(func(vec![vec![
        skip_if(reg(8, 1), 1),
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        ret(),
    ]]));
    assert_ne!(a.class(0, 1), a.class(0, 2));
    assert!(a.facts.redundancies().is_empty());
    check(&a, 64).unwrap();
}

#[test]
fn a_barrier_inside_an_instruction_local_loop_ends_everything_in_the_block() {
    // b0 leaves two equal held values. b1 loops inside one instruction around
    // a call: on the second trip the operations *before* the call (in listing
    // order) run after it, so nothing may be treated as held anywhere in b1.
    let back = op(PcodeOpcode::CBranch, None, vec![c(-2, 4), reg(8, 1)]);
    let a = analyse(func(vec![
        vec![
            add(uni(T1, 4), reg(A, 4), reg(B, 4)),
            add(uni(T2, 4), reg(A, 4), reg(B, 4)),
        ],
        vec![copy(uni(T3, 4), c(0, 4)), call(), back, ret()],
    ]));
    assert!(a.facts.model.opaque_with_barrier[1]);
    assert!(
        a.facts
            .equal_groups_before(&a.f, &a.ssa, Analysed::site(1, 0))
            .is_empty()
    );
    assert!(
        a.facts
            .clean_holders_before(&a.f, &a.ssa, Analysed::site(1, 0))
            .is_empty()
    );
    check(&a, 64).unwrap();
}

#[test]
fn a_loop_carried_value_is_fresh_but_the_body_still_numbers() {
    // b0: a = 0     b1: t1 = a+1; t2 = a+1; a = t1; if (r8) goto b1     b2: ret
    let a = analyse(func(vec![
        vec![copy(reg(A, 4), c(0, 4))],
        vec![
            add(uni(T1, 4), reg(A, 4), c(1, 4)),
            add(uni(T2, 4), reg(A, 4), c(1, 4)),
            copy(reg(A, 4), uni(T1, 4)),
            cbranch(1, reg(8, 1)),
        ],
        vec![ret()],
    ]));
    assert_eq!(a.redundant_at(1, 1), Some(a.out(1, 0)));
    check(&a, 64).unwrap();
}

#[test]
fn equal_constants_are_congruent() {
    let a = analyse(func(vec![vec![
        copy(reg(A, 4), c(5, 4)),
        copy(reg(B, 4), c(5, 4)),
        copy(reg(8, 4), c(6, 4)),
        copy(reg(12, 2), c(5, 2)),
        ret(),
    ]]));
    assert_eq!(a.class(0, 0), a.class(0, 1));
    assert_ne!(a.class(0, 0), a.class(0, 2));
    assert_ne!(a.class(0, 0), a.class(0, 3), "same number, different width");
    check(&a, 8).unwrap();
}

#[test]
fn division_is_numbered_as_equality_only() {
    let div = |out| set(out, PcodeOpcode::IntDiv, vec![reg(A, 4), reg(B, 4)]);
    let a = analyse(func(vec![vec![div(uni(T1, 4)), div(uni(T2, 4)), ret()]]));
    assert_eq!(a.class(0, 0), a.class(0, 1));
    check(&a, 64).unwrap();
}

#[test]
fn budget_exhaustion_and_unsupported_input_publish_nothing() {
    let f = || {
        func(vec![vec![
            add(uni(T1, 4), reg(A, 4), reg(B, 4)),
            add(uni(T2, 4), reg(A, 4), reg(B, 4)),
            ret(),
        ]])
    };
    let starved = analyse_with(
        f(),
        &ValueNumberingConfig {
            max_block_visits: 0,
            ..Default::default()
        },
    );
    assert_eq!(starved.facts.outcome, NumberingOutcome::BudgetExhausted);
    assert!(starved.facts.redundancies().is_empty());
    assert_eq!(starved.facts.class_of(starved.out(0, 0)), None);
    assert!(
        starved
            .facts
            .equal_groups_before(&starved.f, &starved.ssa, Analysed::site(0, 2))
            .is_empty()
    );

    // Only RAM-space varnodes: no evidence of which numbering is in use.
    let blind = analyse(func(vec![vec![copy(ram(0x10, 4), c(1, 4)), ret()]]));
    assert!(matches!(
        blind.facts.outcome,
        NumberingOutcome::Unsupported(_)
    ));
    assert!(blind.facts.redundancies().is_empty());
}

// ------------------------------------------------- random differential run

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

fn random_function(seed: u64) -> PcodeFunction {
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

fn describe(f: &PcodeFunction) -> String {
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

const FUNCTIONS: u64 = 600;
const RUNS: u64 = 96;

#[test]
fn random_functions_agree_with_the_reference_interpreter() {
    let (mut redundancies, mut groups, mut opaque_blocks, mut shared) =
        (0usize, 0usize, 0usize, 0usize);
    for seed in 0..FUNCTIONS {
        let a = analyse(random_function(seed));
        assert_eq!(a.facts.outcome, NumberingOutcome::Converged, "seed {seed}");
        let claims = claims_of(&a);
        if let Err(Violation(msg)) = check_claims(&a.f, &claims, RUNS) {
            panic!("seed {seed}: {msg}\n{}", describe(&a.f));
        }
        redundancies += a.facts.redundancies().len();
        groups += claims.before.values().map(Vec::len).sum::<usize>();
        opaque_blocks += a.facts.model.opaque.iter().filter(|&&o| o).count();
        shared += a.facts.stats.shared_classes;
    }
    eprintln!(
        "differential: {FUNCTIONS} functions x {RUNS} runs x 2 byte orders; redundancies {redundancies}, pairwise equalities checked per run {groups}, shared classes {shared}, opaque blocks {opaque_blocks}"
    );
    assert!(
        redundancies > 100,
        "the generator must produce redundancies"
    );
    assert!(
        opaque_blocks > 20,
        "the generator must produce instruction-local skips"
    );
}

// ------------------------------------------------------ negative controls

/// Facts that are non-trivial in each dimension the checker verifies.
fn controlled() -> Analysed {
    analyse(func(vec![vec![
        add(uni(T1, 4), reg(A, 4), reg(B, 4)),
        add(uni(T2, 4), reg(B, 4), reg(A, 4)),
        set(uni(T3, 4), PcodeOpcode::IntSub, vec![reg(A, 4), reg(B, 4)]),
        ret(),
    ]]))
}

#[test]
fn checker_accepts_the_correct_facts() {
    let a = controlled();
    assert_eq!(a.facts.redundancies().len(), 1);
    assert!(!claims_of(&a).before.is_empty());
    check(&a, 32).unwrap();
}

#[test]
fn checker_rejects_two_different_values_merged_into_one_class() {
    let mut a = controlled();
    let sum = a.class(0, 0);
    let difference = a.out(0, 2);
    a.facts.class_of[difference.0 as usize] = Some(sum);
    assert!(check(&a, 32).is_err());
}

#[test]
fn checker_rejects_a_fabricated_redundancy() {
    let mut a = controlled();
    let leader = a.out(0, 0);
    let value = a.out(0, 2);
    a.facts.redundancies.push(Redundancy {
        site: Analysed::site(0, 2),
        value,
        leader,
    });
    assert!(check(&a, 32).is_err());
}

#[test]
fn checker_rejects_availability_claimed_across_a_call() {
    // Correct facts say nothing is held after the call. Pretend the values
    // survived it, the mistake an analysis without effect guards makes.
    let mut a = analyse(func(vec![
        vec![
            add(uni(T1, 4), reg(A, 4), reg(B, 4)),
            add(uni(T2, 4), reg(A, 4), reg(B, 4)),
            call(),
        ],
        vec![copy(uni(T3, 4), c(0, 4)), ret()],
    ]));
    check(&a, 32).unwrap();
    let (t1, t2) = (a.out(0, 0), a.out(0, 1));
    let model = a.facts.model.clone();
    let held = a.facts.held_in[1].as_mut().unwrap();
    held[model.value_storage[t1.0 as usize] as usize] = t1.0;
    held[model.value_storage[t2.0 as usize] as usize] = t2.0;
    assert!(check(&a, 32).is_err());
}

// ----------------------------------------------- comparison with existing

/// Sites the existing block-local CSE rewrites into `COPY holder`.
fn cse_rewrites(f: &PcodeFunction) -> Vec<((u32, u32), Varnode)> {
    let mut optimized = f.clone();
    CommonSubexpressionEliminator::new().eliminate(&mut optimized);
    let mut rewrites = Vec::new();
    for (b, (before, after)) in f.blocks.iter().zip(&optimized.blocks).enumerate() {
        for (k, (old, new)) in before.ops.iter().zip(&after.ops).enumerate() {
            if old != new {
                assert_eq!(new.opcode, PcodeOpcode::Copy);
                rewrites.push(((b as u32, k as u32), new.inputs[0].clone()));
            }
        }
    }
    rewrites
}

/// Compare with `CommonSubexpressionEliminator`, the existing redundancy
/// finder at this IR level (block-local, keyed on varnode identity).
///
/// Each CSE rewrite `out = COPY holder` is a claim of the same shape as a
/// [`Redundancy`], so it is held to the same oracle on the original function.
#[test]
fn compared_with_the_existing_block_local_cse() {
    let (mut both, mut mine_only, mut cse_only, mut cross_block) = (0usize, 0usize, 0usize, 0usize);
    let mut cse_contradicted = Vec::new();
    let (mut cse_only_opaque, mut cse_only_ram, mut contradicted_in_opaque) =
        (0usize, 0usize, 0usize);
    let mut cse_only_other: Vec<String> = Vec::new();
    let mut cse_only_unreachable = 0usize;
    for seed in 0..FUNCTIONS {
        let a = analyse(random_function(seed));
        let rewrites = cse_rewrites(&a.f);

        let mut cse_claims = Claims::default();
        for ((b, k), holder) in &rewrites {
            let out = a.f.blocks[*b as usize].ops[*k as usize]
                .output
                .as_ref()
                .unwrap();
            cse_claims.across.entry((*b, *k)).or_default().push(Equal {
                a: (holder.space_id, holder.offset, holder.size),
                b: (out.space_id, out.offset, out.size),
                what: format!(
                    "CSE rewrote the op into COPY of s{}@{:#x}",
                    holder.space_id, holder.offset
                ),
            });
        }
        // One claim at a time, so each contradicted rewrite is attributed.
        for (site, claim) in &cse_claims.across {
            let single = Claims {
                across: BTreeMap::from([(*site, claim.clone())]),
                ..Default::default()
            };
            if let Err(Violation(msg)) = check_claims(&a.f, &single, RUNS) {
                if a.facts.model.opaque[site.0 as usize] {
                    contradicted_in_opaque += 1;
                }
                cse_contradicted.push(format!("seed {seed}: {msg}\n{}", describe(&a.f)));
            }
        }

        // Operation-level findings; `true` when the leader is in another
        // block. Plus operations all of whose pieces have a value-level leader
        // that no operation-level fact covers (a phi at a join, an input).
        let mut mine: BTreeMap<(u32, u32), bool> = a
            .facts
            .operation_redundancies()
            .iter()
            .map(|r| ((r.site.block, r.site.op), r.leader.block != r.site.block))
            .collect();
        let mut by_pieces: BTreeMap<(u32, u32), usize> = BTreeMap::new();
        for r in a.facts.redundancies() {
            *by_pieces.entry((r.site.block, r.site.op)).or_default() += 1;
        }
        for (site, pieces) in by_pieces {
            let op_site = SsaOpSite {
                block: site.0,
                op: site.1,
            };
            let is_copy =
                a.f.blocks[site.0 as usize].ops[site.1 as usize].opcode == PcodeOpcode::Copy;
            if !is_copy && a.ssa.operation_outputs[&op_site].len() == pieces {
                mine.entry(site).or_insert(true);
            }
        }

        for (site, holder) in &rewrites {
            if mine.contains_key(site) {
                both += 1;
            } else {
                cse_only += 1;
                let o = &a.f.blocks[site.0 as usize].ops[site.1 as usize];
                if a.facts.held_in[site.0 as usize].is_none() {
                    cse_only_unreachable += 1;
                } else if a.facts.model.opaque[site.0 as usize] {
                    cse_only_opaque += 1;
                } else if holder.space_id == RAM
                    || o.inputs.iter().any(|i| !i.is_constant && i.space_id == RAM)
                {
                    cse_only_ram += 1;
                } else {
                    let only_block = PcodeFunction {
                        blocks: vec![a.f.blocks[site.0 as usize].clone()],
                    };
                    cse_only_other.push(format!(
                        "seed {seed} block {} op {} (holder s{}@{:#x}:{})\n{}",
                        site.0,
                        site.1,
                        holder.space_id,
                        holder.offset,
                        holder.size,
                        describe(&only_block)
                    ));
                }
            }
        }
        for (site, cross) in &mine {
            if !rewrites.iter().any(|(s, _)| s == site) {
                mine_only += 1;
                cross_block += usize::from(*cross);
            }
        }
    }
    eprintln!(
        "vs block-local CSE over {FUNCTIONS} functions: found by both {both}, by value numbering only {mine_only} (of which leader outside the block or a phi: {cross_block}), by CSE only {cse_only} (in a block the entry cannot reach {cse_only_unreachable}, in an opaque block {cse_only_opaque}, reading or held in a RAM cell {cse_only_ram}, other {})",
        cse_only_other.len()
    );
    eprintln!(
        "CSE rewrites contradicted by the oracle: {} (in an opaque block: {contradicted_in_opaque})",
        cse_contradicted.len()
    );
    for other in cse_only_other.iter().take(5) {
        eprintln!("CSE-only, unexplained:\n{other}");
    }
    if let Some(first) = cse_contradicted.first() {
        eprintln!("first contradicted CSE rewrite:\n{first}");
    }
    // Every finding CSE has and this analysis lacks must fall under a
    // documented exclusion, and the generator must exercise both directions.
    assert!(cse_only_other.is_empty(), "unexplained CSE-only finding");
    assert!(both > 100 && cross_block > 20);
    // Where CSE disagrees with the oracle it is always inside a block with an
    // instruction-local branch, which this analysis refuses to number. Holds
    // trivially (0 == 0) once CSE stops rewriting in such blocks.
    assert_eq!(cse_contradicted.len(), contradicted_in_opaque);
}
