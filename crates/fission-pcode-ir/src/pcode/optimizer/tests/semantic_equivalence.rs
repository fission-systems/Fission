//! The optimizer against an interpreter, not against per-pass expectations.
//!
//! Every pass in this crate is tested by stating the rewrite it should make
//! (`tests/const_fold.rs`, `tests/rules_basic.rs`, `tests/mask_and_dce.rs`,
//! ...). Those tests say a pass did what its author intended; none of them
//! says the *program* still computes the same value, and a rewrite can be
//! individually intended and jointly wrong: a dead-bit fact that outlives the
//! write it came from, a constant folded across a lane a later store
//! replaces, `IntZExt` of a value only some byte of which was written.
//!
//! This file states the property instead. A random straight-line program over
//! bytes it never aliases is interpreted twice -- once as generated, once
//! after [`PcodeOptimizer::optimize`] -- from the same initial state, and
//! every byte's final value must match. The interpreter is the crate's own
//! evaluator (`eval_pure_for_tests`), which is itself checked exhaustively
//! against an independent reference in `passes::cond_const::tests`, so a
//! disagreement here is the optimizer's, not the arithmetic's.
//!
//! Two secondary properties keep the harness honest:
//!
//! * optimizing an already optimized program changes nothing (a pass that
//!   re-enables another would otherwise hide behind the first round),
//! * the generator is not vacuous: it must produce programs the optimizer
//!   actually rewrites, or the comparison proves nothing.
//!
//! Seeds are fixed, so a failure reproduces exactly; the panic message prints
//! the seed, the program and both final states.
//!
//! Memory is included as globals in space 3, which is RAM under the
//! Rust-Sleigh numbering and a temporary under the legacy one: with a register
//! space present the optimizer must resolve that ambiguity itself, and a store
//! it drops is a lost write. `Load`/`Store` opcodes, control flow
//! (`MultiEqual`, branches, per-block liveness) and varnodes whose bytes
//! overlap (a 4-byte read of a register written as bytes) are not covered;
//! those are follow-ups, not claims of this test.

use super::*;

/// A varnode's bytes are addressed as `(space, offset, size)` and never
/// overlap another varnode's: the generator gives each slot one size. Aliasing
/// is the optimizer's business, not this harness's, and modeling it wrongly
/// here would report the optimizer's correct merge as a bug.
type State = std::collections::BTreeMap<(u64, u64, u32), u64>;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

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

const REG: u64 = crate::space::RUST_SLEIGH_REGISTER_SPACE_ID;
const UNIQ: u64 = crate::space::RUST_SLEIGH_UNIQUE_SPACE_ID;
/// The Rust-Sleigh runtime numbering puts RAM in space 3 (legacy numbering
/// uses 3 for temporaries, which is why the optimizer has to resolve it).
const RAM: u64 = 3;

/// Interesting values: the boundary set every fold has a branch for.
const INTERESTING: [u64; 14] = [
    0,
    1,
    2,
    3,
    7,
    0x7f,
    0x80,
    0xff,
    0x7fff,
    0x8000,
    0xffff,
    0x7fff_ffff,
    0x8000_0000,
    u64::MAX,
];

/// Shift counts at and around the widths the generator uses.
const SHIFT_COUNTS: [u64; 13] = [0, 1, 2, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64];

fn mask(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

/// The varnode slots a program may use, one size each.
struct Slots {
    regs: Vec<Varnode>,
    uniques: Vec<Varnode>,
    ram: Vec<Varnode>,
}

impl Slots {
    fn new(rng: &mut Rng) -> Self {
        let mut slots = Self {
            regs: Vec::new(),
            uniques: Vec::new(),
            ram: Vec::new(),
        };
        // Eight register bytes are carved into fixed-size slots, and four
        // unique bytes into temporaries of their own size.
        let mut offset = 0;
        for size in [1u32, 1, 2, 4] {
            slots.regs.push(vn(REG, offset, size));
            offset += u64::from(size);
        }
        slots.regs.push(vn(REG, 0x20, 8));
        for _ in 0..3 {
            let size = *rng.pick(&[1u32, 2, 4, 8]);
            slots.uniques.push(vn(UNIQ, 0x100 + 8 * rng.below(4), size));
        }
        // Two globals, one byte and one word. With a register space present the
        // optimizer must resolve space 3 as RAM, so a store it drops is a lost
        // memory write, not a dead temporary.
        slots.ram.push(vn(RAM, 0x404000, 1));
        slots.ram.push(vn(RAM, 0x404004, 4));
        slots
    }

    fn all(&self) -> impl Iterator<Item = &Varnode> {
        self.regs
            .iter()
            .chain(self.uniques.iter())
            .chain(self.ram.iter())
    }

    /// A slot of exactly `size` bytes, if the program can use one.
    fn of_size(&self, rng: &mut Rng, size: u32) -> Option<Varnode> {
        let matching: Vec<&Varnode> = self.all().filter(|v| v.size == size).collect();
        if matching.is_empty() {
            return None;
        }
        Some((*rng.pick(&matching)).clone())
    }

    /// A destination of exactly `out` bytes. Registers are preferred: a value
    /// that ends in a unique (temporary) is dead, so a fold that reaches only
    /// uniques would never be compared.
    fn writable(&self, rng: &mut Rng, out: u32) -> Option<Varnode> {
        let registers: Vec<&Varnode> = self.regs.iter().filter(|v| v.size == out).collect();
        if !registers.is_empty() && rng.below(4) != 0 {
            return Some((*rng.pick(&registers)).clone());
        }
        let matching: Vec<&Varnode> = self.all().filter(|v| v.size == out).collect();
        if matching.is_empty() {
            return None;
        }
        Some((*rng.pick(&matching)).clone())
    }
}

fn vn(space: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: space,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn constant(rng: &mut Rng, size: u32) -> Varnode {
    let value = if rng.below(3) == 0 {
        rng.next()
    } else {
        *rng.pick(&INTERESTING)
    };
    Varnode {
        space_id: 0,
        offset: 0,
        size,
        is_constant: true,
        constant_val: (value & mask(size)) as i64,
    }
}

/// A 0/1 constant in a one-byte varnode.
fn boolean(rng: &mut Rng) -> Varnode {
    Varnode {
        space_id: 0,
        offset: 0,
        size: 1,
        is_constant: true,
        constant_val: (rng.below(2) & 1) as i64,
    }
}

fn operand(rng: &mut Rng, slots: &Slots, size: u32) -> Varnode {
    match rng.below(4) {
        0 => constant(rng, size),
        _ => slots
            .of_size(rng, size)
            .unwrap_or_else(|| constant(rng, size)),
    }
}

fn op(seq: u32, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq) * 4,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn random_program(rng: &mut Rng, slots: &Slots, length: u32) -> Vec<PcodeOp> {
    use PcodeOpcode::*;
    let mut ops = Vec::new();
    for seq in 0..length {
        let size = *rng.pick(&[1u32, 2, 4, 8]);
        let Some(out) = slots.writable(rng, size) else {
            continue;
        };
        let make = |rng: &mut Rng, opcode: PcodeOpcode| {
            let a = operand(rng, slots, size);
            let b = operand(rng, slots, size);
            op(seq, opcode, Some(out.clone()), vec![a, b])
        };
        ops.push(match rng.below(22) {
            0 => op(
                seq,
                Copy,
                Some(out.clone()),
                vec![operand(rng, slots, size)],
            ),
            1..=7 => {
                let opcode = *rng.pick(&[IntAdd, IntSub, IntMult, IntAnd, IntOr, IntXor]);
                make(rng, opcode)
            }
            // Division and remainder are only defined for a nonzero divisor,
            // so the divisor is a constant.
            8 | 9 => {
                let opcode = *rng.pick(&[IntDiv, IntRem]);
                let divisor = (rng.below(255) + 1) as i64;
                let a = operand(rng, slots, size);
                let b = Varnode {
                    constant_val: divisor & mask(size) as i64,
                    ..constant(rng, size)
                };
                op(seq, opcode, Some(out.clone()), vec![a, b])
            }
            10..=12 => {
                let opcode = *rng.pick(&[IntLeft, IntRight, IntSRight]);
                let count_size = *rng.pick(&[1u32, 2, 4]);
                let a = operand(rng, slots, size);
                // Shift counts sit on the operand width's boundary: 0 and the
                // width itself are where a logical and an arithmetic shift
                // disagree with a mask.
                let b = if rng.below(2) == 0 {
                    Varnode {
                        constant_val: (SHIFT_COUNTS[rng.below(SHIFT_COUNTS.len() as u64) as usize]
                            & mask(count_size)) as i64,
                        ..constant(rng, count_size)
                    }
                } else {
                    operand(rng, slots, count_size)
                };
                op(seq, opcode, Some(out.clone()), vec![a, b])
            }
            13..=15 => {
                let opcode = *rng.pick(&[
                    IntEqual,
                    IntNotEqual,
                    IntLess,
                    IntLessEqual,
                    IntSLess,
                    IntSLessEqual,
                ]);
                let Some(flag) = slots.writable(rng, 1) else {
                    continue;
                };
                let a = operand(rng, slots, size);
                let b = operand(rng, slots, size);
                op(seq, opcode, Some(flag), vec![a, b])
            }
            16 | 17 => {
                let opcode = *rng.pick(&[IntNegate, Int2Comp]);
                op(
                    seq,
                    opcode,
                    Some(out.clone()),
                    vec![operand(rng, slots, size)],
                )
            }
            18 => {
                let narrow = *rng.pick(&[1u32, 2, 4]);
                let wide = narrow * 2;
                let Some(dest) = slots.writable(rng, wide) else {
                    continue;
                };
                let opcode = *rng.pick(&[IntZExt, IntSExt]);
                op(seq, opcode, Some(dest), vec![operand(rng, slots, narrow)])
            }
            // The boolean opcodes are defined only for 0 and 1 (a lifted
            // program feeds them flags), so their operands are boolean
            // constants: any other byte would be an ill-formed program the
            // optimizer may legally misread, and the failure would be ours.
            19 => {
                let Some(flag) = slots.writable(rng, 1) else {
                    continue;
                };
                let a = boolean(rng);
                op(seq, BoolNegate, Some(flag), vec![a])
            }
            20 => {
                let Some(flag) = slots.writable(rng, 1) else {
                    continue;
                };
                let opcode = *rng.pick(&[BoolAnd, BoolOr, BoolXor]);
                let a = boolean(rng);
                let b = boolean(rng);
                op(seq, opcode, Some(flag), vec![a, b])
            }
            _ => {
                let Some(flag) = slots.writable(rng, 1) else {
                    continue;
                };
                op(seq, PopCount, Some(flag), vec![operand(rng, slots, size)])
            }
        });
    }
    // A program whose last write is dead is still worth running: dead-code
    // elimination must leave the bytes it did not write alone.
    ops
}

/// Interpret `ops` from `initial`, byte-addressed. A slot's bytes are read and
/// written whole: the generator gives each slot one size, so nothing here
/// depends on a byte order.
fn interpret(ops: &[PcodeOp], initial: &State) -> Option<State> {
    let mut state = initial.clone();
    for op in ops {
        let mut inputs = Vec::with_capacity(op.inputs.len());
        for input in &op.inputs {
            if input.is_constant {
                inputs.push((input.constant_val as u64 & mask(input.size), input.size));
                continue;
            }
            let key = (input.space_id, input.offset, input.size);
            let value = *state.entry(key).or_insert(0);
            inputs.push((value, input.size));
        }
        let Some(output) = &op.output else {
            continue;
        };
        let value = crate::pcode::optimizer::passes::cond_const::eval_pure_for_tests(
            op.opcode,
            &inputs,
            output.size,
        )?;
        state.insert((output.space_id, output.offset, output.size), value);
    }
    Some(state)
}

fn initial_state(rng: &mut Rng, slots: &Slots) -> State {
    let mut state = State::new();
    for slot in slots.all() {
        let value = *rng.pick(&INTERESTING) & mask(slot.size);
        state.insert((slot.space_id, slot.offset, slot.size), value);
    }
    state
}

/// The bytes a caller can observe: registers and RAM. A unique (temporary)
/// varnode holds nothing after the program ends, so an optimizer is free to
/// drop a write to one, and comparing it would report that correct drop as a
/// bug.
fn observable(state: State) -> State {
    state
        .into_iter()
        .filter(|((space, _, _), _)| crate::space::is_register_space_id(*space) || *space == RAM)
        .collect()
}

fn describe(ops: &[PcodeOp]) -> String {
    let mut out = String::new();
    for op in ops {
        out.push_str(&format!(
            "  {:?} out={:?} in={:?}\n",
            op.opcode, op.output, op.inputs
        ));
    }
    out
}

fn optimized(ops: Vec<PcodeOp>) -> Vec<PcodeOp> {
    let mut func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    };
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut func);
    func.blocks.remove(0).ops
}

/// The stated property: every byte the program wrote holds the same value
/// after optimization, from the same starting state.
#[test]
fn optimizing_a_straight_line_program_preserves_every_byte() {
    let mut compared = 0u64;
    let mut rewritten = 0u64;
    for seed in 0..20_000u64 {
        let mut rng = Rng::new(seed);
        let slots = Slots::new(&mut rng);
        let length = 3 + rng.below(10) as u32;
        let before = random_program(&mut rng, &slots, length);
        let before_ops: Vec<PcodeOp> = before.clone();
        let after = optimized(before);
        let initial = initial_state(&mut rng, &slots);

        let Some(expected) = interpret(&before_ops, &initial) else {
            // An undefined operation (a shift by a value the evaluator does
            // not model) makes the program uninterpretable; skip it rather
            // than compare against a guess.
            continue;
        };
        let Some(got) = interpret(&after, &initial) else {
            panic!(
                "seed {seed}: the optimizer produced a program the evaluator cannot run\n{}",
                describe(&after)
            );
        };
        compared += 1;
        if after != before_ops {
            rewritten += 1;
        }
        assert_eq!(
            observable(got),
            observable(expected),
            "seed {seed}: optimization changed the program's bytes\nbefore:\n{}after:\n{}",
            describe(&before_ops),
            describe(&after)
        );
    }
    // The control the comparison needs: a generator the optimizer never
    // rewrites would pass by doing nothing.
    eprintln!("semantic equivalence: {compared} programs compared, {rewritten} rewritten");
    assert!(
        rewritten * 2 > compared,
        "only {rewritten} of {compared} programs changed at all; the generator is not exercising the optimizer"
    );
}

/// A second round must be a no-op. A pass that undoes another's work would
/// otherwise be invisible to the test above (the first round already ran).
#[test]
fn a_second_optimization_pass_changes_nothing() {
    for seed in 0..2_000u64 {
        let mut rng = Rng::new(seed ^ 0x5eed);
        let slots = Slots::new(&mut rng);
        let length = 3 + rng.below(10) as u32;
        let program = random_program(&mut rng, &slots, length);
        let once = optimized(program);
        let twice = optimized(once.clone());
        assert_eq!(
            twice,
            once,
            "seed {seed}: optimizing twice differs from optimizing once\nfirst:\n{}second:\n{}",
            describe(&once),
            describe(&twice)
        );
    }
}
