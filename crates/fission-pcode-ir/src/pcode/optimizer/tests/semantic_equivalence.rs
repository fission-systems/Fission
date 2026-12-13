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
//! This file states the property instead. A random program is interpreted
//! twice -- once as generated, once after [`PcodeOptimizer::optimize`] -- from
//! the same initial state, and every register byte and memory slot must match.
//! The arithmetic interpreter is the crate's own evaluator
//! (`eval_pure_for_tests`), which is itself checked exhaustively against an
//! independent reference in `passes::const_const::tests`, so a disagreement
//! here is the optimizer's, not the arithmetic's.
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
//! ## What is modeled, and what a disagreement could therefore mean
//!
//! * **Memory** is `Load`/`Store` over a fixed set of RAM slots, each used at
//!   one address and one size (see [`RAM_SLOTS`]). Because no access is
//!   narrower than the slot it reads, no byte order is assumed: the
//!   interpreter keeps one value per slot. An access the generator never
//!   created means the optimizer changed an access's shape; that program is
//!   *unmodeled* and the seed is skipped (and counted), never reported.
//! * **Control flow** is one unconditional `Branch` into a block that opens
//!   with a `MultiEqual`. A phi at a block with a single predecessor reads
//!   `inputs[0]`; a two-input phi is only generated when both inputs are the
//!   same value, so the edge choice cannot matter. A diamond (`CBranch` into
//!   two arms that meet at a join) is generated too, with the phi's input
//!   chosen by the edge actually taken; predecessors are ordered by block
//!   index, which is the order the IR itself implies.
//! * Registers and uniques are **byte-addressed**, so a 4-byte read of a
//!   register whose bytes were written one at a time composes the bytes the
//!   writes left, and vice versa. Composition is little-endian, the order this
//!   repository's x86/ARM targets use; a transform that merges sub-registers
//!   in the other order would be reported here, which is the intent (ADR 0009
//!   wants sub-register logic order-agnostic, not x86-only).
//! * Uniques are not compared: a temporary holds nothing after the program
//!   ends, and dropping a write to one is correct.
//!
//! Not covered, stated so the file is not read as more than it is: loops, and
//! memory addresses computed rather than constant.

use super::*;
use std::collections::BTreeMap;

const REG: u64 = crate::space::RUST_SLEIGH_REGISTER_SPACE_ID;
const UNIQ: u64 = crate::space::RUST_SLEIGH_UNIQUE_SPACE_ID;
/// The Rust-Sleigh runtime numbering puts RAM in space 3 (legacy numbering
/// uses 3 for temporaries, which is why the optimizer has to resolve it).
const RAM: u64 = 3;

/// One RAM slot per size, at distinct addresses: no access is narrower than
/// the slot it names, so the interpreter needs no byte order.
const RAM_SLOTS: [(u64, u32); 4] = [(0x404000, 1), (0x404004, 2), (0x404008, 4), (0x404010, 8)];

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

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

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
        constant_val: (value & mask(8 * size)) as i64,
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

fn space_constant() -> Varnode {
    Varnode {
        space_id: 0,
        offset: 0,
        size: 8,
        is_constant: true,
        constant_val: RAM as i64,
    }
}

fn address_constant(address: u64) -> Varnode {
    Varnode {
        space_id: 0,
        offset: 0,
        size: 8,
        is_constant: true,
        constant_val: address as i64,
    }
}

fn branch_target(address: u64) -> Varnode {
    // How the lifted IR names a branch target: a RAM-space varnode whose
    // offset is the destination address (see `passes::cond_const::tests`).
    vn(RAM, address, 8)
}

/// The varnode slots a program may use, one size each.
struct Slots {
    regs: Vec<Varnode>,
    uniques: Vec<Varnode>,
    /// Space-3 varnodes written with `Copy`, the "global" shape the optimizer
    /// has to resolve as RAM rather than as a temporary. Their addresses are
    /// disjoint from [`RAM_SLOTS`] on purpose: this harness models a `Copy` to
    /// a RAM varnode as a cell and a `Load`/`Store` pair as the memory map, and
    /// mixing the two at one address would report the optimizer's (correct)
    /// forwarding of a store into a load as a bug.
    ram: Vec<Varnode>,
}

impl Slots {
    fn new(rng: &mut Rng) -> Self {
        let mut slots = Self {
            regs: Vec::new(),
            uniques: Vec::new(),
            ram: Vec::new(),
        };
        // Overlapping sub-registers of one word: a byte, a half and the whole
        // 4-byte register share bytes 0..4, which is the shape a lifted x86
        // `mov al` / `mov ax` / `mov eax` produces. Writes at one width are
        // read back at another, so the interpreter has to compose bytes.
        slots.regs.push(vn(REG, 0, 1));
        slots.regs.push(vn(REG, 0, 2));
        slots.regs.push(vn(REG, 0, 4));
        // Two more registers that do not overlap the trio, so an operation can
        // also touch a pair of independent registers.
        slots.regs.push(vn(REG, 0x10, 1));
        slots.regs.push(vn(REG, 0x18, 4));
        slots.regs.push(vn(REG, 0x20, 8));
        slots.ram.push(vn(RAM, 0x404100, 1));
        slots.ram.push(vn(RAM, 0x404104, 4));
        for _ in 0..3 {
            let size = *rng.pick(&[1u32, 2, 4, 8]);
            slots.uniques.push(vn(UNIQ, 0x100 + 8 * rng.below(4), size));
        }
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
        ops.push(match rng.below(24) {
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
                    constant_val: divisor & mask(8 * size) as i64,
                    ..constant(rng, size)
                };
                op(seq, opcode, Some(out.clone()), vec![a, b])
            }
            10..=12 => {
                let opcode = *rng.pick(&[IntLeft, IntRight, IntSRight]);
                // This crate's shifts take the count at the value's own width.
                let a = operand(rng, slots, size);
                let b = if rng.below(2) == 0 {
                    Varnode {
                        constant_val: (SHIFT_COUNTS[rng.below(SHIFT_COUNTS.len() as u64) as usize]
                            & mask(8 * size)) as i64,
                        ..constant(rng, size)
                    }
                } else {
                    operand(rng, slots, size)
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
            21 => {
                let Some(flag) = slots.writable(rng, 1) else {
                    continue;
                };
                op(seq, PopCount, Some(flag), vec![operand(rng, slots, size)])
            }
            // A load of a known slot into a register of the slot's size.
            22 => {
                let (address, slot_size) = *rng.pick(&RAM_SLOTS);
                let Some(dest) = slots.writable(rng, slot_size) else {
                    continue;
                };
                op(
                    seq,
                    Load,
                    Some(dest),
                    vec![space_constant(), address_constant(address)],
                )
            }
            // A store of a value of the slot's size.
            _ => {
                let (address, slot_size) = *rng.pick(&RAM_SLOTS);
                let value = operand(rng, slots, slot_size);
                op(
                    seq,
                    Store,
                    None,
                    vec![space_constant(), address_constant(address), value],
                )
            }
        });
    }
    ops
}

/// The interpreter's whole state: register/unique bytes and RAM slots.
///
/// Cells are bytes keyed by `(space, byte offset)` so that a 4-byte read of a
/// register whose bytes were written one at a time is the composition of those
/// writes rather than a different cell. Memory is whole slots (see
/// [`RAM_SLOTS`]), which needs no byte order.
#[derive(Clone, Default)]
struct Machine {
    bytes: BTreeMap<(u64, u64), u8>,
    ram: BTreeMap<(u64, u32), u64>,
}

/// Little-endian composition of `size` bytes at `offset`.
fn read_cell(bytes: &BTreeMap<(u64, u64), u8>, space: u64, offset: u64, size: u32) -> u64 {
    let mut value = 0u64;
    for index in 0..u64::from(size) {
        let byte = *bytes.get(&(space, offset + index)).unwrap_or(&0);
        value |= u64::from(byte) << (8 * index);
    }
    value
}

fn write_cell(
    bytes: &mut BTreeMap<(u64, u64), u8>,
    space: u64,
    offset: u64,
    size: u32,
    value: u64,
) {
    for index in 0..u64::from(size) {
        let byte = ((value >> (8 * index)) & 0xff) as u8;
        bytes.insert((space, offset + index), byte);
    }
}

fn ram_slot(address: u64, size: u32) -> Option<(u64, u32)> {
    RAM_SLOTS
        .iter()
        .find(|&&(slot_address, slot_size)| slot_address == address && slot_size == size)
        .copied()
}

/// Read one operand: a constant, or a cell of the machine. A cell the program
/// never wrote reads as zero, exactly as an uninitialized register does in the
/// initial state the caller supplies.
fn read_operand(machine: &Machine, operand: &Varnode) -> u64 {
    if operand.is_constant {
        return operand.constant_val as u64 & mask(8 * operand.size);
    }
    read_cell(
        &machine.bytes,
        operand.space_id,
        operand.offset,
        operand.size,
    )
}

/// Interpret `ops` from `initial`. `None` means the program left the modeled
/// fragment: an operation the evaluator does not know, or a memory access
/// whose address/size the generator never created (the optimizer changed an
/// access's shape, which needs byte-order semantics to judge).
fn interpret(ops: &[PcodeOp], initial: &Machine, edge: Option<usize>) -> Option<Machine> {
    let mut machine = initial.clone();
    for op in ops {
        let output = op.output.as_ref();
        match op.opcode {
            PcodeOpcode::Load => {
                let [space, address] = op.inputs.as_slice() else {
                    return None;
                };
                if !space.is_constant || space.constant_val as u64 != RAM {
                    return None;
                }
                let address = address.constant_val as u64;
                let output = output?;
                let slot = ram_slot(address, output.size)?;
                let value = *machine.ram.entry(slot).or_insert(0);
                write_cell(
                    &mut machine.bytes,
                    output.space_id,
                    output.offset,
                    output.size,
                    value,
                );
            }
            PcodeOpcode::Store => {
                let [space, address, value] = op.inputs.as_slice() else {
                    return None;
                };
                if !space.is_constant || space.constant_val as u64 != RAM {
                    return None;
                }
                let address = address.constant_val as u64;
                let slot = ram_slot(address, value.size)?;
                let stored = read_operand(&machine, value);
                machine.ram.insert(slot, stored);
            }
            // A phi's input is the value its block carried on the edge that
            // was taken. `edge` is that edge's position in the block's
            // predecessor list; a straight-line program has no edges, so a phi
            // there leaves the modeled fragment.
            PcodeOpcode::MultiEqual => {
                let input = op.inputs.get(edge?)?;
                let output = output?;
                let value = read_operand(&machine, input);
                write_cell(
                    &mut machine.bytes,
                    output.space_id,
                    output.offset,
                    output.size,
                    value,
                );
            }
            // Branches are walked by `interpret_function`, not here.
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Return => return None,
            _ => {
                let mut inputs = Vec::with_capacity(op.inputs.len());
                for input in &op.inputs {
                    inputs.push((read_operand(&machine, input), input.size));
                }
                let Some(output) = output else {
                    continue;
                };
                let value = crate::pcode::optimizer::passes::cond_const::eval_pure_for_tests(
                    op.opcode,
                    &inputs,
                    output.size,
                )?;
                write_cell(
                    &mut machine.bytes,
                    output.space_id,
                    output.offset,
                    output.size,
                    value,
                );
            }
        }
    }
    Some(machine)
}

/// The predecessors of `block`, ordered by block index: the order a phi's
/// inputs are read in. The IR records successors, not predecessors, so this is
/// the only order it implies.
fn predecessors(function: &PcodeFunction, block: usize) -> Vec<usize> {
    function
        .blocks
        .iter()
        .enumerate()
        .filter(|(_, candidate)| candidate.successors.contains(&(block as u32)))
        .map(|(index, _)| index)
        .collect()
}

/// Interpret a whole function, following `Branch` (always) and `CBranch`
/// (when its condition is nonzero). Only the shapes the generator produces are
/// accepted: `Return` ends the walk, a block without a terminator falls through
/// into the next one, and a block reached over an edge the CFG does not record
/// is unmodeled.
fn interpret_function(function: &PcodeFunction, initial: &Machine) -> Option<Machine> {
    let mut machine = initial.clone();
    let mut current = 0usize;
    let mut came_from: Option<usize> = None;
    // One step per block: a program with a cycle is not generated, and a walk
    // that fails to terminate is a harness bug, not an optimizer one.
    for _ in 0..function.blocks.len() + 1 {
        let block = function.blocks.get(current)?;
        // The position of the edge just taken in this block's predecessor
        // list; a phi reads its input at that position.
        let edge = match came_from {
            Some(from) => predecessors(function, current)
                .iter()
                .position(|predecessor| *predecessor == from)?,
            None => 0,
        };
        let mut ops = block.ops.clone();
        let tail = ops.pop()?;
        machine = interpret(&ops, &machine, Some(edge))?;
        let next = match tail.opcode {
            PcodeOpcode::Branch => {
                let target = tail.inputs.first()?.offset;
                function
                    .blocks
                    .iter()
                    .position(|candidate| candidate.start_address == target)?
            }
            PcodeOpcode::CBranch => {
                let [target, condition] = tail.inputs.as_slice() else {
                    return None;
                };
                if read_operand(&machine, condition) != 0 {
                    function
                        .blocks
                        .iter()
                        .position(|candidate| candidate.start_address == target.offset)?
                } else {
                    current + 1
                }
            }
            PcodeOpcode::Return => return Some(machine),
            _ => {
                // A block that falls through into the one after it.
                machine = interpret(std::slice::from_ref(&tail), &machine, Some(edge))?;
                current + 1
            }
        };
        if next >= function.blocks.len() {
            return None;
        }
        came_from = Some(current);
        current = next;
    }
    None
}

fn initial_machine(rng: &mut Rng, slots: &Slots) -> Machine {
    let mut machine = Machine::default();
    for slot in slots.all() {
        let value = *rng.pick(&INTERESTING) & mask(8 * slot.size);
        write_cell(
            &mut machine.bytes,
            slot.space_id,
            slot.offset,
            slot.size,
            value,
        );
    }
    for (address, size) in RAM_SLOTS {
        let value = *rng.pick(&INTERESTING) & mask(8 * size);
        machine.ram.insert((address, size), value);
    }
    machine
}

/// What a caller can observe: registers and both memory shapes (space-3 cells
/// and the `Load`/`Store` map). A unique (temporary)
/// varnode holds nothing after the program ends, so an optimizer is free to
/// drop a write to one, and comparing it would report that correct drop as a
/// bug.
fn observable(machine: &Machine) -> (BTreeMap<(u64, u64), u8>, BTreeMap<(u64, u32), u64>) {
    let bytes = machine
        .bytes
        .iter()
        .filter(|((space, _), _)| crate::space::is_register_space_id(*space) || *space == RAM)
        .map(|(key, value)| (*key, *value))
        .collect();
    (bytes, machine.ram.clone())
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

fn optimize(function: PcodeFunction) -> PcodeFunction {
    let mut function = function;
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut function);
    function
}

fn describe_function(function: &PcodeFunction) -> String {
    let mut out = String::new();
    for block in &function.blocks {
        out.push_str(&format!(
            " block {} @ 0x{:x} -> {:?}\n",
            block.index, block.start_address, block.successors
        ));
        out.push_str(&describe(&block.ops));
    }
    out
}

fn straight_line(ops: Vec<PcodeOp>) -> PcodeFunction {
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    }
}

/// The stated property: every register byte and memory slot the program wrote
/// holds the same value after optimization, from the same starting state.
#[test]
fn optimizing_a_straight_line_program_preserves_every_byte() {
    let mut compared = 0u64;
    let mut rewritten = 0u64;
    let mut unmodeled = 0u64;
    let mut with_memory = 0u64;
    for seed in 0..20_000u64 {
        let mut rng = Rng::new(seed);
        let slots = Slots::new(&mut rng);
        let length = 3 + rng.below(12) as u32;
        let before_ops = random_program(&mut rng, &slots, length);
        let after = optimize(straight_line(before_ops.clone()))
            .blocks
            .remove(0)
            .ops;
        let initial = initial_machine(&mut rng, &slots);

        let Some(expected) = interpret(&before_ops, &initial, None) else {
            continue;
        };
        let Some(got) = interpret(&after, &initial, None) else {
            unmodeled += 1;
            continue;
        };
        compared += 1;
        if before_ops
            .iter()
            .any(|op| matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store))
        {
            with_memory += 1;
        }
        if after != before_ops {
            rewritten += 1;
        }
        assert_eq!(
            observable(&got),
            observable(&expected),
            "seed {seed}: optimization changed the program's state\nbefore:\n{}after:\n{}",
            describe(&before_ops),
            describe(&after)
        );
    }
    eprintln!(
        "semantic equivalence: {compared} programs compared, {rewritten} rewritten, {with_memory} with memory, {unmodeled} unmodeled after optimization"
    );
    // The control the comparison needs: a generator the optimizer never
    // rewrites would pass by doing nothing, and a run where half the seeds
    // stop being modeled would be testing far less than it claims.
    assert!(
        rewritten * 2 > compared,
        "only {rewritten} of {compared} programs changed at all; the generator is not exercising the optimizer"
    );
    assert!(
        with_memory * 3 > compared,
        "only {with_memory} of {compared} programs touched memory; the Load/Store arm is not being exercised"
    );
    assert!(
        unmodeled * 10 < compared,
        "{unmodeled} of {} programs stopped being modeled after optimization; the comparison is thin",
        compared + unmodeled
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
        let program = straight_line(random_program(&mut rng, &slots, length));
        let once = optimize(program).blocks.remove(0).ops;
        let twice = optimize(straight_line(once.clone())).blocks.remove(0).ops;
        assert_eq!(
            twice,
            once,
            "seed {seed}: optimizing twice differs from optimizing once\nfirst:\n{}second:\n{}",
            describe(&once),
            describe(&twice)
        );
    }
}

/// The control-flow property: a block entered over one edge, whose phi joins
/// that edge's value, must still compute the same thing after optimization.
/// The `MultiEqual` is the point: the loop-header coalescer and copy
/// propagation both rewrite values around a phi.
#[test]
fn optimizing_a_phi_join_preserves_every_byte() {
    let mut compared = 0u64;
    let mut rewritten = 0u64;
    let mut unmodeled = 0u64;
    for seed in 0..5_000u64 {
        let mut rng = Rng::new(seed ^ 0x1234_5678);
        let slots = Slots::new(&mut rng);

        let first_length = 2 + rng.below(4) as u32;
        let mut first = random_program(&mut rng, &slots, first_length);
        first.push(op(
            first_length,
            PcodeOpcode::Branch,
            None,
            vec![branch_target(0x1100)],
        ));

        // A phi at the head of the join block. The block has exactly one
        // predecessor, so the phi has exactly one input: the value carried by
        // that edge. (A two-input phi without two predecessors is malformed
        // IR, and what a rewrite may assume about it is not defined.)
        let joined_size = *rng.pick(&[1u32, 2, 4, 8]);
        let joined = operand(&mut rng, &slots, joined_size);
        let phi_out = slots
            .writable(&mut rng, joined.size)
            .expect("a slot of that size exists");
        let mut second = vec![op(
            0,
            PcodeOpcode::MultiEqual,
            Some(phi_out.clone()),
            vec![joined],
        )];
        let second_length = 2 + rng.below(4) as u32;
        let mut body = random_program(&mut rng, &slots, second_length);
        for (index, op) in body.iter_mut().enumerate() {
            op.seq_num = index as u32 + 1;
            op.address = 0x1100 + index as u64 * 4;
        }
        second.extend(body);
        second.push(op(second_length + 1, PcodeOpcode::Return, None, vec![]));

        let program = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: first,
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1100,
                    successors: vec![],
                    ops: second,
                },
            ],
        };
        let initial = initial_machine(&mut rng, &slots);

        let Some(expected) = interpret_function(&program, &initial) else {
            continue;
        };
        let before = describe_function(&program);
        let optimized = optimize(program);
        let Some(got) = interpret_function(&optimized, &initial) else {
            unmodeled += 1;
            continue;
        };
        compared += 1;
        let after = describe_function(&optimized);
        if after != before {
            rewritten += 1;
        }
        assert_eq!(
            observable(&got),
            observable(&expected),
            "seed {seed}: optimization changed a phi join's state\nbefore:\n{before}after:\n{after}"
        );
    }
    eprintln!(
        "phi join equivalence: {compared} programs compared, {rewritten} rewritten, {unmodeled} unmodeled after optimization"
    );
    assert!(
        rewritten * 2 > compared,
        "only {rewritten} of {compared} phi programs changed at all"
    );
    assert!(
        unmodeled * 10 < compared + unmodeled,
        "{unmodeled} of {} phi programs stopped being modeled after optimization; the comparison is thin",
        compared + unmodeled
    );
}

/// A diamond: a `CBranch` into two arms that meet at a join whose phi selects
/// the arm that ran. The condition is computed from the initial state, so both
/// outcomes occur across seeds, and the test says so (a diamond that always
/// takes one edge would not test the join).
///
/// The phi's input is chosen by the edge actually taken, with predecessors
/// ordered by block index — the only order the IR's `successors` imply.
#[test]
fn optimizing_a_diamond_branch_preserves_every_byte() {
    let mut compared = 0u64;
    let mut rewritten = 0u64;
    let mut unmodeled = 0u64;
    let mut took_the_branch = 0u64;
    let mut fell_through = 0u64;
    for seed in 0..5_000u64 {
        let mut rng = Rng::new(seed ^ 0x00dd_1a4d);
        let slots = Slots::new(&mut rng);

        // Block 0: some work, a flag computed from it, then the branch.
        let head_length = 1 + rng.below(3) as u32;
        let mut head = random_program(&mut rng, &slots, head_length);
        let pair_size = *rng.pick(&[1u32, 2, 4]);
        let left = operand(&mut rng, &slots, pair_size);
        let right = operand(&mut rng, &slots, pair_size);
        let Some(flag) = slots.writable(&mut rng, 1) else {
            continue;
        };
        head.push(op(
            head_length,
            PcodeOpcode::IntLess,
            Some(flag.clone()),
            vec![left, right],
        ));
        head.push(op(
            head_length + 1,
            PcodeOpcode::CBranch,
            None,
            vec![branch_target(0x1200), flag.clone()],
        ));

        // Two arms, each ending in a branch to the join.
        let arm_length = 1 + rng.below(3) as u32;
        let arm = |rng: &mut Rng, base: u64| {
            let mut ops = random_program(rng, &slots, arm_length);
            for (index, op) in ops.iter_mut().enumerate() {
                op.seq_num = index as u32;
                op.address = base + index as u64 * 4;
            }
            ops.push(op(
                arm_length,
                PcodeOpcode::Branch,
                None,
                vec![branch_target(0x1300)],
            ));
            ops
        };
        let first_arm = arm(&mut rng, 0x1100);
        let second_arm = arm(&mut rng, 0x1200);

        // The join: a phi over the two edges, some work, and the return.
        let phi_size = *rng.pick(&[1u32, 2, 4, 8]);
        let from_first = operand(&mut rng, &slots, phi_size);
        let from_second = operand(&mut rng, &slots, phi_size);
        let Some(phi_out) = slots.writable(&mut rng, phi_size) else {
            continue;
        };
        let mut join = vec![op(
            0,
            PcodeOpcode::MultiEqual,
            Some(phi_out),
            vec![from_first, from_second],
        )];
        let join_length = 1 + rng.below(3) as u32;
        let mut body = random_program(&mut rng, &slots, join_length);
        for (index, op) in body.iter_mut().enumerate() {
            op.seq_num = index as u32 + 1;
            op.address = 0x1300 + index as u64 * 4;
        }
        join.extend(body);
        join.push(op(join_length + 1, PcodeOpcode::Return, None, vec![]));

        let program = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1, 2],
                    ops: head.clone(),
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1100,
                    successors: vec![3],
                    ops: first_arm,
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x1200,
                    successors: vec![3],
                    ops: second_arm,
                },
                PcodeBasicBlock {
                    index: 3,
                    start_address: 0x1300,
                    successors: vec![],
                    ops: join,
                },
            ],
        };
        let initial = initial_machine(&mut rng, &slots);

        // Which edge block 0 takes, read from the same interpreter.
        let head_without_branch = &head[..head.len() - 1];
        let Some(after_head) = interpret(head_without_branch, &initial, Some(0)) else {
            continue;
        };
        if read_operand(&after_head, &flag) != 0 {
            took_the_branch += 1;
        } else {
            fell_through += 1;
        }

        let Some(expected) = interpret_function(&program, &initial) else {
            continue;
        };
        let before = describe_function(&program);
        let optimized = optimize(program);
        let Some(got) = interpret_function(&optimized, &initial) else {
            unmodeled += 1;
            continue;
        };
        compared += 1;
        let after = describe_function(&optimized);
        if after != before {
            rewritten += 1;
        }
        assert_eq!(
            observable(&got),
            observable(&expected),
            "seed {seed}: optimization changed a diamond's state\nbefore:\n{before}after:\n{after}"
        );
    }
    eprintln!(
        "diamond equivalence: {compared} programs compared, {rewritten} rewritten, {unmodeled} unmodeled after optimization, edges taken {took_the_branch}/{fell_through}"
    );
    assert!(
        rewritten * 2 > compared,
        "only {rewritten} of {compared} diamond programs changed at all"
    );
    assert!(
        unmodeled * 10 < compared + unmodeled,
        "{unmodeled} of {} diamond programs stopped being modeled after optimization",
        compared + unmodeled
    );
    // Both arms must actually run, or the join is never exercised.
    assert!(
        took_the_branch * 10 > compared && fell_through * 10 > compared,
        "the condition is one-sided: {took_the_branch} taken, {fell_through} fall-through of {compared}"
    );
}
