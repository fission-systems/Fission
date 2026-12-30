//! Compiled code against the reference evaluator in `common`.
//!
//! The comparison with the emulator's own interpreter is in
//! `fission-emulator` (`tests/integration/jit_differential.rs`).

#![forbid(unsafe_code)]

mod common;

use common::*;
use fission_jit::{JitEngine, JitError, JitExit, JitExitReason, MAX_JIT_REGS};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode as P};

const SIZES: [u32; 4] = [1, 2, 4, 8];

/// Registers the tests read and write: enough to alias, few enough to reuse.
const REG_SLOTS: u64 = 6;

/// One operation, compiled once, on every pair of `cases`. Its inputs are
/// registers 0 and 1 or constants, its output is register 2.
fn check(
    engine: &mut JitEngine,
    operation: &PcodeOp,
    cases: impl Iterator<Item = (u64, u64)>,
) -> usize {
    // Bytes of the destination beyond the output must survive.
    const OLD: u64 = 0xA5A5_A5A5_A5A5_A5A5;
    engine.flush();
    engine
        .install(&block(0, &[vec![operation.clone()]]))
        .unwrap();
    let mut count = 0;
    for (a, b) in cases {
        let mut regs = [0; MAX_JIT_REGS];
        (regs[0], regs[1], regs[2]) = (a, b, OLD);
        let mut context = context(&regs, 1);
        let exit = engine.run(0, &mut context).unwrap();
        let mut model = Model::new(regs);
        assert_eq!(model.instruction(std::slice::from_ref(operation)), None);
        assert_eq!(
            context.regs, model.regs,
            "{operation:?} on {a:#x} and {b:#x}"
        );
        let reason = JitExitReason::Branch;
        assert_eq!(exit, JitExit { pc: 4, reason });
        count += 1;
    }
    count
}

#[test]
fn every_operation_agrees_on_edge_values_in_every_operand_form() {
    let Some(mut engine) = engine(4096) else {
        return;
    };
    let engine = &mut engine;
    let mut values = EDGES.to_vec();
    values.extend(EDGES.iter().map(|v| v.wrapping_neg()));
    values.push(0x1234_5678_9ABC_DEF0);
    let values = &values[..];

    let mut cases = 0;
    for size in SIZES {
        for opcode in UNARY {
            let output = Some(reg(16, output_size(opcode, size, size).unwrap()));
            let on_register = op(opcode, &[reg(0, size)], output.clone());
            cases += check(engine, &on_register, values.iter().map(|&a| (a, 0)));
            for &a in values {
                let on_constant = op(opcode, &[constant(a, size)], output.clone());
                cases += check(engine, &on_constant, std::iter::once((0, 0)));
            }
        }
        for opcode in BINARY {
            let shift = matches!(opcode, P::IntLeft | P::IntRight | P::IntSRight);
            for b_size in SIZES {
                let Some(out) = output_size(opcode, size, b_size) else {
                    continue;
                };
                if b_size != size && !shift {
                    continue;
                }
                let output = Some(reg(16, out));
                let (a_reg, b_reg) = (reg(0, size), reg(8, b_size));
                if opcode != P::SubPiece {
                    let registers = op(opcode, &[a_reg.clone(), b_reg.clone()], output.clone());
                    let pairs = values
                        .iter()
                        .flat_map(|&a| values.iter().map(move |&b| (a, b)));
                    cases += check(engine, &registers, pairs);
                    for &a in values {
                        let inputs = [constant(a, size), b_reg.clone()];
                        let constant_first = op(opcode, &inputs, output.clone());
                        cases += check(engine, &constant_first, values.iter().map(|&b| (0, b)));
                    }
                }
                for &b in values {
                    let inputs = [a_reg.clone(), constant(b, b_size)];
                    let constant_second = op(opcode, &inputs, output.clone());
                    cases += check(engine, &constant_second, values.iter().map(|&a| (a, 0)));
                }
            }
        }
    }
    assert!(cases > 500_000, "{cases} cases");
}

/// A random instruction over a few registers and temporaries.
fn random_instruction(rng: &mut Rng) -> Vec<PcodeOp> {
    // Offsets of temporaries written so far, in units of one byte: pieces of
    // a wider one may be read, as SLEIGH's `tmp:4` and `tmp[32,32]` do.
    let mut written: Vec<(u64, u32)> = Vec::new();
    let mut ops = Vec::new();
    for _ in 0..1 + rng.below(5) {
        let (opcode, arity) = if rng.below(4) == 0 {
            (rng.pick(&UNARY), 1)
        } else {
            (rng.pick(&BINARY), 2)
        };
        let input = |rng: &mut Rng, size: u32| match rng.below(4) {
            0 => constant(rng.value(), size),
            1 if !written.is_empty() => {
                let (offset, whole) = rng.pick(&written);
                if size > whole {
                    return reg(8 * rng.below(REG_SLOTS), size);
                }
                temp(
                    offset + u64::from(size) * rng.below(u64::from(whole / size)),
                    size,
                )
            }
            _ => reg(
                8 * rng.below(REG_SLOTS) + u64::from(size) * rng.below(u64::from(8 / size)),
                size,
            ),
        };
        let size = rng.pick(&SIZES);
        let b_size = match opcode {
            P::IntLeft | P::IntRight | P::IntSRight => rng.pick(&SIZES),
            _ => size,
        };
        let Some(out) = output_size(opcode, size, b_size) else {
            continue;
        };
        let mut inputs = vec![input(rng, size)];
        if arity == 2 {
            inputs.push(if opcode == P::SubPiece {
                constant(rng.below(10), 4)
            } else {
                input(rng, b_size)
            });
        }
        let output = if rng.below(2) == 0 {
            // Eight bytes apart: a second write may cover part of a first.
            let offset = 0x1_0800 + 8 * rng.below(4);
            written.retain(|w| w.0 != offset || w.1 >= out);
            if !written.iter().any(|w| w.0 == offset) {
                written.push((offset, out));
            }
            temp(offset, out)
        } else {
            reg(
                8 * rng.below(REG_SLOTS) + u64::from(out) * rng.below(u64::from(8 / out)),
                out,
            )
        };
        ops.push(op(opcode, &inputs, Some(output)));
    }
    ops
}

#[test]
fn random_blocks_agree() {
    let Some(mut engine) = engine(1 << 20) else {
        return;
    };
    let mut rng = Rng(0x5EED_0001);
    for case in 0..20_000 {
        let instructions: Vec<_> = (0..1 + rng.below(6))
            .map(|_| random_instruction(&mut rng))
            .collect();
        let regs = random_regs(&mut rng);
        let mut model = Model::new(regs);
        for ops in &instructions {
            assert_eq!(model.instruction(ops), None);
        }
        engine.flush();
        engine.install(&block(0x1000, &instructions)).unwrap();
        let mut context = context(&regs, 100);
        engine.run(0x1000, &mut context).unwrap();
        assert_eq!(context.regs, model.regs, "case {case}: {instructions:?}");
        assert_eq!(context.remaining(), 100 - instructions.len() as u64);
    }
}

/// Programs of several blocks that branch to each other and out: the run has
/// to stop in the same place, after the same number of instructions, with the
/// same registers, for any budget and any order of installation.
#[test]
fn random_programs_agree_through_links_and_budgets() {
    const BLOCKS: u64 = 6;
    const STRIDE: u64 = 0x100;
    let Some(mut engine) = engine(1 << 20) else {
        return;
    };
    let mut rng = Rng(0x5EED_0002);
    let (mut budget_exits, mut branch_exits, mut links) = (0, 0, 0);
    for case in 0..3_000 {
        // The last block is never installed: control that gets there leaves.
        let program: Vec<Vec<Vec<PcodeOp>>> = (0..BLOCKS - 1)
            .map(|_| {
                let mut instructions: Vec<_> = (0..1 + rng.below(3))
                    .map(|_| random_instruction(&mut rng))
                    .collect();
                let mut last = random_instruction(&mut rng);
                if rng.below(4) != 0 {
                    let condition = reg(8 * rng.below(REG_SLOTS), 1);
                    last.push(branch_if(condition, STRIDE * rng.below(BLOCKS)));
                    // What follows a branch not taken still belongs to the
                    // instruction.
                    last.extend(random_instruction(&mut rng));
                }
                last.push(branch(STRIDE * rng.below(BLOCKS)));
                instructions.push(last);
                instructions
            })
            .collect();

        engine.flush();
        let before = engine.links();
        let mut order: Vec<u64> = (0..BLOCKS - 1).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i as u64 + 1) as usize);
        }
        for &index in &order {
            engine
                .install(&block(STRIDE * index, &program[index as usize]))
                .unwrap();
        }
        links += engine.links() - before;

        let regs = random_regs(&mut rng);
        let budget = rng.below(60);
        let mut model = Model::new(regs);
        let (mut pc, mut left) = (0, budget);
        let reason = loop {
            let Some(instructions) = program.get((pc / STRIDE) as usize) else {
                break JitExitReason::Branch;
            };
            if instructions.len() as u64 > left {
                break JitExitReason::BudgetExhausted;
            }
            for ops in instructions {
                left -= 1;
                if let Some(target) = model.instruction(ops) {
                    pc = target;
                }
            }
        };
        let mut context = context(&regs, budget);
        let exit = engine.run(0, &mut context).unwrap();
        assert_eq!(exit, JitExit { pc, reason }, "case {case}: {program:?}");
        assert_eq!(context.remaining(), left, "case {case}");
        assert_eq!(context.regs, model.regs, "case {case}: {program:?}");
        match reason {
            JitExitReason::Branch => branch_exits += 1,
            JitExitReason::BudgetExhausted => budget_exits += 1,
        }
        assert_eq!(
            engine.run(STRIDE * (BLOCKS - 1), &mut context),
            Err(JitError::NotInstalled(STRIDE * (BLOCKS - 1)))
        );
    }
    assert!(budget_exits > 500 && branch_exits > 500 && links > 10_000);
}
