//! What the crate refuses, and what a refusal leaves behind.

#![forbid(unsafe_code)]

mod common;

use std::slice::from_ref;

use common::*;
use fission_jit::{
    GuestBlock, JitError, JitExit, JitExitReason, MAX_BLOCK_INSTRUCTIONS, MAX_JIT_REGS,
    MAX_JIT_TEMPS, MAX_SLAB_BYTES, Unsupported,
};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode as P, Varnode};

fn copy(from: Varnode, to: Varnode) -> PcodeOp {
    op(P::Copy, &[from], Some(to))
}

fn increment(register: u64) -> Vec<PcodeOp> {
    let register = reg(register, 8);
    vec![op(
        P::IntAdd,
        &[register.clone(), constant(1, 8)],
        Some(register),
    )]
}

#[test]
fn unsupported_operations_are_refused_by_name() {
    let (a, b, out) = (reg(0, 8), reg(8, 8), reg(16, 8));
    let ram_space = constant(SPACES.ram, 8);
    for refused in [
        op(P::Load, &[ram_space.clone(), a.clone()], Some(out.clone())),
        op(P::Store, &[ram_space, a.clone(), b.clone()], None),
        op(P::Call, &[ram(0x2000)], None),
        op(P::CallInd, from_ref(&a), None),
        op(P::BranchInd, from_ref(&a), None),
        op(P::Return, from_ref(&a), None),
        op(P::CallOther, &[constant(7, 4)], None),
        // The interpreter decides what a division by zero does.
        op(P::IntDiv, &[a.clone(), b.clone()], Some(out.clone())),
        op(P::IntSDiv, &[a.clone(), b.clone()], Some(out.clone())),
        op(P::IntRem, &[a.clone(), b.clone()], Some(out.clone())),
        op(P::IntSRem, &[a.clone(), b.clone()], Some(out.clone())),
        op(P::FloatAdd, &[a, b], Some(out)),
    ] {
        let mut block = GuestBlock::new(0, SPACES);
        assert_eq!(
            block.push_instruction(from_ref(&refused), 4),
            Err(Unsupported::Opcode(refused.opcode))
        );
    }
}

#[test]
fn operands_the_context_cannot_hold_are_refused() {
    let out = reg(16, 8);
    let end = (MAX_JIT_REGS * 8) as u64;
    for refused in [
        // Wider than a slot, or of no width.
        copy(reg(0, 16), reg(16, 16)),
        copy(reg(0, 0), out.clone()),
        copy(reg(0, 3), out.clone()),
        copy(constant(1, 8), reg(0, 16)),
        // Across two slots.
        copy(reg(4, 8), out.clone()),
        copy(out.clone(), reg(6, 4)),
        // Outside the window.
        copy(reg(end, 8), out.clone()),
        copy(out.clone(), reg(u64::MAX - 7, 8)),
        // Memory named by a varnode: `mov rax, [rip + 0x10]`.
        copy(ram(0x3000), out.clone()),
        copy(out.clone(), ram(0x3000)),
        // A temporary nothing wrote, whole or in part.
        copy(temp(0x100, 8), out.clone()),
        // Branches inside the instruction.
        op(P::Branch, &[constant(2, 4)], None),
        op(P::CBranch, &[constant(2, 4), reg(0, 1)], None),
        // Malformed.
        op(P::IntAdd, &[reg(0, 8)], Some(out.clone())),
        op(P::IntAdd, &[reg(0, 8), reg(8, 8)], None),
        op(P::Copy, &[reg(0, 8)], Some(constant(0, 8))),
        op(P::IntCarry, &[reg(0, 4), reg(8, 8)], Some(reg(16, 1))),
        op(P::SubPiece, &[reg(0, 8), reg(8, 4)], Some(reg(16, 1))),
        op(P::Branch, &[], None),
    ] {
        let mut block = GuestBlock::new(0, SPACES);
        let answer = block.push_instruction(from_ref(&refused), 4);
        assert!(
            matches!(answer, Err(Unsupported::Operand { opcode, .. }) if opcode == refused.opcode),
            "{refused:?}: {answer:?}"
        );
    }

    // Half of it was written; and one instruction's temporary is not the
    // next one's.
    let half = copy(reg(0, 4), temp(0x100, 4));
    let whole = copy(temp(0x100, 8), out.clone());
    let mut block = GuestBlock::new(0, SPACES);
    assert!(block.push_instruction(&[half, whole], 4).is_err());
    block
        .push_instruction(&[copy(reg(0, 8), temp(0x100, 8))], 4)
        .unwrap();
    assert!(
        block
            .push_instruction(&[copy(temp(0x100, 8), out)], 8)
            .is_err()
    );
}

#[test]
fn an_instruction_with_too_many_temporaries_is_refused() {
    let writes = |n: usize| -> Vec<PcodeOp> {
        (0..n as u64)
            .map(|i| copy(reg(0, 8), temp(0x1000 + 0x80 * i, 8)))
            .collect()
    };
    let mut block = GuestBlock::new(0, SPACES);
    block.push_instruction(&writes(MAX_JIT_TEMPS), 4).unwrap();
    // The slots are free again for the next instruction.
    block.push_instruction(&writes(MAX_JIT_TEMPS), 8).unwrap();
    assert!(
        block
            .push_instruction(&writes(MAX_JIT_TEMPS + 1), 12)
            .is_err()
    );
}

/// The block ends in front of what it refused: the registers and the PC are
/// those before that instruction, not those of half of it.
#[test]
fn a_refused_instruction_leaves_the_block_as_it_was() {
    let Some(mut engine) = engine(4096) else {
        return;
    };
    let mut block = block(0x1000, &[increment(0)]);
    let mut half = increment(8);
    half.push(op(P::FloatAdd, &[reg(0, 8), reg(8, 8)], Some(reg(16, 8))));
    assert_eq!(
        block.push_instruction(&half, 0x1008),
        Err(Unsupported::Opcode(P::FloatAdd))
    );
    engine.install(&block).unwrap();
    let mut context = context(&[0; MAX_JIT_REGS], 10);
    assert_eq!(
        engine.run(0x1000, &mut context).unwrap(),
        JitExit {
            pc: 0x1004,
            reason: JitExitReason::Branch
        }
    );
    assert_eq!((context.regs[0], context.regs[1]), (1, 0));
    assert_eq!(context.remaining(), 9);
}

#[test]
fn a_block_ends_at_a_branch_and_at_its_size() {
    let mut branching = block(0, &[vec![branch(0x2000)]]);
    assert!(!branching.has_room());
    assert_eq!(
        branching.push_instruction(&increment(0), 8),
        Err(Unsupported::BlockComplete)
    );

    let mut long = GuestBlock::new(0, SPACES);
    for i in 0..u64::from(MAX_BLOCK_INSTRUCTIONS) {
        long.push_instruction(&increment(0), 4 * i + 4).unwrap();
    }
    assert_eq!(
        long.push_instruction(&increment(0), 0x1000),
        Err(Unsupported::BlockComplete)
    );
    assert_eq!(long.instructions(), MAX_BLOCK_INSTRUCTIONS);

    let mut dense = GuestBlock::new(0, SPACES);
    let many: Vec<PcodeOp> = (0..5000).flat_map(|_| increment(0)).collect();
    assert_eq!(
        dense.push_instruction(&many, 4),
        Err(Unsupported::BlockComplete)
    );
}

/// A block branching to itself runs until the budget is gone and no longer,
/// whatever its size; the largest budget is not a negative one.
#[test]
fn the_budget_always_ends_a_loop() {
    let Some(mut engine) = engine(1 << 16) else {
        return;
    };
    for length in [1, 2, 7, u64::from(MAX_BLOCK_INSTRUCTIONS)] {
        engine.flush();
        let mut looping = GuestBlock::new(0, SPACES);
        for i in 1..length {
            looping.push_instruction(&increment(0), 4 * i).unwrap();
        }
        let mut last = increment(0);
        last.push(branch(0));
        looping.push_instruction(&last, 4 * length).unwrap();
        engine.install(&looping).unwrap();
        for budget in [0, 1, length - 1, length, length + 1, 1000] {
            let mut context = context(&[0; MAX_JIT_REGS], budget);
            assert_eq!(
                engine.run(0, &mut context).unwrap(),
                JitExit {
                    pc: 0,
                    reason: JitExitReason::BudgetExhausted
                }
            );
            assert_eq!(context.regs[0], budget - budget % length);
            assert_eq!(context.remaining(), budget % length);
        }
    }

    engine.flush();
    engine.install(&block(0, &[increment(0)])).unwrap();
    let mut context = context(&[0; MAX_JIT_REGS], u64::MAX);
    assert_eq!(
        engine.run(0, &mut context).unwrap().reason,
        JitExitReason::Branch
    );
}

#[test]
fn installing_twice_is_refused_and_the_first_block_stays() {
    let Some(mut engine) = engine(4096) else {
        return;
    };
    engine.install(&block(0, &[increment(0)])).unwrap();
    assert_eq!(
        engine.install(&block(0, &[increment(8)])),
        Err(JitError::AlreadyInstalled(0))
    );
    assert_eq!(
        engine.install(&GuestBlock::new(0x40, SPACES)),
        Err(JitError::EmptyBlock(0x40))
    );
    let mut context = context(&[0; MAX_JIT_REGS], 1);
    engine.run(0, &mut context).unwrap();
    assert_eq!((context.regs[0], context.regs[1]), (1, 0));

    engine.flush();
    assert_eq!(engine.run(0, &mut context), Err(JitError::NotInstalled(0)));
    engine.install(&block(0, &[increment(8)])).unwrap();
    context.set_budget(1);
    engine.run(0, &mut context).unwrap();
    assert_eq!((context.regs[0], context.regs[1]), (1, 1));
}

/// Blocks waiting for a PC that did not fit keep leaving for it, and a flush
/// makes room again.
#[test]
fn a_full_slab_refuses_the_block_and_works_after_a_flush() {
    let Some(mut engine) = engine(1) else {
        return;
    };
    let ring = |index: u64| {
        block(
            0x100 * index,
            &[vec![increment(0)[0].clone(), branch(0x100 * (index + 1))]],
        )
    };
    let mut installed = 0;
    let error = loop {
        match engine.install(&ring(installed)) {
            Ok(()) => installed += 1,
            Err(error) => break error,
        }
    };
    assert!(matches!(error, JitError::SlabFull { .. }), "{error}");
    assert_eq!(engine.block_count() as u64, installed);
    let mut context = context(&[0; MAX_JIT_REGS], 1_000_000);
    let exit = engine.run(0, &mut context).unwrap();
    assert_eq!(exit.pc, 0x100 * installed);
    assert_eq!(context.regs[0], installed);

    engine.flush();
    assert_eq!((engine.block_count(), engine.code_bytes()), (0, 0));
    engine.install(&ring(installed)).unwrap();
    engine.run(0x100 * installed, &mut context).unwrap();
    assert_eq!(context.regs[0], installed + 1);
}

#[test]
fn an_unreasonable_slab_is_refused() {
    if engine(4096).is_none() {
        return;
    }
    assert_eq!(
        fission_jit::JitEngine::new(usize::MAX).err(),
        Some(JitError::SlabTooLarge {
            requested: usize::MAX,
            max: MAX_SLAB_BYTES
        })
    );
}
