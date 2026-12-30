//! Compile latency by block size, and the speed of compiled loops.
//! Run: cargo bench --profile quick-release -p fission-jit --bench throughput

mod common;

use std::hint::black_box;

use common::{measure, measure_alloc};
use fission_jit::{GuestBlock, GuestSpaces, JitContext, JitEngine};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode as P, Varnode};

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

fn op(opcode: P, inputs: &[Varnode], output: Option<Varnode>) -> PcodeOp {
    PcodeOp {
        opcode,
        inputs: inputs.to_vec(),
        output,
        address: 0,
        seq_num: 0,
        asm_mnemonic: None,
    }
}

/// `add rax, rbx` with the flags it sets: ten operations, as x86 lifts it.
fn addition() -> Vec<PcodeOp> {
    let reg = |offset, size| varnode(SPACES.register, offset, size);
    let temp = |offset, size| varnode(SPACES.unique, offset, size);
    let (a, b) = (reg(0, 8), reg(0x18, 8));
    let zero = Varnode::constant(0, 8);
    vec![
        op(P::IntCarry, &[a.clone(), b.clone()], Some(reg(0x200, 1))),
        op(P::IntSCarry, &[a.clone(), b.clone()], Some(reg(0x20B, 1))),
        op(P::IntAdd, &[a.clone(), b], Some(a.clone())),
        op(P::IntSLess, &[a.clone(), zero.clone()], Some(reg(0x207, 1))),
        op(P::IntEqual, &[a.clone(), zero], Some(reg(0x206, 1))),
        op(
            P::IntAnd,
            &[a, Varnode::constant(0xFF, 8)],
            Some(temp(0x80, 8)),
        ),
        op(P::PopCount, &[temp(0x80, 8)], Some(temp(0x100, 1))),
        op(
            P::IntAnd,
            &[temp(0x100, 1), Varnode::constant(1, 1)],
            Some(temp(0x180, 1)),
        ),
        op(
            P::IntEqual,
            &[temp(0x180, 1), Varnode::constant(0, 1)],
            Some(reg(0x202, 1)),
        ),
    ]
}

/// A loop of `instructions` additions and a branch back to its start.
fn looping(instructions: u64) -> GuestBlock {
    let mut block = GuestBlock::new(0, SPACES);
    for index in 1..instructions {
        block
            .push_instruction(&addition(), 4 * index)
            .expect("supported operations");
    }
    let branch = op(P::Branch, &[varnode(SPACES.ram, 0, 8)], None);
    block
        .push_instruction(&[branch], 4 * instructions)
        .expect("a supported branch");
    block
}

fn main() {
    if !JitEngine::is_supported_host() {
        println!("no JIT on this host");
        return;
    }
    let mut engine = JitEngine::new(1 << 20).expect("executable memory");
    for instructions in [2, 8, 32, 64] {
        measure(&format!("decode_{instructions}_insns"), 2_000, || {
            looping(black_box(instructions))
        });
        let block = looping(instructions);
        measure(&format!("install_{instructions}_insns"), 2_000, || {
            engine.flush();
            engine.install(black_box(&block))
        });
        measure_alloc(
            &format!("alloc_install_{instructions}_insns"),
            1_000,
            || {
                engine.flush();
                engine.install(black_box(&block))
            },
        );
    }
    // Entering and leaving compiled code, then 100,000 guest instructions of
    // it: the difference is the speed of the code itself.
    engine.flush();
    engine.install(&looping(8)).expect("room for one block");
    for budget in [8, 100_000] {
        let mut context = JitContext::new(0);
        measure(&format!("run_{budget}_insns"), 2_000, || {
            context.set_budget(budget);
            engine.run(0, &mut context)
        });
    }
}
