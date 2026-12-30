//! Several engines on one thread, and one engine on several.
//!
//! Apple Silicon switches executable memory between writable and executable
//! for a whole thread, so an engine may not assume the state it left: another
//! engine, or another thread, has its own. (GitHub's macOS runners do not
//! enforce the switch; a physical Mac does.)

#![forbid(unsafe_code)]

mod common;

use common::*;
use fission_jit::{JitEngine, MAX_JIT_REGS};
use fission_pcode_ir::ir::PcodeOpcode as P;

fn add(pc: u64, amount: u64) -> fission_jit::GuestBlock {
    let register = reg(0, 8);
    block(
        pc,
        &[vec![op(
            P::IntAdd,
            &[register.clone(), constant(amount, 8)],
            Some(register),
        )]],
    )
}

fn run(engine: &JitEngine, pc: u64) -> u64 {
    let mut context = context(&[0; MAX_JIT_REGS], 1);
    engine.run(pc, &mut context).unwrap();
    context.regs[0]
}

#[test]
fn engines_interleave_on_one_thread() {
    let (Some(mut first), Some(mut second)) = (engine(4096), engine(4096)) else {
        return;
    };
    first.install(&add(0, 1)).unwrap();
    // Leaves nothing behind that stops the first from running...
    second.install(&add(0, 2)).unwrap();
    assert_eq!((run(&first, 0), run(&second, 0)), (1, 2));
    // ...or from being written after the second ran.
    first.install(&add(0x10, 3)).unwrap();
    assert_eq!((run(&second, 0), run(&first, 0x10)), (2, 3));
    let third = engine(4096).unwrap();
    assert_eq!((run(&first, 0), third.block_count()), (1, 0));
    drop(second);
    assert_eq!(run(&first, 0), 1);
}

#[test]
fn an_engine_moves_between_threads() {
    let Some(mut engine) = engine(4096) else {
        return;
    };
    engine.install(&add(0, 1)).unwrap();
    // Each thread starts in the host's default state.
    let mut engine = std::thread::spawn(move || {
        assert_eq!(run(&engine, 0), 1);
        engine
    })
    .join()
    .unwrap();
    engine.install(&add(0x10, 2)).unwrap();
    let engine = std::thread::spawn(move || {
        engine.install(&add(0x20, 3)).unwrap();
        assert_eq!((run(&engine, 0x10), run(&engine, 0x20)), (2, 3));
        engine
    })
    .join()
    .unwrap();
    assert_eq!(run(&engine, 0x20), 3);
}
