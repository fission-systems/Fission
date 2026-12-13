//! Storage outside the function's unique space is read after the function.
//!
//! A raw lift's `RETURN` takes only the return address and its `CALL` only the
//! target, so the reads that make a register live -- the caller's read of the
//! return value, a callee's read of its arguments, the tail-call target's --
//! appear nowhere in the function. Dead-code elimination and consume masks
//! must therefore treat registers as read in full, whatever the function
//! itself reads; only unique-space temporaries are the function's own.
//!
//! The first four functions are the optimizer's input as the Rust-Sleigh
//! runtime lifts the named x86-64 bytes (registers in space 4, temporaries in
//! space 2, RAM in space 3); flag computations nothing here depends on are
//! left out. `crates/fission-decompiler/src/rendering/optimizer_exit_state_tests.rs`
//! runs the same bytes through the real lifter and checks the result by
//! execution.

use super::*;
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use crate::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

const RAM: u64 = 3;

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn tmp(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn ram(offset: u64) -> Varnode {
    Varnode {
        space_id: RAM,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn c(value: i64, size: u32) -> Varnode {
    Varnode::constant(value, size)
}

fn rax() -> Varnode {
    reg(0x00, 8)
}
fn rsp() -> Varnode {
    reg(0x20, 8)
}
fn rsi() -> Varnode {
    reg(0x30, 8)
}
fn rdi() -> Varnode {
    reg(0x38, 8)
}
fn rip() -> Varnode {
    reg(0x288, 8)
}
fn zf() -> Varnode {
    reg(0x206, 1)
}
fn cl() -> Varnode {
    reg(0x08, 1)
}

fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x1000,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn set(opcode: PcodeOpcode, output: Varnode, inputs: Vec<Varnode>) -> PcodeOp {
    op(opcode, Some(output), inputs)
}

/// `ret`: `rip = *rsp; rsp += 8; return rip`.
fn ret() -> Vec<PcodeOp> {
    vec![
        set(PcodeOpcode::Load, rip(), vec![c(RAM as i64, 8), rsp()]),
        set(PcodeOpcode::IntAdd, rsp(), vec![rsp(), c(8, 8)]),
        op(PcodeOpcode::Return, None, vec![rip()]),
    ]
}

fn function(ops: Vec<PcodeOp>) -> PcodeFunction {
    let ops = ops
        .into_iter()
        .enumerate()
        .map(|(i, mut op)| {
            op.seq_num = i as u32;
            op
        })
        .collect();
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    }
}

fn optimize(mut func: PcodeFunction) -> Vec<PcodeOp> {
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut func);
    func.blocks.remove(0).ops
}

fn writes(ops: &[PcodeOp], out: &Varnode, opcode: PcodeOpcode, inputs: &[Varnode]) -> bool {
    ops.iter().any(|op| {
        op.output.as_ref() == Some(out) && op.opcode == opcode && op.inputs.as_slice() == inputs
    })
}

/// `mov eax, 5; ret` (bytes `b8 05 00 00 00 c3`) returns 5. Nothing in the
/// function reads `rax`; deleting the write made it `return;`.
#[test]
fn return_value_write_survives_a_return_that_does_not_read_it() {
    let mut ops = vec![set(PcodeOpcode::Copy, rax(), vec![c(5, 8)])];
    ops.extend(ret());
    let out = optimize(function(ops));
    assert!(
        writes(&out, &rax(), PcodeOpcode::Copy, &[c(5, 8)]),
        "rax = 5 must survive: {out:#?}"
    );
}

/// `mov edi, 5; call 0x2000; ret` passes 5 to the callee in `rdi`.
#[test]
fn argument_write_survives_a_call_that_does_not_read_it() {
    let mut ops = vec![
        set(PcodeOpcode::Copy, rdi(), vec![c(5, 8)]),
        set(PcodeOpcode::IntSub, rsp(), vec![rsp(), c(8, 8)]),
        op(
            PcodeOpcode::Store,
            None,
            vec![c(RAM as i64, 8), rsp(), c(0x100a, 8)],
        ),
        op(PcodeOpcode::Call, None, vec![ram(0x2000)]),
    ];
    ops.extend(ret());
    let out = optimize(function(ops));
    assert!(
        writes(&out, &rdi(), PcodeOpcode::Copy, &[c(5, 8)]),
        "rdi = 5 must survive: {out:#?}"
    );
}

/// gcc -O2 `int f(void) { return sink(5); }` is `mov edi, 5; jmp sink`.
#[test]
fn argument_write_survives_a_tail_branch() {
    let ops = vec![
        set(PcodeOpcode::Copy, rdi(), vec![c(5, 8)]),
        op(PcodeOpcode::Branch, None, vec![ram(0x2000)]),
    ];
    let out = optimize(function(ops));
    assert!(
        writes(&out, &rdi(), PcodeOpcode::Copy, &[c(5, 8)]),
        "rdi = 5 must survive: {out:#?}"
    );
}

/// `lea rax, [rdi+1]; test rax, 0xff; sete cl; mov [rsi], cl; ret`: the
/// function reads only `rax & 0xff`, the caller all of `rax`. Narrowing the
/// add to a byte returned 0x35 for `rdi = 0x1234` (native: 0x1235).
#[test]
fn register_read_by_the_caller_is_not_narrowed_to_the_bits_the_function_reads() {
    let (sum, low) = (tmp(0x8e00, 8), tmp(0xd7800, 8));
    let mut ops = vec![
        set(PcodeOpcode::IntAdd, sum.clone(), vec![rdi(), c(1, 8)]),
        set(PcodeOpcode::Copy, rax(), vec![sum]),
        set(PcodeOpcode::IntAnd, low.clone(), vec![rax(), c(0xff, 8)]),
        set(PcodeOpcode::IntEqual, zf(), vec![low, c(0, 8)]),
        set(PcodeOpcode::Copy, cl(), vec![zf()]),
        op(
            PcodeOpcode::Store,
            None,
            vec![c(RAM as i64, 4), rsi(), cl()],
        ),
    ];
    ops.extend(ret());
    let out = optimize(function(ops));
    assert!(
        !out.iter()
            .any(|op| op.opcode == PcodeOpcode::SubPiece && op.inputs[0] == rdi()),
        "rdi + 1 must not be narrowed: {out:#?}"
    );
    assert!(
        out.iter().any(|op| op.opcode == PcodeOpcode::IntAdd
            && op.inputs.first() == Some(&rdi())
            && op.output.as_ref().is_some_and(|o| o.size == 8)),
        "the 64-bit add must survive: {out:#?}"
    );
}

/// `rax = rdi | 0x10000` read in the function only as `rax & 0xff00`: the
/// OR sets no bit the function reads, but the caller reads bit 16.
/// (Synthetic: on x86 the `or` instruction's own flag computation reads all
/// of `rax`, which hides this from a real lift.)
#[test]
fn dead_bit_elimination_keeps_bits_the_caller_reads() {
    let (masked, out_reg) = (tmp(0x100, 8), rax());
    let mut ops = vec![
        set(
            PcodeOpcode::IntOr,
            out_reg.clone(),
            vec![rdi(), c(0x10000, 8)],
        ),
        set(
            PcodeOpcode::IntAnd,
            masked.clone(),
            vec![out_reg, c(0xff00, 8)],
        ),
        set(PcodeOpcode::IntEqual, zf(), vec![masked, c(0, 8)]),
        set(PcodeOpcode::Copy, cl(), vec![zf()]),
        op(
            PcodeOpcode::Store,
            None,
            vec![c(RAM as i64, 4), rsi(), cl()],
        ),
    ];
    ops.extend(ret());
    let out = optimize(function(ops));
    assert!(
        writes(&out, &rax(), PcodeOpcode::IntOr, &[rdi(), c(0x10000, 8)]),
        "rax = rdi | 0x10000 must survive: {out:#?}"
    );
}

/// `rax = rdi & 0xff00` read in the function only as `rax & 0xff`: no bit the
/// function reads can be set, but the caller reads the others, so `rax` is
/// not the constant 0. (Synthetic, as above.)
#[test]
fn and_mask_does_not_fold_a_register_to_zero_on_the_bits_the_function_reads() {
    let low = tmp(0x100, 8);
    let mut ops = vec![
        set(PcodeOpcode::IntAnd, rax(), vec![rdi(), c(0xff00, 8)]),
        set(PcodeOpcode::IntAnd, low.clone(), vec![rax(), c(0xff, 8)]),
        set(PcodeOpcode::IntEqual, zf(), vec![low, c(0, 8)]),
        set(PcodeOpcode::Copy, cl(), vec![zf()]),
        op(
            PcodeOpcode::Store,
            None,
            vec![c(RAM as i64, 4), rsi(), cl()],
        ),
    ];
    ops.extend(ret());
    let out = optimize(function(ops));
    assert!(
        writes(&out, &rax(), PcodeOpcode::IntAnd, &[rdi(), c(0xff00, 8)]),
        "rax = rdi & 0xff00 must survive: {out:#?}"
    );
}

/// The contract cuts both ways: an unread temporary is still removed, and an
/// unread register (a flag) is kept, since only a calling-convention model
/// could say nobody outside reads it.
#[test]
fn unread_temporaries_are_removed_and_unread_registers_kept() {
    let dead = tmp(0x100, 8);
    let mut ops = vec![
        set(PcodeOpcode::IntAdd, dead.clone(), vec![rdi(), c(1, 8)]),
        set(PcodeOpcode::IntEqual, zf(), vec![rdi(), c(0, 8)]),
    ];
    ops.extend(ret());
    let out = optimize(function(ops));
    assert!(
        !out.iter().any(|op| op.output.as_ref() == Some(&dead)),
        "unread temporary must go: {out:#?}"
    );
    assert!(
        writes(&out, &zf(), PcodeOpcode::IntEqual, &[rdi(), c(0, 8)]),
        "zf write must stay: {out:#?}"
    );
}

/// Consume masks only grow from zero, so propagation stopped before its
/// fixpoint can leave a mask missing bits a reader consumes. `t0` is read
/// as `t0 & 0xff` (stored) and, twelve copies later, stored whole; the
/// propagation moves one copy per iteration and gave up after ten, leaving
/// `t0` consumed at `0xff` only, and `t0 = rdi | 0x100` became `t0 = rdi`.
#[test]
fn consume_masks_cut_off_before_the_fixpoint_are_not_trusted() {
    let chain: Vec<Varnode> = (0..=12).map(|i| tmp(0x1000 + 8 * i, 8)).collect();
    let low = tmp(0x100, 8);
    let mut ops = vec![
        set(
            PcodeOpcode::IntOr,
            chain[0].clone(),
            vec![rdi(), c(0x100, 8)],
        ),
        set(
            PcodeOpcode::IntAnd,
            low.clone(),
            vec![chain[0].clone(), c(0xff, 8)],
        ),
        op(PcodeOpcode::Store, None, vec![c(RAM as i64, 8), rsi(), low]),
    ];
    for i in 1..chain.len() {
        ops.push(set(
            PcodeOpcode::Copy,
            chain[i].clone(),
            vec![chain[i - 1].clone()],
        ));
    }
    ops.push(op(
        PcodeOpcode::Store,
        None,
        vec![c(RAM as i64, 8), rsi(), chain[12].clone()],
    ));
    ops.extend(ret());
    let func = function(ops);

    let mut tracker = DefUseTracker::new();
    tracker.build(&func);
    assert_ne!(
        tracker.get_consume_mask(&chain[0]) & 0x100,
        0,
        "bit 8 of t0 reaches the second store"
    );

    let out = optimize(func);
    assert!(
        out.iter()
            .any(|op| op.opcode == PcodeOpcode::IntOr && op.inputs.contains(&c(0x100, 8))),
        "t0 = rdi | 0x100 must survive: {out:#?}"
    );
}
