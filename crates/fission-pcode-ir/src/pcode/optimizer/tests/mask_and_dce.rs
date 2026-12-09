//! Tests for float self-comparisons, and-mask liveness and the dead-code driver.
use super::*;

fn float_cmp(opcode: PcodeOpcode) -> PcodeOp {
    let x = cse_vn(0x10, 8);
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x1000,
        output: Some(cse_vn(0x100, 1)),
        inputs: vec![x.clone(), x],
        asm_mnemonic: None,
    }
}

#[test]
fn float_self_comparisons_are_not_folded_except_the_strict_less() {
    // NaN is unordered: NaN == NaN and NaN <= NaN are false, NaN != NaN is true.
    let optimizer = PcodeOptimizer::new(PcodeOptimizerConfig::default());
    for opcode in [
        PcodeOpcode::FloatEqual,
        PcodeOpcode::FloatNotEqual,
        PcodeOpcode::FloatLessEqual,
    ] {
        assert!(
            optimizer.rules.try_optimize(&float_cmp(opcode)).is_none(),
            "{opcode:?}(x, x) must not fold"
        );
    }
    // x < x is false for every x, NaN included.
    assert!(
        optimizer
            .rules
            .try_optimize(&float_cmp(PcodeOpcode::FloatLess))
            .is_some()
    );
}

/// A function input is read but never written, so nothing is known about its
/// bits. The mask was seeded as "all bits zero", and `x & 0xff` was rewritten
/// to `x`.
#[test]
fn and_mask_on_a_function_input_is_kept() {
    let (input, out) = (cse_vn(0x10, 4), cse_vn(0x100, 4));
    let ops = optimize_ops(vec![
        cse_op(
            0,
            PcodeOpcode::IntAnd,
            out.clone(),
            vec![input, Varnode::constant(0xFF, 4)],
        ),
        ret(1, out),
    ]);
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAnd),
        "the mask must survive: {ops:?}"
    );
}

/// `and esi, 0xf` reads the old `esi` while defining the new one.
#[test]
fn in_place_and_on_a_live_in_register_is_kept() {
    let (esi, eax) = (cse_vn(0x20, 4), cse_vn(0x0, 4));
    let ops = optimize_ops(vec![
        cse_op(
            0,
            PcodeOpcode::IntAnd,
            esi.clone(),
            vec![esi.clone(), Varnode::constant(0xF, 4)],
        ),
        cse_op(1, PcodeOpcode::Copy, eax.clone(), vec![esi]),
        ret(2, eax),
    ]);
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAnd),
        "the mask must survive: {ops:?}"
    );
}

/// `mov eax, esi; and eax, 0xf`.
#[test]
fn copy_then_mask_of_a_live_in_register_is_kept() {
    let (esi, eax) = (cse_vn(0x20, 4), cse_vn(0x0, 4));
    let ops = optimize_ops(vec![
        cse_op(0, PcodeOpcode::Copy, eax.clone(), vec![esi]),
        cse_op(
            1,
            PcodeOpcode::IntAnd,
            eax.clone(),
            vec![eax.clone(), Varnode::constant(0xF, 4)],
        ),
        ret(2, eax),
    ]);
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::IntAnd),
        "the mask must survive: {ops:?}"
    );
}

/// What the mask is for: a value the program built itself has known bits, and a
/// mask that cannot clear any of them goes away.
#[test]
fn and_mask_after_a_zero_extension_is_still_removed() {
    let (byte, wide, masked) = (cse_vn(0x10, 1), cse_vn(0x100, 4), cse_vn(0x104, 4));
    let ops = optimize_ops(vec![
        cse_op(0, PcodeOpcode::IntZExt, wide.clone(), vec![byte]),
        cse_op(
            1,
            PcodeOpcode::IntAnd,
            masked.clone(),
            vec![wide, Varnode::constant(0xFF, 4)],
        ),
        ret(2, masked),
    ]);
    assert!(
        !ops.iter().any(|op| op.opcode == PcodeOpcode::IntAnd),
        "a mask that clears nothing should be dropped: {ops:?}"
    );
}

/// Writing `ax` changes the low half of `eax`, which is a different varnode id.
#[test]
fn a_partial_register_write_makes_the_wide_register_untracked() {
    let (byte, eax, ax, other) = (
        cse_vn(0x10, 1),
        cse_vn(0x0, 4),
        cse_vn(0x0, 2),
        cse_vn(0x30, 2),
    );
    let func = PcodeFunction {
        blocks: vec![crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                cse_op(0, PcodeOpcode::IntZExt, eax.clone(), vec![byte]),
                cse_op(1, PcodeOpcode::Copy, ax, vec![other]),
                ret(2, eax.clone()),
            ],
        }],
    };
    let mut tracker = DefUseTracker::new();
    tracker.build(&func);
    // Not the 0xFF a zero-extended byte would give: `ax` was overwritten.
    assert_eq!(tracker.get_nz_mask(&eax), 0xFFFF_FFFF);
}

fn reg_vn(offset: u64) -> Varnode {
    Varnode {
        space_id: 2,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

/// #320: `DeadCodeEliminator::eliminate` marks every op's inputs as used, so a
/// single call removes only the last link of a dead chain. The driver repeats
/// until nothing changes, so a chain `t3 = t2 + d; t2 = t1 + c; t1 = a + b`
/// that nothing reads is gone after `optimize`, not after one pass.
#[test]
fn a_dead_chain_is_removed_by_the_driver_and_a_live_result_is_kept() {
    let (a, b, c, d) = (reg_vn(0x10), reg_vn(0x14), reg_vn(0x18), reg_vn(0x1c));
    let (t1, t2, t3, live) = (reg_vn(0x100), reg_vn(0x104), reg_vn(0x108), reg_vn(0x200));
    let ret = PcodeOp {
        seq_num: 9,
        opcode: PcodeOpcode::Return,
        address: 0x1040,
        output: None,
        inputs: vec![live.clone()],
        asm_mnemonic: None,
    };
    let mut func = PcodeFunction {
        blocks: vec![crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                add_op(0, &t1, &a, &b),
                add_op(1, &t2, &t1, &c),
                add_op(2, &t3, &t2, &d),
                add_op(3, &live, &a, &d),
                ret,
            ],
        }],
    };
    // Only DCE, so folding and CSE cannot be what removes them.
    let mut optimizer = PcodeOptimizer::new(PcodeOptimizerConfig {
        enable_constant_folding: false,
        enable_algebraic_simplification: false,
        enable_copy_propagation: false,
        enable_cse: false,
        enable_identity_removal: false,
        enable_loop_header_temp_coalescing: false,
        enable_subvariable_flow: false,
        enable_dead_code_elimination: true,
        ..PcodeOptimizerConfig::default()
    });
    optimizer.optimize(&mut func);

    let outputs: Vec<u64> = func.blocks[0]
        .ops
        .iter()
        .filter_map(|op| op.output.as_ref().map(|o| o.offset))
        .collect();
    assert_eq!(
        outputs,
        vec![0x200],
        "only the value the return reads survives"
    );
}
