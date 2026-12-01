//! Regression tests for shift constant-folding saturation (#1446) and
//! `OptimizationRules::try_shift_bitops` `IntSRight` sign-bit soundness (#1447).

use super::*;
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

fn vn(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 2,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(seq: u32, opcode: PcodeOpcode, output: Varnode, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output: Some(output),
        inputs,
        asm_mnemonic: None,
    }
}

fn ret(seq: u32, value: Varnode) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::Return,
        address: 0x1000 + u64::from(seq),
        output: None,
        inputs: vec![value],
        asm_mnemonic: None,
    }
}

fn single_block(ops: Vec<PcodeOp>) -> PcodeFunction {
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    }
}

fn optimize_ops(ops: Vec<PcodeOp>) -> Vec<PcodeOp> {
    let mut func = single_block(ops);
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut func);
    func.blocks.remove(0).ops
}

fn fold_shift(opcode: PcodeOpcode, out_size: u32, lhs: (i64, u32), rhs: (i64, u32)) -> i64 {
    let rules = OptimizationRules::new();
    let shift_op = op(
        0,
        opcode,
        vn(0x100, out_size),
        vec![
            Varnode::constant(lhs.0, lhs.1),
            Varnode::constant(rhs.0, rhs.1),
        ],
    );
    let folded = rules
        .try_optimize(&shift_op)
        .expect("constant shift should fold");
    assert_eq!(folded.opcode, PcodeOpcode::Copy);
    let value = &folded.inputs[0];
    assert!(value.is_constant);
    let bits = out_size * 8;
    let masked = if bits >= 64 {
        value.constant_val as u64
    } else {
        (value.constant_val as u64) & ((1u64 << bits) - 1)
    };
    masked as i64
}

#[test]
fn right_shift_constant_fold_saturates_at_and_past_bit_width() {
    // Unsigned IntRight: shift >= bit_width (including >= 64 and >= 2^32) must fold to 0.
    let ushr_cases: &[(u32, (i64, u32), (i64, u32), i64)] = &[
        (1, (0x80, 1), (8, 1), 0),
        (2, (0x8000, 2), (16, 2), 0),
        (4, (0x8000_0000, 4), (32, 4), 0),
        (4, (0x8000_0000, 4), (64, 4), 0),
        (8, (1, 8), (64, 4), 0),
        (8, (2, 8), (65, 4), 0),
        (1, (0x80, 1), (0x1_0000_0000, 8), 0),
        (1, (0x80, 1), (0x1_0000_0001, 8), 0),
    ];
    for &(out_sz, lhs, rhs, expected) in ushr_cases {
        let actual = fold_shift(PcodeOpcode::IntRight, out_sz, lhs, rhs);
        assert_eq!(actual, expected);
    }

    // Signed IntSRight: shift >= bit_width must saturate to -1 (masked to width) or 0.
    let sshr_cases: &[(u32, (i64, u32), (i64, u32), i64)] = &[
        (1, (-128, 1), (8, 1), 0xFF),
        (1, (0x7F, 1), (8, 1), 0),
        (4, (-2, 4), (32, 4), 0xFFFF_FFFF),
        (4, (-2, 4), (64, 4), 0xFFFF_FFFF),
        (4, (8, 4), (32, 4), 0),
        (4, (8, 4), (64, 4), 0),
        (8, (-2, 8), (64, 4), -1),
        (8, (8, 8), (64, 4), 0),
        (4, (-16, 4), (0x1_0000_0000, 8), 0xFFFF_FFFF),
        (4, (16, 4), (0x1_0000_0000, 8), 0),
    ];
    for &(out_sz, lhs, rhs, expected) in sshr_cases {
        let actual = fold_shift(PcodeOpcode::IntSRight, out_sz, lhs, rhs);
        assert_eq!(actual, expected);
    }
}

#[test]
fn try_shift_bitops_preserves_int_sright_when_sign_bit_may_be_set() {
    let (x4, out4) = (vn(0x10, 4), vn(0x100, 4));
    let (x1, masked1, out1) = (vn(0x20, 1), vn(0x24, 1), vn(0x104, 1));

    // 1. Unknown 32-bit `x:4 s>> 32` may be -1 when x < 0; must not fold to 0.
    let ops_u32 = optimize_ops(vec![
        op(
            0,
            PcodeOpcode::IntSRight,
            out4.clone(),
            vec![x4.clone(), Varnode::constant(32, 4)],
        ),
        ret(1, out4.clone()),
    ]);
    let kept_u32 = ops_u32.iter().any(|op| op.opcode == PcodeOpcode::IntSRight);
    assert!(kept_u32, "IntSRight(x:4, 32) must be kept: {ops_u32:?}");

    // 2. Unknown 8-bit `x:1 s>> 8` may be -1 when x < 0; must not fold to 0.
    let ops_u8 = optimize_ops(vec![
        op(
            0,
            PcodeOpcode::IntSRight,
            out1.clone(),
            vec![x1.clone(), Varnode::constant(8, 1)],
        ),
        ret(1, out1.clone()),
    ]);
    let kept_u8 = ops_u8.iter().any(|op| op.opcode == PcodeOpcode::IntSRight);
    assert!(kept_u8, "IntSRight(x:1, 8) must be kept: {ops_u8:?}");

    // 3. Value with only sign bit possibly set `(x:1 & 0x80) s>> 8` must not fold to 0.
    let ops_sign = optimize_ops(vec![
        op(
            0,
            PcodeOpcode::IntAnd,
            masked1.clone(),
            vec![x1.clone(), Varnode::constant(0x80, 1)],
        ),
        op(
            1,
            PcodeOpcode::IntSRight,
            out1.clone(),
            vec![masked1.clone(), Varnode::constant(8, 1)],
        ),
        ret(2, out1.clone()),
    ]);
    let kept_sign = ops_sign
        .iter()
        .any(|op| op.opcode == PcodeOpcode::IntSRight);
    assert!(
        kept_sign,
        "IntSRight(x:1 & 0x80, 8) must not fold to 0: {ops_sign:?}"
    );

    // 4. Non-negative value `(x:1 & 0x7F) s>> 7` has sign bit proven 0 and folds to 0.
    let func_nonneg = single_block(vec![
        op(
            0,
            PcodeOpcode::IntAnd,
            masked1.clone(),
            vec![x1, Varnode::constant(0x7F, 1)],
        ),
        op(
            1,
            PcodeOpcode::IntSRight,
            out1.clone(),
            vec![masked1, Varnode::constant(7, 1)],
        ),
        ret(2, out1),
    ]);
    let mut tracker = DefUseTracker::new();
    tracker.build(&func_nonneg);
    let rules = OptimizationRules::new();
    let target = &func_nonneg.blocks[0].ops[1];
    let folded_nonneg = rules
        .try_optimize_with_tracker(target, &tracker, &func_nonneg)
        .expect("(x:1 & 0x7F) s>> 7 has clear sign bit and must fold to 0");
    assert_eq!(folded_nonneg.opcode, PcodeOpcode::Copy);
    assert!(folded_nonneg.inputs[0].is_zero());

    // 5. Constant negative `IntSRight(-2:4, 64:4)` through full tracker/driver pipeline
    //    must fold to -1 (0xFFFF_FFFF), never 0 (via try_shift_bitops) or -2 (via wrapping_shr).
    let func_const_neg = single_block(vec![
        op(
            0,
            PcodeOpcode::IntSRight,
            out4.clone(),
            vec![Varnode::constant(-2, 4), Varnode::constant(64, 4)],
        ),
        ret(1, out4.clone()),
    ]);
    tracker.build(&func_const_neg);
    let target = &func_const_neg.blocks[0].ops[0];
    let folded_neg = rules
        .try_optimize_with_tracker(target, &tracker, &func_const_neg)
        .expect("IntSRight(-2:4, 64:4) must fold to -1");
    assert_eq!(folded_neg.opcode, PcodeOpcode::Copy);
    assert_eq!(folded_neg.inputs[0].constant_val, 0xFFFF_FFFF);

    // 6. 64-bit shift count `0x1_0000_0000:8` must not truncate to 0 in try_shift_bitops.
    let func_huge_shift = single_block(vec![
        op(
            0,
            PcodeOpcode::IntRight,
            out4.clone(),
            vec![x4, Varnode::constant(0x1_0000_0000, 8)],
        ),
        ret(1, out4),
    ]);
    tracker.build(&func_huge_shift);
    let target = &func_huge_shift.blocks[0].ops[0];
    let folded_huge = rules
        .try_optimize_with_tracker(target, &tracker, &func_huge_shift)
        .expect("IntRight(x:4, 1<<32) must fold to 0");
    assert_eq!(folded_huge.opcode, PcodeOpcode::Copy);
    assert!(folded_huge.inputs[0].is_zero());

    // 7. 128-bit (> 64-bit) shift operations must not be folded to 0 using 64-bit masks.
    let (v16, x16, out16) = (vn(0x30, 16), vn(0x40, 16), vn(0x110, 16));
    let func_wide = single_block(vec![
        op(
            0,
            PcodeOpcode::IntLeft,
            x16.clone(),
            vec![v16, Varnode::constant(64, 4)],
        ),
        op(
            1,
            PcodeOpcode::IntRight,
            out16.clone(),
            vec![x16, Varnode::constant(4, 4)],
        ),
        ret(2, out16),
    ]);
    tracker.build(&func_wide);
    let left_wide = &func_wide.blocks[0].ops[0];
    let right_wide = &func_wide.blocks[0].ops[1];
    assert!(
        rules
            .try_optimize_with_tracker(left_wide, &tracker, &func_wide)
            .is_none(),
        "128-bit IntLeft(v:16, 64) must not fold to 0"
    );
    assert!(
        rules
            .try_optimize_with_tracker(right_wide, &tracker, &func_wide)
            .is_none(),
        "128-bit IntRight(v:16 << 64, 4) must not fold to 0"
    );
}

#[test]
fn exhaustive_u8_shift_folding_matches_pcode_semantics() {
    let shift_counts: &[(i64, u32)] = &[
        (0, 1),
        (1, 1),
        (3, 1),
        (7, 1),
        (8, 1),
        (9, 1),
        (31, 4),
        (32, 4),
        (63, 4),
        (64, 4),
        (65, 4),
        (-1, 1),
        (0x1_0000_0000, 8),
    ];

    for xv in 0u8..=255 {
        for &(raw_shift, shift_size) in shift_counts {
            let eff_shift = if shift_size == 1 {
                (raw_shift as u64) & 0xFF
            } else if shift_size == 4 {
                (raw_shift as u64) & 0xFFFF_FFFF
            } else {
                raw_shift as u64
            };

            let exp_shl = if eff_shift >= 8 {
                0
            } else {
                i64::from(xv.wrapping_shl(eff_shift as u32))
            };
            let exp_shr = if eff_shift >= 8 {
                0
            } else {
                i64::from(xv.wrapping_shr(eff_shift as u32))
            };
            let sx = xv as i8;
            let exp_sar = if eff_shift >= 8 {
                if sx < 0 { 0xFF } else { 0 }
            } else {
                i64::from((sx >> (eff_shift as u32)) as u8)
            };

            let lhs = (i64::from(xv), 1);
            let rhs = (raw_shift, shift_size);
            let act_shl = fold_shift(PcodeOpcode::IntLeft, 1, lhs, rhs);
            let act_shr = fold_shift(PcodeOpcode::IntRight, 1, lhs, rhs);
            let act_sar = fold_shift(PcodeOpcode::IntSRight, 1, lhs, rhs);
            assert_eq!(act_shl, exp_shl);
            assert_eq!(act_shr, exp_shr);
            assert_eq!(act_sar, exp_sar);
        }
    }
}
