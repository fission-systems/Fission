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

#[test]
fn def_use_sright_large_shift_count_preserves_sign_fill_in_nz_and_consume_masks() {
    let y = vn(0x10, 1);
    let m = vn(0x11, 1);
    let s = vn(0x12, 1);
    let r = vn(0x13, 1);

    // m = y:1 & 0x80; s = m s>> 0x1_0000_0000:8; r = s & 0x7F; return r
    let nz_ops = vec![
        op(
            0,
            PcodeOpcode::IntAnd,
            m.clone(),
            vec![y, Varnode::constant(0x80, 1)],
        ),
        op(
            1,
            PcodeOpcode::IntSRight,
            s.clone(),
            vec![m, Varnode::constant(0x1_0000_0000, 8)],
        ),
        op(
            2,
            PcodeOpcode::IntAnd,
            r.clone(),
            vec![s.clone(), Varnode::constant(0x7F, 1)],
        ),
        ret(3, r.clone()),
    ];
    let nz_func = single_block(nz_ops.clone());
    let mut nz_tracker = DefUseTracker::new();
    nz_tracker.build(&nz_func);
    assert_eq!(
        nz_tracker.get_nz_mask(&s),
        0xFF,
        "sign fill must keep all bits of s:1 potentially non-zero"
    );
    let optimized_nz = optimize_ops(nz_ops);
    let final_ret = optimized_nz
        .iter()
        .find(|o| o.opcode == PcodeOpcode::Return)
        .expect("return op");
    assert!(
        !final_ret.inputs[0].is_zero(),
        "r = (y:1 & 0x80 s>> 0x1_0000_0000) & 0x7F must not fold to 0: {optimized_nz:?}"
    );

    // b = x:1 | 0x80; s = b s>> 0x1_0000_0000:8; r = s & 0x01; return r
    let x = vn(0x20, 1);
    let b = vn(0x21, 1);
    let s2 = vn(0x22, 1);
    let r2 = vn(0x23, 1);
    let consume_ops = vec![
        op(
            0,
            PcodeOpcode::IntOr,
            b.clone(),
            vec![x, Varnode::constant(0x80, 1)],
        ),
        op(
            1,
            PcodeOpcode::IntSRight,
            s2.clone(),
            vec![b.clone(), Varnode::constant(0x1_0000_0000, 8)],
        ),
        op(
            2,
            PcodeOpcode::IntAnd,
            r2.clone(),
            vec![s2, Varnode::constant(0x01, 1)],
        ),
        ret(3, r2),
    ];
    let consume_func = single_block(consume_ops.clone());
    let mut consume_tracker = DefUseTracker::new();
    consume_tracker.build(&consume_func);
    assert_ne!(
        consume_tracker.get_consume_mask(&b) & 0x80,
        0,
        "consuming low bit of s2 after saturating arithmetic shift consumes b's sign bit"
    );
    let optimized_consume = optimize_ops(consume_ops);
    assert!(
        optimized_consume
            .iter()
            .any(|o| o.opcode == PcodeOpcode::IntOr),
        "IntOr setting sign bit 0x80 must not be eliminated by dead-bit elimination: {optimized_consume:?}"
    );
}

#[test]
fn def_use_wide_shifts_and_subpiece_stay_conservative() {
    let v = vn(0x10, 16);
    let r_shr = vn(0x20, 16);
    let r_shl = vn(0x30, 16);
    let out8 = vn(0x40, 8);

    // 1. out:16 = v:16 >> 64 (must keep nz_mask = u64::MAX and consume_mask(&v) = u64::MAX)
    let func_shr = single_block(vec![
        op(
            0,
            PcodeOpcode::IntRight,
            r_shr.clone(),
            vec![v.clone(), Varnode::constant(64, 4)],
        ),
        ret(1, r_shr.clone()),
    ]);
    let mut tracker_shr = DefUseTracker::new();
    tracker_shr.build(&func_shr);
    assert_eq!(tracker_shr.get_nz_mask(&r_shr), u64::MAX);
    assert_eq!(tracker_shr.get_consume_mask(&v), u64::MAX);

    // 2. out:16 = v:16 << 64 (must keep nz_mask = u64::MAX and consume_mask(&v) = u64::MAX)
    let func_shl = single_block(vec![
        op(
            0,
            PcodeOpcode::IntLeft,
            r_shl.clone(),
            vec![v.clone(), Varnode::constant(64, 4)],
        ),
        ret(1, r_shl.clone()),
    ]);
    let mut tracker_shl = DefUseTracker::new();
    tracker_shl.build(&func_shl);
    assert_eq!(tracker_shl.get_nz_mask(&r_shl), u64::MAX);
    assert_eq!(tracker_shl.get_consume_mask(&v), u64::MAX);

    // 3. out:8 = SubPiece(v:16, 0x1_0000_0000:8) must not wrap offset to 0.
    let func_sub = single_block(vec![
        op(
            0,
            PcodeOpcode::SubPiece,
            out8.clone(),
            vec![v.clone(), Varnode::constant(0x1_0000_0000, 8)],
        ),
        ret(1, out8),
    ]);
    let mut tracker_sub = DefUseTracker::new();
    tracker_sub.build(&func_sub);
    assert_eq!(tracker_sub.get_consume_mask(&v), u64::MAX);
}

#[test]
fn def_use_reads_narrow_shift_counts_at_declared_width() {
    let x = vn(0x10, 1);
    let r_zero = vn(0x11, 1);
    let r_neg = vn(0x12, 1);

    // Varnode::constant(0x100, 1) has value 0 at declared 1-byte width.
    // Varnode::constant(-1, 1) has value 255 (>= 8) at declared 1-byte width.
    let func = single_block(vec![
        op(
            0,
            PcodeOpcode::IntSRight,
            r_zero.clone(),
            vec![x.clone(), Varnode::constant(0x100, 1)],
        ),
        op(
            1,
            PcodeOpcode::IntRight,
            r_neg.clone(),
            vec![x, Varnode::constant(-1, 1)],
        ),
        ret(2, r_neg.clone()),
    ]);
    let mut tracker = DefUseTracker::new();
    tracker.build(&func);
    assert_eq!(tracker.get_nz_mask(&r_zero), 0xFF);
    assert_eq!(tracker.get_nz_mask(&r_neg), 0);
}

fn eval_u8_shift(opcode: PcodeOpcode, val: u8, raw_shift: i64, shift_size: u32) -> u8 {
    let eff_shift = match shift_size {
        1 => (raw_shift as u64) & 0xFF,
        4 => (raw_shift as u64) & 0xFFFF_FFFF,
        _ => raw_shift as u64,
    };
    match opcode {
        PcodeOpcode::IntLeft => {
            if eff_shift >= 8 {
                0
            } else {
                val.wrapping_shl(eff_shift as u32)
            }
        }
        PcodeOpcode::IntRight => {
            if eff_shift >= 8 {
                0
            } else {
                val.wrapping_shr(eff_shift as u32)
            }
        }
        PcodeOpcode::IntSRight => {
            if eff_shift >= 8 {
                if (val as i8) < 0 { 0xFF } else { 0 }
            } else {
                ((val as i8) >> (eff_shift as u32)) as u8
            }
        }
        _ => unreachable!(),
    }
}

#[test]
fn exhaustive_u8_def_use_shift_masks_are_sound() {
    let in_masks: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFF];
    let out_consumes: &[u8] = &[0x01, 0x0F, 0x7F, 0x80, 0xFF];
    let opcodes = [
        PcodeOpcode::IntLeft,
        PcodeOpcode::IntRight,
        PcodeOpcode::IntSRight,
    ];
    let shift_counts: &[(i64, u32)] = &[
        (0, 1),
        (1, 1),
        (7, 1),
        (8, 1),
        (0x100, 1),
        (-1, 1),
        (32, 4),
        (64, 4),
        (0x1_0000_0000, 8),
        (-1, 8),
    ];

    let y = vn(0x10, 1);
    let m = vn(0x11, 1);
    let s = vn(0x12, 1);
    let r = vn(0x13, 1);

    for &in_mask in in_masks {
        for &out_consume in out_consumes {
            for &opcode in &opcodes {
                for &(raw_shift, shift_size) in shift_counts {
                    let func = single_block(vec![
                        op(
                            0,
                            PcodeOpcode::IntAnd,
                            m.clone(),
                            vec![y.clone(), Varnode::constant(i64::from(in_mask), 1)],
                        ),
                        op(
                            1,
                            opcode,
                            s.clone(),
                            vec![m.clone(), Varnode::constant(raw_shift, shift_size)],
                        ),
                        op(
                            2,
                            PcodeOpcode::IntAnd,
                            r.clone(),
                            vec![s.clone(), Varnode::constant(i64::from(out_consume), 1)],
                        ),
                        ret(3, r.clone()),
                    ]);
                    let mut tracker = DefUseTracker::new();
                    tracker.build(&func);
                    let nz_s = (tracker.get_nz_mask(&s) & 0xFF) as u8;
                    let consume_m = (tracker.get_consume_mask(&m) & 0xFF) as u8;

                    for val in 0u8..=255 {
                        let m_val = val & in_mask;
                        let s_val = eval_u8_shift(opcode, m_val, raw_shift, shift_size);
                        assert_eq!(
                            s_val & !nz_s,
                            0,
                            "nz_mask unsound for {opcode:?} in_mask={in_mask:#x} shift=({raw_shift},{shift_size}) val={val:#x}: s_val={s_val:#x} nz={nz_s:#x}"
                        );

                        for bit in 0u8..8 {
                            if (consume_m & (1u8 << bit)) == 0 {
                                let flipped = val ^ (1u8 << bit);
                                let s_flipped =
                                    eval_u8_shift(opcode, flipped, raw_shift, shift_size);
                                let s_orig = eval_u8_shift(opcode, val, raw_shift, shift_size);
                                assert_eq!(
                                    s_orig & out_consume,
                                    s_flipped & out_consume,
                                    "consume_mask unsound for {opcode:?} out_consume={out_consume:#x} shift=({raw_shift},{shift_size}) val={val:#x} bit={bit}: consume={consume_m:#x}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
