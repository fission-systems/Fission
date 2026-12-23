//! Tests for constant folding at each constant's own width.
use super::*;

// ---- constant folding reads each constant at its own width -------------------
//
// A 4-byte `-16` can be held as 0xfffffff0 (zero-extended) or as -16
// (sign-extended); both are the same p-code value, and a fold must give the
// same answer for either.

/// The constant the rules replace `lhs <opcode> rhs` with, if they fold it.
fn try_fold(opcode: PcodeOpcode, out_size: u32, lhs: (i64, u32), rhs: (i64, u32)) -> Option<i64> {
    let optimizer = PcodeOptimizer::new(PcodeOptimizerConfig::default());
    let op = PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x1000,
        output: Some(Varnode {
            space_id: 1,
            offset: 0x100,
            size: out_size,
            is_constant: false,
            constant_val: 0,
        }),
        inputs: vec![
            Varnode::constant(lhs.0, lhs.1),
            Varnode::constant(rhs.0, rhs.1),
        ],
        asm_mnemonic: None,
    };
    let folded = optimizer.rules.try_optimize(&op)?;
    assert_eq!(folded.opcode, PcodeOpcode::Copy, "{opcode:?}");
    let value = &folded.inputs[0];
    assert!(value.is_constant);
    Some(value.constant_val)
}

fn fold(opcode: PcodeOpcode, out_size: u32, lhs: (i64, u32), rhs: (i64, u32)) -> (i64, u32) {
    let value = try_fold(opcode, out_size, lhs, rhs).expect("a constant fold applies");
    // The value at the output's width, however the constant is stored.
    let bits = out_size * 8;
    let masked = if bits >= 64 {
        value as u64
    } else {
        (value as u64) & ((1u64 << bits) - 1)
    };
    (masked as i64, out_size)
}

/// A constant wider than 8 bytes is the zero extension of 64 bits. A fold whose
/// exact result needs more (a negative difference, a carry out of bit 63) has no
/// constant to stand for it, and `-1` as an operand is a positive number.
#[test]
fn a_wide_fold_needs_a_result_that_fits_64_bits() {
    use PcodeOpcode::*;
    for size in [16, 32] {
        let wide = |opcode, a, b| try_fold(opcode, size, (a, size), (b, size));
        assert_eq!(wide(IntSub, 0, 1), None, "{size}");
        assert_eq!(wide(IntAdd, -1, 1), None, "{size}");
        assert_eq!(wide(IntMult, -1, 2), None, "{size}");
        assert_eq!(wide(IntSub, -1, 1), Some(-2), "{size}");
        assert_eq!(wide(IntAdd, i64::MAX, 1), Some(i64::MIN), "{size}");
        assert_eq!(wide(IntMult, 3, 5), Some(15), "{size}");
        assert_eq!(wide(IntSDiv, -1, 2), Some(i64::MAX), "{size}");
        assert_eq!(wide(IntSRem, -1, 2), Some(1), "{size}");
        for opcode in [IntSLess, IntSLessEqual] {
            assert_eq!(
                try_fold(opcode, 1, (-1, size), (0, size)),
                Some(0),
                "{size}"
            );
        }
    }
    // Control: at 8 bytes the folds wrap and `-1` is negative.
    let narrow = |opcode, a, b| try_fold(opcode, 8, (a, 8), (b, 8));
    assert_eq!(narrow(IntSub, 0, 1), Some(-1));
    assert_eq!(narrow(IntAdd, -1, 1), Some(0));
    assert_eq!(narrow(IntMult, -1, 2), Some(-2));
    assert_eq!(narrow(IntSDiv, -1, 2), Some(0));
    assert_eq!(narrow(IntSRem, -1, 2), Some(-1));
    assert_eq!(try_fold(IntSLess, 1, (-1, 8), (0, 8)), Some(1));
}

const NEG16_ZEXT: i64 = 0xffff_fff0;
const NEG16_SEXT: i64 = -16;

#[test]
fn signed_less_reads_narrow_negative_constants_as_negative() {
    for neg in [NEG16_ZEXT, NEG16_SEXT] {
        // -16 <s 0 is true for a 4-byte operand
        assert_eq!(
            fold(PcodeOpcode::IntSLess, 1, (neg, 4), (0, 4)).0,
            1,
            "{neg}"
        );
        assert_eq!(
            fold(PcodeOpcode::IntSLess, 1, (0, 4), (neg, 4)).0,
            0,
            "{neg}"
        );
        assert_eq!(
            fold(PcodeOpcode::IntSLessEqual, 1, (neg, 4), (0, 4)).0,
            1,
            "{neg}"
        );
    }
}

#[test]
fn unsigned_less_reads_narrow_negative_constants_as_large() {
    for neg in [NEG16_ZEXT, NEG16_SEXT] {
        // 0xfffffff0 <u 1 is false; 1 <u 0xfffffff0 is true
        assert_eq!(
            fold(PcodeOpcode::IntLess, 1, (neg, 4), (1, 4)).0,
            0,
            "{neg}"
        );
        assert_eq!(
            fold(PcodeOpcode::IntLess, 1, (1, 4), (neg, 4)).0,
            1,
            "{neg}"
        );
    }
}

#[test]
fn right_shifts_of_a_narrow_negative_constant() {
    for neg in [NEG16_ZEXT, NEG16_SEXT] {
        // logical: 0xfffffff0 >> 4 = 0x0fffffff
        assert_eq!(
            fold(PcodeOpcode::IntRight, 4, (neg, 4), (4, 4)).0,
            0x0fff_ffff,
            "{neg}"
        );
        // arithmetic: -16 >>s 4 = -1 = 0xffffffff
        assert_eq!(
            fold(PcodeOpcode::IntSRight, 4, (neg, 4), (4, 4)).0,
            0xffff_ffff,
            "{neg}"
        );
    }
}

#[test]
fn division_and_remainder_of_narrow_negative_constants() {
    for neg in [NEG16_ZEXT, NEG16_SEXT] {
        // signed: -16 / 3 = -5, -16 % 3 = -1
        assert_eq!(
            fold(PcodeOpcode::IntSDiv, 4, (neg, 4), (3, 4)).0,
            0xffff_fffb,
            "{neg}"
        );
        assert_eq!(
            fold(PcodeOpcode::IntSRem, 4, (neg, 4), (3, 4)).0,
            0xffff_ffff,
            "{neg}"
        );
        // unsigned: 0xfffffff0 / 3 = 0x55555550, % 3 = 0
        assert_eq!(
            fold(PcodeOpcode::IntDiv, 4, (neg, 4), (3, 4)).0,
            0x5555_5550,
            "{neg}"
        );
        assert_eq!(fold(PcodeOpcode::IntRem, 4, (neg, 4), (3, 4)).0, 0, "{neg}");
    }
}

#[test]
fn equal_compares_constants_at_their_width() {
    // The same 4-byte value stored two ways is equal.
    assert_eq!(
        fold(PcodeOpcode::IntEqual, 1, (NEG16_ZEXT, 4), (NEG16_SEXT, 4)).0,
        1
    );
    assert_eq!(
        fold(
            PcodeOpcode::IntNotEqual,
            1,
            (NEG16_ZEXT, 4),
            (NEG16_SEXT, 4)
        )
        .0,
        0
    );
}

#[test]
fn overflowed_const_divisor_does_not_panic_in_div_or_rem() {
    let wrapped_zero = Varnode::constant(0x1_0000_0000u64 as i64, 4);
    let tmp = Varnode {
        space_id: crate::space::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let res = Varnode {
        space_id: crate::space::REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };

    for opcode in [
        PcodeOpcode::IntDiv,
        PcodeOpcode::IntSDiv,
        PcodeOpcode::IntRem,
        PcodeOpcode::IntSRem,
    ] {
        let mut func = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1000,
                        output: Some(tmp.clone()),
                        inputs: vec![
                            Varnode::constant(0xFFFF_FFFFu64 as i64, 4),
                            Varnode::constant(1, 4),
                        ],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode,
                        address: 0x1004,
                        output: Some(res.clone()),
                        inputs: vec![Varnode::constant(100, 4), tmp.clone()],
                        asm_mnemonic: None,
                    },
                    ret(2, res.clone()),
                ],
            }],
        };
        let mut optimizer = PcodeOptimizer::new(PcodeOptimizerConfig::default());
        optimizer.optimize(&mut func);

        // Also check direct rule fold with an untruncated constant_val representing 0 mod 2^32.
        let direct_div = PcodeOp {
            seq_num: 0,
            opcode,
            address: 0x1000,
            output: Some(res.clone()),
            inputs: vec![Varnode::constant(100, 4), wrapped_zero.clone()],
            asm_mnemonic: None,
        };
        assert!(optimizer.rules.try_optimize(&direct_div).is_none());
    }
}
