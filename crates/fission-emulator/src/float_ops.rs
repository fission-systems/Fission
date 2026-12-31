//! Guest float semantics for the evaluator: size dispatch over [`crate::softfloat`].
//!
//! There is one implementation and it never touches the host FPU (#1930).
//! A float varnode of 2, 4 or 8 bytes is IEEE binary16/32/64 and a 10-byte one
//! is x87 extended; see [`crate::softfloat`] for what is computed natively and
//! what the guest's [`NanPolicy`] / [`DefaultNan`] decide. Operands of unlike
//! size are brought to binary64 first, as the evaluator always did.

use crate::arch::{DefaultNan, NanPolicy, TruncOverflow};
use crate::softfloat::{self, Format, IntegralRound, Truncated};

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatBinOp {
    Add = 0,
    Sub = 1,
    Mul = 2,
    Div = 3,
    Equal = 4,
    NotEqual = 5,
    Less = 6,
    LessEqual = 7,
}

impl FloatBinOp {
    pub fn from_u32(op: u32) -> Option<Self> {
        Some(match op {
            0 => Self::Add,
            1 => Self::Sub,
            2 => Self::Mul,
            3 => Self::Div,
            4 => Self::Equal,
            5 => Self::NotEqual,
            6 => Self::Less,
            7 => Self::LessEqual,
            _ => return None,
        })
    }

    fn is_comparison(self) -> bool {
        self as u32 >= Self::Equal as u32
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatUnOp {
    Neg = 0,
    Abs = 1,
    Sqrt = 2,
    Nan = 3,
    Ceil = 4,
    Floor = 5,
    Round = 6,
    Trunc = 7,
    Int2Float = 8,
    Float2Float = 9,
}

impl FloatUnOp {
    pub fn from_u32(op: u32) -> Option<Self> {
        Some(match op {
            0 => Self::Neg,
            1 => Self::Abs,
            2 => Self::Sqrt,
            3 => Self::Nan,
            4 => Self::Ceil,
            5 => Self::Floor,
            6 => Self::Round,
            7 => Self::Trunc,
            8 => Self::Int2Float,
            9 => Self::Float2Float,
            _ => return None,
        })
    }
}

/// A float binary op over raw operand bits. `out_size` is the result's size
/// (ignored by comparisons, which yield 0 or 1).
///
/// Like-sized 2/4/8-byte operands are computed in their own format with the
/// guest's NaN rules. Anything else is computed in binary64 and converted to
/// the output size. `None` when an operand or the output has a size with no
/// float format here (a 16-byte binary128, for one): there is no value to
/// give, and the caller must not invent one.
pub fn float_binop_bits(
    op: FloatBinOp,
    out_size: u32,
    a_size: u32,
    b_size: u32,
    policy: NanPolicy,
    dn: DefaultNan,
    a: u128,
    b: u128,
) -> Option<u128> {
    let fa = Format::from_size(a_size)?;
    let fb = Format::from_size(b_size)?;
    if op.is_comparison() {
        // Comparing like formats is exact (x87 included).
        return Some(if fa == fb {
            softfloat::binop(op, fa, policy, dn, a, b)
        } else {
            softfloat::binop(
                op,
                Format::Double,
                policy,
                dn,
                softfloat::convert(fa, Format::Double, a),
                softfloat::convert(fb, Format::Double, b),
            )
        });
    }
    let fo = Format::from_size(out_size)?;
    if fa == fb && fa == fo {
        return Some(softfloat::binop(op, fo, policy, dn, a, b));
    }
    let r = softfloat::binop(
        op,
        Format::Double,
        policy,
        dn,
        softfloat::convert(fa, Format::Double, a),
        softfloat::convert(fb, Format::Double, b),
    );
    Some(softfloat::convert(Format::Double, fo, r))
}

/// `FLOAT_TRUNC`: a float truncated toward zero to a signed integer of
/// `out_size` bytes. A NaN, an infinity and a value outside that width's
/// signed range become what the guest architecture's [`TruncOverflow`] says.
pub fn float_trunc(fmt: Format, bits: u128, out_size: u32, rule: TruncOverflow) -> u64 {
    match rule {
        TruncOverflow::Modulo => softfloat::float_to_int_modular(fmt, bits, out_size),
        TruncOverflow::SaturateI64Mask => {
            // Saturate at 64 bits whatever the output width, then keep the low bytes.
            let v = match softfloat::float_to_int(fmt, bits, 8) {
                Truncated::Value(v) => v as u64,
                Truncated::Nan => 0,
                Truncated::OutOfRange { negative: true } => i64::MIN as u64,
                Truncated::OutOfRange { negative: false } => i64::MAX as u64,
            };
            mask_int(v, out_size)
        }
        TruncOverflow::SaturateSigned
        | TruncOverflow::SaturateBySign
        | TruncOverflow::SignedMaximum
        | TruncOverflow::SaturateNanMaximum
        | TruncOverflow::SaturateNanMinimum => {
            let min = 1u64 << (out_size.clamp(1, 8) * 8 - 1);
            let max = min - 1;
            let v = match softfloat::float_to_int(fmt, bits, out_size) {
                Truncated::Value(v) => v as u64,
                Truncated::Nan | Truncated::OutOfRange { .. }
                    if rule == TruncOverflow::SignedMaximum =>
                {
                    max
                }
                Truncated::Nan if rule == TruncOverflow::SaturateNanMaximum => max,
                Truncated::Nan if rule == TruncOverflow::SaturateNanMinimum => min,
                Truncated::Nan
                    if rule == TruncOverflow::SaturateBySign
                        && softfloat::is_negative(fmt, bits) =>
                {
                    min
                }
                Truncated::Nan if rule == TruncOverflow::SaturateBySign => max,
                Truncated::Nan => 0,
                Truncated::OutOfRange { negative: true } => min,
                Truncated::OutOfRange { negative: false } => max,
            };
            mask_int(v, out_size)
        }
        TruncOverflow::Indefinite => {
            let min = 1u64 << (out_size.clamp(1, 8) * 8 - 1);
            let v = match softfloat::float_to_int(fmt, bits, out_size) {
                Truncated::Value(v) => v as u64,
                Truncated::Nan | Truncated::OutOfRange { .. } => min,
            };
            mask_int(v, out_size)
        }
    }
}

/// RISC-V `FCVT.{WU,LU}`: a float truncated toward zero to an unsigned
/// integer of `out_size` bytes. A value below the range is 0; a NaN and a value
/// above it are the maximum. P-code's `FLOAT_TRUNC` is signed, so the RISC-V
/// spec spells these as the user operation `float_to_unsigned`.
pub fn float_trunc_unsigned(fmt: Format, bits: u128, out_size: u32) -> u64 {
    let width = out_size.clamp(1, 8) * 8;
    softfloat::float_to_uint(fmt, bits, width).unwrap_or_else(|| {
        match softfloat::float_to_int(fmt, bits, 8) {
            Truncated::Value(v) if v < 0 => 0,
            Truncated::OutOfRange { negative: true } => 0,
            _ => u64::MAX >> (64 - width),
        }
    })
}

/// A float unary op over raw operand bits.
///
/// `Trunc` and `Int2Float` change domain: `Trunc` yields a signed integer of
/// `out_size` bytes (see [`float_trunc`]), `Int2Float` reads `a` as a signed
/// integer of `in_size` bytes. `Nan` yields 0 or 1. `None` when a float
/// operand or output has a size with no float format here, as in
/// [`float_binop_bits`].
pub fn float_unop_bits(
    op: FloatUnOp,
    in_size: u32,
    out_size: u32,
    dn: DefaultNan,
    trunc: TruncOverflow,
    a: u128,
) -> Option<u128> {
    if op == FloatUnOp::Int2Float {
        let fo = Format::from_size(out_size)?;
        if in_size <= 8 {
            let i = sign_extend_u64(a as u64, in_size);
            return Some(softfloat::int_to_float(fo, i));
        }
        let bits = in_size.saturating_mul(8).min(128);
        let value = if bits >= 128 {
            a as i128
        } else {
            let shift = 128 - bits;
            ((a << shift) as i128) >> shift
        };
        return Some(softfloat::int128_to_float(fo, value));
    }
    let fi = Format::from_size(in_size)?;
    Some(match op {
        FloatUnOp::Nan => u128::from(softfloat::is_nan(fi, a)),
        FloatUnOp::Trunc => u128::from(float_trunc(fi, a, out_size, trunc)),
        FloatUnOp::Int2Float => unreachable!("handled above"),
        _ => {
            let fo = Format::from_size(out_size)?;
            // Legacy MIPS never quiets an operand (`NanPolicy::LegacyMips`);
            // `abs` and `neg` stay bit operations.
            if dn == DefaultNan::LegacyMips
                && !matches!(op, FloatUnOp::Neg | FloatUnOp::Abs)
                && softfloat::is_nan(fi, a)
            {
                return Some(softfloat::default_nan(fo, dn));
            }
            match op {
                FloatUnOp::Float2Float => {
                    softfloat::canonical_nan(fo, dn, softfloat::convert(fi, fo, a))
                }
                FloatUnOp::Neg | FloatUnOp::Abs => {
                    let v = if fi == fo {
                        a
                    } else {
                        softfloat::convert(fi, fo, a)
                    };
                    if op == FloatUnOp::Neg {
                        softfloat::negate(fo, v)
                    } else {
                        softfloat::abs(fo, v)
                    }
                }
                _ => {
                    // Sqrt, Ceil, Floor, Round. Unlike sizes meet in binary64.
                    let (work, x) = if fi == fo {
                        (fo, a)
                    } else {
                        (Format::Double, softfloat::convert(fi, Format::Double, a))
                    };
                    let r = match op {
                        FloatUnOp::Sqrt => softfloat::sqrt(work, dn, x),
                        FloatUnOp::Ceil => softfloat::round_integral(work, IntegralRound::Ceil, x),
                        FloatUnOp::Floor => {
                            softfloat::round_integral(work, IntegralRound::Floor, x)
                        }
                        _ => softfloat::round_integral(work, IntegralRound::Nearest, x),
                    };
                    if work == fo {
                        r
                    } else {
                        softfloat::convert(work, fo, r)
                    }
                }
            }
        }
    })
}

/// [`float_binop_bits`] for like-sized 2/4/8-byte operands in `u64`, with the
/// x86 default NaN. A convenience for tests; the evaluator passes its
/// architecture's [`DefaultNan`] to the `_bits` form.
///
/// # Panics
///
/// On a size with no float format.
pub fn float_binop_with_policy(
    op: u32,
    size: u32,
    policy: NanPolicy,
    a_bits: u64,
    b_bits: u64,
) -> u64 {
    let Some(op) = FloatBinOp::from_u32(op) else {
        tracing::warn!("float_binop: unknown op {op}");
        return 0;
    };
    float_binop_bits(
        op,
        size,
        size,
        size,
        policy,
        DefaultNan::Negative,
        u128::from(a_bits),
        u128::from(b_bits),
    )
    .expect("a size with a float format") as u64
}

/// [`float_binop_with_policy`] with the first-operand NaN rule.
pub fn float_binop(op: u32, size: u32, a_bits: u64, b_bits: u64) -> u64 {
    float_binop_with_policy(op, size, NanPolicy::FirstOperand, a_bits, b_bits)
}

/// [`float_unop_bits`] in `u64` with the x86 default NaN and integer
/// indefinite (a test convenience).
///
/// # Panics
///
/// On a size with no float format.
pub fn float_unop(op: u32, in_size: u32, out_size: u32, a_bits: u64) -> u64 {
    let Some(op) = FloatUnOp::from_u32(op) else {
        tracing::warn!("float_unop: unknown op {op}");
        return 0;
    };
    float_unop_bits(
        op,
        in_size,
        out_size,
        DefaultNan::Negative,
        TruncOverflow::Indefinite,
        u128::from(a_bits),
    )
    .expect("a size with a float format") as u64
}

pub(crate) fn mask_int(val: u64, size: u32) -> u64 {
    if size >= 8 {
        val
    } else {
        let bits = (size as u64) * 8;
        val & ((1u64 << bits) - 1)
    }
}

pub(crate) fn sign_extend_u64(val: u64, size: u32) -> i64 {
    if size >= 8 || size == 0 {
        return val as i64;
    }
    let bits = (size * 8) as i32;
    let shift = 64 - bits;
    ((val as i64) << shift) >> shift
}

/// Size-aware integer carry / signed overflow / signed borrow flags.
/// `kind`: 0=INT_CARRY, 1=INT_SCARRY, 2=INT_SBORROW. Returns 0/1.
pub fn int_flag_op(kind: u32, size: u32, a: u64, b: u64) -> u64 {
    let size = size.clamp(1, 8);
    let bits = (size * 8) as u32;
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let a = a & mask;
    let b = b & mask;
    let result = match kind {
        0 => {
            // unsigned carry of a+b
            let sum = (a as u128) + (b as u128);
            sum > mask as u128
        }
        1 => {
            // signed overflow of a+b
            let sa = sign_extend_n(a, bits) as i128;
            let sb = sign_extend_n(b, bits) as i128;
            let sum = sa + sb;
            let min = -(1i128 << (bits - 1));
            let max = (1i128 << (bits - 1)) - 1;
            sum < min || sum > max
        }
        2 => {
            // signed overflow of a-b
            let sa = sign_extend_n(a, bits) as i128;
            let sb = sign_extend_n(b, bits) as i128;
            let diff = sa - sb;
            let min = -(1i128 << (bits - 1));
            let max = (1i128 << (bits - 1)) - 1;
            diff < min || diff > max
        }
        _ => false,
    };
    u64::from(result)
}

fn sign_extend_n(val: u64, bits: u32) -> i64 {
    if bits >= 64 {
        return val as i64;
    }
    let shift = 64 - bits;
    ((val as i64) << shift) >> shift
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f32_add() {
        let a = 1.5f32.to_bits() as u64;
        let b = 2.25f32.to_bits() as u64;
        let r = float_binop(FloatBinOp::Add as u32, 4, a, b);
        assert!((f32::from_bits(r as u32) - 3.75).abs() < 1e-6);
    }

    #[test]
    fn f64_mul() {
        let a = 2.0f64.to_bits();
        let b = 3.0f64.to_bits();
        let r = float_binop(FloatBinOp::Mul as u32, 8, a, b);
        assert!((f64::from_bits(r) - 6.0).abs() < 1e-12);
    }

    #[test]
    fn int_carry_u8() {
        assert_eq!(int_flag_op(0, 1, 0xFF, 1), 1);
        assert_eq!(int_flag_op(0, 1, 0x10, 1), 0);
    }

    #[test]
    fn int_scarry_i8() {
        // 0x7F + 1 overflows signed 8-bit
        assert_eq!(int_flag_op(1, 1, 0x7F, 1), 1);
        assert_eq!(int_flag_op(1, 1, 1, 1), 0);
    }

    #[test]
    fn nan_propagation_follows_isa_policy() {
        let qnan1 = 0xffff_ff64u64;
        let qnan2 = 0xffff_ffffu64;
        let snan1 = 0x7fa0_0001u64;
        let snan2 = 0xffac_ffc4u64;
        let finite = 1.0f32.to_bits() as u64;

        // FirstOperand (x86): first NaN wins (quieted), even over a later sNaN.
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Add as u32,
                4,
                NanPolicy::FirstOperand,
                qnan1,
                qnan2
            ),
            qnan1
        );
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Sub as u32,
                4,
                NanPolicy::FirstOperand,
                qnan2,
                qnan1
            ),
            qnan2
        );
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Add as u32,
                4,
                NanPolicy::FirstOperand,
                qnan1,
                snan2
            ),
            qnan1
        );
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Add as u32,
                4,
                NanPolicy::FirstOperand,
                snan1,
                qnan1
            ),
            snan1 | 0x0040_0000
        );
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Mul as u32,
                4,
                NanPolicy::FirstOperand,
                finite,
                snan2
            ),
            snan2 | 0x0040_0000
        );

        // SignalingFirst (AArch64 FPProcessNaNs): sNaN takes priority and is quieted.
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Sub as u32,
                4,
                NanPolicy::SignalingFirst,
                0xffc0_0001,
                snan2
            ),
            0xffec_ffc4
        );
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Add as u32,
                4,
                NanPolicy::SignalingFirst,
                snan1,
                snan2
            ),
            snan1 | 0x0040_0000
        );
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Add as u32,
                4,
                NanPolicy::SignalingFirst,
                qnan1,
                qnan2
            ),
            qnan1
        );

        // Double-precision (8-byte) NaN propagation
        let dq1 = 0x7ff8_0000_0000_0011u64;
        let dq2 = 0x7ff8_0000_0000_0022u64;
        let ds2 = 0x7ff0_0000_0000_0033u64;
        assert_eq!(
            float_binop_with_policy(FloatBinOp::Add as u32, 8, NanPolicy::FirstOperand, dq1, dq2),
            dq1
        );
        assert_eq!(
            float_binop_with_policy(FloatBinOp::Sub as u32, 8, NanPolicy::FirstOperand, dq1, ds2),
            dq1
        );
        assert_eq!(
            float_binop_with_policy(
                FloatBinOp::Sub as u32,
                8,
                NanPolicy::SignalingFirst,
                dq1,
                ds2
            ),
            ds2 | 0x0008_0000_0000_0000
        );

        // Unary Neg/Abs preserve NaN payload; Sqrt quiets sNaN preserving payload.
        assert_eq!(
            float_unop(FloatUnOp::Neg as u32, 4, 4, snan1),
            snan1 ^ 0x8000_0000
        );
        assert_eq!(
            float_unop(FloatUnOp::Abs as u32, 4, 4, snan2),
            snan2 & 0x7fff_ffff
        );
        assert_eq!(
            float_unop(FloatUnOp::Sqrt as u32, 4, 4, snan1),
            snan1 | 0x0040_0000
        );
    }

    #[test]
    fn f16_binop_and_unop() {
        let one_h = 0x3c00u64;
        let two_h = 0x4000u64;
        let three_h = 0x4200u64;
        let four_h = 0x4400u64;
        assert_eq!(
            float_binop(FloatBinOp::Add as u32, 2, one_h, two_h),
            three_h
        );
        assert_eq!(
            float_binop(FloatBinOp::Sub as u32, 2, three_h, one_h),
            two_h
        );
        assert_eq!(float_binop(FloatBinOp::Mul as u32, 2, two_h, two_h), four_h);
        assert_eq!(float_binop(FloatBinOp::Div as u32, 2, four_h, two_h), two_h);
        assert_eq!(float_binop(FloatBinOp::Equal as u32, 2, two_h, two_h), 1);
        assert_eq!(float_binop(FloatBinOp::Less as u32, 2, one_h, two_h), 1);

        assert_eq!(float_unop(FloatUnOp::Neg as u32, 2, 2, two_h), 0xc000);
        assert_eq!(float_unop(FloatUnOp::Abs as u32, 2, 2, 0xc000), two_h);
        assert_eq!(float_unop(FloatUnOp::Sqrt as u32, 2, 2, four_h), two_h);
        assert_eq!(float_unop(FloatUnOp::Nan as u32, 2, 1, 0x7e00), 1);
        assert_eq!(float_unop(FloatUnOp::Nan as u32, 2, 1, two_h), 0);

        let one_half_f32 = 1.5f32.to_bits() as u64;
        let one_half_f64 = 1.5f64.to_bits();
        assert_eq!(
            float_unop(FloatUnOp::Float2Float as u32, 2, 4, 0x3e00),
            one_half_f32
        );
        assert_eq!(
            float_unop(FloatUnOp::Float2Float as u32, 4, 2, one_half_f32),
            0x3e00
        );
        assert_eq!(
            float_unop(FloatUnOp::Float2Float as u32, 2, 8, 0x3e00),
            one_half_f64
        );
        assert_eq!(
            float_unop(FloatUnOp::Float2Float as u32, 8, 2, one_half_f64),
            0x3e00
        );
        assert_eq!(
            float_unop(FloatUnOp::Int2Float as u32, 4, 2, (-3i32 as u32) as u64),
            0xc200
        );
        assert_eq!(
            float_unop(FloatUnOp::Trunc as u32, 2, 4, 0xc300), // -3.5 -> -3
            (-3i32 as u32) as u64
        );
    }

    /// MIPS32/64 manuals, TRUNC.W: invalid operation disabled.
    #[test]
    fn mips_fcsr_modes_select_distinct_default_conversion_results() {
        use crate::arch::MipsNanMode;
        let legacy = MipsNanMode::from_fcsr(0);
        let nan2008 = MipsNanMode::from_fcsr(1 << 18);
        assert_eq!(legacy.default_nan(), DefaultNan::LegacyMips);
        assert_eq!(nan2008.default_nan(), DefaultNan::Positive);
        for (value, modern) in [
            (f64::NAN, 0),
            (f64::INFINITY, 0x7fff_ffff),
            (f64::NEG_INFINITY, 0x8000_0000),
            (3e9, 0x7fff_ffff),
            (-3e9, 0x8000_0000),
        ] {
            let bits = u128::from(value.to_bits());
            assert_eq!(
                float_trunc(Format::Double, bits, 4, legacy.trunc_overflow()),
                0x7fff_ffff
            );
            assert_eq!(
                float_trunc(Format::Double, bits, 4, nan2008.trunc_overflow()),
                modern
            );
        }
        for mode in [legacy, nan2008] {
            assert_eq!(
                float_trunc(
                    Format::Double,
                    u128::from((-2.9f64).to_bits()),
                    4,
                    mode.trunc_overflow()
                ),
                0xffff_fffe
            );
            assert_eq!(
                float_trunc(
                    Format::Double,
                    u128::from((2147483647.9f64).to_bits()),
                    4,
                    mode.trunc_overflow()
                ),
                0x7fff_ffff
            );
        }
    }

    /// What an unrepresentable value becomes is the guest's rule: the x86
    /// integer indefinite (Intel SDM Vol. 2A, CVTTSD2SI), AArch64 `FJCVTZS`'s
    /// modulo, or, by default, what the evaluator did before the rule existed:
    /// saturate to `i64`, keep the low bytes (3e9 is 0xB2D05E00), which the e500
    /// SPE lifts rely on after their own clip.
    #[test]
    fn trunc_out_of_range_is_the_guest_rule_at_the_output_width() {
        use TruncOverflow::{Indefinite, Modulo, SaturateI64Mask as I64};
        let d =
            |v: f64, bytes, rule| float_trunc(Format::Double, u128::from(v.to_bits()), bytes, rule);
        let f =
            |v: f32, bytes, rule| float_trunc(Format::Single, u128::from(v.to_bits()), bytes, rule);
        for (v, indef, i64mask) in [
            (3e9, 0x8000_0000u64, 0xb2d0_5e00u64),
            (-3e9, 0x8000_0000, 0x4d2f_a200),
            (f64::NAN, 0x8000_0000, 0),
            (f64::INFINITY, 0x8000_0000, 0xffff_ffff),
            (f64::NEG_INFINITY, 0x8000_0000, 0),
            (2147483648.0, 0x8000_0000, 0x8000_0000),
            (-2147483649.0, 0x8000_0000, 0x7fff_ffff),
        ] {
            assert_eq!(d(v, 4, Indefinite), indef, "indefinite {v:e} -> 4 bytes");
            assert_eq!(d(v, 4, I64), i64mask, "i64 mask {v:e} -> 4 bytes");
        }
        // In range is the same under every rule: truncation toward zero.
        for rule in [Indefinite, I64] {
            assert_eq!(d(2147483647.9, 4, rule), 0x7fff_ffff);
            assert_eq!(d(-2147483648.9, 4, rule), 0x8000_0000);
            assert_eq!(d(-2.9, 4, rule), 0xffff_fffe);
            assert_eq!(d(3e9, 8, rule), 3_000_000_000);
            assert_eq!(f(-1.5, 4, rule), 0xffff_ffff);
            assert_eq!(f(2147483520.0, 4, rule), 0x7fff_ff80);
        }
        // Single precision 2^31 is the first float past the 32-bit range.
        assert_eq!(f(2147483648.0, 4, Indefinite), 0x8000_0000);
        assert_eq!(f(2147483648.0, 4, I64), 0x8000_0000);
        // Eight bytes: the boundary is 2^63 under both.
        assert_eq!(d(9.3e18, 8, Indefinite), 0x8000_0000_0000_0000);
        assert_eq!(d(9.3e18, 8, I64), 0x7fff_ffff_ffff_ffff);
        assert_eq!(d(-9.3e18, 8, I64), 0x8000_0000_0000_0000);
        assert_eq!(d(f64::NAN, 8, Indefinite), 0x8000_0000_0000_0000);
        assert_eq!(d(f64::NAN, 8, I64), 0);
        // Two bytes (Arm half-precision conversions).
        assert_eq!(d(70000.0, 2, Indefinite), 0x8000);
        assert_eq!(d(70000.0, 2, I64), 70000 & 0xffff);
        // Modulo (FJCVTZS / JavaScript ToInt32): the low 32 bits of the exact
        // truncated integer, a NaN and an infinity are 0.
        for (v, want) in [
            (3e9, 0xb2d0_5e00u64), // 3_000_000_000
            (-3e9, 0x4d2f_a200),   // 2^32 - 3e9
            (4294967296.0, 0),     // 2^32
            (4294967297.9, 1),
            (-4294967297.9, 0xffff_ffff),
            (2147483648.0, 0x8000_0000),
            // Past i64: still the exact integer's low bits (Python int(v) % 2**32).
            (1e20, 0x6310_0000),
            (9.3e18, 0xfb22_0000),
            (f64::NAN, 0),
            (f64::INFINITY, 0),
            (f64::NEG_INFINITY, 0),
            (-2.9, 0xffff_fffe),
            (0.99, 0),
        ] {
            assert_eq!(d(v, 4, Modulo), want, "modulo {v:e} -> 4 bytes");
        }
        assert_eq!(d(-1.0, 8, Modulo), u64::MAX);
        assert_eq!(f(3e9, 4, Modulo), 0xb2d0_5e00);
    }
}
