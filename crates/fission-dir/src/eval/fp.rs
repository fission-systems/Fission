//! Scalar IEEE evaluation for typed HIR/PreHIR expressions. These operations
//! model C value casts, not P-code bit reinterpretations. The caller must
//! explicitly select the typed interpreter; no full ground-truth proof is
//! claimed for FP control/status, NaN payload selection or vector operations.

use anyhow::{Result, bail, ensure};
use fission_emulator::arch::{DefaultNan, NanPolicy};
use fission_emulator::float_ops::FloatBinOp;
use fission_emulator::softfloat::{self, Format, Truncated};
use fission_midend_core::ir::NirType;

use super::{Value, normalize};

pub(super) fn is_float(ty: &NirType) -> bool {
    matches!(ty, NirType::Float { .. })
}

pub(super) fn format(ty: &NirType) -> Result<Format> {
    match ty {
        NirType::Float { bits: 32 } => Ok(Format::Single),
        NirType::Float { bits: 64 } => Ok(Format::Double),
        _ => bail!("interp: unsupported FP format {ty:?}"),
    }
}

fn raw(ty: &NirType, value: Value) -> u128 {
    normalize(value, ty) as u64 as u128
}

pub(super) fn truth(value: Value, ty: &NirType) -> Result<bool> {
    if !is_float(ty) {
        return Ok(value != 0);
    }
    let fmt = format(ty)?;
    Ok(softfloat::binop(
        FloatBinOp::NotEqual,
        fmt,
        NanPolicy::FirstOperand,
        DefaultNan::Negative,
        raw(ty, value),
        0,
    ) != 0)
}

/// Numeric conversion in the value domain selected by the *source* type.
/// In particular, treating a uint64 as i64 before converting to float is
/// wrong, and a float-to-int outside C's representable range is not a value.
pub(super) fn convert(value: Value, from: &NirType, to: &NirType) -> Result<Value> {
    if !is_float(from) && !is_float(to) {
        return Ok(normalize(value, to));
    }
    if is_float(to) {
        let dest = format(to)?;
        if from == to {
            return Ok(normalize(value, to));
        }
        let converted = match from {
            NirType::Float { .. } => softfloat::convert(format(from)?, dest, raw(from, value)),
            NirType::Bool => softfloat::uint_to_float(dest, u64::from(value != 0)),
            NirType::Int {
                bits: 1..=64,
                signed: true,
            } => softfloat::int_to_float(dest, normalize(value, from)),
            NirType::Int {
                bits: 1..=64,
                signed: false,
            } => softfloat::uint_to_float(dest, normalize(value, from) as u64),
            _ => bail!("interp: unsupported conversion from {from:?} to floating point"),
        };
        return Ok(normalize(converted as u64 as i64, to));
    }
    let fmt = format(from)?;
    let bits = raw(from, value);
    match to {
        NirType::Bool => Ok(i64::from(truth(value, from)?)),
        NirType::Int {
            bits: 8 | 16 | 32 | 64,
            signed: true,
        } => {
            let NirType::Int { bits: width, .. } = to else {
                unreachable!()
            };
            match softfloat::float_to_int(fmt, bits, width / 8) {
                Truncated::Value(v) => Ok(v),
                _ => bail!("interp: floating-point conversion outside signed integer range"),
            }
        }
        NirType::Int {
            bits: width @ 1..=64,
            signed: false,
        } => {
            let val = softfloat::float_to_uint(fmt, bits, *width).ok_or_else(|| {
                anyhow::anyhow!("interp: floating-point conversion outside unsigned integer range")
            })?;
            Ok(val as i64)
        }
        _ => bail!("interp: unsupported conversion from floating point to {to:?}"),
    }
}

pub(super) fn negate(value: Value, from: &NirType, to: &NirType) -> Result<Value> {
    let fmt = format(from)?;
    ensure!(
        from == to,
        "interp: floating negation result type disagrees with operand"
    );
    convert(
        softfloat::negate(fmt, raw(from, value)) as u64 as i64,
        from,
        to,
    )
}

/// Arithmetic uses C's common FP operand format, not the result annotation
/// (which is usually Bool for comparisons). An arithmetic annotation that
/// disagrees with that format is refused rather than silently reinterpreted.
pub(super) fn binary(
    op: FloatBinOp,
    lhs: Value,
    lty: &NirType,
    rhs: Value,
    rty: &NirType,
    result: &NirType,
) -> Result<Value> {
    ensure!(
        is_float(lty) || is_float(rty),
        "interp: floating result without floating operands"
    );
    let common = if matches!(lty, NirType::Float { bits: 64 })
        || matches!(rty, NirType::Float { bits: 64 })
    {
        NirType::Float { bits: 64 }
    } else {
        NirType::Float { bits: 32 }
    };
    let fmt = format(&common)?;
    let l = raw(&common, convert(lhs, lty, &common)?);
    let r = raw(&common, convert(rhs, rty, &common)?);
    let cmp = matches!(
        op,
        FloatBinOp::Equal | FloatBinOp::NotEqual | FloatBinOp::Less | FloatBinOp::LessEqual
    );
    if cmp {
        ensure!(
            matches!(result, NirType::Bool | NirType::Int { .. }),
            "interp: FP comparison with non-integer result"
        );
    } else {
        ensure!(
            *result == common,
            "interp: FP arithmetic result type disagrees with operand format"
        );
    }
    let value = softfloat::binop(op, fmt, NanPolicy::FirstOperand, DefaultNan::Negative, l, r);
    // C does not prescribe architecture-specific NaN payload selection for
    // these arithmetic results. Do not pretend our default is a proof.
    ensure!(
        cmp || !softfloat::is_nan(fmt, value),
        "interp: FP arithmetic NaN payload is not modeled"
    );
    Ok(normalize(value as u64 as i64, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    const F32: NirType = NirType::Float { bits: 32 };
    const F64: NirType = NirType::Float { bits: 64 };
    const U64: NirType = NirType::Int {
        bits: 64,
        signed: false,
    };
    const I32: NirType = NirType::Int {
        bits: 32,
        signed: true,
    };

    #[test]
    fn scalar_casts_use_source_signedness_and_target_precision() {
        assert_eq!(
            convert(-1, &U64, &F32).unwrap() as u32,
            (u64::MAX as f32).to_bits()
        );
        assert_eq!(
            convert(-300, &I32, &F64).unwrap() as u64,
            (-300.0f64).to_bits()
        );
        assert_eq!(
            convert((-3.75f64).to_bits() as i64, &F64, &I32).unwrap(),
            -3
        );
        assert_eq!(
            convert(0x43e0_0000_0000_0000, &F64, &U64).unwrap() as u64,
            1u64 << 63
        );
        assert!(convert(0x43f0_0000_0000_0000, &F64, &U64).is_err());
        assert!(convert(f64::NAN.to_bits() as i64, &F64, &I32).is_err());
        assert!(convert((-1.0f64).to_bits() as i64, &F64, &U64).is_err());
        assert_eq!(convert((-0.5f64).to_bits() as i64, &F64, &U64).unwrap(), 0);
    }

    #[test]
    fn signed_zero_nan_and_fp_comparisons_use_numeric_domain() {
        let zero = (-0.0f32).to_bits() as i64;
        assert!(!truth(zero, &F32).unwrap());
        assert!(truth(f32::NAN.to_bits() as i64, &F32).unwrap());
        assert_eq!(
            binary(FloatBinOp::Equal, zero, &F32, 0, &F32, &NirType::Bool).unwrap(),
            1
        );
        assert_eq!(
            binary(
                FloatBinOp::Less,
                (-1000.0f32).to_bits() as i64,
                &F32,
                0,
                &I32,
                &NirType::Bool
            )
            .unwrap(),
            1
        );
        assert!(binary(FloatBinOp::Div, 0, &F32, 0, &F32, &F32).is_err());
        assert_eq!(
            binary(
                FloatBinOp::Div,
                1.0f32.to_bits() as i64,
                &F32,
                zero,
                &F32,
                &F32
            )
            .unwrap() as u32,
            f32::NEG_INFINITY.to_bits()
        );
    }
}
