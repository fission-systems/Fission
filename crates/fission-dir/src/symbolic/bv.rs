//! Concrete bitvector helpers and the SymExpr evaluator.

use super::*;

pub(super) fn mask_bv(bits: u32) -> u64 {
    match bits {
        0 => 0,
        1..=63 => (1u64 << bits) - 1,
        _ => u64::MAX,
    }
}

pub(super) fn fits_bits(val: u64, width_bits: u32) -> bool {
    width_bits >= 64 || (val >> width_bits) == 0
}

pub(super) fn sext_i128(val: u64, bits: u32) -> i128 {
    match bits {
        0 => 0,
        1..=63 => {
            let masked = val & mask_bv(bits);
            let sign_bit = 1u64 << (bits - 1);
            if masked & sign_bit == 0 {
                i128::from(masked)
            } else {
                i128::from(masked) - (1i128 << bits)
            }
        }
        _ => i128::from(val as i64),
    }
}

/// SMT-LIB `bvsdiv` at `width` bits: truncating toward zero, `x / 0` is all
/// ones for a non-negative `x` and 1 for a negative one, `MIN / -1` wraps.
fn sdiv_bv(l: u64, r: u64, width: u32) -> u64 {
    let (l, r) = (sext_i128(l, width), sext_i128(r, width));
    match (r, l < 0) {
        (0, true) => 1,
        (0, false) => mask_bv(width),
        _ => (l / r) as u64,
    }
}

/// SMT-LIB `bvsrem` at `width` bits: the remainder follows the dividend and
/// `x % 0` is `x`.
fn srem_bv(l: u64, r: u64, width: u32) -> u64 {
    let (l, r) = (sext_i128(l, width), sext_i128(r, width));
    if r == 0 { l as u64 } else { (l % r) as u64 }
}

pub(super) fn as_math_int(raw: u64, bits: u32, signed: bool) -> i128 {
    if signed {
        sext_i128(raw, bits)
    } else {
        i128::from(raw & mask_bv(bits))
    }
}

pub(super) fn widen_bv(raw: u64, from_bits: u32, to_bits: u32, signed: bool) -> u64 {
    let narrow = raw & mask_bv(from_bits);
    let widened = if signed && from_bits > 0 && from_bits < to_bits {
        sext_i128(narrow, from_bits) as u64
    } else {
        narrow
    };
    widened & mask_bv(to_bits)
}

pub(crate) fn eval_sym_bv(expr: &SymExpr, env: &HashMap<SymNodeId, u64>) -> Result<u64, String> {
    let width = expr.get_bit_width();
    if !(1..=64).contains(&width) {
        return Err(format!(
            "unsupported {width}-bit expression during witness evaluation"
        ));
    }
    let mask = mask_bv(width);
    let value = match expr {
        SymExpr::Const { val, size } => val & mask_bv(*size),
        SymExpr::Var {
            id,
            name,
            sort: Sort::BitVector(bits),
        } => {
            let val = env.get(id).copied().ok_or_else(|| {
                format!("witness evaluation missing parameter '{name}' (id={id})")
            })?;
            val & mask_bv(*bits)
        }
        SymExpr::Add(a, b) => eval_sym_bv(a, env)?.wrapping_add(eval_sym_bv(b, env)?),
        SymExpr::Sub(a, b) => eval_sym_bv(a, env)?.wrapping_sub(eval_sym_bv(b, env)?),
        SymExpr::Mul(a, b) => eval_sym_bv(a, env)?.wrapping_mul(eval_sym_bv(b, env)?),
        SymExpr::Udiv(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r == 0 { mask } else { l / r }
        }
        SymExpr::Urem(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r == 0 { l } else { l % r }
        }
        SymExpr::Sdiv(a, b) => sdiv_bv(eval_sym_bv(a, env)?, eval_sym_bv(b, env)?, width),
        SymExpr::Srem(a, b) => srem_bv(eval_sym_bv(a, env)?, eval_sym_bv(b, env)?, width),
        SymExpr::And(a, b) => eval_sym_bv(a, env)? & eval_sym_bv(b, env)?,
        SymExpr::Or(a, b) => eval_sym_bv(a, env)? | eval_sym_bv(b, env)?,
        SymExpr::Xor(a, b) => eval_sym_bv(a, env)? ^ eval_sym_bv(b, env)?,
        SymExpr::Shl(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r >= u64::from(width) {
                0
            } else {
                l.wrapping_shl(r as u32)
            }
        }
        SymExpr::Lshr(a, b) => {
            let l = eval_sym_bv(a, env)?;
            let r = eval_sym_bv(b, env)?;
            if r >= u64::from(width) {
                0
            } else {
                l >> (r as u32)
            }
        }
        SymExpr::Ashr(a, b) => {
            let l = sext_i128(eval_sym_bv(a, env)?, width);
            let r = eval_sym_bv(b, env)?;
            if r >= u64::from(width) {
                if l < 0 { mask } else { 0 }
            } else {
                (l >> (r as u32)) as u64
            }
        }
        SymExpr::Eq(a, b) => u64::from(eval_sym_bv(a, env)? == eval_sym_bv(b, env)?),
        SymExpr::Neq(a, b) => u64::from(eval_sym_bv(a, env)? != eval_sym_bv(b, env)?),
        SymExpr::Ult(a, b) => u64::from(eval_sym_bv(a, env)? < eval_sym_bv(b, env)?),
        SymExpr::Ule(a, b) => u64::from(eval_sym_bv(a, env)? <= eval_sym_bv(b, env)?),
        SymExpr::Slt(a, b) => {
            let w = a.get_bit_width().max(b.get_bit_width());
            u64::from(sext_i128(eval_sym_bv(a, env)?, w) < sext_i128(eval_sym_bv(b, env)?, w))
        }
        SymExpr::Sle(a, b) => {
            let w = a.get_bit_width().max(b.get_bit_width());
            u64::from(sext_i128(eval_sym_bv(a, env)?, w) <= sext_i128(eval_sym_bv(b, env)?, w))
        }
        SymExpr::Sgt(a, b) => {
            let w = a.get_bit_width().max(b.get_bit_width());
            u64::from(sext_i128(eval_sym_bv(a, env)?, w) > sext_i128(eval_sym_bv(b, env)?, w))
        }
        SymExpr::Ite { cond, t, f } => {
            if eval_sym_bv(cond, env)? != 0 {
                eval_sym_bv(t, env)?
            } else {
                eval_sym_bv(f, env)?
            }
        }
        SymExpr::Extract { expr, lsb, size } => {
            let inner = eval_sym_bv(expr, env)?;
            if *lsb >= 64 {
                0
            } else {
                (inner >> *lsb) & mask_bv(*size)
            }
        }
        SymExpr::Concat(high, low) => {
            let low_w = low.get_bit_width();
            let hi_v = eval_sym_bv(high, env)?;
            let lo_v = eval_sym_bv(low, env)?;
            if low_w >= 64 {
                lo_v
            } else {
                (hi_v << low_w) | lo_v
            }
        }
        other => {
            return Err(format!(
                "unsupported symbolic operator during witness verification: {other:?}"
            ));
        }
    };
    Ok(value & mask)
}

pub(super) fn checked_sym_bits(
    e: &SymExpr,
    assumptions: Vec<ValidationAssumption>,
) -> Result<u32, Box<SymbolicEquivalenceReport>> {
    match e.get_sort() {
        Sort::BitVector(bits) if (1..=64).contains(&bits) => Ok(bits),
        Sort::BitVector(bits) => Err(unsupported_err(
            None,
            assumptions,
            UnsupportedReason::UnsupportedType("symbolic tier supports 1..=64-bit integers only"),
            format!("lowered expression has unsupported {bits}-bit width"),
        )),
        other => Err(unsupported_err(
            None,
            assumptions,
            UnsupportedReason::UnsupportedType(
                "symbolic tier requires bitvector sorts on proof paths",
            ),
            format!("lowered expression has non-bitvector sort {other:?}"),
        )),
    }
}
