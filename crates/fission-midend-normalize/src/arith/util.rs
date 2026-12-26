//! Shared helpers for integer width, masks, and boolean sentinels.

use crate::prelude::*;

pub fn int_type_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

pub fn full_mask_for_bits(bits: u32) -> Option<i64> {
    match bits {
        0 => None,
        1..=62 => Some((1_i64 << bits) - 1),
        63 => Some(i64::MAX),
        _ => None,
    }
}

pub fn wrap_negated_const(value: i64, bits: u32) -> Option<i64> {
    if bits == 0 || bits > 64 {
        return None;
    }
    let mask = if bits == 64 {
        u128::from(u64::MAX)
    } else {
        (1_u128 << bits) - 1
    };
    let unsigned = (value as i128 as u128) & mask;
    let negated = unsigned.wrapping_neg() & mask;
    Some(negated as i64)
}

pub fn full_mask_for_type(ty: &NirType) -> Option<i64> {
    int_type_bits(ty).and_then(full_mask_for_bits)
}

pub fn is_full_mask_const(expr: &PreHirExpr, ty: &NirType) -> bool {
    let PreHirExpr::Const(value, _) = expr else {
        return false;
    };
    full_mask_for_type(ty).is_some_and(|mask| mask == *value)
}

/// The operand an identity operation (`x + 0`, `x - 0`, `x * 1`, `x / 1`,
/// `x << 0`, ...) folds to, read at the operation's own result type.
///
/// The result type is how C reads the value. An operand whose known integer
/// type differs from the operation result in width or signedness keeps that
/// reading only through a cast: `(uint)x - 0` typed `int` is a sign test's
/// operand, and folding it to a bare `(uint)x` turns `x - 0 < 0` into a
/// comparison that never holds; likewise a narrow operand folded into a wider
/// result would change the extension later operators see.
pub fn identity_operand(other: &PreHirExpr, ty: &NirType) -> PreHirExpr {
    let other_ty = expr_type(other);
    if other_ty == *ty || matches!(other_ty, NirType::Unknown) || matches!(ty, NirType::Unknown) {
        return other.clone();
    }
    match (&other_ty, ty) {
        (NirType::Bool | NirType::Int { .. }, NirType::Bool | NirType::Int { .. }) => {
            PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(other.clone()),
            }
        }
        _ => other.clone(),
    }
}

pub fn is_zero_const(expr: &PreHirExpr) -> bool {
    matches!(expr, PreHirExpr::Const(0, _))
}

pub fn is_one_const(expr: &PreHirExpr) -> bool {
    matches!(expr, PreHirExpr::Const(1, _))
}

pub fn is_negative_one_const(expr: &PreHirExpr) -> bool {
    matches!(expr, PreHirExpr::Const(-1, _))
}

pub fn bool_false_expr() -> PreHirExpr {
    PreHirExpr::Const(0, NirType::Bool)
}

pub fn bool_true_expr() -> PreHirExpr {
    PreHirExpr::Const(1, NirType::Bool)
}

pub fn is_bool_false_expr(expr: &PreHirExpr) -> bool {
    matches!(expr, PreHirExpr::Const(0, NirType::Bool))
}

pub fn is_bool_true_expr(expr: &PreHirExpr) -> bool {
    matches!(expr, PreHirExpr::Const(1, NirType::Bool))
}

pub fn is_integer_type(ty: &NirType) -> bool {
    matches!(ty, NirType::Bool | NirType::Int { .. })
}

pub fn is_self_comparable_non_float_type(ty: &NirType) -> bool {
    matches!(
        ty,
        NirType::Unknown | NirType::Bool | NirType::Int { .. } | NirType::Ptr(_)
    )
}

pub fn source_is_scalarish(ty: &NirType) -> bool {
    matches!(ty, NirType::Unknown | NirType::Bool | NirType::Int { .. })
}
