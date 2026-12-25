//! How C reads an expression of the tree.
//!
//! Folding a variable's definition into its use drops the variable's declared
//! type, so the fold has to know what C makes of the definition itself.

use crate::HashMap;
use crate::prelude::*;

/// Whether C may read the computed `value` in the other signedness than
/// `signed` at `bits`.
///
/// An unsigned node counts as unsigned even over signed operands, since the
/// printer spells a constant beside them unsigned.
pub(super) fn reads_other_signedness(
    value: &PreHirExpr,
    types: &HashMap<String, NirType>,
    bits: u32,
    signed: bool,
) -> bool {
    let unsigned = reads_unsigned(value, types, bits);
    if signed {
        unsigned || matches!(expr_type(value), NirType::Int { signed: false, .. })
    } else {
        !unsigned
    }
}

/// Whether C reads `expr` as unsigned at `bits`: the usual arithmetic
/// conversions over the types of its operands. A node's own type does not say
/// it: `a | 1` on a `long long` is a `long long`.
fn reads_unsigned(expr: &PreHirExpr, types: &HashMap<String, NirType>, bits: u32) -> bool {
    let unsigned =
        |ty: &NirType| matches!(ty, NirType::Int { bits: of, signed: false } if *of >= bits);
    let operand = |expr: &PreHirExpr| reads_unsigned(expr, types, bits);
    match expr {
        PreHirExpr::Var(name) => types.get(name).is_some_and(unsigned),
        PreHirExpr::Const(_, ty)
        | PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::Call { ty, .. }
        | PreHirExpr::FieldAccess { ty, .. }
        | PreHirExpr::Index { elem_ty: ty, .. } => unsigned(ty),
        PreHirExpr::Unary { op, expr, .. } => !matches!(op, PreHirUnaryOp::Not) && operand(expr),
        PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
            PreHirBinaryOp::Add
            | PreHirBinaryOp::Sub
            | PreHirBinaryOp::Mul
            | PreHirBinaryOp::Div
            | PreHirBinaryOp::Mod
            | PreHirBinaryOp::And
            | PreHirBinaryOp::Or
            | PreHirBinaryOp::Xor => operand(lhs) || operand(rhs),
            PreHirBinaryOp::Shl | PreHirBinaryOp::Shr | PreHirBinaryOp::Sar => operand(lhs),
            _ => false,
        },
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => operand(then_expr) || operand(else_expr),
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::PtrOffset { .. }
        | PreHirExpr::AggregateCopy { .. } => false,
    }
}
