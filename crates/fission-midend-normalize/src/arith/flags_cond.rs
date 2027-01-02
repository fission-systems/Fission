use super::util::*;
use crate::cleanup::{expr_has_side_effects, expr_reads_memory};
use crate::prelude::*;

pub fn canonicalize_flag_intrinsics(expr: &PreHirExpr) -> Option<PreHirExpr> {
    canonicalize_flag_intrinsic_call(expr)
        .or_else(|| canonicalize_sborrow_compare(expr))
        .or_else(|| canonicalize_arm_compound_flag_condition(expr))
}

pub fn normalize_boolean_logic(expr: &PreHirExpr) -> Option<PreHirExpr> {
    fold_zero_or_ordered_bound(expr)
        .or_else(|| fold_nonzero_and_ordered_bound(expr))
        .or_else(|| normalize_boolean_logic_core(expr))
}

/// Preserve the bit-vector interpretation of a signed-looking expression
/// when it is consumed by an unsigned integer comparison.
///
/// `IntSub` and the other generic integer arithmetic p-code operations do not
/// carry signedness in their opcode. The builder therefore may materialize a
/// signed expression such as `Cast(i32, code - 1)` even though `IntLess`
/// consumes that value as a 32-bit unsigned operand. This boundary is easy to
/// lose when temporary variables are inlined: an atomic variable can rely on
/// its inferred type, but a compound signed expression must retain an
/// explicit unsigned reinterpretation for C's usual arithmetic conversions.
pub fn canonicalize_unsigned_compare_operands(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: op @ (PreHirBinaryOp::Lt | PreHirBinaryOp::Le | PreHirBinaryOp::Gt | PreHirBinaryOp::Ge),
        lhs,
        rhs,
        ty,
    } = expr
    else {
        return None;
    };
    let bits = unsigned_compare_width(lhs, rhs)?;
    let new_lhs = unsigned_compare_operand(lhs, bits);
    let new_rhs = unsigned_compare_operand(rhs, bits);
    if new_lhs == **lhs && new_rhs == **rhs {
        return None;
    }
    Some(PreHirExpr::Binary {
        op: *op,
        lhs: Box::new(new_lhs),
        rhs: Box::new(new_rhs),
        ty: ty.clone(),
    })
}

fn unsigned_compare_width(lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<u32> {
    let lhs_ty = expr_type(lhs);
    let rhs_ty = expr_type(rhs);
    for ty in [&lhs_ty, &rhs_ty] {
        if !matches!(ty, NirType::Unknown | NirType::Bool | NirType::Int { .. }) {
            return None;
        }
    }
    Some(
        int_type_bits(&lhs_ty)
            .into_iter()
            .chain(int_type_bits(&rhs_ty))
            .max()?
            .max(1),
    )
}

fn unsigned_compare_operand(expr: &PreHirExpr, bits: u32) -> PreHirExpr {
    let NirType::Int { signed: true, .. } = expr_type(expr) else {
        return expr.clone();
    };
    if matches!(expr, PreHirExpr::Const(value, _) if *value >= 0) {
        return expr.clone();
    }
    PreHirExpr::Cast {
        ty: NirType::Int {
            bits,
            signed: false,
        },
        expr: Box::new(expr.clone()),
    }
}

/// `(x == k || x < k)` → `x <= k`, `(x == k || x > k)` → `x >= k` in either
/// operand order. For `k == 0`, `x == 0` may already have been
/// condition-canonicalized to `!x`, and NaN stays false on both sides because
/// it is neither zero nor ordered below/above zero. Non-zero bounds require
/// integer (non-float) constants and operands.
fn pair_operand_safe(x: &PreHirExpr) -> bool {
    !matches!(
        expr_type(x),
        NirType::Float { .. } | NirType::Vector(_) | NirType::Ptr(_) | NirType::Aggregate { .. }
    ) && !expr_has_side_effects(x)
        && !expr_reads_memory(x)
}

fn pair_eq_matches(
    eq_a: &PreHirExpr,
    eq_b: &PreHirExpr,
    ord_a: &PreHirExpr,
    ord_b: &PreHirExpr,
) -> bool {
    let width = int_type_bits(&expr_type(ord_a)).or_else(|| int_type_bits(&expr_type(ord_b)));
    (same_width_int_operand_eq(eq_a, ord_a, width) && same_width_int_operand_eq(eq_b, ord_b, width))
        || (same_width_int_operand_eq(eq_a, ord_b, width)
            && same_width_int_operand_eq(eq_b, ord_a, width))
}

fn fold_eq_or_strict_ordered_pair(lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<PreHirExpr> {
    for (eq_expr, ord_expr) in [(lhs, rhs), (rhs, lhs)] {
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: eq_a,
            rhs: eq_b,
            ..
        } = eq_expr
        else {
            continue;
        };
        let PreHirExpr::Binary {
            op: ord_op,
            lhs: ord_a,
            rhs: ord_b,
            ..
        } = ord_expr
        else {
            continue;
        };
        let folded_op = match ord_op {
            PreHirBinaryOp::Lt => PreHirBinaryOp::Le,
            PreHirBinaryOp::SLt => PreHirBinaryOp::SLe,
            PreHirBinaryOp::Gt => PreHirBinaryOp::Ge,
            PreHirBinaryOp::SGt => PreHirBinaryOp::SGe,
            _ => continue,
        };
        if pair_operand_safe(ord_a)
            && pair_operand_safe(ord_b)
            && pair_operand_safe(eq_a)
            && pair_operand_safe(eq_b)
            && pair_eq_matches(eq_a, eq_b, ord_a, ord_b)
        {
            return Some(PreHirExpr::Binary {
                op: folded_op,
                lhs: ord_a.clone(),
                rhs: ord_b.clone(),
                ty: NirType::Bool,
            });
        }
    }
    None
}

fn fold_ne_and_nonstrict_ordered_pair(lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<PreHirExpr> {
    for (ne_expr, ord_expr) in [(lhs, rhs), (rhs, lhs)] {
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: ne_a,
            rhs: ne_b,
            ..
        } = ne_expr
        else {
            continue;
        };
        let PreHirExpr::Binary {
            op: ord_op,
            lhs: ord_a,
            rhs: ord_b,
            ..
        } = ord_expr
        else {
            continue;
        };
        let folded_op = match ord_op {
            PreHirBinaryOp::Le => PreHirBinaryOp::Lt,
            PreHirBinaryOp::SLe => PreHirBinaryOp::SLt,
            PreHirBinaryOp::Ge => PreHirBinaryOp::Gt,
            PreHirBinaryOp::SGe => PreHirBinaryOp::SGt,
            _ => continue,
        };
        if pair_operand_safe(ord_a)
            && pair_operand_safe(ord_b)
            && pair_operand_safe(ne_a)
            && pair_operand_safe(ne_b)
            && pair_eq_matches(ne_a, ne_b, ord_a, ord_b)
        {
            return Some(PreHirExpr::Binary {
                op: folded_op,
                lhs: ord_a.clone(),
                rhs: ord_b.clone(),
                ty: NirType::Bool,
            });
        }
    }
    None
}

fn fold_zero_or_ordered_bound(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr | PreHirBinaryOp::Or,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    let (x, bound_op, k_expr) = match (
        ordered_const_bound_of(rhs.as_ref()),
        ordered_const_bound_of(lhs.as_ref()),
    ) {
        (Some((op, x, k_expr, k)), None) if is_eq_const_of(lhs.as_ref(), &x, &k_expr, k) => {
            (x, op, k_expr)
        }
        (None, Some((op, x, k_expr, k))) if is_eq_const_of(rhs.as_ref(), &x, &k_expr, k) => {
            (x, op, k_expr)
        }
        _ => return fold_eq_or_strict_ordered_pair(lhs.as_ref(), rhs.as_ref()),
    };
    let op = match bound_op {
        PreHirBinaryOp::Lt => PreHirBinaryOp::Le,
        PreHirBinaryOp::SLt => PreHirBinaryOp::SLe,
        PreHirBinaryOp::Gt => PreHirBinaryOp::Ge,
        PreHirBinaryOp::SGt => PreHirBinaryOp::SGe,
        _ => return None,
    };
    if !ordered_zero_combine_supported(&x) || expr_has_side_effects(&x) || expr_reads_memory(&x) {
        return None;
    }
    Some(PreHirExpr::Binary {
        op,
        lhs: Box::new(x),
        rhs: Box::new(k_expr),
        ty: NirType::Bool,
    })
}

/// Fold short-circuit flag-recovery forms into one comparison:
/// `(x != k) && (x >= k)` → `x > k`, `(x != k) && (x <= k)` → `x < k`.
fn fold_nonzero_and_ordered_bound(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    for (test, bound) in [(lhs.as_ref(), rhs.as_ref()), (rhs.as_ref(), lhs.as_ref())] {
        let Some((bound_op, x, k_expr, k)) = ordered_const_bound_of(bound) else {
            continue;
        };
        let op = match bound_op {
            PreHirBinaryOp::Ge => PreHirBinaryOp::Gt,
            PreHirBinaryOp::SGe => PreHirBinaryOp::SGt,
            PreHirBinaryOp::Le => PreHirBinaryOp::Lt,
            PreHirBinaryOp::SLe => PreHirBinaryOp::SLt,
            _ => continue,
        };
        if !is_ne_const_of(test, &x, &k_expr, k)
            || !ordered_zero_combine_supported(&x)
            || expr_has_side_effects(&x)
            || expr_reads_memory(&x)
        {
            continue;
        }
        return Some(PreHirExpr::Binary {
            op,
            lhs: Box::new(x),
            rhs: Box::new(k_expr),
            ty: NirType::Bool,
        });
    }
    fold_ne_and_nonstrict_ordered_pair(lhs.as_ref(), rhs.as_ref())
}

/// The ordered comparison against a constant, as `(op, operand, const_expr, val)`.
/// `const_expr` keeps the original width/signedness. Zero permits float
/// operands (matching IEEE 754 NaN behavior); non-zero requires non-float.
fn ordered_const_bound_of(
    expr: &PreHirExpr,
) -> Option<(PreHirBinaryOp, PreHirExpr, PreHirExpr, i64)> {
    let PreHirExpr::Binary {
        op:
            op @ (PreHirBinaryOp::Lt
            | PreHirBinaryOp::Le
            | PreHirBinaryOp::Gt
            | PreHirBinaryOp::Ge
            | PreHirBinaryOp::SLt
            | PreHirBinaryOp::SLe
            | PreHirBinaryOp::SGt
            | PreHirBinaryOp::SGe),
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    let PreHirExpr::Const(k, k_ty) = rhs.as_ref() else {
        return None;
    };
    if *k != 0
        && (matches!(k_ty, NirType::Float { .. })
            || matches!(expr_type(lhs.as_ref()), NirType::Float { .. }))
    {
        return None;
    }
    Some((*op, (**lhs).clone(), (**rhs).clone(), *k))
}

fn const_matches_bound(candidate: &PreHirExpr, bound_k_expr: &PreHirExpr, bound_k: i64) -> bool {
    if bound_k == 0 {
        return is_zero_const(candidate);
    }
    let PreHirExpr::Const(c, c_ty) = candidate else {
        return false;
    };
    if *c != bound_k || matches!(c_ty, NirType::Float { .. }) {
        return false;
    }
    let PreHirExpr::Const(_, b_ty) = bound_k_expr else {
        return false;
    };
    if c_ty == b_ty {
        return true;
    }
    match (c_ty, b_ty) {
        (
            NirType::Int {
                bits: b1,
                signed: s1,
            },
            NirType::Int {
                bits: b2,
                signed: s2,
            },
        ) => b1 == b2 && (s1 == s2 || bound_k >= 0),
        (NirType::Unknown, _) | (_, NirType::Unknown) => bound_k >= 0,
        _ => false,
    }
}

fn ordered_zero_combine_supported(x: &PreHirExpr) -> bool {
    !matches!(
        expr_type(x),
        NirType::Ptr(_) | NirType::Aggregate { .. } | NirType::Vector(_)
    )
}

fn is_ne_const_of(test: &PreHirExpr, x: &PreHirExpr, bound_k_expr: &PreHirExpr, k: i64) -> bool {
    if k == 0 && test == x {
        return true;
    }
    match test {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } => {
            (const_matches_bound(rhs.as_ref(), bound_k_expr, k) && lhs.as_ref() == x)
                || (const_matches_bound(lhs.as_ref(), bound_k_expr, k) && rhs.as_ref() == x)
        }
        _ => false,
    }
}

/// A truthiness test of `x == k`: for `k == 0`, either explicit `x == 0`
/// (before condition canonicalization) or `!x` (after it turns the comparison
/// into a logical negation).
fn is_eq_const_of(expr: &PreHirExpr, x: &PreHirExpr, bound_k_expr: &PreHirExpr, k: i64) -> bool {
    if k == 0
        && let PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: inner,
            ..
        } = expr
        && inner.as_ref() == x
    {
        return true;
    }
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } => {
            (const_matches_bound(rhs.as_ref(), bound_k_expr, k) && lhs.as_ref() == x)
                || (const_matches_bound(lhs.as_ref(), bound_k_expr, k) && rhs.as_ref() == x)
        }
        _ => false,
    }
}

fn is_scalar_zero_const(expr: &PreHirExpr) -> bool {
    matches!(
        expr,
        PreHirExpr::Const(0, NirType::Bool | NirType::Int { .. })
    )
}

fn is_scalar_nonzero_const(expr: &PreHirExpr) -> bool {
    matches!(
        expr,
        PreHirExpr::Const(value, NirType::Bool | NirType::Int { .. }) if *value != 0
    )
}

fn simplify_bool_select(
    cond: &PreHirExpr,
    then_expr: &PreHirExpr,
    else_expr: &PreHirExpr,
) -> Option<PreHirExpr> {
    if !matches!(expr_type(cond), NirType::Bool) || expr_has_side_effects(cond) {
        return None;
    }
    let then_false = is_bool_false_expr(then_expr) || is_scalar_zero_const(then_expr);
    let then_true = is_bool_true_expr(then_expr) || is_scalar_nonzero_const(then_expr);
    let else_false = is_bool_false_expr(else_expr) || is_scalar_zero_const(else_expr);
    let else_true = is_bool_true_expr(else_expr) || is_scalar_nonzero_const(else_expr);
    if then_false && else_true {
        Some(negate_expr(cond.clone()))
    } else if then_true && else_false {
        Some(cond.clone())
    } else {
        None
    }
}

fn normalize_boolean_logic_core(expr: &PreHirExpr) -> Option<PreHirExpr> {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } if lhs == rhs
            && is_self_comparable_non_float_type(&expr_type(lhs))
            && !expr_has_side_effects(lhs) =>
        {
            Some(bool_true_expr())
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } if lhs == rhs
            && is_self_comparable_non_float_type(&expr_type(lhs))
            && !expr_has_side_effects(lhs) =>
        {
            Some(bool_false_expr())
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } if is_zero_const(rhs.as_ref()) && matches!(expr_type(lhs), NirType::Bool) => {
            Some((**lhs).clone())
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } if is_zero_const(lhs.as_ref()) && matches!(expr_type(rhs), NirType::Bool) => {
            // `0 != bool` → bool
            Some((**rhs).clone())
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } if is_zero_const(rhs.as_ref()) && matches!(expr_type(lhs), NirType::Bool) => {
            Some(negate_expr((**lhs).clone()))
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } if is_zero_const(lhs.as_ref()) && matches!(expr_type(rhs), NirType::Bool) => {
            // `0 == (a < 0)` → `!(a < 0)` → further folds to `a >= 0`
            Some(negate_expr((**rhs).clone()))
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ty: NirType::Bool,
        } => simplify_bool_select(cond, then_expr, else_expr),
        PreHirExpr::Cast {
            ty: NirType::Bool,
            expr: inner,
        } if matches!(inner.as_ref(), PreHirExpr::Select { .. }) => {
            if let PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } = inner.as_ref()
            {
                simplify_bool_select(cond, then_expr, else_expr)
            } else {
                None
            }
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => match expr.as_ref() {
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => simplify_bool_select(cond, then_expr, else_expr).map(negate_expr),
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: inner,
                ..
            } => Some((**inner).clone()),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalAnd,
                lhs,
                rhs,
                ..
            } => Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalOr,
                lhs: Box::new(negate_expr((**lhs).clone())),
                rhs: Box::new(negate_expr((**rhs).clone())),
                ty: NirType::Bool,
            }),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalOr,
                lhs,
                rhs,
                ..
            } => Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalAnd,
                lhs: Box::new(negate_expr((**lhs).clone())),
                rhs: Box::new(negate_expr((**rhs).clone())),
                ty: NirType::Bool,
            }),
            // Negate comparison operators: !(a == b) → a != b, !(a < b) → b <= a, etc.
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                let negated_op = match op {
                    PreHirBinaryOp::Eq => Some(PreHirBinaryOp::Ne),
                    PreHirBinaryOp::Ne => Some(PreHirBinaryOp::Eq),
                    // !(a < b)  →  b <= a
                    PreHirBinaryOp::Lt => None, // handled below with swapped operands
                    PreHirBinaryOp::Le => None,
                    PreHirBinaryOp::Gt => None,
                    PreHirBinaryOp::Ge => None,
                    PreHirBinaryOp::SLt => None,
                    PreHirBinaryOp::SLe => None,
                    PreHirBinaryOp::SGt => None,
                    PreHirBinaryOp::SGe => None,
                    _ => None,
                };
                if let Some(op2) = negated_op {
                    return Some(PreHirExpr::Binary {
                        op: op2,
                        lhs: lhs.clone(),
                        rhs: rhs.clone(),
                        ty: ty.clone(),
                    });
                }
                // For ordered comparisons: swap operands to canonicalize.
                // !(a < b)  →  b <= a
                // !(a <= b) →  b < a
                // !(a <s b) →  b <=s a
                // !(a <=s b) → b <s a
                match op {
                    PreHirBinaryOp::Lt => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Le,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    PreHirBinaryOp::Le => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    PreHirBinaryOp::Gt => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ge,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    PreHirBinaryOp::Ge => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Gt,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    PreHirBinaryOp::SLt => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::SLe,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    PreHirBinaryOp::SLe => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::SLt,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    PreHirBinaryOp::SGt => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::SGe,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    PreHirBinaryOp::SGe => Some(PreHirExpr::Binary {
                        op: PreHirBinaryOp::SGt,
                        lhs: rhs.clone(),
                        rhs: lhs.clone(),
                        ty: ty.clone(),
                    }),
                    _ => None,
                }
            }
            _ => None,
        },
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ..
        } => {
            if is_bool_true_expr(lhs) {
                Some((**rhs).clone())
            } else if is_bool_true_expr(rhs) {
                Some((**lhs).clone())
            } else if is_bool_false_expr(lhs) || is_bool_false_expr(rhs) {
                Some(bool_false_expr())
            } else if is_scalar_zero_const(lhs)
                || (is_scalar_zero_const(rhs) && !expr_has_side_effects(lhs))
            {
                Some(bool_false_expr())
            } else if is_scalar_nonzero_const(lhs) && matches!(expr_type(rhs), NirType::Bool) {
                Some((**rhs).clone())
            } else if is_scalar_nonzero_const(rhs) && matches!(expr_type(lhs), NirType::Bool) {
                Some((**lhs).clone())
            } else if lhs == rhs && !expr_has_side_effects(lhs) {
                Some((**lhs).clone())
            } else {
                None
            }
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => {
            if is_bool_false_expr(lhs) {
                Some((**rhs).clone())
            } else if is_bool_false_expr(rhs) {
                Some((**lhs).clone())
            } else if is_bool_true_expr(lhs) || is_bool_true_expr(rhs) {
                Some(bool_true_expr())
            } else if is_scalar_nonzero_const(lhs)
                || (is_scalar_nonzero_const(rhs) && !expr_has_side_effects(lhs))
            {
                Some(bool_true_expr())
            } else if is_scalar_zero_const(lhs) && matches!(expr_type(rhs), NirType::Bool) {
                Some((**rhs).clone())
            } else if is_scalar_zero_const(rhs) && matches!(expr_type(lhs), NirType::Bool) {
                Some((**lhs).clone())
            } else if lhs == rhs && !expr_has_side_effects(lhs) {
                Some((**lhs).clone())
            } else {
                None
            }
        }
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedDiffSignTest {
    Negative,
    Positive,
}

fn canonicalize_flag_intrinsic_call(expr: &PreHirExpr) -> Option<PreHirExpr> {
    match expr {
        PreHirExpr::Call { target, args, .. } if target == "__carry" => {
            canonicalize_carry_intrinsic_call(args)
        }
        PreHirExpr::Call { target, args, .. } if target == "__scarry" || target == "__sborrow" => {
            canonicalize_zero_fold_flag_call(args)
        }
        _ => None,
    }
}

fn canonicalize_carry_intrinsic_call(args: &[PreHirExpr]) -> Option<PreHirExpr> {
    let [lhs, rhs] = args else {
        return None;
    };
    let PreHirExpr::Const(value, _) = rhs else {
        return None;
    };
    if *value == 0 {
        return Some(bool_false_expr());
    }
    let bits = int_type_bits(&expr_type(rhs)).or_else(|| int_type_bits(&expr_type(lhs)))?;
    let threshold = wrap_negated_const(*value, bits)?;
    Some(PreHirExpr::Binary {
        op: PreHirBinaryOp::Le,
        lhs: Box::new(PreHirExpr::Const(
            threshold,
            NirType::Int {
                bits,
                signed: false,
            },
        )),
        rhs: Box::new(lhs.clone()),
        ty: NirType::Bool,
    })
}

fn canonicalize_zero_fold_flag_call(args: &[PreHirExpr]) -> Option<PreHirExpr> {
    let [_, rhs] = args else {
        return None;
    };
    is_zero_const(rhs).then_some(bool_false_expr())
}

fn canonicalize_sborrow_compare(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: op @ (PreHirBinaryOp::Eq | PreHirBinaryOp::Ne),
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };

    let (a, b, sign_test) = if let Some((a, b)) = match_sborrow_call(lhs) {
        (a, b, match_signed_diff_sign_test(rhs, a, b)?)
    } else if let Some((a, b)) = match_sborrow_call(rhs) {
        (a, b, match_signed_diff_sign_test(lhs, a, b)?)
    } else {
        return None;
    };

    let (cmp_lhs, cmp_rhs, cmp_op) = match (op, sign_test) {
        (PreHirBinaryOp::Ne, SignedDiffSignTest::Negative) => {
            (a.clone(), b.clone(), PreHirBinaryOp::SLt)
        }
        (PreHirBinaryOp::Ne, SignedDiffSignTest::Positive) => {
            (b.clone(), a.clone(), PreHirBinaryOp::SLt)
        }
        (PreHirBinaryOp::Eq, SignedDiffSignTest::Positive) => {
            (a.clone(), b.clone(), PreHirBinaryOp::SLe)
        }
        (PreHirBinaryOp::Eq, SignedDiffSignTest::Negative) => {
            (b.clone(), a.clone(), PreHirBinaryOp::SLe)
        }
        _ => return None,
    };

    Some(PreHirExpr::Binary {
        op: cmp_op,
        lhs: Box::new(cmp_lhs),
        rhs: Box::new(cmp_rhs),
        ty: NirType::Bool,
    })
}

fn unwrap_bool_flag_cast(expr: &PreHirExpr) -> &PreHirExpr {
    let mut cur = expr;
    while let PreHirExpr::Cast {
        ty: NirType::Bool | NirType::Int { bits: 1 | 8, .. },
        expr: inner,
    } = cur
    {
        if matches!(expr_type(inner), NirType::Bool) {
            cur = inner.as_ref();
        } else {
            break;
        }
    }
    cur
}

fn match_sborrow_call(expr: &PreHirExpr) -> Option<(&PreHirExpr, &PreHirExpr)> {
    let PreHirExpr::Call { target, args, .. } = unwrap_bool_flag_cast(expr) else {
        return None;
    };
    if target != "__sborrow" {
        return None;
    }
    let [lhs, rhs] = args.as_slice() else {
        return None;
    };
    Some((lhs, rhs))
}

fn match_signed_diff_sign_test(
    expr: &PreHirExpr,
    a: &PreHirExpr,
    b: &PreHirExpr,
) -> Option<SignedDiffSignTest> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::SLt,
        lhs,
        rhs,
        ..
    } = unwrap_bool_flag_cast(expr)
    else {
        return None;
    };
    if is_zero_const(rhs) && matches_signed_difference(lhs, a, b) {
        return Some(SignedDiffSignTest::Negative);
    }
    if is_zero_const(lhs) && matches_signed_difference(rhs, a, b) {
        return Some(SignedDiffSignTest::Positive);
    }
    None
}

fn mask_low_bits(value: u64, bits: u32) -> u64 {
    if bits == 0 {
        0
    } else if bits >= 64 {
        value
    } else {
        value & ((1u64 << bits) - 1)
    }
}

fn same_width_int_operand_eq(
    diff_op: &PreHirExpr,
    flag_op: &PreHirExpr,
    width: Option<u32>,
) -> bool {
    if diff_op == flag_op {
        return true;
    }
    let Some(w) = width else {
        return false;
    };
    match (diff_op, flag_op) {
        (
            PreHirExpr::Const(v1, NirType::Int { bits: b1, .. }),
            PreHirExpr::Const(v2, NirType::Int { bits: b2, .. }),
        ) if *b1 == w && *b2 == w => mask_low_bits(*v1 as u64, w) == mask_low_bits(*v2 as u64, w),
        (
            PreHirExpr::Cast {
                ty: NirType::Int { bits: b1, .. },
                expr: e1,
            },
            PreHirExpr::Cast {
                ty: NirType::Int { bits: b2, .. },
                expr: e2,
            },
        ) if *b1 == w && *b2 == w && e1 == e2 => {
            !matches!(expr_type(e1), NirType::Float { .. } | NirType::Vector(_))
        }
        (
            PreHirExpr::Cast {
                ty: NirType::Int { bits: b1, .. },
                expr: e1,
            },
            other,
        )
        | (
            other,
            PreHirExpr::Cast {
                ty: NirType::Int { bits: b1, .. },
                expr: e1,
            },
        ) if *b1 == w
            && e1.as_ref() == other
            && int_type_bits(&expr_type(other))
                .map_or_else(|| matches!(other, PreHirExpr::Var(_)), |b| b == w)
            && !matches!(expr_type(other), NirType::Float { .. } | NirType::Vector(_)) =>
        {
            true
        }
        _ => false,
    }
}

fn matches_signed_difference(expr: &PreHirExpr, a: &PreHirExpr, b: &PreHirExpr) -> bool {
    let (inner, width) = match expr {
        PreHirExpr::Cast {
            ty: NirType::Int { bits, signed: true },
            expr: inner,
        } if int_type_bits(&expr_type(inner)) == Some(*bits) => (inner.as_ref(), Some(*bits)),
        _ => (expr, int_type_bits(&expr_type(expr))),
    };
    match inner {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        } => {
            same_width_int_operand_eq(lhs.as_ref(), a, width)
                && same_width_int_operand_eq(rhs.as_ref(), b, width)
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => {
            same_width_int_operand_eq(lhs.as_ref(), a, width) && matches_negated_expr(rhs, b, width)
        }
        _ => false,
    }
}

fn matches_negated_expr(expr: &PreHirExpr, inner: &PreHirExpr, width: Option<u32>) -> bool {
    match expr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Neg,
            expr,
            ..
        } => same_width_int_operand_eq(expr.as_ref(), inner, width),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ..
        } => {
            (same_width_int_operand_eq(lhs.as_ref(), inner, width) && is_negative_one_const(rhs))
                || (same_width_int_operand_eq(rhs.as_ref(), inner, width)
                    && is_negative_one_const(lhs))
        }
        _ => false,
    }
}

fn is_truthy_condition_type(ty: &NirType) -> bool {
    matches!(
        ty,
        NirType::Unknown | NirType::Bool | NirType::Int { .. } | NirType::Ptr(_)
    )
}

/// `(a - b) != 0` → `a != b`, `(a - b) == 0` → `a == b` (and the same for
/// `Xor` in place of `Sub`). Unlike the rest of [`canonicalize_condition_expr`],
/// this is a pure value-level identity -- `Sub`/`Xor` is zero iff its operands
/// are equal, for any integer width, regardless of how the result is
/// consumed (a boolean truthiness test *or* a plain 0/1 value fed into further
/// arithmetic, e.g. GCC's `-O2` "set the low bit from a flag" idiom
/// `(uint)(x - 10 != 0) + 2`). So this alone is safe to run on *any*
/// expression position, not just actual branch/ternary conditions.
pub fn canonicalize_sub_xor_zero_compare(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: op @ (PreHirBinaryOp::Ne | PreHirBinaryOp::Eq),
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    if !is_zero_const(rhs.as_ref()) {
        return None;
    }
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub | PreHirBinaryOp::Xor,
        lhs: inner_lhs,
        rhs: inner_rhs,
        ty: inner_ty,
    } = lhs.as_ref()
    else {
        return None;
    };
    if matches!(inner_ty, NirType::Float { .. } | NirType::Vector(_))
        || matches!(
            expr_type(inner_lhs),
            NirType::Float { .. } | NirType::Vector(_)
        )
        || matches!(
            expr_type(inner_rhs),
            NirType::Float { .. } | NirType::Vector(_)
        )
        || matches!(
            expr_type(rhs.as_ref()),
            NirType::Float { .. } | NirType::Vector(_)
        )
    {
        return None;
    }
    Some(PreHirExpr::Binary {
        op: *op,
        lhs: inner_lhs.clone(),
        rhs: inner_rhs.clone(),
        ty: NirType::Bool,
    })
}

pub fn canonicalize_condition_expr(expr: &PreHirExpr) -> Option<PreHirExpr> {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne | PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } if is_zero_const(rhs.as_ref()) => {
            let is_eq = matches!(
                expr,
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    ..
                }
            );
            if let Some(recovered) = canonicalize_sub_xor_zero_compare(expr) {
                return Some(recovered);
            }
            if is_truthy_condition_type(&expr_type(lhs)) {
                if is_eq {
                    Some(negate_expr((**lhs).clone()))
                } else {
                    Some((**lhs).clone())
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn canonicalize_arm_compound_flag_condition(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };

    // Check if one side is a Ne comparison and the other is a SLe comparison
    if let Some((ne_a, ne_b)) = match_ne_comparison(lhs) {
        if let Some((sle_a, sle_b)) = match_sle_comparison(rhs) {
            if (ne_a == sle_a && ne_b == sle_b) || (ne_a == sle_b && ne_b == sle_a) {
                return Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::SLt,
                    lhs: Box::new(sle_a.clone()),
                    rhs: Box::new(sle_b.clone()),
                    ty: NirType::Bool,
                });
            }
        }
    }
    if let Some((ne_a, ne_b)) = match_ne_comparison(rhs) {
        if let Some((sle_a, sle_b)) = match_sle_comparison(lhs) {
            if (ne_a == sle_a && ne_b == sle_b) || (ne_a == sle_b && ne_b == sle_a) {
                return Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::SLt,
                    lhs: Box::new(sle_a.clone()),
                    rhs: Box::new(sle_b.clone()),
                    ty: NirType::Bool,
                });
            }
        }
    }

    None
}

#[cfg(test)]
mod unsigned_compare_tests {
    use super::*;

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    #[test]
    fn wraps_signed_compound_operand_at_unsigned_compare_boundary() {
        let difference = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(PreHirExpr::Var("code".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, int(32, false))),
            ty: int(32, true),
        };
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(difference.clone()),
            rhs: Box::new(PreHirExpr::Const(98, int(32, false))),
            ty: NirType::Bool,
        };

        let canonical = canonicalize_unsigned_compare_operands(&expr).expect("changed");
        assert!(matches!(
            canonical,
            PreHirExpr::Binary { lhs, .. }
                if matches!(lhs.as_ref(), PreHirExpr::Cast { ty, expr }
                    if *ty == int(32, false) && expr.as_ref() == &difference)
        ));
    }

    #[test]
    fn leaves_untyped_atomic_operand_without_inventing_a_cast() {
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(PreHirExpr::Var("value".to_string())),
            rhs: Box::new(PreHirExpr::Const(98, int(32, false))),
            ty: NirType::Bool,
        };

        assert!(canonicalize_unsigned_compare_operands(&expr).is_none());
    }

    #[test]
    fn does_not_rewrite_float_subtraction_compare_with_zero() {
        let f32_ty = NirType::Float { bits: 32 };
        let float_sub_cmp = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(PreHirExpr::Var("a".to_string())),
                rhs: Box::new(PreHirExpr::Var("b".to_string())),
                ty: f32_ty,
            }),
            rhs: Box::new(PreHirExpr::Const(0, int(32, true))),
            ty: NirType::Bool,
        };
        assert!(canonicalize_sub_xor_zero_compare(&float_sub_cmp).is_none());

        let i32_sub_cmp = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(PreHirExpr::Var("a".to_string())),
                rhs: Box::new(PreHirExpr::Var("b".to_string())),
                ty: int(32, true),
            }),
            rhs: Box::new(PreHirExpr::Const(0, int(32, true))),
            ty: NirType::Bool,
        };
        assert!(canonicalize_sub_xor_zero_compare(&i32_sub_cmp).is_some());
    }

    #[test]
    fn folds_sborrow_compare_with_same_width_signed_diff_cast() {
        let i32_ty = int(32, true);
        let u32_ty = int(32, false);
        let cast_i = |e: PreHirExpr| PreHirExpr::Cast {
            ty: i32_ty.clone(),
            expr: Box::new(e),
        };
        let cast_u = |e: PreHirExpr| PreHirExpr::Cast {
            ty: u32_ty.clone(),
            expr: Box::new(e),
        };

        // __sborrow((int)a, (int)b) == ((int)((uint)a - (uint)b) < 0)  =>  (int)b <= (int)a
        let var_expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Call {
                origin: None,
                target: "__sborrow".to_string(),
                args: vec![
                    cast_i(PreHirExpr::Var("a".to_string())),
                    cast_i(PreHirExpr::Var("b".to_string())),
                ],
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(cast_i(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(cast_u(PreHirExpr::Var("a".to_string()))),
                    rhs: Box::new(cast_u(PreHirExpr::Var("b".to_string()))),
                    ty: u32_ty.clone(),
                })),
                rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert_eq!(
            canonicalize_flag_intrinsics(&var_expr),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLe,
                lhs: Box::new(cast_i(PreHirExpr::Var("b".to_string()))),
                rhs: Box::new(cast_i(PreHirExpr::Var("a".to_string()))),
                ty: NirType::Bool,
            })
        );

        // __sborrow((int)a, 4) != ((int)((uint)a - 4u) < 0)  =>  (int)a < 4
        let const_expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Call {
                origin: None,
                target: "__sborrow".to_string(),
                args: vec![
                    cast_i(PreHirExpr::Var("a".to_string())),
                    PreHirExpr::Const(4, i32_ty.clone()),
                ],
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(cast_i(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(cast_u(PreHirExpr::Var("a".to_string()))),
                    rhs: Box::new(PreHirExpr::Const(4, u32_ty.clone())),
                    ty: u32_ty.clone(),
                })),
                rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert_eq!(
            canonicalize_flag_intrinsics(&const_expr),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(cast_i(PreHirExpr::Var("a".to_string()))),
                rhs: Box::new(PreHirExpr::Const(4, i32_ty.clone())),
                ty: NirType::Bool,
            })
        );

        // Wrapped in Cast(u8, ...) and without an outer signed cast on Sub(a, b).
        let u8_ty = int(8, false);
        let unwrapped_sub_expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u8_ty.clone(),
                expr: Box::new(PreHirExpr::Call {
                    origin: None,
                    target: "__sborrow".to_string(),
                    args: vec![
                        cast_i(PreHirExpr::Var("a".to_string())),
                        cast_i(PreHirExpr::Var("b".to_string())),
                    ],
                    ty: NirType::Bool,
                }),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u8_ty,
                expr: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::SLt,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(cast_u(PreHirExpr::Var("a".to_string()))),
                        rhs: Box::new(cast_u(PreHirExpr::Var("b".to_string()))),
                        ty: int(32, false),
                    }),
                    rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
                    ty: NirType::Bool,
                }),
            }),
            ty: NirType::Bool,
        };
        assert_eq!(
            canonicalize_flag_intrinsics(&unwrapped_sub_expr),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(cast_i(PreHirExpr::Var("a".to_string()))),
                rhs: Box::new(cast_i(PreHirExpr::Var("b".to_string()))),
                ty: NirType::Bool,
            })
        );

        // Bare `Var` operands (NirType::Unknown) in Sub vs Cast(i32, Var) in __sborrow.
        let bare_var_expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Call {
                origin: None,
                target: "__sborrow".to_string(),
                args: vec![
                    cast_i(PreHirExpr::Var("a".to_string())),
                    cast_i(PreHirExpr::Var("b".to_string())),
                ],
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(cast_i(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(PreHirExpr::Var("a".to_string())),
                    rhs: Box::new(PreHirExpr::Var("b".to_string())),
                    ty: int(32, false),
                })),
                rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert_eq!(
            canonicalize_flag_intrinsics(&bare_var_expr),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(cast_i(PreHirExpr::Var("a".to_string()))),
                rhs: Box::new(cast_i(PreHirExpr::Var("b".to_string()))),
                ty: NirType::Bool,
            })
        );
    }

    #[test]
    fn folds_nonzero_ordered_integer_bounds_and_rejects_mismatched_or_float() {
        let u32_ty = int(32, false);
        let f32_ty = NirType::Float { bits: 32 };
        let v = PreHirExpr::Var("v".to_string());

        // (v >= 5 && v != 5) => v > 5
        let ge_and_ne = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ge,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert_eq!(
            fold_nonzero_and_ordered_bound(&ge_and_ne),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Gt,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
                ty: NirType::Bool,
            })
        );

        // (v < 6 || v == 6) => v <= 6
        let lt_or_eq = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Lt,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(6, u32_ty.clone())),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(6, u32_ty.clone())),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert_eq!(
            fold_zero_or_ordered_bound(&lt_or_eq),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Le,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(6, u32_ty.clone())),
                ty: NirType::Bool,
            })
        );

        // Mismatched constants (v >= 5 && v != 6) must not fold.
        let mismatched = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ge,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(6, u32_ty)),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert!(fold_nonzero_and_ordered_bound(&mismatched).is_none());

        // Non-zero float bound (v >= 5.0 && v != 5.0) must not fold.
        let float_nonzero = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ge,
                lhs: Box::new(v.clone()),
                rhs: Box::new(PreHirExpr::Const(5, f32_ty.clone())),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(v),
                rhs: Box::new(PreHirExpr::Const(5, f32_ty.clone())),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert!(fold_nonzero_and_ordered_bound(&float_nonzero).is_none());

        // Two-variable ordered bound folding: a != b && (int)b <= (int)a => (int)b < (int)a.
        let i32_ty = int(32, true);
        let a = PreHirExpr::Var("a".to_string());
        let b = PreHirExpr::Var("b".to_string());
        let cast_i = |e: PreHirExpr| PreHirExpr::Cast {
            ty: i32_ty.clone(),
            expr: Box::new(e),
        };
        let pair_and = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(a.clone()),
                rhs: Box::new(b.clone()),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLe,
                lhs: Box::new(cast_i(b.clone())),
                rhs: Box::new(cast_i(a.clone())),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert_eq!(
            fold_nonzero_and_ordered_bound(&pair_and),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(cast_i(b.clone())),
                rhs: Box::new(cast_i(a.clone())),
                ty: NirType::Bool,
            })
        );
        // Float two-variable pair must not fold.
        let f_pair = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: f32_ty.clone(),
                    expr: Box::new(a),
                }),
                rhs: Box::new(PreHirExpr::Cast {
                    ty: f32_ty.clone(),
                    expr: Box::new(b),
                }),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Le,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: f32_ty.clone(),
                    expr: Box::new(PreHirExpr::Var("b".to_string())),
                }),
                rhs: Box::new(PreHirExpr::Cast {
                    ty: f32_ty,
                    expr: Box::new(PreHirExpr::Var("a".to_string())),
                }),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert!(fold_nonzero_and_ordered_bound(&f_pair).is_none());
    }

    #[test]
    fn folds_scalar_zero_and_nonzero_constants_in_logical_ops_safely() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let cond = PreHirExpr::Cast {
            ty: NirType::Bool,
            expr: Box::new(PreHirExpr::Var("v1".to_string())),
        };
        let not_cond = PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(cond.clone()),
            ty: NirType::Bool,
        };
        let int_zero = PreHirExpr::Const(0, i32_ty.clone());
        let int_one = PreHirExpr::Const(1, i32_ty.clone());
        let int_var = PreHirExpr::Var("x".to_string());
        let side_effect = PreHirExpr::Call {
            origin: Some(fission_midend_core::ir::CallOrigin {
                instruction_address: 0x1000,
                pcode_sequence: 0,
            }),
            target: "impure_fn".to_string(),
            args: vec![],
            ty: NirType::Bool,
        };

        let left_and = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(not_cond),
            rhs: Box::new(int_zero.clone()),
            ty: NirType::Bool,
        };
        let right_and = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(cond.clone()),
            rhs: Box::new(int_one.clone()),
            ty: NirType::Bool,
        };
        let folded_left = normalize_boolean_logic(&left_and).expect("!(bool)v1 && 0 -> false");
        assert_eq!(folded_left, PreHirExpr::Const(0, NirType::Bool));
        let folded_right = normalize_boolean_logic(&right_and).expect("(bool)v1 && 1 -> (bool)v1");
        assert_eq!(folded_right, cond);
        let combined = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs: Box::new(folded_left),
            rhs: Box::new(folded_right),
            ty: NirType::Bool,
        };
        assert_eq!(normalize_boolean_logic(&combined), Some(cond));

        let short_and = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(int_zero.clone()),
            rhs: Box::new(side_effect.clone()),
            ty: NirType::Bool,
        };
        assert_eq!(
            normalize_boolean_logic(&short_and),
            Some(PreHirExpr::Const(0, NirType::Bool))
        );
        let short_or = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs: Box::new(int_one.clone()),
            rhs: Box::new(side_effect.clone()),
            ty: NirType::Bool,
        };
        assert_eq!(
            normalize_boolean_logic(&short_or),
            Some(PreHirExpr::Const(1, NirType::Bool))
        );

        // Negative controls: never drop a side-effecting LHS or return a non-Bool integer.
        let impure_lhs_and = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(side_effect.clone()),
            rhs: Box::new(int_zero.clone()),
            ty: NirType::Bool,
        };
        assert!(normalize_boolean_logic(&impure_lhs_and).is_none());
        let impure_lhs_or = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs: Box::new(side_effect),
            rhs: Box::new(int_one.clone()),
            ty: NirType::Bool,
        };
        assert!(normalize_boolean_logic(&impure_lhs_or).is_none());
        let non_bool_and = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(int_var.clone()),
            rhs: Box::new(int_one),
            ty: NirType::Bool,
        };
        assert!(normalize_boolean_logic(&non_bool_and).is_none());
        let non_bool_or = PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs: Box::new(int_var),
            rhs: Box::new(int_zero),
            ty: NirType::Bool,
        };
        assert!(normalize_boolean_logic(&non_bool_or).is_none());
    }

    #[test]
    fn simplifies_boolean_select_with_zero_and_nonzero_arms() {
        let a = PreHirExpr::Var("a".into());
        let ne_zero = PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(a.clone()),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Bool,
        };
        let eq_zero = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(a),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Bool,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let select_inv_int = PreHirExpr::Select {
            cond: Box::new(ne_zero.clone()),
            then_expr: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
            else_expr: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        let cast_inv = PreHirExpr::Cast {
            ty: NirType::Bool,
            expr: Box::new(select_inv_int.clone()),
        };
        let cast_step = normalize_boolean_logic(&cast_inv).expect("cast(bool, select) simplifies");
        assert_eq!(
            normalize_boolean_logic(&cast_step),
            Some(eq_zero),
            "fixed-point boolean normalization must collapse to a == 0: {cast_step:?}"
        );

        let not_inv = PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(select_inv_int.clone()),
            ty: NirType::Bool,
        };
        let not_step = normalize_boolean_logic(&not_inv).expect("!(select) simplifies");
        assert_eq!(
            not_step, ne_zero,
            "!(a != 0 ? 0 : 1) must collapse directly to a != 0"
        );

        let bool_select = PreHirExpr::Select {
            cond: Box::new(ne_zero.clone()),
            then_expr: Box::new(PreHirExpr::Const(1, u32_ty.clone())),
            else_expr: Box::new(PreHirExpr::Const(0, u32_ty)),
            ty: NirType::Bool,
        };
        assert_eq!(normalize_boolean_logic(&bool_select), Some(ne_zero));

        // Negative control: integer-typed Select without Bool cast or Not must stay intact.
        assert_eq!(normalize_boolean_logic(&select_inv_int), None);
    }
}

fn match_ne_comparison<'a>(expr: &'a PreHirExpr) -> Option<(&'a PreHirExpr, &'a PreHirExpr)> {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } => {
            if is_zero_const(rhs.as_ref()) {
                if let PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: inner_lhs,
                    rhs: inner_rhs,
                    ..
                } = lhs.as_ref()
                {
                    return Some((inner_lhs.as_ref(), inner_rhs.as_ref()));
                }
            }
            Some((lhs.as_ref(), rhs.as_ref()))
        }
        _ => None,
    }
}

fn match_sle_comparison<'a>(expr: &'a PreHirExpr) -> Option<(&'a PreHirExpr, &'a PreHirExpr)> {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::SLe,
            lhs,
            rhs,
            ..
        } => Some((lhs.as_ref(), rhs.as_ref())),
        PreHirExpr::Binary {
            op: op @ (PreHirBinaryOp::Eq | PreHirBinaryOp::Ne),
            lhs,
            rhs,
            ..
        } => {
            let (a, b, sign_test) = if let Some((a, b)) = match_sborrow_call(lhs) {
                (a, b, match_signed_diff_sign_test(rhs, a, b)?)
            } else if let Some((a, b)) = match_sborrow_call(rhs) {
                (a, b, match_signed_diff_sign_test(lhs, a, b)?)
            } else {
                return None;
            };
            if *op == PreHirBinaryOp::Eq && sign_test == SignedDiffSignTest::Positive {
                Some((a, b))
            } else if *op == PreHirBinaryOp::Eq && sign_test == SignedDiffSignTest::Negative {
                Some((b, a))
            } else {
                None
            }
        }
        _ => None,
    }
}
