use super::util::*;
use crate::cleanup::expr_has_side_effects;
use crate::prelude::*;

pub fn collapse_zero_offset_cast(expr: &PreHirExpr) -> Option<PreHirExpr> {
    match expr {
        PreHirExpr::Load { ptr, ty } => {
            let PreHirExpr::PtrOffset { base, offset } = ptr.as_ref() else {
                return None;
            };
            if *offset != 0 {
                return None;
            }
            Some(PreHirExpr::Load {
                ptr: base.clone(),
                ty: ty.clone(),
            })
        }
        PreHirExpr::PtrOffset { base, offset } if *offset == 0 => Some((**base).clone()),
        PreHirExpr::Index {
            base,
            index,
            elem_ty,
        } if matches!(index.as_ref(), PreHirExpr::Const(0, _))
            && !matches!(base.as_ref(), PreHirExpr::Var(_)) =>
        {
            Some(PreHirExpr::Load {
                ptr: base.clone(),
                ty: elem_ty.clone(),
            })
        }
        _ => None,
    }
}

fn simplify_redundant_full_mask_and(
    operand: &PreHirExpr,
    mask: &PreHirExpr,
    out_ty: &NirType,
) -> Option<PreHirExpr> {
    let operand_ty = expr_type(operand);
    // Only unsigned full masks are no-ops; `& 0xff` on a signed `char`
    // clears bits 8..N when widened, so dropping the mask would expose
    // negative sign extension.
    if !matches!(
        operand_ty,
        NirType::Bool | NirType::Int { signed: false, .. }
    ) {
        return None;
    }
    if !is_full_mask_const(mask, &operand_ty) {
        return None;
    }
    Some(operand.clone())
}

/// The operand of a cast that only changes signedness at the same width.
fn same_width_sign_cast_operand(expr: &PreHirExpr) -> Option<&PreHirExpr> {
    let PreHirExpr::Cast {
        ty: NirType::Int { bits, signed },
        expr: inner,
    } = expr
    else {
        return None;
    };
    match expr_type(inner) {
        NirType::Int {
            bits: inner_bits,
            signed: inner_signed,
        } if inner_bits == *bits && inner_signed != *signed => Some(inner.as_ref()),
        _ => None,
    }
}

pub fn cleanup_arithmetic_wrappers(expr: &PreHirExpr) -> Option<PreHirExpr> {
    match expr {
        // A test against zero reads the same bits at either signedness, so
        // the cast an identity fold keeps for an ordered compare is noise
        // here: `(int)x == 0` is `x == 0`.
        PreHirExpr::Binary {
            op: op @ (PreHirBinaryOp::Eq | PreHirBinaryOp::Ne),
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) && same_width_sign_cast_operand(lhs).is_some() => {
            Some(PreHirExpr::Binary {
                op: *op,
                lhs: Box::new(same_width_sign_cast_operand(lhs)?.clone()),
                rhs: rhs.clone(),
                ty: ty.clone(),
            })
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ty,
        } if is_zero_const(lhs.as_ref()) => Some(identity_operand(rhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ty,
        } if is_one_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ty,
        } if is_one_const(lhs.as_ref()) => Some(identity_operand(rhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs,
            rhs,
            ty,
        } if is_one_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs,
            rhs,
            ty,
        } if is_one_const(rhs.as_ref()) && !expr_has_side_effects(lhs) => {
            Some(PreHirExpr::Const(0, ty.clone()))
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs,
            rhs,
            ty,
        } if is_zero_const(lhs.as_ref()) => Some(identity_operand(rhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs,
            rhs,
            ty,
        } if is_zero_const(rhs.as_ref()) => Some(identity_operand(lhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs,
            rhs,
            ty,
        } if is_zero_const(lhs.as_ref()) => Some(identity_operand(rhs, ty)),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ..
        } if lhs == rhs && source_is_scalarish(&expr_type(lhs)) && !expr_has_side_effects(lhs) => {
            Some((**lhs).clone())
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs,
            rhs,
            ..
        } if lhs == rhs && source_is_scalarish(&expr_type(lhs)) && !expr_has_side_effects(lhs) => {
            Some((**lhs).clone())
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Xor,
            lhs,
            rhs,
            ..
        } if lhs == rhs && source_is_scalarish(&expr_type(lhs)) && !expr_has_side_effects(lhs) => {
            Some(PreHirExpr::Const(0, expr_type(lhs)))
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ty,
        } => {
            if let Some(simplified) = simplify_redundant_full_mask_and(lhs, rhs, ty) {
                return Some(simplified);
            }
            if let Some(simplified) = simplify_redundant_full_mask_and(rhs, lhs, ty) {
                return Some(simplified);
            }
            None
        }
        // Sar(Cast(signed_T, x), k) → the cast already makes the value signed;
        // if the output type of the Sar equals the cast type, the cast is
        // redundant — drop it.  This prevents the printer from emitting a
        // double-signed-cast.
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs,
            rhs,
            ty,
        } => match lhs.as_ref() {
            PreHirExpr::Cast {
                ty: cast_ty,
                expr: inner,
            } if matches!(cast_ty, NirType::Int { signed: true, .. })
                && cast_ty == ty
                && expr_type(inner) == *cast_ty =>
            {
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sar,
                    lhs: inner.clone(),
                    rhs: rhs.clone(),
                    ty: ty.clone(),
                })
            }
            _ => None,
        },
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } if is_zero_const(rhs.as_ref()) => match lhs.as_ref() {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: and_lhs,
                rhs: and_rhs,
                ty: _,
            } if is_one_const(and_rhs.as_ref()) && matches!(expr_type(and_lhs), NirType::Bool) => {
                Some((**and_lhs).clone())
            }
            _ => None,
        },
        _ => None,
    }
}

// ── SubPiece / Cast chain simplifications ─────────────────────────────────────

/// Simplify `Cast(IntN, Shr(Cast(IntM, x), K))` where the inner cast is a
/// widening zero-extension of `x` (M >= bit_width(x)), so the Shr operates on
/// the same bits regardless of whether the cast is present.
///
/// Two sub-rules:
/// 1. **Cast removal**: when both outer/inner casts are unsigned and the inner
///    one is a pure widening, collapse it:
///    `Cast(IntN, Shr(Cast(IntM, x), K))` → `Cast(IntN, Shr(x, K))`
///    (only when `x_bits <= M` and `M >= x_bits`, i.e. inner cast is non-narrowing)
///
/// 2. **Zero extraction**: when the shift amount K is ≥ bit_width(x), the shift
///    completely expels all data bits through zero-extension, yielding zero:
///    `Cast(IntN, Shr(Cast(IntM, x), K))` where K >= x_bits → `Const(0, IntN)`
pub fn simplify_subpiece_chain(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Cast {
        ty: outer_ty,
        expr: shr_expr,
    } = expr
    else {
        return None;
    };
    if !is_integer_type(outer_ty) {
        return None;
    }
    let PreHirExpr::Binary {
        op: shift_op @ (PreHirBinaryOp::Shr | PreHirBinaryOp::Sar),
        lhs: inner_cast_expr,
        rhs: shift_const,
        ..
    } = shr_expr.as_ref()
    else {
        return None;
    };
    let PreHirExpr::Const(shift_amount, _) = shift_const.as_ref() else {
        return None;
    };
    let PreHirExpr::Cast {
        ty: mid_ty,
        expr: source_expr,
    } = inner_cast_expr.as_ref()
    else {
        return None;
    };
    let source_ty = expr_type(source_expr);
    let Some(source_bits) = int_type_bits(&source_ty) else {
        return None;
    };
    let Some(mid_bits) = int_type_bits(mid_ty) else {
        return None;
    };
    let is_signed = |ty: &NirType| matches!(ty, NirType::Int { signed: true, .. });

    // Rule 2: shift expels all real data → result is 0.
    // Only valid for logical shift on unsigned types with pure operands.
    if *shift_op == PreHirBinaryOp::Shr
        && !is_signed(mid_ty)
        && !is_signed(&source_ty)
        && *shift_amount >= i64::from(source_bits)
        && mid_bits >= source_bits
        && !expr_has_side_effects(source_expr)
    {
        return Some(PreHirExpr::Const(0, outer_ty.clone()));
    }

    // Rule 1: inner cast is a non-narrowing zero-extension — only valid for logical Shr
    // (widening `Sar` changes which sign bit is replicated).
    if *shift_op == PreHirBinaryOp::Shr
        && !is_signed(mid_ty)
        && !is_signed(&source_ty)
        && mid_bits >= source_bits
    {
        let outer_bits = int_type_bits(outer_ty).unwrap_or(0);
        // Preserve the shift result type as the wider of the two integer sizes.
        let shr_result_ty = if mid_bits >= outer_bits {
            mid_ty.clone()
        } else {
            outer_ty.clone()
        };
        return Some(PreHirExpr::Cast {
            ty: outer_ty.clone(),
            expr: Box::new(PreHirExpr::Binary {
                op: *shift_op,
                lhs: source_expr.clone(),
                rhs: shift_const.clone(),
                ty: shr_result_ty,
            }),
        });
    }

    None
}

/// Merge two consecutive right-shifts into one:
/// `Shr(Shr(x, K1), K2)` → `Shr(x, K1+K2)` (unsigned)
///
/// This is valid for UNSIGNED (`Shr`) shifts with non-negative amounts.  We
/// conservatively reject `Sar` (arithmetic shift) to avoid changing sign-extension
/// semantics for the outer shift.
pub fn merge_consecutive_shifts(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shr,
        lhs,
        rhs: rhs2,
        ty,
    } = expr
    else {
        return None;
    };
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shr,
        lhs: x,
        rhs: rhs1,
        ty: inner_ty,
    } = lhs.as_ref()
    else {
        return None;
    };
    let PreHirExpr::Const(k1, _) = rhs1.as_ref() else {
        return None;
    };
    let PreHirExpr::Const(k2, _) = rhs2.as_ref() else {
        return None;
    };
    if *k1 < 0 || *k2 < 0 {
        return None;
    }
    let width = match (ty, inner_ty) {
        (
            NirType::Int { bits, .. },
            NirType::Int {
                bits: inner_bits, ..
            },
        ) if *bits > 0 && bits == inner_bits => *bits,
        _ => return None,
    };
    // A wider operand is shifted in its own width, and the nodes' width only
    // truncates what comes out: neither form below holds then.
    if let NirType::Int {
        bits: operand_bits, ..
    } = expr_type(x)
        && operand_bits > width
    {
        return None;
    }
    let total = k1.checked_add(*k2)?;
    // Shifting a logical shift by at least the operand width yields zero.
    // The bound is the actual bit width, not a fixed 64.
    if total >= i64::from(width) {
        return (!expr_has_side_effects(x)).then(|| PreHirExpr::Const(0, ty.clone()));
    }
    Some(PreHirExpr::Binary {
        op: PreHirBinaryOp::Shr,
        lhs: x.clone(),
        rhs: Box::new(PreHirExpr::Const(
            total,
            rhs1.as_ref().clone().into_const_type(),
        )),
        ty: ty.clone(),
    })
}

pub trait IntoConstType {
    fn into_const_type(self) -> NirType;
}
impl IntoConstType for PreHirExpr {
    fn into_const_type(self) -> NirType {
        match self {
            PreHirExpr::Const(_, ty) => ty,
            _ => NirType::Int {
                bits: 64,
                signed: false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: true,
        }
    }

    fn i64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: true,
        }
    }

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn u64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    #[test]
    fn simplify_subpiece_chain_does_not_fold_sar_to_zero() {
        // Cast(i32, Sar(Cast(i64, x_i32), 32))
        let x_i32 = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, i32_ty())),
            ty: i32_ty(),
        };
        let expr = PreHirExpr::Cast {
            ty: i32_ty(),
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sar,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: i64_ty(),
                    expr: Box::new(x_i32),
                }),
                rhs: Box::new(PreHirExpr::Const(32, u32_ty())),
                ty: i64_ty(),
            }),
        };
        // Sar on sign-extended i32 by 32 bits should NOT fold to Const(0, i32)
        assert_ne!(
            simplify_subpiece_chain(&expr),
            Some(PreHirExpr::Const(0, i32_ty()))
        );
    }

    #[test]
    fn simplify_subpiece_chain_folds_unsigned_shr_to_zero() {
        // Cast(u32, Shr(Cast(u64, x_u32), 32))
        let x_u32 = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
            ty: u32_ty(),
        };
        let expr = PreHirExpr::Cast {
            ty: u32_ty(),
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: u64_ty(),
                    expr: Box::new(x_u32),
                }),
                rhs: Box::new(PreHirExpr::Const(32, u32_ty())),
                ty: u64_ty(),
            }),
        };
        assert_eq!(
            simplify_subpiece_chain(&expr),
            Some(PreHirExpr::Const(0, u32_ty()))
        );
    }

    #[test]
    fn preserves_sar_casts_sar_width_and_side_effecting_oversized_shifts() {
        // 1. `Sar(Cast(i32, inner_u32), 1)` and `Sar(Cast(i32, inner_u64), 1)` must keep Cast(i32).
        let u32_expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
            ty: u32_ty(),
        };
        let sar_unsigned = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(PreHirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(u32_expr.clone()),
            }),
            rhs: Box::new(PreHirExpr::Const(1, i32_ty())),
            ty: i32_ty(),
        };
        assert!(cleanup_arithmetic_wrappers(&sar_unsigned).is_none());

        let u64_expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("b".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, u64_ty())),
            ty: u64_ty(),
        };
        let sar_narrow = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(PreHirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(u64_expr),
            }),
            rhs: Box::new(PreHirExpr::Const(1, i32_ty())),
            ty: i32_ty(),
        };
        assert!(cleanup_arithmetic_wrappers(&sar_narrow).is_none());

        // 2. `Cast(u64, Sar(Cast(u32, u32_val), 1))` must not widen Sar to 64 bits.
        let sar_widen = PreHirExpr::Cast {
            ty: u64_ty(),
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sar,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: u32_ty(),
                    expr: Box::new(u32_expr),
                }),
                rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                ty: u32_ty(),
            }),
        };
        assert!(simplify_subpiece_chain(&sar_widen).is_none());

        // 3. Oversized shift of side-effecting call must not drop the call.
        let side_effect = PreHirExpr::Call {
            origin: None,
            target: "foo".to_string(),
            args: vec![],
            ty: u32_ty(),
        };
        let subpiece_call = PreHirExpr::Cast {
            ty: u32_ty(),
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: u64_ty(),
                    expr: Box::new(side_effect.clone()),
                }),
                rhs: Box::new(PreHirExpr::Const(32, u32_ty())),
                ty: u64_ty(),
            }),
        };
        assert!(!matches!(
            simplify_subpiece_chain(&subpiece_call),
            Some(PreHirExpr::Const(0, _))
        ));

        let merged_call = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(side_effect),
                rhs: Box::new(PreHirExpr::Const(40, u64_ty())),
                ty: u64_ty(),
            }),
            rhs: Box::new(PreHirExpr::Const(30, u64_ty())),
            ty: u64_ty(),
        };
        assert!(merge_consecutive_shifts(&merged_call).is_none());
    }

    #[test]
    fn full_mask_and_is_dropped_only_for_unsigned_operands() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let i8_ty = NirType::Int {
            bits: 8,
            signed: true,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };

        // `(u32)((char)x & 0xff)` must NOT drop `& 0xff`, because dropping it turns
        // zero-extension into sign-extension when `(char)x` widens.
        let signed_and_mask = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Cast {
                ty: i8_ty,
                expr: Box::new(PreHirExpr::Var("x".to_string())),
            }),
            rhs: Box::new(PreHirExpr::Const(0xff, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        assert!(cleanup_arithmetic_wrappers(&signed_and_mask).is_none());

        // `(u32)((uchar)r9b & 0xff)`: the explicit `(uchar)` cast already zero-extends
        // when C widens it, so the mask is redundant and no extra cast is added.
        let unsigned_and_mask = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u8_ty.clone(),
                expr: Box::new(PreHirExpr::Var("r9b".to_string())),
            }),
            rhs: Box::new(PreHirExpr::Const(0xff, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        assert_eq!(
            cleanup_arithmetic_wrappers(&unsigned_and_mask),
            Some(PreHirExpr::Cast {
                ty: u8_ty,
                expr: Box::new(PreHirExpr::Var("r9b".to_string())),
            })
        );
    }

    /// #2064: the identity cleanup that drops `- 0` keeps the result's
    /// signedness, so a signed compare over `(uint)n - 0` stays signed.
    #[test]
    fn identity_cleanup_keeps_the_result_signedness_of_its_operand() {
        let unsigned_view = PreHirExpr::Cast {
            ty: u32_ty(),
            expr: Box::new(PreHirExpr::Var("n".to_string())),
        };
        let sub_zero = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(unsigned_view.clone()),
            rhs: Box::new(PreHirExpr::Const(0, i32_ty())),
            ty: i32_ty(),
        };
        assert_eq!(
            cleanup_arithmetic_wrappers(&sub_zero),
            Some(PreHirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(unsigned_view.clone()),
            })
        );

        let mul_one = PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs: Box::new(unsigned_view.clone()),
            rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
            ty: u32_ty(),
        };
        assert_eq!(cleanup_arithmetic_wrappers(&mul_one), Some(unsigned_view));
    }

    /// A zero test reads the same bits at either signedness, so the cast
    /// that the identity cleanup keeps goes again there.
    #[test]
    fn zero_test_drops_a_same_width_signedness_cast() {
        let unsigned_view = PreHirExpr::Cast {
            ty: u32_ty(),
            expr: Box::new(PreHirExpr::Var("n".to_string())),
        };
        let eq_zero = PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(unsigned_view.clone()),
            }),
            rhs: Box::new(PreHirExpr::Const(0, i32_ty())),
            ty: NirType::Bool,
        };
        assert_eq!(
            cleanup_arithmetic_wrappers(&eq_zero),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(unsigned_view.clone()),
                rhs: Box::new(PreHirExpr::Const(0, i32_ty())),
                ty: NirType::Bool,
            })
        );

        // A narrowing cast changes which bits are tested and stays.
        let narrowing = PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(PreHirExpr::Cast {
                    ty: u64_ty(),
                    expr: Box::new(PreHirExpr::Var("n".to_string())),
                }),
            }),
            rhs: Box::new(PreHirExpr::Const(0, i32_ty())),
            ty: NirType::Bool,
        };
        assert!(cleanup_arithmetic_wrappers(&narrowing).is_none());
    }
}

#[cfg(test)]
mod shift_width_and_identity_tests {
    use super::*;

    fn int_ty(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    fn shr(inner: PreHirExpr, amount: i64, ty: NirType) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(inner),
            rhs: Box::new(PreHirExpr::Const(amount, int_ty(32, false))),
            ty,
        }
    }

    /// A shift over a wider operand is computed in the operand's width, and
    /// the node's type only truncates what comes out.
    #[test]
    fn merge_consecutive_shifts_declines_over_a_wider_operand() {
        let wide = PreHirExpr::Cast {
            ty: int_ty(64, false),
            expr: Box::new(PreHirExpr::Var("x".to_string())),
        };
        let narrow = int_ty(32, false);
        for amount in [20, 4] {
            let inner = shr(wide.clone(), amount, narrow.clone());
            let expr = shr(inner, amount, narrow.clone());
            assert_eq!(merge_consecutive_shifts(&expr), None, "{expr:?}");
        }
    }

    #[test]
    fn merge_consecutive_shifts_uses_operand_width() {
        let x = PreHirExpr::Var("x".to_string());
        for (bits, k1, k2) in [(8, 4, 4), (16, 8, 8), (32, 20, 20), (64, 40, 24)] {
            let ty = int_ty(bits, false);
            let expr = shr(shr(x.clone(), k1, ty.clone()), k2, ty.clone());
            assert_eq!(
                merge_consecutive_shifts(&expr),
                Some(PreHirExpr::Const(0, ty)),
                "width {bits}: {expr:?}"
            );
        }

        let wide = int_ty(128, false);
        let expr = shr(shr(x.clone(), 32, wide.clone()), 32, wide.clone());
        assert_eq!(
            merge_consecutive_shifts(&expr),
            Some(shr(x.clone(), 64, wide.clone()))
        );
        let high_kept = shr(shr(x.clone(), 64, wide.clone()), 32, wide.clone());
        assert_eq!(
            merge_consecutive_shifts(&high_kept),
            Some(shr(x.clone(), 96, wide.clone()))
        );
        let high = shr(shr(x.clone(), 64, wide.clone()), 64, wide.clone());
        assert_eq!(
            merge_consecutive_shifts(&high),
            Some(PreHirExpr::Const(0, wide))
        );
    }

    #[test]
    fn merge_consecutive_shifts_keeps_side_effectful_zero_shift_and_unknown_width() {
        let call = PreHirExpr::Call {
            origin: None,
            target: "f".to_string(),
            args: vec![],
            ty: int_ty(32, false),
        };
        let ty = int_ty(32, false);
        let expr = shr(shr(call, 20, ty.clone()), 20, ty.clone());
        assert!(merge_consecutive_shifts(&expr).is_none());

        let unknown = NirType::Unknown;
        let expr = shr(
            shr(PreHirExpr::Var("x".to_string()), 20, unknown.clone()),
            20,
            unknown,
        );
        assert!(merge_consecutive_shifts(&expr).is_none());
    }

    #[test]
    fn identity_wrappers_preserve_the_operation_result_type() {
        let unsigned_view = PreHirExpr::Cast {
            ty: int_ty(32, false),
            expr: Box::new(PreHirExpr::Var("n".to_string())),
        };
        let expected = PreHirExpr::Cast {
            ty: int_ty(64, true),
            expr: Box::new(unsigned_view.clone()),
        };
        let cases = [
            PreHirBinaryOp::Div,
            PreHirBinaryOp::Shl,
            PreHirBinaryOp::Shr,
            PreHirBinaryOp::Sar,
            PreHirBinaryOp::Or,
            PreHirBinaryOp::Xor,
        ];
        for op in cases {
            let identity = if op == PreHirBinaryOp::Div { 1 } else { 0 };
            let expr = PreHirExpr::Binary {
                op,
                lhs: Box::new(unsigned_view.clone()),
                rhs: Box::new(PreHirExpr::Const(identity, int_ty(64, true))),
                ty: int_ty(64, true),
            };
            assert_eq!(
                cleanup_arithmetic_wrappers(&expr),
                Some(expected.clone()),
                "{op:?}"
            );
        }
        let left_zero_or = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Const(0, int_ty(64, true))),
            rhs: Box::new(unsigned_view),
            ty: int_ty(64, true),
        };
        assert_eq!(cleanup_arithmetic_wrappers(&left_zero_or), Some(expected));

        let mod_one = PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs: Box::new(PreHirExpr::Var("n".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, int_ty(64, true))),
            ty: int_ty(64, true),
        };
        assert_eq!(
            cleanup_arithmetic_wrappers(&mod_one),
            Some(PreHirExpr::Const(0, int_ty(64, true)))
        );
    }
}
