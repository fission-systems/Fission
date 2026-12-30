use super::util::*;
use crate::prelude::*;

pub fn canonicalize_integer_expr(expr: &PreHirExpr) -> Option<PreHirExpr> {
    canonicalize_cast_expr(expr)
}

pub fn recognize_hi_lo_extract(expr: &PreHirExpr) -> Option<PreHirExpr> {
    match expr {
        PreHirExpr::Cast { ty, expr: inner } if is_integer_type(ty) => match inner.as_ref() {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs,
                rhs,
                ..
            } => {
                let PreHirExpr::Const(mask, _) = rhs.as_ref() else {
                    return None;
                };
                let mask_limit = full_mask_for_type(ty)?;
                if *mask == mask_limit {
                    return Some(PreHirExpr::Cast {
                        ty: ty.clone(),
                        expr: lhs.clone(),
                    });
                }
                None
            }
            PreHirExpr::Binary {
                op: shift_op @ (PreHirBinaryOp::Shr | PreHirBinaryOp::Sar),
                lhs,
                rhs,
                ..
            } => {
                let PreHirExpr::Const(shift, _) = rhs.as_ref() else {
                    return None;
                };
                let inner_ty = expr_type(lhs);
                let Some(target_bits) = int_type_bits(ty) else {
                    return None;
                };
                let Some(source_bits) = int_type_bits(&inner_ty) else {
                    return None;
                };
                if *shift == i64::from(source_bits.saturating_sub(target_bits)) {
                    Some(PreHirExpr::Cast {
                        ty: ty.clone(),
                        expr: Box::new(PreHirExpr::Binary {
                            op: *shift_op,
                            lhs: lhs.clone(),
                            rhs: rhs.clone(),
                            ty: inner_ty,
                        }),
                    })
                } else {
                    None
                }
            }
            _ => None,
        },
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ty,
        } if is_integer_type(ty) => {
            let PreHirExpr::Const(mask, _) = rhs.as_ref() else {
                return None;
            };
            let mask_limit = full_mask_for_type(ty)?;
            if *mask != mask_limit {
                return None;
            }
            Some(PreHirExpr::Cast {
                ty: ty.clone(),
                expr: lhs.clone(),
            })
        }
        _ => None,
    }
}

pub fn recognize_wide_integer_recombine(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Or,
        lhs,
        rhs,
        ty,
    } = expr
    else {
        return None;
    };
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shl,
        lhs: hi_expr,
        rhs: hi_shift,
        ..
    } = lhs.as_ref()
    else {
        return None;
    };
    let PreHirExpr::Const(shift_amount, _) = hi_shift.as_ref() else {
        return None;
    };
    let Some(total_bits) = int_type_bits(ty) else {
        return None;
    };
    let high = extract_high_part(hi_expr, *shift_amount, total_bits)?;
    let low = extract_low_part(rhs, *shift_amount)?;
    if *shift_amount <= 0
        || high.source != low.source
        || high.width_bits != low.width_bits
        || high.shift_bits != low.shift_bits
        || i64::from(low.width_bits) != *shift_amount
        || high.width_bits + low.width_bits != total_bits
    {
        return None;
    }
    let source_ty = expr_type(&high.source);
    if source_ty == *ty {
        Some(high.source)
    } else if matches!(source_ty, NirType::Unknown) {
        Some(PreHirExpr::Cast {
            ty: ty.clone(),
            expr: Box::new(high.source),
        })
    } else {
        None
    }
}

#[derive(Clone)]
struct WidePart {
    source: PreHirExpr,
    width_bits: u32,
    shift_bits: i64,
}

fn extract_high_part(expr: &PreHirExpr, shift_amount: i64, total_bits: u32) -> Option<WidePart> {
    let PreHirExpr::Cast { ty, expr: inner } = expr else {
        return None;
    };
    // Peel an optional intermediate (widening) cast to reach the Shr directly.
    // Pattern: Cast(IntM, Cast(IntN, Shr(x, K))) where M >= N.
    // When peeling, use IntN's bits as the effective data width, not IntM's.
    let (shr_candidate, effective_ty): (&PreHirExpr, &NirType) = match inner.as_ref() {
        PreHirExpr::Cast {
            ty: mid_ty,
            expr: mid_inner,
        } => {
            let outer_bits = int_type_bits(ty).unwrap_or(0);
            let mid_bits = int_type_bits(mid_ty).unwrap_or(0);
            if outer_bits >= mid_bits && mid_bits > 0 {
                (mid_inner.as_ref(), mid_ty)
            } else {
                (inner.as_ref(), ty)
            }
        }
        _ => (inner.as_ref(), ty),
    };
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shr | PreHirBinaryOp::Sar,
        lhs,
        rhs,
        ..
    } = shr_candidate
    else {
        return None;
    };
    let PreHirExpr::Const(inner_shift, _) = rhs.as_ref() else {
        return None;
    };
    if *inner_shift != shift_amount {
        return None;
    }
    let width_bits = int_type_bits(effective_ty)?;
    if shift_amount != i64::from(total_bits.saturating_sub(width_bits)) {
        return None;
    }
    Some(WidePart {
        source: (**lhs).clone(),
        width_bits,
        shift_bits: shift_amount,
    })
}

fn extract_low_part(expr: &PreHirExpr, shift_amount: i64) -> Option<WidePart> {
    if shift_amount <= 0 {
        return None;
    }
    match expr {
        PreHirExpr::Cast { ty, expr: inner } => {
            // For a double cast Cast(IntM, Cast(IntN, x)) use the INNER (narrower)
            // width as the true data width, since the outer cast is just for the
            // Piece output type. Only unsigned integer casts zero-extend cleanly.
            let (effective_ty, real_inner) = match inner.as_ref() {
                PreHirExpr::Cast {
                    ty: inner_ty,
                    expr: inner_inner,
                } => {
                    let outer_bits = int_type_bits(ty).unwrap_or(0);
                    let mid_bits = int_type_bits(inner_ty).unwrap_or(0);
                    if outer_bits >= mid_bits && mid_bits > 0 {
                        (inner_ty, inner_inner.as_ref())
                    } else {
                        (ty, inner.as_ref())
                    }
                }
                _ => (ty, inner.as_ref()),
            };
            let NirType::Int {
                bits: width_bits,
                signed: false,
            } = effective_ty
            else {
                return None;
            };
            Some(WidePart {
                source: real_inner.clone(),
                width_bits: *width_bits,
                shift_bits: shift_amount,
            })
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ..
        } => {
            let PreHirExpr::Const(mask, _) = rhs.as_ref() else {
                return None;
            };
            let width_bits = u32::try_from(shift_amount).ok()?;
            let expected_mask = full_mask_for_bits(width_bits)?;
            if *mask != expected_mask {
                return None;
            }
            Some(WidePart {
                source: (**lhs).clone(),
                width_bits,
                shift_bits: shift_amount,
            })
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs,
            rhs,
            ty,
        } => {
            if !matches!(ty, NirType::Int { signed: false, .. })
                || matches!(expr_type(lhs), NirType::Int { signed: true, .. })
            {
                return None;
            }
            let PreHirExpr::Const(modulus, _) = rhs.as_ref() else {
                return None;
            };
            let width_bits = u32::try_from(shift_amount).ok()?;
            let expected_modulus = 1i64.checked_shl(width_bits)?;
            if *modulus != expected_modulus {
                return None;
            }
            Some(WidePart {
                source: (**lhs).clone(),
                width_bits,
                shift_bits: shift_amount,
            })
        }
        _ => None,
    }
}

fn canonicalize_cast_expr(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Cast { ty, expr: inner } = expr else {
        return None;
    };

    if should_preserve_non_scalar_cast(ty) {
        if let PreHirExpr::Cast {
            ty: inner_ty,
            expr: inner_inner,
        } = inner.as_ref()
        {
            if inner_ty == ty {
                return Some(PreHirExpr::Cast {
                    ty: ty.clone(),
                    expr: inner_inner.clone(),
                });
            }
        }
        return None;
    }

    let inner_ty = expr_type(inner);
    if inner_ty == *ty {
        return Some((**inner).clone());
    }

    let PreHirExpr::Cast {
        ty: inner_cast_ty,
        expr: inner_inner,
    } = inner.as_ref()
    else {
        return None;
    };

    if inner_cast_ty == ty {
        return Some(PreHirExpr::Cast {
            ty: ty.clone(),
            expr: inner_inner.clone(),
        });
    }

    if should_drop_inner_scalar_cast(ty, inner_cast_ty, &expr_type(inner_inner)) {
        return Some(PreHirExpr::Cast {
            ty: ty.clone(),
            expr: inner_inner.clone(),
        });
    }

    None
}

fn should_preserve_non_scalar_cast(ty: &NirType) -> bool {
    matches!(
        ty,
        NirType::Ptr(_) | NirType::Aggregate { .. } | NirType::Float { .. } | NirType::Vector(_)
    )
}

fn scalar_cast_signature(ty: &NirType) -> Option<(u32, bool)> {
    match ty {
        NirType::Bool => Some((1, false)),
        NirType::Int { bits, signed } => Some((*bits, *signed)),
        _ => None,
    }
}

fn should_drop_inner_scalar_cast(
    outer_ty: &NirType,
    inner_ty: &NirType,
    source_ty: &NirType,
) -> bool {
    if should_preserve_non_scalar_cast(outer_ty) || should_preserve_non_scalar_cast(inner_ty) {
        return false;
    }
    let Some((outer_bits, outer_signed)) = scalar_cast_signature(outer_ty) else {
        return false;
    };
    let Some((inner_bits, inner_signed)) = scalar_cast_signature(inner_ty) else {
        return false;
    };
    if !source_is_scalarish(source_ty) {
        return false;
    }

    // Until `canonicalize_extension_binding_casts` runs, a widening cast also
    // names its extension by its destination (`INT_SEXT` is lowered to a
    // signed cast, `INT_ZEXT` to an unsigned one). A fold must mean the same
    // under that reading as under C's: when `(outer)x` widens a source that
    // `inner` had already extended, `outer` must have the source's signedness,
    // or `(u64)(i32)(i8)x` becomes `(u64)(i8)x` and prints as `(u64)(u8)x`.
    if let Some((source_bits, source_signed)) = scalar_cast_signature(source_ty)
        && outer_bits > source_bits
        && inner_bits > source_bits
        && (outer_signed != source_signed || inner_signed != source_signed)
    {
        return false;
    }

    if outer_bits < inner_bits {
        return true;
    }

    if outer_bits == inner_bits {
        return outer_signed == inner_signed;
    }

    // Here `outer` widens `inner`.  `(outer)(inner)x == (outer)x` only when:
    //  * `inner` does not narrow `x`.  `(u64)(u16)x` with a 32-bit `x` clears
    //    bits 16..31 before widening; `(u64)x` keeps them.
    //  * the extension `outer` applies to `inner` (it reads the signedness of
    //    the inner expression) is the extension `(outer)x` applies to `x` (it
    //    reads the signedness of `x`).  `u64((u32)i32_value)` zero-extends,
    //    `u64(i32_value)` sign-extends.
    // An unknown source type proves neither, so the inner cast is kept.
    let Some((source_bits, source_signed)) = scalar_cast_signature(source_ty) else {
        return false;
    };
    if source_bits > inner_bits {
        return false;
    }
    // Dropping `inner` changes the width at which the sign/zero extension
    // stops when `source_bits < inner_bits`: `(u64)(i32)(i8)x` sign-extends
    // to 32 bits and then zero-extends to 64 (`0x0000_0000_FFFF_FF80`),
    // whereas `(u64)(i8)x` sign-extends all the way to 64 bits.
    if source_bits < inner_bits && outer_signed != inner_signed {
        return false;
    }
    source_signed == inner_signed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int_ty(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    /// `(u64)(u16)x` with an unsigned 32-bit `x` zero-extends the low 16
    /// bits. Dropping the inner cast leaves `(u64)x`, which keeps bits 16..31.
    #[test]
    fn widening_cast_keeps_a_truncating_intermediate() {
        let source = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Var("b".to_string())),
            ty: int_ty(32, false),
        };
        let expr = PreHirExpr::Cast {
            ty: int_ty(64, false),
            expr: Box::new(PreHirExpr::Cast {
                ty: int_ty(16, false),
                expr: Box::new(source),
            }),
        };

        assert!(canonicalize_integer_expr(&expr).is_none());
    }

    /// Oracle-independent table: for every (source, inner, outer) width and
    /// signedness, a fold the rule allows must give the same value as the
    /// nested casts on every source value (widths are small so each value of
    /// the source is tried).
    #[test]
    fn nested_cast_fold_only_when_it_preserves_the_value() {
        fn mask(bits: u32) -> u64 {
            (1u64 << bits) - 1
        }
        // C cast of an `from`-bit value (signedness `signed`) to `to` bits.
        fn cast(v: u64, from: u32, signed: bool, to: u32) -> u64 {
            let v = v & mask(from);
            let v = if signed && from < to && (v >> (from - 1)) & 1 == 1 {
                v | (mask(to) & !mask(from))
            } else {
                v
            };
            v & mask(to)
        }
        // The builder's reading: a widening cast extends by its destination.
        fn ir_cast(v: u64, from: u32, to: u32, to_signed: bool) -> u64 {
            cast(v, from, to_signed, to)
        }
        let (mut folded, mut refused) = (0, 0);
        for sb in [2u32, 4, 8] {
            for ss in [false, true] {
                for ib in [2u32, 4, 8, 16] {
                    for is in [false, true] {
                        for ob in [2u32, 4, 8, 16] {
                            for os in [false, true] {
                                if (ib, is) == (ob, os) {
                                    continue; // `inner_cast_ty == ty` is handled before this rule
                                }
                                let drop = should_drop_inner_scalar_cast(
                                    &int_ty(ob, os),
                                    &int_ty(ib, is),
                                    &int_ty(sb, ss),
                                );
                                let preserved = (0..(1u64 << sb)).all(|x| {
                                    cast(cast(x, sb, ss, ib), ib, is, ob) == cast(x, sb, ss, ob)
                                });
                                assert!(
                                    !drop || preserved,
                                    "unsound fold: source=({sb},{ss}) inner=({ib},{is}) outer=({ob},{os})"
                                );
                                let preserved_by_destination = (0..(1u64 << sb)).all(|x| {
                                    ir_cast(ir_cast(x, sb, ib, is), ib, ob, os)
                                        == ir_cast(x, sb, ob, os)
                                });
                                // An extension that disagrees with its source is
                                // already two readings before any fold.
                                let one_reading = ib <= sb || is == ss;
                                assert!(
                                    !drop || !one_reading || preserved_by_destination,
                                    "fold changes the destination reading: source=({sb},{ss}) \
                                     inner=({ib},{is}) outer=({ob},{os})"
                                );
                                if drop {
                                    folded += 1;
                                } else {
                                    refused += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(
            folded > 0 && refused > 0,
            "folded={folded} refused={refused}"
        );
    }

    /// The cases the rule must keep folding and the ones it must refuse,
    /// spelled out so a rule that refuses everything cannot pass.
    #[test]
    fn nested_cast_fold_is_kept_where_sound_and_refused_where_not() {
        let drop = |s: (u32, bool), i: (u32, bool), o: (u32, bool)| {
            should_drop_inner_scalar_cast(&int_ty(o.0, o.1), &int_ty(i.0, i.1), &int_ty(s.0, s.1))
        };
        // Non-narrowing intermediate with the source's signedness: folded.
        assert!(drop((16, false), (32, false), (64, false)));
        assert!(drop((32, false), (32, false), (64, false)));
        assert!(drop((16, true), (32, true), (64, true)));
        assert!(drop((32, true), (32, true), (64, true)));
        // Outer narrower than inner: only the low bits of the source remain.
        assert!(drop((32, false), (16, false), (8, false)));
        assert!(drop((32, false), (64, true), (8, false)));
        // An extended source under an outer cast of the other signedness:
        // `(u64)(i8)x` would be read back as a zero extension of the byte.
        assert!(!drop((8, true), (32, true), (64, false)));
        assert!(!drop((8, false), (32, false), (64, true)));
        assert!(!drop((8, true), (64, true), (32, false)));
        // A truncating intermediate under a widening cast: refused.
        assert!(!drop((32, false), (16, false), (64, false)));
        assert!(!drop((32, true), (16, true), (64, true)));
        assert!(!drop((64, false), (8, false), (32, false)));
        assert!(!drop((32, true), (8, true), (16, true)));
        // A signedness-changing intermediate: refused.
        assert!(!drop((32, true), (32, false), (64, false)));
        // A widening intermediate whose signedness differs from the outer
        // widening cast: refused so destination-signedness IR keeps both
        // extensions (e.g. `(u64)(i32)(i8)x` != `(u64)(i8)x`).
        assert!(!drop((8, true), (32, true), (64, false)));
        // An unknown source proves nothing about the intermediate.
        assert!(!should_drop_inner_scalar_cast(
            &int_ty(64, false),
            &int_ty(32, false),
            &NirType::Unknown,
        ));
    }

    #[test]
    fn widening_cast_keeps_signedness_changing_intermediate() {
        let signed_source = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, int_ty(32, false))),
            ty: int_ty(32, true),
        };
        let expr = PreHirExpr::Cast {
            ty: int_ty(64, false),
            expr: Box::new(PreHirExpr::Cast {
                ty: int_ty(32, false),
                expr: Box::new(signed_source),
            }),
        };

        assert!(canonicalize_integer_expr(&expr).is_none());
    }

    #[test]
    fn recombine_rejects_partial_width_and_signed_low_parts() {
        let u16_ty = int_ty(16, false);
        let i32_ty = int_ty(32, true);
        let u32_ty = int_ty(32, false);
        let i64_ty = int_ty(64, true);
        let u64_ty = int_ty(64, false);
        let x = PreHirExpr::Var("x".to_string());

        // `(((u16)(x >> 48)) << 48) | ((u16)x)` drops middle bits 16..47 and must not fold to `x`.
        let partial_width = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: u16_ty.clone(),
                        expr: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Shr,
                            lhs: Box::new(x.clone()),
                            rhs: Box::new(PreHirExpr::Const(48, u64_ty.clone())),
                            ty: u64_ty.clone(),
                        }),
                    }),
                }),
                rhs: Box::new(PreHirExpr::Const(48, u64_ty.clone())),
                ty: u64_ty.clone(),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty.clone(),
                expr: Box::new(PreHirExpr::Cast {
                    ty: u16_ty,
                    expr: Box::new(x.clone()),
                }),
            }),
            ty: u64_ty.clone(),
        };
        assert!(recognize_wide_integer_recombine(&partial_width).is_none());

        // Signed inner cast `(u64)(i32)x` in low part sign-extends bit 31 and must be rejected.
        let signed_low = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: u32_ty.clone(),
                        expr: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Shr,
                            lhs: Box::new(x.clone()),
                            rhs: Box::new(PreHirExpr::Const(32, u64_ty.clone())),
                            ty: u64_ty.clone(),
                        }),
                    }),
                }),
                rhs: Box::new(PreHirExpr::Const(32, u64_ty.clone())),
                ty: u64_ty.clone(),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty.clone(),
                expr: Box::new(PreHirExpr::Cast {
                    ty: i32_ty,
                    expr: Box::new(x.clone()),
                }),
            }),
            ty: u64_ty.clone(),
        };
        assert!(recognize_wide_integer_recombine(&signed_low).is_none());

        // Signed `% (1 << 32)` can produce negative values and must not act as unsigned low part.
        let signed_mod_low = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: u32_ty,
                        expr: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Shr,
                            lhs: Box::new(x.clone()),
                            rhs: Box::new(PreHirExpr::Const(32, u64_ty.clone())),
                            ty: u64_ty.clone(),
                        }),
                    }),
                }),
                rhs: Box::new(PreHirExpr::Const(32, u64_ty.clone())),
                ty: u64_ty.clone(),
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Mod,
                lhs: Box::new(x),
                rhs: Box::new(PreHirExpr::Const(1_i64 << 32, i64_ty.clone())),
                ty: i64_ty,
            }),
            ty: u64_ty,
        };
        assert!(recognize_wide_integer_recombine(&signed_mod_low).is_none());
    }
}
