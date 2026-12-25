use super::util::*;
use crate::prelude::*;

/// `x - (x / d) * d` is `x % d`.
///
/// Compilers compute a remainder by a constant as the dividend minus the
/// quotient times the divisor, and after the quotient is recovered as `x / d`
/// that is what is left. In C's truncating arithmetic the two are the same
/// value for signed and unsigned operands alike. The dividend appears twice, so
/// it must be a pure expression, and both occurrences must be the same value at
/// the same width (they may differ by a cast, which does not change the bits).
pub fn recombine_remainder(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: minuend,
        rhs: product,
        ty: sub_ty,
    } = expr
    else {
        return None;
    };
    let NirType::Int { bits, .. } = *sub_ty else {
        return None;
    };
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Mul,
        lhs: left,
        rhs: right,
        ..
    } = strip_width_preserving_casts(product, bits)?
    else {
        return None;
    };
    let (quotient, factor) = [(left, right), (right, left)].into_iter().find(|(q, _)| {
        matches!(
            strip_width_preserving_casts(q, bits),
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Div,
                ..
            })
        )
    })?;
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Div,
        lhs: dividend,
        rhs: divisor,
        ty: div_ty,
    } = strip_width_preserving_casts(quotient, bits)?
    else {
        return None;
    };
    let (PreHirExpr::Const(d, _), PreHirExpr::Const(f, _)) = (
        strip_width_preserving_casts(divisor, bits)?,
        strip_width_preserving_casts(factor, bits)?,
    ) else {
        return None;
    };
    if d != f || *d <= 1 {
        return None;
    }
    let x = strip_width_preserving_casts(minuend, bits)?;
    if Some(x) != strip_width_preserving_casts(dividend, bits)
        || crate::cleanup::expr_has_side_effects(x)
    {
        return None;
    }
    // One bit width throughout, so the subtraction cannot see a different
    // number than the division did.
    let same_width = |t: &NirType| matches!(t, NirType::Int { bits: b, .. } if *b == bits);
    // A bare variable carries no type at this level; it is read at the width
    // of the node that holds it, which is the same for both occurrences. A
    // dividend whose type IS recorded must agree.
    let known_width_agrees = |t: &NirType| matches!(t, NirType::Unknown) || same_width(t);
    if !same_width(div_ty) || !known_width_agrees(&expr_type(x)) {
        return None;
    }
    let remainder = PreHirExpr::Binary {
        op: PreHirBinaryOp::Mod,
        lhs: dividend.clone(),
        rhs: divisor.clone(),
        ty: div_ty.clone(),
    };
    Some(if div_ty == sub_ty {
        remainder
    } else {
        PreHirExpr::Cast {
            ty: sub_ty.clone(),
            expr: Box::new(remainder),
        }
    })
}

fn strip_width_preserving_casts(mut expr: &PreHirExpr, expected_bits: u32) -> Option<&PreHirExpr> {
    while let PreHirExpr::Cast { ty, expr: inner } = expr {
        match ty {
            NirType::Int { bits, .. } if *bits >= expected_bits => expr = inner,
            _ => return None,
        }
    }
    Some(expr)
}

pub fn recognize_mod_div_power_of_two(expr: &PreHirExpr) -> Option<PreHirExpr> {
    normalize_signed_power_of_two_mod(expr)
        .or_else(|| normalize_signed_power_of_two_div(expr))
        .or_else(|| normalize_unsigned_power_of_two_mod(expr))
        .or_else(|| normalize_unsigned_power_of_two_div(expr))
        .or_else(|| collapse_cdq_style_signed_mod_div(expr))
}

/// Collapse CDQ/IDIV-style wide dividends: `((hi << k) | lo) % d` / `/ d`
/// when `hi` is a sign-fill of `lo` (SAR by k-1 or k).
///
/// Measured on x86 `cdq; idiv` remainder for signed `a % b` (gcd-class loops).
///
/// Sequential scan (not whole-block last-wins):
/// - bind `t → wide` only while `t` is live with that CDQ RHS;
/// - kill `t` on any reassign of `t`;
/// - kill entries whose free vars are redefined before the mod/div use.
pub fn collapse_cdq_signed_mod_in_stmts(stmts: &mut Vec<PreHirStmt>) -> bool {
    let address_taken = crate::analysis::defuse::collect_address_taken_locals(stmts);
    collapse_cdq_signed_mod_in_stmts_with_addr(stmts, &address_taken)
}

fn collapse_cdq_signed_mod_in_stmts_with_addr(
    stmts: &mut Vec<PreHirStmt>,
    address_taken: &crate::HashSet<String>,
) -> bool {
    let mut changed = false;
    // Live CDQ temps: name → (wide expr, free vars of wide).
    let mut live: crate::HashMap<String, (PreHirExpr, crate::HashSet<String>)> =
        crate::HashMap::default();

    for i in 0..stmts.len() {
        // Nested structures first (independent scopes).
        match &mut stmts[i] {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    address_taken,
                );
                // Conservative: control transfer may clobber linear live set.
                live.clear();
                continue;
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    address_taken,
                );
                changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    address_taken,
                );
                live.clear();
                continue;
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init_stmt) = init {
                    if let PreHirStmt::Block(b) = init_stmt.as_mut() {
                        changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(b),
                            address_taken,
                        );
                    }
                }
                if let Some(upd) = update {
                    if let PreHirStmt::Block(b) = upd.as_mut() {
                        changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(b),
                            address_taken,
                        );
                    }
                }
                changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    address_taken,
                );
                live.clear();
                continue;
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        address_taken,
                    );
                }
                changed |= collapse_cdq_signed_mod_in_stmts_with_addr(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    address_taken,
                );
                live.clear();
                continue;
            }
            // Another path can enter at a label with a different value in the
            // temporary, and a jump leaves the straight line the facts hold on.
            PreHirStmt::Label(_) | PreHirStmt::Goto(_) => {
                live.clear();
                continue;
            }
            _ => {}
        }

        // Invalidate live temps that read memory or address-taken locals when
        // this statement may write memory or call another function.
        if crate::cleanup::stmt_may_write_memory(&stmts[i]) {
            live.retain(|_k, (wide, frees)| {
                !crate::cleanup::expr_reads_memory(wide)
                    && !frees.iter().any(|v| address_taken.contains(v))
            });
        }

        // Kill live temps whose free vars are written by this stmt's LHS.
        if let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(written),
            ..
        } = &stmts[i]
        {
            let written = written.clone();
            live.retain(|_k, (_wide, frees)| !frees.contains(&written));
            // Kill the temp itself on any reassignment.
            live.remove(&written);
        }

        let PreHirStmt::Assign { lhs, rhs, .. } = &mut stmts[i] else {
            continue;
        };

        // Direct collapse: x = wide % d
        if let Some(collapsed) = collapse_cdq_style_signed_mod_div(rhs) {
            *rhs = collapsed;
            changed = true;
            // After collapse, if lhs is a name, it is not a CDQ wide temp.
            if let PreHirLValue::Var(name) = lhs {
                live.remove(name);
            }
            continue;
        }

        // Across temp: t = wide; …; x = t % d  (t still live, free vars not killed).
        if let PreHirExpr::Binary {
            op: bin_op @ (PreHirBinaryOp::Mod | PreHirBinaryOp::Div),
            lhs: mod_lhs,
            rhs: div,
            ty,
        } = rhs
        {
            if let PreHirExpr::Var(name) = mod_lhs.as_ref() {
                if let Some((wide, _frees)) = live.get(name) {
                    let candidate = PreHirExpr::Binary {
                        op: *bin_op,
                        lhs: Box::new(wide.clone()),
                        rhs: div.clone(),
                        ty: ty.clone(),
                    };
                    if let Some(collapsed) = collapse_cdq_style_signed_mod_div(&candidate) {
                        *rhs = collapsed;
                        changed = true;
                    }
                }
            }
        }

        // Bind or rebind after processing uses (so same-stmt x = t % d cannot
        // use a pure just bound on this line).
        if let PreHirLValue::Var(name) = lhs {
            if extract_cdq_low_from_wide_dividend(rhs).is_some() {
                let mut frees = crate::HashSet::default();
                collect_free_var_names(rhs, &mut frees);
                live.insert(name.clone(), (rhs.clone(), frees));
            } else {
                live.remove(name);
            }
        }
    }
    changed
}

fn collect_free_var_names(expr: &PreHirExpr, out: &mut crate::HashSet<String>) {
    match expr {
        PreHirExpr::Var(n) | PreHirExpr::AddressOfLocal(n) => {
            out.insert(n.clone());
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
        PreHirExpr::Unary { expr, .. } | PreHirExpr::Cast { expr, .. } => {
            collect_free_var_names(expr, out);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_free_var_names(lhs, out);
            collect_free_var_names(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_free_var_names(cond, out);
            collect_free_var_names(then_expr, out);
            collect_free_var_names(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args {
                collect_free_var_names(a, out);
            }
        }
        PreHirExpr::Load { ptr, .. }
        | PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. }
        | PreHirExpr::AggregateCopy { src: ptr, .. } => collect_free_var_names(ptr, out),
        PreHirExpr::Index { base, index, .. } => {
            collect_free_var_names(base, out);
            collect_free_var_names(index, out);
        }
    }
}
fn rhs_fits_signed_bits(rhs: &PreHirExpr, bits: u32) -> bool {
    match rhs {
        PreHirExpr::Const(c, _) => {
            if bits >= 64 {
                true
            } else {
                let min = -(1_i128 << (bits - 1));
                let max = (1_i128 << (bits - 1)) - 1;
                (min..=max).contains(&i128::from(*c))
            }
        }
        PreHirExpr::Cast {
            ty: NirType::Int { signed: true, .. },
            expr: inner,
        } => rhs_fits_signed_bits(inner, bits),
        PreHirExpr::Var(_) => true,
        _ => match expr_type(rhs) {
            NirType::Int { bits: rhs_bits, .. } => rhs_bits <= bits,
            NirType::Unknown => true,
            _ => false,
        },
    }
}

pub fn collapse_cdq_style_signed_mod_div(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary { op, lhs, rhs, ty } = expr else {
        return None;
    };
    if !matches!(op, PreHirBinaryOp::Mod | PreHirBinaryOp::Div) {
        return None;
    }
    if !matches!(ty, NirType::Int { signed: true, .. } | NirType::Unknown) {
        return None;
    }
    let (low, shift_amt) = extract_cdq_low_and_shift(lhs)?;
    // The dividend is as wide as the high half's shift says (`cdq`: 32,
    // `cqo`: 64); a bare variable carries no type at this level.
    let from_shift = if shift_amt >= 64 { 64 } else { 32 };
    let bits = match expr_type(&low) {
        NirType::Int { bits, .. } => bits.max(from_shift),
        _ => from_shift,
    };
    if bits == 0 || bits > 64 || !rhs_fits_signed_bits(rhs, bits) {
        return None;
    }
    let signed_ty = NirType::Int { bits, signed: true };
    Some(PreHirExpr::Binary {
        op: *op,
        lhs: Box::new(PreHirExpr::Cast {
            ty: signed_ty.clone(),
            expr: Box::new(low),
        }),
        rhs: Box::new(PreHirExpr::Cast {
            ty: signed_ty.clone(),
            expr: Box::new((**rhs).clone()),
        }),
        ty: signed_ty,
    })
}

fn extract_cdq_low_from_wide_dividend(expr: &PreHirExpr) -> Option<PreHirExpr> {
    extract_cdq_low_and_shift(expr).map(|(low, _)| low)
}

fn extract_cdq_low_and_shift(expr: &PreHirExpr) -> Option<(PreHirExpr, u32)> {
    let expr = strip_casts(expr);
    // (hi << k) | lo
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Or,
        lhs: or_lhs,
        rhs: or_rhs,
        ..
    } = expr
    else {
        return None;
    };
    let (hi_expr, shift_expr, low_expr) = match (or_lhs.as_ref(), or_rhs.as_ref()) {
        (
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: hi,
                rhs: shift,
                ..
            },
            low,
        ) => (hi.as_ref(), shift.as_ref(), low),
        (
            low,
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: hi,
                rhs: shift,
                ..
            },
        ) => (hi.as_ref(), shift.as_ref(), low),
        _ => return None,
    };
    let PreHirExpr::Const(shift_amt, _) = shift_expr else {
        return None;
    };
    if !(32..=64).contains(shift_amt) {
        return None;
    }
    let low = strip_casts(low_expr);
    // hi should be sign-related to low: SAR(low, …) or cast of SAR.
    let hi = strip_casts(hi_expr);
    if expr_is_sign_fill_of(&hi, &low, *shift_amt) {
        return Some((low, u32::try_from(*shift_amt).ok()?));
    }
    None
}

fn expr_is_sign_fill_of(hi: &PreHirExpr, low: &PreHirExpr, shift_amt: i64) -> bool {
    // Only arithmetic SAR is CDQ-class sign-fill. Logical Shr is not (negative
    // low logical high ≠ sign bits). Materialize emits Sar for SubPiece of
    // signed IntSExt; residual must match that and reject bare Shr.
    let hi = strip_casts(hi);
    match hi {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs,
            rhs: shift,
            ..
        } => {
            let PreHirExpr::Const(s, _) = shift.as_ref() else {
                return false;
            };
            let base = strip_casts(lhs.as_ref());
            let base_ok = base == *low
                || matches!(
                    &base,
                    PreHirExpr::Cast { expr, .. } if strip_casts(expr.as_ref()) == *low
                );
            let shift_ok = *s == shift_amt || *s == shift_amt - 1 || *s == 31 || *s == 63;
            base_ok && shift_ok
        }
        _ => false,
    }
}

pub fn recognize_compiler_runtime_division(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Call {
        target, args, ty, ..
    } = expr
    else {
        return None;
    };
    let (op, signed) = match target.as_str() {
        "__aeabi_uidiv" | "__aeabi_uidivmod" => (PreHirBinaryOp::Div, false),
        "__aeabi_idiv" | "__aeabi_idivmod" => (PreHirBinaryOp::Div, true),
        _ => return None,
    };
    if args.len() < 2 {
        return None;
    }
    let bits = match ty {
        NirType::Int { bits, .. } => *bits,
        _ => 32,
    };
    Some(PreHirExpr::Binary {
        op,
        lhs: Box::new(cast_runtime_div_arg(args[0].clone(), bits, signed)),
        rhs: Box::new(cast_runtime_div_arg(args[1].clone(), bits, signed)),
        ty: NirType::Int { bits, signed },
    })
}

fn cast_runtime_div_arg(expr: PreHirExpr, bits: u32, signed: bool) -> PreHirExpr {
    if !signed {
        return unsigned_dividend(&expr, bits);
    }
    let target_ty = NirType::Int { bits, signed };
    if expr_type(&expr) == target_ty {
        expr
    } else {
        PreHirExpr::Cast {
            ty: target_ty,
            expr: Box::new(expr),
        }
    }
}

/// An operand of an unsigned `/` or `%` that replaces a bit operation or a
/// runtime helper call.
///
/// `x & (2^k - 1)` and a logical `x >> k` do not depend on how `x` is typed,
/// but `%` and `/` do: lowering carries their signedness only in the operand
/// views (`PreHirBinaryOp::reads_operand_domain`), and C divides a signed
/// operand with truncation toward zero. Left bare, `x` declared `long long`
/// would print `x % 281474976710656`, which keeps the sign of a negative `x`
/// where the mask cleared it. The rewrite therefore states the unsigned view
/// even where the operand reads unsigned now: type recovery can still retype
/// the binding as signed, and C types an operator by its operands, not by its
/// node (`a | b` of two `long long` is one). Only a view or a constant already
/// says it. The printer drops a cast C does not need.
fn unsigned_dividend(lhs: &PreHirExpr, bits: u32) -> PreHirExpr {
    let unsigned = NirType::Int {
        bits,
        signed: false,
    };
    if matches!(lhs, PreHirExpr::Cast { ty, .. } | PreHirExpr::Const(_, ty) if *ty == unsigned) {
        return lhs.clone();
    }
    PreHirExpr::Cast {
        ty: unsigned,
        expr: Box::new(lhs.clone()),
    }
}

fn normalize_unsigned_power_of_two_mod(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::And,
        lhs,
        rhs,
        ty,
    } = expr
    else {
        return None;
    };
    let PreHirExpr::Const(
        mask,
        NirType::Int {
            bits,
            signed: false,
        },
    ) = rhs.as_ref()
    else {
        return None;
    };
    if !matches!(ty, NirType::Int { bits: tb, signed: false } if tb == bits)
        || matches!(expr_type(lhs), NirType::Int { bits: lb, .. } if lb > *bits)
    {
        return None;
    }
    if is_full_mask_const(rhs.as_ref(), &expr_type(lhs)) || *mask < 0 {
        return None;
    }
    let divisor = i128::from(*mask) + 1;
    if divisor <= 1
        || (divisor & (divisor - 1)) != 0
        || i64::try_from(divisor).is_err()
        || (*bits < 64 && divisor >= (1_i128 << *bits))
    {
        return None;
    }
    // Do not normalize `x & 1` to `x % 2` to preserve bitwise operations.
    if divisor == 2 {
        return None;
    }
    Some(PreHirExpr::Binary {
        op: PreHirBinaryOp::Mod,
        lhs: Box::new(unsigned_dividend(lhs, *bits)),
        rhs: Box::new(PreHirExpr::Const(
            divisor as i64,
            NirType::Int {
                bits: *bits,
                signed: false,
            },
        )),
        ty: NirType::Int {
            bits: *bits,
            signed: false,
        },
    })
}

fn normalize_unsigned_power_of_two_div(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shr,
        lhs,
        rhs,
        ty,
    } = expr
    else {
        return None;
    };
    let PreHirExpr::Const(shift_amount, _) = rhs.as_ref() else {
        return None;
    };
    let width = match ty {
        NirType::Int {
            bits,
            signed: false,
        } => *bits,
        _ => return None,
    };
    match expr_type(lhs) {
        NirType::Int {
            bits,
            signed: false,
        } if bits == width => {}
        NirType::Unknown => {}
        _ => return None,
    }
    if *shift_amount < 0 || *shift_amount >= i64::from(width) {
        return None;
    }
    if *shift_amount == i64::from(width.saturating_sub(1)) {
        return None;
    }
    if (*shift_amount as u32) * 2 >= width && *shift_amount % 8 == 0 {
        return None;
    }
    // The divisor is a constant of the operand's type, and `1 << 63` and up
    // have no positive one.
    if *shift_amount >= 63 {
        return None;
    }
    let divisor = 1_i64 << *shift_amount;
    // Do not normalize `x >> 1` to `x / 2` to preserve bitwise operations.
    if *shift_amount == 1 {
        return None;
    }
    Some(PreHirExpr::Binary {
        op: PreHirBinaryOp::Div,
        lhs: Box::new(unsigned_dividend(lhs, width)),
        rhs: Box::new(PreHirExpr::Const(
            divisor,
            NirType::Int {
                bits: width,
                signed: false,
            },
        )),
        ty: NirType::Int {
            bits: width,
            signed: false,
        },
    })
}

fn extract_signed_pow2_sign_bias<'a>(
    add_rhs: &'a PreHirExpr,
    shift_amount: i64,
) -> Option<(&'a PreHirExpr, i64, i64)> {
    let is_valid_sign_op = |op: PreHirBinaryOp| {
        op == PreHirBinaryOp::Sar || (op == PreHirBinaryOp::Shr && shift_amount == 1)
    };
    match add_rhs {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: and_lhs,
            rhs: and_rhs,
            ..
        } => {
            let PreHirExpr::Binary {
                op: sign_op,
                lhs: shr_lhs,
                rhs: shr_rhs,
                ..
            } = and_lhs.as_ref()
            else {
                return None;
            };
            if !is_valid_sign_op(*sign_op) {
                return None;
            }
            let PreHirExpr::Const(sign_shift, _) = shr_rhs.as_ref() else {
                return None;
            };
            let PreHirExpr::Const(mask, _) = and_rhs.as_ref() else {
                return None;
            };
            Some((shr_lhs.as_ref(), *sign_shift, *mask))
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs: mod_lhs,
            rhs: mod_rhs,
            ..
        } => {
            let PreHirExpr::Binary {
                op: sign_op,
                lhs: shr_lhs,
                rhs: shr_rhs,
                ..
            } = mod_lhs.as_ref()
            else {
                return None;
            };
            if !is_valid_sign_op(*sign_op) {
                return None;
            }
            let PreHirExpr::Const(sign_shift, _) = shr_rhs.as_ref() else {
                return None;
            };
            let PreHirExpr::Const(divisor, _) = mod_rhs.as_ref() else {
                return None;
            };
            Some((shr_lhs.as_ref(), *sign_shift, divisor.checked_sub(1)?))
        }
        _ => None,
    }
}

fn normalize_signed_power_of_two_mod(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs,
        rhs,
        ty,
    } = expr
    else {
        return None;
    };
    let NirType::Int { bits, signed: true } = *ty else {
        return None;
    };
    if bits < 2 || bits > 64 {
        return None;
    }
    let width = bits;
    if let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shl,
        lhs: shl_inner,
        rhs: shl_rhs,
        ..
    } = rhs.as_ref()
    {
        let PreHirExpr::Const(shift_amount, _) = shl_rhs.as_ref() else {
            return None;
        };
        if *shift_amount < 1 || *shift_amount >= i64::from(width - 1) {
            return None;
        }
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs: div_lhs,
            rhs: div_rhs,
            ..
        } = shl_inner.as_ref()
        else {
            return None;
        };
        let PreHirExpr::Const(divisor, _) = div_rhs.as_ref() else {
            return None;
        };
        if div_lhs.as_ref() == lhs.as_ref()
            && *divisor > 1
            && (*divisor & (*divisor - 1)) == 0
            && *divisor == (1_i64.checked_shl(*shift_amount as u32)?)
        {
            return Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Mod,
                lhs: lhs.clone(),
                rhs: Box::new(PreHirExpr::Const(
                    *divisor,
                    NirType::Int {
                        bits: width,
                        signed: true,
                    },
                )),
                ty: NirType::Int {
                    bits: width,
                    signed: true,
                },
            });
        }
    }
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Shl,
        lhs: shl_inner,
        rhs: shl_rhs,
        ..
    } = rhs.as_ref()
    else {
        return None;
    };
    let PreHirExpr::Const(shift_amount, _) = shl_rhs.as_ref() else {
        return None;
    };
    if *shift_amount < 1 || *shift_amount >= i64::from(width - 1) {
        return None;
    }
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sar,
        lhs: sar_inner,
        rhs: sar_rhs,
        ..
    } = shl_inner.as_ref()
    else {
        return None;
    };
    let PreHirExpr::Const(sar_shift, _) = sar_rhs.as_ref() else {
        return None;
    };
    if sar_shift != shift_amount {
        return None;
    }
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: add_lhs,
        rhs: add_rhs,
        ..
    } = sar_inner.as_ref()
    else {
        return None;
    };
    if add_lhs.as_ref() != lhs.as_ref() {
        return None;
    }
    let (sign_source, sign_shift, mask) =
        extract_signed_pow2_sign_bias(add_rhs.as_ref(), *shift_amount)?;
    if sign_source != lhs.as_ref() {
        return None;
    }

    let divisor = 1_i64.checked_shl(*shift_amount as u32)?;
    if sign_shift != i64::from(width - 1) || mask != divisor.checked_sub(1)? {
        return None;
    }

    Some(PreHirExpr::Binary {
        op: PreHirBinaryOp::Mod,
        lhs: lhs.clone(),
        rhs: Box::new(PreHirExpr::Const(
            divisor,
            NirType::Int {
                bits: width,
                signed: true,
            },
        )),
        ty: NirType::Int {
            bits: width,
            signed: true,
        },
    })
}

fn normalize_signed_power_of_two_div(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sar,
        lhs,
        rhs,
        ty,
    } = expr
    else {
        return None;
    };
    let NirType::Int { bits, signed: true } = *ty else {
        return None;
    };
    if bits < 2 || bits > 64 {
        return None;
    }
    let width = bits;
    let PreHirExpr::Const(shift_amount, _) = rhs.as_ref() else {
        return None;
    };
    if *shift_amount < 1 || *shift_amount >= i64::from(width - 1) {
        return None;
    }
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: add_lhs,
        rhs: add_rhs,
        ..
    } = lhs.as_ref()
    else {
        return None;
    };
    let (sign_source, sign_shift, mask) =
        extract_signed_pow2_sign_bias(add_rhs.as_ref(), *shift_amount)?;
    if sign_source != add_lhs.as_ref() && sign_source != add_rhs.as_ref() {
        return None;
    }
    let div_lhs = if sign_source == add_lhs.as_ref() {
        add_lhs.clone()
    } else {
        add_rhs.clone()
    };

    let divisor = 1_i64.checked_shl(*shift_amount as u32)?;
    if sign_shift != i64::from(width - 1) || mask != divisor.checked_sub(1)? {
        return None;
    }

    Some(PreHirExpr::Binary {
        op: PreHirBinaryOp::Div,
        lhs: div_lhs,
        rhs: Box::new(PreHirExpr::Const(
            divisor,
            NirType::Int {
                bits: width,
                signed: true,
            },
        )),
        ty: NirType::Int {
            bits: width,
            signed: true,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    #[test]
    fn recognizes_arm_eabi_unsigned_division_helper() {
        let expr = PreHirExpr::Call {
            origin: None,
            target: "__aeabi_uidiv".to_string(),
            args: vec![var("numerator"), var("denominator"), var("dead_r2")],
            ty: NirType::Unknown,
        };

        let normalized = recognize_compiler_runtime_division(&expr).expect("runtime div");

        assert_eq!(
            normalized,
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Div,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                    expr: Box::new(var("numerator")),
                }),
                rhs: Box::new(PreHirExpr::Cast {
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                    expr: Box::new(var("denominator")),
                }),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            }
        );
    }
}

#[cfg(test)]
mod cdq_tests {
    use super::*;

    fn i32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: true,
        }
    }
    fn u64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn cdq_wide(low_name: &str) -> PreHirExpr {
        let x = PreHirExpr::Var(low_name.into());
        let sar = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 64,
                    signed: true,
                },
                expr: Box::new(x.clone()),
            }),
            rhs: Box::new(PreHirExpr::Const(32, i32_ty())),
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
        };
        let hi = PreHirExpr::Cast {
            ty: u64_ty(),
            expr: Box::new(PreHirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(sar),
            }),
        };
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(hi),
                rhs: Box::new(PreHirExpr::Const(32, i32_ty())),
                ty: u64_ty(),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty(),
                expr: Box::new(x),
            }),
            ty: u64_ty(),
        }
    }

    fn mod_vars(lhs: PreHirExpr, rhs_name: &str) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs: Box::new(lhs),
            rhs: Box::new(PreHirExpr::Var(rhs_name.into())),
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
        }
    }

    #[test]
    fn collapse_cdq_style_mod_from_piece_or_pattern() {
        let expr = mod_vars(cdq_wide("param_10"), "param_18");
        let out = collapse_cdq_style_signed_mod_div(&expr).expect("collapse");
        match out {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Mod,
                lhs,
                rhs,
                ty: NirType::Int { signed: true, .. },
            } => {
                assert!(matches!(strip_casts(&lhs), PreHirExpr::Var(n) if n == "param_10"));
                assert!(matches!(strip_casts(&rhs), PreHirExpr::Var(n) if n == "param_18"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    fn cqo_wide(low_name: &str) -> PreHirExpr {
        // (hi << 64) | lo with hi = lo >>s 63: x86-64 `cqo; idiv`.
        let x = PreHirExpr::Var(low_name.into());
        let i64s = NirType::Int {
            bits: 64,
            signed: true,
        };
        let hi = PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(x.clone()),
            rhs: Box::new(PreHirExpr::Const(63, i32_ty())),
            ty: i64s,
        };
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(hi),
                rhs: Box::new(PreHirExpr::Const(64, i32_ty())),
                ty: NirType::Int {
                    bits: 128,
                    signed: false,
                },
            }),
            rhs: Box::new(x),
            ty: NirType::Int {
                bits: 128,
                signed: false,
            },
        }
    }

    #[test]
    fn a_64_bit_cqo_idiv_stays_64_bits_wide() {
        // `rax` has no recorded type at this level; the shift of 64 says it is
        // a 64-bit dividend, and truncating it to 32 changes the quotient.
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs: Box::new(cqo_wide("rax")),
            rhs: Box::new(PreHirExpr::Var("rcx".into())),
            ty: NirType::Int {
                bits: 128,
                signed: true,
            },
        };
        let out = collapse_cdq_style_signed_mod_div(&expr).expect("collapse");
        let PreHirExpr::Binary { ty, .. } = &out else {
            panic!("unexpected: {out:?}");
        };
        assert_eq!(
            *ty,
            NirType::Int {
                bits: 64,
                signed: true
            }
        );
    }

    #[test]
    fn a_cdq_dividend_does_not_survive_a_label() {
        // t = wide(a); L: x = t % d. Another path may enter L with a different
        // `t`, so `t` cannot be replaced by `a`'s low half after the label.
        let mut stmts = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("t".into()),
                rhs: cdq_wide("a"),
            },
            PreHirStmt::Label("L".into()),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".into()),
                rhs: mod_vars(PreHirExpr::Var("t".into()), "d"),
            },
        ];
        assert!(!collapse_cdq_signed_mod_in_stmts(&mut stmts));
        assert!(matches!(
            &stmts[2],
            PreHirStmt::Assign { rhs: PreHirExpr::Binary { lhs, .. }, .. }
                if matches!(lhs.as_ref(), PreHirExpr::Var(n) if n == "t")
        ));
    }

    #[test]
    fn stmt_collapse_adjacent_temp_fold() {
        // t = wide(a); x = t % d  →  x = (int)a % (int)d
        let mut stmts = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("t".into()),
                rhs: cdq_wide("a"),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".into()),
                rhs: mod_vars(PreHirExpr::Var("t".into()), "d"),
            },
        ];
        assert!(collapse_cdq_signed_mod_in_stmts(&mut stmts));
        match &stmts[1] {
            PreHirStmt::Assign {
                rhs:
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Mod,
                        lhs,
                        rhs,
                        ..
                    },
                ..
            } => {
                assert!(
                    matches!(strip_casts(lhs), PreHirExpr::Var(n) if n == "a"),
                    "expected low half a, got {lhs:?}"
                );
                assert!(matches!(strip_casts(rhs), PreHirExpr::Var(n) if n == "d"));
            }
            other => panic!("unexpected stmt: {other:?}"),
        }
    }

    #[test]
    fn stmt_collapse_multi_def_kill_does_not_mis_substitute() {
        // t = wide(a); x = t % d1; t = wide(b); y = t % d2
        // x must use a; y must use b (not last-wins for x).
        let mut stmts = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("t".into()),
                rhs: cdq_wide("a"),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".into()),
                rhs: mod_vars(PreHirExpr::Var("t".into()), "d1"),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("t".into()),
                rhs: cdq_wide("b"),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("y".into()),
                rhs: mod_vars(PreHirExpr::Var("t".into()), "d2"),
            },
        ];
        assert!(collapse_cdq_signed_mod_in_stmts(&mut stmts));
        let low_of = |stmt: &PreHirStmt| -> String {
            match stmt {
                PreHirStmt::Assign {
                    rhs:
                        PreHirExpr::Binary {
                            op: PreHirBinaryOp::Mod,
                            lhs,
                            ..
                        },
                    ..
                } => match strip_casts(lhs) {
                    PreHirExpr::Var(n) => n,
                    other => panic!("expected var low, got {other:?}"),
                },
                other => panic!("expected assign mod, got {other:?}"),
            }
        };
        assert_eq!(low_of(&stmts[1]), "a");
        assert_eq!(low_of(&stmts[3]), "b");
    }

    #[test]
    fn stmt_collapse_free_var_redef_kills_live_temp() {
        // t = wide(a); a = 0; x = t % d  → must NOT rewrite x to use new a.
        let mut stmts = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("t".into()),
                rhs: cdq_wide("a"),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("a".into()),
                rhs: PreHirExpr::Const(0, i32_ty()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".into()),
                rhs: mod_vars(PreHirExpr::Var("t".into()), "d"),
            },
        ];
        let _ = collapse_cdq_signed_mod_in_stmts(&mut stmts);
        // x should still be t % d (Var form), not (int)a % …
        match &stmts[2] {
            PreHirStmt::Assign {
                rhs:
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Mod,
                        lhs,
                        ..
                    },
                ..
            } => {
                assert!(
                    matches!(lhs.as_ref(), PreHirExpr::Var(n) if n == "t"),
                    "free-var redef must kill temp fold; got {lhs:?}"
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn logical_shr_is_not_cdq_sign_fill() {
        // ( (x >> 32 logical) << 32 | x ) % y must NOT collapse.
        let x = PreHirExpr::Var("x".into());
        let shr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty(),
                expr: Box::new(x.clone()),
            }),
            rhs: Box::new(PreHirExpr::Const(32, i32_ty())),
            ty: u64_ty(),
        };
        let wide = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(shr),
                rhs: Box::new(PreHirExpr::Const(32, i32_ty())),
                ty: u64_ty(),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty(),
                expr: Box::new(x),
            }),
            ty: u64_ty(),
        };
        let expr = mod_vars(wide, "y");
        assert!(
            collapse_cdq_style_signed_mod_div(&expr).is_none(),
            "logical Shr must not count as CDQ sign-fill"
        );
    }

    #[test]
    fn bare_copy_high_half_is_not_cdq_sign_fill() {
        // (copy(x) << 32 | x) % y — high is not SAR/SExt of x.
        let x = PreHirExpr::Var("x".into());
        let wide = PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(x.clone()),
                rhs: Box::new(PreHirExpr::Const(32, i32_ty())),
                ty: u64_ty(),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty(),
                expr: Box::new(x),
            }),
            ty: u64_ty(),
        };
        assert!(
            collapse_cdq_style_signed_mod_div(&mod_vars(wide, "y")).is_none(),
            "bare copy/var high half must not collapse as CDQ"
        );
    }
}

#[cfg(test)]
mod pr_review_regressions {
    use super::*;
}

#[cfg(test)]
mod remainder_tests {
    use super::*;

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }
    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }
    fn konst(v: i64, ty: NirType) -> PreHirExpr {
        PreHirExpr::Const(v, ty)
    }
    fn bin(op: PreHirBinaryOp, l: PreHirExpr, r: PreHirExpr, ty: NirType) -> PreHirExpr {
        PreHirExpr::Binary {
            op,
            lhs: Box::new(l),
            rhs: Box::new(r),
            ty,
        }
    }
    fn cast(ty: NirType, e: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Cast {
            ty,
            expr: Box::new(e),
        }
    }

    /// `x - (x / d) * d` with the dividend and the difference in `ty`.
    fn remainder_shape(x: PreHirExpr, ty: NirType, d: i64) -> PreHirExpr {
        bin(
            PreHirBinaryOp::Sub,
            x.clone(),
            bin(
                PreHirBinaryOp::Mul,
                bin(PreHirBinaryOp::Div, x, konst(d, ty.clone()), ty.clone()),
                konst(d, ty.clone()),
                ty.clone(),
            ),
            ty,
        )
    }

    #[test]
    fn dividend_minus_quotient_times_divisor_is_a_remainder() {
        for signed in [false, true] {
            let ty = int(64, signed);
            let found = recombine_remainder(&remainder_shape(var("sum2"), ty.clone(), 65521))
                .expect("sum2 % 65521");
            assert_eq!(
                found,
                bin(
                    PreHirBinaryOp::Mod,
                    var("sum2"),
                    konst(65521, ty.clone()),
                    ty
                )
            );
        }
    }

    #[test]
    fn a_cast_on_one_dividend_does_not_hide_the_remainder() {
        // `iVar13 - (uint)iVar13 / 70 * 70`: the divide is unsigned, the
        // minuend is the same 32 bits seen as signed.
        let u = int(32, false);
        let s = int(32, true);
        let shape = bin(
            PreHirBinaryOp::Sub,
            var("i"),
            bin(
                PreHirBinaryOp::Mul,
                bin(
                    PreHirBinaryOp::Div,
                    cast(u.clone(), var("i")),
                    konst(70, u.clone()),
                    u.clone(),
                ),
                konst(70, u.clone()),
                u.clone(),
            ),
            u.clone(),
        );
        let _ = s;
        let found = recombine_remainder(&shape).expect("(uint)i % 70");
        assert_eq!(
            found,
            bin(
                PreHirBinaryOp::Mod,
                cast(u.clone(), var("i")),
                konst(70, u.clone()),
                u
            )
        );
    }

    #[test]
    fn different_dividends_or_divisors_are_left_alone() {
        let ty = int(32, false);
        let mut other_dividend = remainder_shape(var("a"), ty.clone(), 10);
        if let PreHirExpr::Binary { lhs, .. } = &mut other_dividend {
            *lhs = Box::new(var("b"));
        }
        assert!(recombine_remainder(&other_dividend).is_none());

        let mut other_factor = remainder_shape(var("a"), ty.clone(), 10);
        if let PreHirExpr::Binary { rhs, .. } = &mut other_factor {
            if let PreHirExpr::Binary { rhs: factor, .. } = rhs.as_mut() {
                *factor = Box::new(konst(11, ty.clone()));
            }
        }
        assert!(recombine_remainder(&other_factor).is_none());
        // A call evaluated twice is not the same value.
        let call = PreHirExpr::Call {
            origin: None,
            target: "next".to_string(),
            args: vec![],
            ty: ty.clone(),
        };
        assert!(recombine_remainder(&remainder_shape(call, ty, 10)).is_none());
    }

    /// The identity itself, on every 8-bit pair: C's truncating `/` and `%`.
    #[test]
    fn the_identity_holds_for_every_8_bit_operand() {
        for d in 2..=127i16 {
            for x in -128..=127i16 {
                assert_eq!(x - (x / d) * d, x % d, "signed {x} {d}");
            }
            for x in 0..=255i16 {
                assert_eq!(x - (x / d) * d, x % d, "unsigned {x} {d}");
            }
        }
    }

    #[test]
    fn rejects_unsound_div_mod_and_cdq_edge_cases() {
        let u16_ty = int(16, false);
        let i32_ty = int(32, true);
        let u32_ty = int(32, false);
        let i64_ty = int(64, true);
        let u64_ty = int(64, false);

        // 1. recombine_remainder rejects narrowing casts.
        let narrowed = bin(
            PreHirBinaryOp::Sub,
            cast(u16_ty, var("x")),
            bin(
                PreHirBinaryOp::Mul,
                bin(
                    PreHirBinaryOp::Div,
                    var("x"),
                    konst(10, u32_ty.clone()),
                    u32_ty.clone(),
                ),
                konst(10, u32_ty.clone()),
                u32_ty.clone(),
            ),
            u32_ty.clone(),
        );
        assert!(recombine_remainder(&narrowed).is_none());

        // 2. normalize_unsigned_power_of_two_mod rejects width mismatches and 2^63 divisor overflow.
        let mismatched = bin(
            PreHirBinaryOp::And,
            bin(
                PreHirBinaryOp::Add,
                var("a"),
                konst(1, u64_ty.clone()),
                u64_ty.clone(),
            ),
            konst(0xffff_ffff, u32_ty.clone()),
            u64_ty.clone(),
        );
        assert!(normalize_unsigned_power_of_two_mod(&mismatched).is_none());

        let i64_min_div = bin(
            PreHirBinaryOp::And,
            var("a"),
            konst(0x7fff_ffff_ffff_ffff, u64_ty.clone()),
            u64_ty.clone(),
        );
        assert!(normalize_unsigned_power_of_two_mod(&i64_min_div).is_none());

        // 3. normalize_signed_power_of_two_div/mod rejects k=63 on 64-bit (no panic) and Shr when k>=2.
        let k63_div = bin(
            PreHirBinaryOp::Sar,
            bin(
                PreHirBinaryOp::Add,
                var("x"),
                bin(
                    PreHirBinaryOp::And,
                    bin(
                        PreHirBinaryOp::Sar,
                        var("x"),
                        konst(63, i64_ty.clone()),
                        i64_ty.clone(),
                    ),
                    konst(i64::MAX, i64_ty.clone()),
                    i64_ty.clone(),
                ),
                i64_ty.clone(),
            ),
            konst(63, i64_ty.clone()),
            i64_ty.clone(),
        );
        assert!(normalize_signed_power_of_two_div(&k63_div).is_none());

        let shr_div4 = bin(
            PreHirBinaryOp::Sar,
            bin(
                PreHirBinaryOp::Add,
                var("x"),
                bin(
                    PreHirBinaryOp::And,
                    bin(
                        PreHirBinaryOp::Shr,
                        var("x"),
                        konst(31, i32_ty.clone()),
                        u32_ty,
                    ),
                    konst(3, i32_ty.clone()),
                    i32_ty.clone(),
                ),
                i32_ty.clone(),
            ),
            konst(2, i32_ty.clone()),
            i32_ty.clone(),
        );
        assert!(normalize_signed_power_of_two_div(&shr_div4).is_none());

        // 4. collapse_cdq_style_signed_mod_div rejects unsigned result and out-of-range divisor.
        let cdq_dividend = bin(
            PreHirBinaryOp::Or,
            bin(
                PreHirBinaryOp::Shl,
                cast(
                    u64_ty.clone(),
                    bin(
                        PreHirBinaryOp::Sar,
                        var("a"),
                        konst(31, i32_ty.clone()),
                        i32_ty.clone(),
                    ),
                ),
                konst(32, u64_ty.clone()),
                u64_ty.clone(),
            ),
            cast(u64_ty.clone(), var("a")),
            u64_ty.clone(),
        );
        let unsigned_mod = bin(
            PreHirBinaryOp::Mod,
            cdq_dividend.clone(),
            konst(10, u64_ty.clone()),
            u64_ty,
        );
        assert!(collapse_cdq_style_signed_mod_div(&unsigned_mod).is_none());

        let wide_divisor = bin(
            PreHirBinaryOp::Mod,
            cdq_dividend.clone(),
            konst(0x1_0000_0001, i64_ty.clone()),
            i64_ty.clone(),
        );
        assert!(collapse_cdq_style_signed_mod_div(&wide_divisor).is_none());

        // 5. collapse_cdq_signed_mod_in_stmts invalidates Load-bearing temps across `*p = 1;`.
        let cdq_mem_dividend = bin(
            PreHirBinaryOp::Or,
            bin(
                PreHirBinaryOp::Shl,
                cast(
                    i64_ty.clone(),
                    bin(
                        PreHirBinaryOp::Sar,
                        PreHirExpr::Load {
                            ptr: Box::new(var("p")),
                            ty: i32_ty.clone(),
                        },
                        konst(31, i32_ty.clone()),
                        i32_ty.clone(),
                    ),
                ),
                konst(32, i64_ty.clone()),
                i64_ty.clone(),
            ),
            cast(
                i64_ty.clone(),
                PreHirExpr::Load {
                    ptr: Box::new(var("p")),
                    ty: i32_ty.clone(),
                },
            ),
            i64_ty.clone(),
        );
        let mut stmts = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("t".to_string()),
                rhs: cdq_mem_dividend,
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(var("p")),
                    ty: i32_ty.clone(),
                },
                rhs: konst(1, i32_ty),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("out".to_string()),
                rhs: bin(
                    PreHirBinaryOp::Mod,
                    var("t"),
                    konst(10, i64_ty.clone()),
                    i64_ty,
                ),
            },
        ];
        assert!(!collapse_cdq_signed_mod_in_stmts(&mut stmts));
    }

    /// The logical-shift sign bias `(x >>u (w-1)) & (2^k - 1)` adds only 0 or 1,
    /// so it corrects signed division by `2^k` only when `k == 1`. At `k == 63`
    /// on 64 bits the divisor `1 << 63` is `i64::MIN`, and `divisor - 1`
    /// overflowed (a debug panic) before the bias was even compared.
    #[test]
    fn signed_pow2_div_rejects_logical_shift_bias_at_k63() {
        let i32_ty = int(32, true);
        let u32_ty = int(32, false);
        let i64_ty = int(64, true);
        let u64_ty = int(64, false);
        // `(x + ((x >>u (width - 1)) & mask)) >> k`
        let div = |k: i64, width: i64, mask: i64, sty: &NirType, uty: &NirType| {
            bin(
                PreHirBinaryOp::Sar,
                bin(
                    PreHirBinaryOp::Add,
                    var("x"),
                    bin(
                        PreHirBinaryOp::And,
                        bin(
                            PreHirBinaryOp::Shr,
                            var("x"),
                            konst(width - 1, sty.clone()),
                            uty.clone(),
                        ),
                        konst(mask, sty.clone()),
                        sty.clone(),
                    ),
                    sty.clone(),
                ),
                konst(k, sty.clone()),
                sty.clone(),
            )
        };

        assert!(
            normalize_signed_power_of_two_div(&div(63, 64, i64::MAX, &i64_ty, &u64_ty)).is_none()
        );
        // Positive control: at `k == 1` the logical bias is the sign bit itself.
        assert!(normalize_signed_power_of_two_div(&div(1, 32, 1, &i32_ty, &u32_ty)).is_some());
    }

    /// `a | b` of two `long long` is one to C, whatever its node says, so a
    /// computed dividend needs the view as much as a bare variable does.
    #[test]
    fn a_computed_dividend_of_a_rewritten_division_is_viewed_unsigned() {
        let u64_ty = int(64, false);
        let u32_ty = int(32, false);
        let merged = bin(PreHirBinaryOp::Or, var("x"), var("y"), u64_ty.clone());
        let mask = bin(
            PreHirBinaryOp::And,
            merged.clone(),
            konst(15, u64_ty.clone()),
            u64_ty.clone(),
        );
        let PreHirExpr::Binary { lhs, .. } =
            recognize_mod_div_power_of_two(&mask).expect("mask is a remainder")
        else {
            panic!("mask must become %");
        };
        assert_eq!(*lhs, cast(u64_ty.clone(), merged.clone()));

        let shr = bin(
            PreHirBinaryOp::Shr,
            merged.clone(),
            konst(4, u32_ty.clone()),
            u64_ty.clone(),
        );
        let PreHirExpr::Binary { lhs, .. } =
            recognize_mod_div_power_of_two(&shr).expect("shift is a quotient")
        else {
            panic!("logical shift must become /");
        };
        assert_eq!(*lhs, cast(u64_ty.clone(), merged));

        // The runtime helpers' operands follow the same rule.
        let dividend = bin(PreHirBinaryOp::Add, var("x"), var("y"), u32_ty.clone());
        let call = PreHirExpr::Call {
            target: "__aeabi_uidiv".to_string(),
            args: vec![dividend.clone(), konst(7, u32_ty.clone())],
            ty: u32_ty.clone(),
            origin: Default::default(),
        };
        let PreHirExpr::Binary { lhs, rhs, .. } =
            recognize_compiler_runtime_division(&call).expect("a runtime division")
        else {
            panic!("the helper call must become /");
        };
        assert_eq!(*lhs, cast(u32_ty.clone(), dividend));
        assert_eq!(*rhs, konst(7, u32_ty));
    }

    /// The expression pipeline runs again over its own result, and a cast to
    /// the node type of its operand reads as an identity there. Under `/` and
    /// `%` it is the operand's domain and stays.
    #[test]
    fn a_later_normalization_keeps_the_unsigned_view_of_a_computed_dividend() {
        let u64_ty = int(64, false);
        let merged = bin(PreHirBinaryOp::Or, var("x"), var("y"), u64_ty.clone());
        let mut expr = bin(
            PreHirBinaryOp::And,
            merged.clone(),
            konst(15, u64_ty.clone()),
            u64_ty.clone(),
        );
        crate::pipeline::normalize_expr(&mut expr);
        crate::pipeline::normalize_expr(&mut expr);
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs,
            ..
        } = expr
        else {
            panic!("mask must become %: {expr:?}");
        };
        assert_eq!(*lhs, cast(u64_ty, merged));
    }

    /// `1 << 63` has no positive constant: it wraps to `i64::MIN`, which a
    /// 128-bit division reads as `2^128 - 2^63`, so bit 63 of a wide value
    /// printed as `x / -9223372036854775808`, always 0 or 1 of the wrong bit.
    #[test]
    fn a_wide_shift_by_sixty_three_stays_a_shift() {
        let u128_ty = int(128, false);
        let shift = |k: i64| {
            bin(
                PreHirBinaryOp::Shr,
                var("x"),
                konst(k, u128_ty.clone()),
                u128_ty.clone(),
            )
        };
        assert_eq!(normalize_unsigned_power_of_two_div(&shift(63)), None);
        // Positive control: the largest divisor that has a constant.
        assert!(normalize_unsigned_power_of_two_div(&shift(62)).is_some());
    }

    /// The machine computes `x & (2^k - 1)` and a logical `x >> k` on the
    /// bits; C's `%` and `/` read the operand's declared signedness. With a
    /// bare variable as the dividend, a later `long long` declaration turned
    /// `and rcx, 0xffffffffffff` into `x % 281474976710656`, which keeps the
    /// sign of a negative `x`. The rewritten dividend must carry the unsigned
    /// view itself.
    #[test]
    fn a_bit_operation_rewritten_as_division_reads_the_dividend_unsigned() {
        let u64_ty = int(64, false);
        let u32_ty = int(32, false);
        let mask48 = bin(
            PreHirBinaryOp::And,
            var("x"),
            konst(0xffff_ffff_ffff, u64_ty.clone()),
            u64_ty.clone(),
        );
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs,
            ..
        } = recognize_mod_div_power_of_two(&mask48).expect("mask is a remainder")
        else {
            panic!("mask must become %");
        };
        assert_eq!(*lhs, cast(u64_ty.clone(), var("x")));

        let shr = bin(
            PreHirBinaryOp::Shr,
            var("y"),
            konst(12, u32_ty.clone()),
            u32_ty.clone(),
        );
        let PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs,
            ..
        } = recognize_mod_div_power_of_two(&shr).expect("shift is a quotient")
        else {
            panic!("logical shift must become /");
        };
        assert_eq!(*lhs, cast(u32_ty.clone(), var("y")));

        // A dividend already read unsigned at the same width needs no view.
        let viewed = cast(u32_ty.clone(), var("z"));
        let mask = bin(
            PreHirBinaryOp::And,
            viewed.clone(),
            konst(0xff, u32_ty.clone()),
            u32_ty.clone(),
        );
        let PreHirExpr::Binary { lhs, .. } =
            recognize_mod_div_power_of_two(&mask).expect("mask is a remainder")
        else {
            panic!("mask must become %");
        };
        assert_eq!(*lhs, viewed);
    }
}
