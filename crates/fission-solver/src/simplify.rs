//! Word-level simplification of bitvector expressions before AIG lowering.
//!
//! The SMT-LIB reader and emulator sometimes build raw `SymExpr` operations
//! (for example the parser constructs `bvadd` nodes directly) that bypass the
//! folding `SymExpr::new_*` constructors. Lowering those trees builds gates for
//! identities and constants that can be removed at the word level first. The
//! rules here are local algebraic equivalences on equal-width 1..=64-bit
//! bitvectors; arrays, floating-point operations and variables are left
//! untouched so the array theory still sees the exact terms the script wrote.
//! A node that no rule changes borrows the original subtree instead of cloning
//! it.

use crate::ast::{Sort, SymExpr};

/// Simplify `expr`, returning a new tree only when a rule fired; `None` means
/// the input is already in simplified form.
pub(crate) fn simplify_opt(expr: &SymExpr) -> Option<Box<SymExpr>> {
    simplify_node(expr, 0)
}

/// Simplify a bitvector expression at the word level.
#[must_use]
pub fn simplify_expr(expr: &SymExpr) -> SymExpr {
    simplify_opt(expr)
        .map(|boxed| *boxed)
        .unwrap_or_else(|| expr.clone())
}

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn bv_const(value: u64, width: u32) -> SymExpr {
    SymExpr::Const {
        val: value & mask(width),
        size: width,
    }
}

fn equal_bv_width(a: &SymExpr, b: &SymExpr) -> Option<u32> {
    let Sort::BitVector(wa) = a.get_sort() else {
        return None;
    };
    let Sort::BitVector(wb) = b.get_sort() else {
        return None;
    };
    (wa == wb && (1..=64).contains(&wa)).then_some(wa)
}

fn width_is(expr: &SymExpr, width: u32) -> bool {
    matches!(expr.get_sort(), Sort::BitVector(w) if w == width)
}

fn const_value(expr: &SymExpr, width: u32) -> Option<u64> {
    match expr {
        SymExpr::Const { val, size } if *size == width => Some(*val & mask(width)),
        _ => None,
    }
}

fn const_any(expr: &SymExpr) -> Option<(u64, u32)> {
    match expr {
        SymExpr::Const { val, size } if (1..=64).contains(size) => {
            Some((*val & mask(*size), *size))
        }
        _ => None,
    }
}

fn signed(value: u64, width: u32) -> i128 {
    let value = i128::from(value & mask(width));
    let sign = 1i128 << (width - 1);
    if value & sign != 0 {
        value - (1i128 << width)
    } else {
        value
    }
}

fn binary(
    depth: usize,
    a: &SymExpr,
    b: &SymExpr,
    rule: fn(&SymExpr, &SymExpr) -> Option<SymExpr>,
    make: fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr,
) -> Option<Box<SymExpr>> {
    let ca = simplify_node(a, depth + 1);
    let cb = simplify_node(b, depth + 1);
    let ar = ca.as_deref().unwrap_or(a);
    let br = cb.as_deref().unwrap_or(b);
    if let Some(result) = rule(ar, br) {
        return Some(Box::new(result));
    }
    if ca.is_none() && cb.is_none() {
        return None;
    }
    Some(Box::new(make(
        Box::new(ca.map(|boxed| *boxed).unwrap_or_else(|| a.clone())),
        Box::new(cb.map(|boxed| *boxed).unwrap_or_else(|| b.clone())),
    )))
}

fn simplify_add(a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    if let (Some(va), Some(vb)) = (const_value(a, w), const_value(b, w)) {
        return Some(bv_const(va.wrapping_add(vb), w));
    }
    if const_value(a, w) == Some(0) {
        return Some(b.clone());
    }
    if const_value(b, w) == Some(0) {
        return Some(a.clone());
    }
    // Fold a constant into a nested sum: (x + c) + d -> x + (c + d).
    if let SymExpr::Add(x, y) = a {
        if width_is(x, w) && width_is(y, w) {
            if let (Some(c), Some(d)) = (const_value(y, w), const_value(b, w)) {
                let merged = c.wrapping_add(d) & mask(w);
                if merged == 0 {
                    return Some((**x).clone());
                }
                return Some(SymExpr::Add(x.clone(), Box::new(bv_const(merged, w))));
            }
        }
    }
    if let SymExpr::Add(x, y) = b {
        if width_is(x, w) && width_is(y, w) {
            if let (Some(c), Some(d)) = (const_value(x, w), const_value(a, w)) {
                let merged = c.wrapping_add(d) & mask(w);
                if merged == 0 {
                    return Some((**y).clone());
                }
                return Some(SymExpr::Add(y.clone(), Box::new(bv_const(merged, w))));
            }
        }
    }
    if let SymExpr::Sub(x, y) = a {
        if width_is(x, w) && width_is(y, w) && y.as_ref() == b {
            return Some((**x).clone());
        }
    }
    if let SymExpr::Sub(y, x) = b {
        if width_is(y, w) && width_is(x, w) && x.as_ref() == a {
            return Some((**y).clone());
        }
    }
    None
}

fn simplify_sub(a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    if let (Some(va), Some(vb)) = (const_value(a, w), const_value(b, w)) {
        return Some(bv_const(va.wrapping_sub(vb), w));
    }
    if const_value(b, w) == Some(0) {
        return Some(a.clone());
    }
    if a == b {
        return Some(bv_const(0, w));
    }
    if let SymExpr::Add(x, y) = a {
        if width_is(x, w) && width_is(y, w) {
            if y.as_ref() == b {
                return Some((**x).clone());
            }
            if x.as_ref() == b {
                return Some((**y).clone());
            }
            if let (Some(c), Some(d)) = (const_value(y, w), const_value(b, w)) {
                let merged = c.wrapping_sub(d) & mask(w);
                if merged == 0 {
                    return Some((**x).clone());
                }
                return Some(SymExpr::Add(x.clone(), Box::new(bv_const(merged, w))));
            }
        }
    }
    if let SymExpr::Sub(x, y) = a {
        if width_is(x, w) && width_is(y, w) {
            if let (Some(c), Some(d)) = (const_value(y, w), const_value(b, w)) {
                let merged = c.wrapping_add(d) & mask(w);
                if merged == 0 {
                    return Some((**x).clone());
                }
                return Some(SymExpr::Sub(x.clone(), Box::new(bv_const(merged, w))));
            }
        }
    }
    None
}

fn simplify_mul(a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    if let (Some(va), Some(vb)) = (const_value(a, w), const_value(b, w)) {
        return Some(bv_const(va.wrapping_mul(vb), w));
    }
    if const_value(a, w) == Some(0) || const_value(b, w) == Some(0) {
        return Some(bv_const(0, w));
    }
    if const_value(a, w) == Some(1) {
        return Some(b.clone());
    }
    if const_value(b, w) == Some(1) {
        return Some(a.clone());
    }
    None
}

fn simplify_and(a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    if let (Some(va), Some(vb)) = (const_value(a, w), const_value(b, w)) {
        return Some(bv_const(va & vb, w));
    }
    if const_value(a, w) == Some(0) || const_value(b, w) == Some(0) {
        return Some(bv_const(0, w));
    }
    if a == b {
        return Some(a.clone());
    }
    if const_value(a, w) == Some(mask(w)) {
        return Some(b.clone());
    }
    if const_value(b, w) == Some(mask(w)) {
        return Some(a.clone());
    }
    None
}

fn simplify_or(a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    if let (Some(va), Some(vb)) = (const_value(a, w), const_value(b, w)) {
        return Some(bv_const(va | vb, w));
    }
    if const_value(a, w) == Some(0) {
        return Some(b.clone());
    }
    if const_value(b, w) == Some(0) {
        return Some(a.clone());
    }
    if a == b {
        return Some(a.clone());
    }
    if const_value(a, w) == Some(mask(w)) || const_value(b, w) == Some(mask(w)) {
        return Some(bv_const(mask(w), w));
    }
    None
}

fn simplify_xor(a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    if let (Some(va), Some(vb)) = (const_value(a, w), const_value(b, w)) {
        return Some(bv_const(va ^ vb, w));
    }
    if const_value(a, w) == Some(0) {
        return Some(b.clone());
    }
    if const_value(b, w) == Some(0) {
        return Some(a.clone());
    }
    if a == b {
        return Some(bv_const(0, w));
    }
    let cancel = |outer: &SymExpr, other: &SymExpr| -> Option<SymExpr> {
        let SymExpr::Xor(x, y) = outer else {
            return None;
        };
        if !(width_is(x, w) && width_is(y, w)) {
            return None;
        }
        if y.as_ref() == other {
            return Some((**x).clone());
        }
        if x.as_ref() == other {
            return Some((**y).clone());
        }
        if let (Some(c), Some(d)) = (const_value(y, w), const_value(other, w)) {
            let merged = (c ^ d) & mask(w);
            if merged == 0 {
                return Some((**x).clone());
            }
            return Some(SymExpr::Xor(x.clone(), Box::new(bv_const(merged, w))));
        }
        if let (Some(c), Some(d)) = (const_value(x, w), const_value(other, w)) {
            let merged = (c ^ d) & mask(w);
            if merged == 0 {
                return Some((**y).clone());
            }
            return Some(SymExpr::Xor(y.clone(), Box::new(bv_const(merged, w))));
        }
        None
    };
    cancel(a, b).or_else(|| cancel(b, a))
}

#[derive(Clone, Copy)]
enum Shift {
    Left,
    LogicalRight,
    ArithmeticRight,
}

fn simplify_shift(kind: Shift, a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    let amount = const_value(b, w);
    if let (Some(value), Some(amount)) = (const_value(a, w), amount) {
        let result = match kind {
            Shift::Left => {
                if amount >= u64::from(w) {
                    0
                } else {
                    value.wrapping_shl(amount as u32)
                }
            }
            Shift::LogicalRight => {
                if amount >= u64::from(w) {
                    0
                } else {
                    value >> amount
                }
            }
            Shift::ArithmeticRight => {
                let sign_extended = signed(value, w);
                if amount >= u64::from(w) {
                    if sign_extended < 0 {
                        mask(w)
                    } else {
                        0
                    }
                } else {
                    (sign_extended >> (amount as u32)) as u64
                }
            }
        };
        return Some(bv_const(result, w));
    }
    if amount == Some(0) {
        return Some(a.clone());
    }
    match kind {
        Shift::Left | Shift::LogicalRight if amount.is_some_and(|v| v >= u64::from(w)) => {
            Some(bv_const(0, w))
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum Compare {
    Eq,
    Neq,
    Ult,
    Ule,
    Slt,
    Sle,
    Sgt,
}

fn simplify_compare(kind: Compare, a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let w = equal_bv_width(a, b)?;
    if let (Some(va), Some(vb)) = (const_value(a, w), const_value(b, w)) {
        let truth = match kind {
            Compare::Eq => va == vb,
            Compare::Neq => va != vb,
            Compare::Ult => va < vb,
            Compare::Ule => va <= vb,
            Compare::Slt => signed(va, w) < signed(vb, w),
            Compare::Sle => signed(va, w) <= signed(vb, w),
            Compare::Sgt => signed(va, w) > signed(vb, w),
        };
        return Some(SymExpr::Const {
            val: u64::from(truth),
            size: 1,
        });
    }
    if a == b && width_is(a, w) && width_is(b, w) {
        let truth = matches!(kind, Compare::Eq | Compare::Ule | Compare::Sle);
        return Some(SymExpr::Const {
            val: u64::from(truth),
            size: 1,
        });
    }
    None
}

fn simplify_concat(a: &SymExpr, b: &SymExpr) -> Option<SymExpr> {
    let (va, wa) = const_any(a)?;
    let (vb, wb) = const_any(b)?;
    let width = wa.checked_add(wb)?;
    if width > 64 {
        return None;
    }
    Some(bv_const((va << wb) | vb, width))
}

fn apply_extract(inner: &SymExpr, lsb: u32, size: u32) -> Option<SymExpr> {
    if size == 0 {
        return None;
    }
    let end = lsb.checked_add(size)?;
    let source_width = inner.get_bit_width();
    if end > source_width {
        return None;
    }
    if lsb == 0 && size == source_width {
        return Some(inner.clone());
    }
    if let SymExpr::Const { val, size: source } = inner {
        if *source <= 64 {
            return Some(bv_const(val >> lsb, size));
        }
    }
    if let SymExpr::Extract {
        expr: deeper,
        lsb: inner_lsb,
        size: inner_size,
    } = inner
    {
        if end <= *inner_size {
            let new_lsb = inner_lsb.checked_add(lsb)?;
            if let Some(result) = apply_extract(deeper, new_lsb, size) {
                return Some(result);
            }
            return Some(SymExpr::Extract {
                expr: deeper.clone(),
                lsb: new_lsb,
                size,
            });
        }
    }
    if let SymExpr::Concat(high, low) = inner {
        let low_width = low.get_bit_width();
        if lsb >= low_width {
            let new_lsb = lsb - low_width;
            if new_lsb.checked_add(size)? <= high.get_bit_width() {
                if let Some(result) = apply_extract(high, new_lsb, size) {
                    return Some(result);
                }
                return Some(SymExpr::Extract {
                    expr: high.clone(),
                    lsb: new_lsb,
                    size,
                });
            }
        } else if end <= low_width {
            if let Some(result) = apply_extract(low, lsb, size) {
                return Some(result);
            }
            return Some(SymExpr::Extract {
                expr: low.clone(),
                lsb,
                size,
            });
        }
    }
    None
}

fn simplify_node(expr: &SymExpr, depth: usize) -> Option<Box<SymExpr>> {
    // Lowering and validation are iterative for very deep chains; keep this
    // optional rewrite from consuming a small caller stack or cloning a deep
    // unchanged subtree just to cross it.
    if depth >= 64 {
        return None;
    }
    match expr {
        SymExpr::Const { .. }
        | SymExpr::Var { .. }
        // Keep array terms and floating-point operations intact: the array
        // theory and FP lowering have their own exact term identities.
        | SymExpr::ArraySelect { .. }
        | SymExpr::ArrayStore { .. }
        | SymExpr::FAdd(..)
        | SymExpr::FSub(..)
        | SymExpr::FMul(..)
        | SymExpr::FDiv(..)
        | SymExpr::FNeg(..)
        | SymExpr::FAbs(..)
        | SymExpr::FSqrt(..)
        | SymExpr::FEq(..)
        | SymExpr::FNeq(..)
        | SymExpr::FLt(..)
        | SymExpr::FLe(..)
        | SymExpr::FIsNan(..)
        | SymExpr::FConvert { .. }
        | SymExpr::FpEval { .. }
        | SymExpr::FpBitcast { .. } => None,
        SymExpr::Add(a, b) => binary(depth, a, b, simplify_add, SymExpr::Add),
        SymExpr::Sub(a, b) => binary(depth, a, b, simplify_sub, SymExpr::Sub),
        SymExpr::Mul(a, b) => binary(depth, a, b, simplify_mul, SymExpr::Mul),
        SymExpr::And(a, b) => binary(depth, a, b, simplify_and, SymExpr::And),
        SymExpr::Or(a, b) => binary(depth, a, b, simplify_or, SymExpr::Or),
        SymExpr::Xor(a, b) => binary(depth, a, b, simplify_xor, SymExpr::Xor),
        SymExpr::Shl(a, b) => binary(
            depth,
            a,
            b,
            |a, b| simplify_shift(Shift::Left, a, b),
            SymExpr::Shl,
        ),
        SymExpr::Lshr(a, b) => binary(
            depth,
            a,
            b,
            |a, b| simplify_shift(Shift::LogicalRight, a, b),
            SymExpr::Lshr,
        ),
        SymExpr::Ashr(a, b) => binary(
            depth,
            a,
            b,
            |a, b| simplify_shift(Shift::ArithmeticRight, a, b),
            SymExpr::Ashr,
        ),
        SymExpr::Eq(a, b) => binary(depth, a, b, |a, b| simplify_compare(Compare::Eq, a, b), SymExpr::Eq),
        SymExpr::Neq(a, b) => {
            binary(depth, a, b, |a, b| simplify_compare(Compare::Neq, a, b), SymExpr::Neq)
        }
        SymExpr::Ult(a, b) => {
            binary(depth, a, b, |a, b| simplify_compare(Compare::Ult, a, b), SymExpr::Ult)
        }
        SymExpr::Ule(a, b) => {
            binary(depth, a, b, |a, b| simplify_compare(Compare::Ule, a, b), SymExpr::Ule)
        }
        SymExpr::Slt(a, b) => {
            binary(depth, a, b, |a, b| simplify_compare(Compare::Slt, a, b), SymExpr::Slt)
        }
        SymExpr::Sle(a, b) => {
            binary(depth, a, b, |a, b| simplify_compare(Compare::Sle, a, b), SymExpr::Sle)
        }
        SymExpr::Sgt(a, b) => {
            binary(depth, a, b, |a, b| simplify_compare(Compare::Sgt, a, b), SymExpr::Sgt)
        }
        SymExpr::Udiv(..)
        | SymExpr::Urem(..)
        | SymExpr::Sdiv(..)
        | SymExpr::Srem(..)
        | SymExpr::Smod(..) => None,
        SymExpr::Concat(a, b) => binary(depth, a, b, simplify_concat, SymExpr::Concat),
        SymExpr::Extract {
            expr: inner,
            lsb,
            size,
        } => {
            let changed = simplify_node(inner, depth + 1);
            let inner_ref = changed.as_deref().unwrap_or(inner.as_ref());
            if let Some(result) = apply_extract(inner_ref, *lsb, *size) {
                return Some(Box::new(result));
            }
            changed.map(|inner| {
                Box::new(SymExpr::Extract {
                    expr: inner,
                    lsb: *lsb,
                    size: *size,
                })
            })
        }
        SymExpr::Ite { cond, t, f } => {
            let cc = simplify_node(cond, depth + 1);
            let ct = simplify_node(t, depth + 1);
            let cf = simplify_node(f, depth + 1);
            let cr = cc.as_deref().unwrap_or(cond.as_ref());
            let tr = ct.as_deref().unwrap_or(t.as_ref());
            let fr = cf.as_deref().unwrap_or(f.as_ref());
            if let Some(bit) = const_value(cr, 1) {
                return Some(Box::new(if bit & 1 == 1 {
                    tr.clone()
                } else {
                    fr.clone()
                }));
            }
            if tr == fr {
                return Some(Box::new(tr.clone()));
            }
            if width_is(cr, 1) {
                if let (Some(1), Some(0)) = (const_value(tr, 1), const_value(fr, 1)) {
                    return Some(Box::new(cr.clone()));
                }
                if let (Some(0), Some(1)) = (const_value(tr, 1), const_value(fr, 1)) {
                    return Some(Box::new(SymExpr::new_not(cr.clone())));
                }
            }
            if cc.is_none() && ct.is_none() && cf.is_none() {
                return None;
            }
            Some(Box::new(SymExpr::Ite {
                cond: cc.unwrap_or_else(|| Box::new(cond.as_ref().clone())),
                t: ct.unwrap_or_else(|| Box::new(t.as_ref().clone())),
                f: cf.unwrap_or_else(|| Box::new(f.as_ref().clone())),
            }))
        }
    }
}
