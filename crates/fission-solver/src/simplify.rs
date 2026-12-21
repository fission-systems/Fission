//! Word-level simplification of bitvector expressions before AIG lowering.
//!
//! The SMT-LIB reader and emulator sometimes build raw `SymExpr` operations
//! (for example the parser constructs `bvadd` nodes directly) that bypass the
//! folding `SymExpr::new_*` constructors. Lowering those trees builds gates for
//! identities and constants that can be removed at the word level first. The
//! rules here are local algebraic equivalences on equal-width 1..=64-bit
//! bitvectors; they operate on the persistent hash-consed expression DAG owned
//! by [`crate::aig::AigManager`], so structural equality is node-id equality
//! and rewritten results are interned once and reused across calls.
//!
//! Array and floating-point operation nodes are never rewritten. Pure BV
//! children inside a larger term are still canonicalized, which preserves the
//! term's meaning while sharing the same canonical node with the rest of the
//! query.

use crate::aig::AigManager;
use crate::ast::Sort;
use crate::expr_dag::ExprDag;
use crate::validate::{DagNodeId, DagOp};

/// Maximum boundary hops when flattening nested extract/concat nodes. A DAG
/// node's width is at most 64 bits here, and local slices collapse quickly;
/// exceeding the bound just leaves the outer extract unchanged.
const MAX_EXTRACT_HOPS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BinaryConstOp {
    Add,
    Sub,
    Xor,
}

/// Result of a local DAG rewrite. `Existing` returns a canonical node that is
/// already in the DAG; `Const` and `BinaryConst` are interned by the caller;
/// `Extract` is a flattened slice over a canonical child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rewrite {
    Existing(DagNodeId),
    Const {
        val: u64,
        size: u32,
    },
    BinaryConst {
        op: BinaryConstOp,
        var: DagNodeId,
        value: u64,
        width: u32,
    },
    Extract {
        expr: DagNodeId,
        lsb: u32,
        size: u32,
    },
}

/// Simplify a bitvector expression at the word level.
#[must_use]
pub fn simplify_expr(expr: &crate::ast::SymExpr) -> crate::ast::SymExpr {
    let mut aig = AigManager::new();
    match aig.intern_simplified_root(expr) {
        Ok(root) => aig
            .materialize_dag_root(root)
            .unwrap_or_else(|| crate::aig::clone_sym_expr_iterative(expr)),
        Err(_) => crate::aig::clone_sym_expr_iterative(expr),
    }
}

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn bv_const(val: u64, size: u32) -> Rewrite {
    Rewrite::Const {
        val: val & mask(size),
        size,
    }
}

fn pure_width(dag: &ExprDag, id: DagNodeId) -> Option<u32> {
    let node = dag.node(id);
    if !node.is_pure_bv {
        return None;
    }
    match node.sort {
        Sort::BitVector(width) if (1..=64).contains(&width) => Some(width),
        _ => None,
    }
}

fn width_is(dag: &ExprDag, id: DagNodeId, width: u32) -> bool {
    pure_width(dag, id) == Some(width)
}

fn equal_bv_width(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<u32> {
    let wa = pure_width(dag, a)?;
    let wb = pure_width(dag, b)?;
    (wa == wb).then_some(wa)
}

fn const_any(dag: &ExprDag, id: DagNodeId) -> Option<(u64, u32)> {
    match dag.op(id) {
        DagOp::Const { val, size } if (1..=64).contains(size) => Some((*val & mask(*size), *size)),
        _ => None,
    }
}

fn const_value(dag: &ExprDag, id: DagNodeId, width: u32) -> Option<u64> {
    const_any(dag, id)
        .filter(|&(_, size)| size == width)
        .map(|(val, _)| val)
}

fn as_add(dag: &ExprDag, id: DagNodeId) -> Option<(DagNodeId, DagNodeId)> {
    match dag.op(id) {
        DagOp::Add(a, b) => Some((*a, *b)),
        _ => None,
    }
}

fn as_sub(dag: &ExprDag, id: DagNodeId) -> Option<(DagNodeId, DagNodeId)> {
    match dag.op(id) {
        DagOp::Sub(a, b) => Some((*a, *b)),
        _ => None,
    }
}

fn as_xor(dag: &ExprDag, id: DagNodeId) -> Option<(DagNodeId, DagNodeId)> {
    match dag.op(id) {
        DagOp::Xor(a, b) => Some((*a, *b)),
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

fn simplify_add(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    if let (Some(va), Some(vb)) = (const_value(dag, a, w), const_value(dag, b, w)) {
        return Some(bv_const(va.wrapping_add(vb), w));
    }
    if const_value(dag, a, w) == Some(0) {
        return Some(Rewrite::Existing(b));
    }
    if const_value(dag, b, w) == Some(0) {
        return Some(Rewrite::Existing(a));
    }
    // Fold a constant into a nested sum: (x + c) + d -> x + (c + d).
    if let Some((x, y)) = as_add(dag, a) {
        if width_is(dag, x, w) && width_is(dag, y, w) {
            if let (Some(c), Some(d)) = (const_value(dag, y, w), const_value(dag, b, w)) {
                let merged = c.wrapping_add(d) & mask(w);
                if merged == 0 {
                    return Some(Rewrite::Existing(x));
                }
                return Some(Rewrite::BinaryConst {
                    op: BinaryConstOp::Add,
                    var: x,
                    value: merged,
                    width: w,
                });
            }
        }
    }
    if let Some((x, y)) = as_add(dag, b) {
        if width_is(dag, x, w) && width_is(dag, y, w) {
            if let (Some(c), Some(d)) = (const_value(dag, x, w), const_value(dag, a, w)) {
                let merged = c.wrapping_add(d) & mask(w);
                if merged == 0 {
                    return Some(Rewrite::Existing(y));
                }
                return Some(Rewrite::BinaryConst {
                    op: BinaryConstOp::Add,
                    var: y,
                    value: merged,
                    width: w,
                });
            }
        }
    }
    if let Some((x, y)) = as_sub(dag, a) {
        if width_is(dag, x, w) && width_is(dag, y, w) && y == b {
            return Some(Rewrite::Existing(x));
        }
    }
    if let Some((y, x)) = as_sub(dag, b) {
        if width_is(dag, y, w) && width_is(dag, x, w) && x == a {
            return Some(Rewrite::Existing(y));
        }
    }
    None
}

fn simplify_sub(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    if let (Some(va), Some(vb)) = (const_value(dag, a, w), const_value(dag, b, w)) {
        return Some(bv_const(va.wrapping_sub(vb), w));
    }
    if const_value(dag, b, w) == Some(0) {
        return Some(Rewrite::Existing(a));
    }
    if a == b {
        return Some(bv_const(0, w));
    }
    if let Some((x, y)) = as_add(dag, a) {
        if width_is(dag, x, w) && width_is(dag, y, w) {
            if y == b {
                return Some(Rewrite::Existing(x));
            }
            if x == b {
                return Some(Rewrite::Existing(y));
            }
            if let (Some(c), Some(d)) = (const_value(dag, y, w), const_value(dag, b, w)) {
                let merged = c.wrapping_sub(d) & mask(w);
                if merged == 0 {
                    return Some(Rewrite::Existing(x));
                }
                return Some(Rewrite::BinaryConst {
                    op: BinaryConstOp::Add,
                    var: x,
                    value: merged,
                    width: w,
                });
            }
        }
    }
    if let Some((x, y)) = as_sub(dag, a) {
        if width_is(dag, x, w) && width_is(dag, y, w) {
            if let (Some(c), Some(d)) = (const_value(dag, y, w), const_value(dag, b, w)) {
                let merged = c.wrapping_add(d) & mask(w);
                if merged == 0 {
                    return Some(Rewrite::Existing(x));
                }
                return Some(Rewrite::BinaryConst {
                    op: BinaryConstOp::Sub,
                    var: x,
                    value: merged,
                    width: w,
                });
            }
        }
    }
    None
}

fn simplify_mul(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    if let (Some(va), Some(vb)) = (const_value(dag, a, w), const_value(dag, b, w)) {
        return Some(bv_const(va.wrapping_mul(vb), w));
    }
    if const_value(dag, a, w) == Some(0) || const_value(dag, b, w) == Some(0) {
        return Some(bv_const(0, w));
    }
    if const_value(dag, a, w) == Some(1) {
        return Some(Rewrite::Existing(b));
    }
    if const_value(dag, b, w) == Some(1) {
        return Some(Rewrite::Existing(a));
    }
    None
}

fn simplify_and(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    if let (Some(va), Some(vb)) = (const_value(dag, a, w), const_value(dag, b, w)) {
        return Some(bv_const(va & vb, w));
    }
    if const_value(dag, a, w) == Some(0) || const_value(dag, b, w) == Some(0) {
        return Some(bv_const(0, w));
    }
    if a == b {
        return Some(Rewrite::Existing(a));
    }
    if const_value(dag, a, w) == Some(mask(w)) {
        return Some(Rewrite::Existing(b));
    }
    if const_value(dag, b, w) == Some(mask(w)) {
        return Some(Rewrite::Existing(a));
    }
    None
}

fn simplify_or(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    if let (Some(va), Some(vb)) = (const_value(dag, a, w), const_value(dag, b, w)) {
        return Some(bv_const(va | vb, w));
    }
    if const_value(dag, a, w) == Some(0) {
        return Some(Rewrite::Existing(b));
    }
    if const_value(dag, b, w) == Some(0) {
        return Some(Rewrite::Existing(a));
    }
    if a == b {
        return Some(Rewrite::Existing(a));
    }
    if const_value(dag, a, w) == Some(mask(w)) || const_value(dag, b, w) == Some(mask(w)) {
        return Some(bv_const(mask(w), w));
    }
    None
}

fn cancel_xor(dag: &ExprDag, outer: DagNodeId, other: DagNodeId, w: u32) -> Option<Rewrite> {
    let (x, y) = as_xor(dag, outer)?;
    if !(width_is(dag, x, w) && width_is(dag, y, w)) {
        return None;
    }
    if y == other {
        return Some(Rewrite::Existing(x));
    }
    if x == other {
        return Some(Rewrite::Existing(y));
    }
    if let (Some(c), Some(d)) = (const_value(dag, y, w), const_value(dag, other, w)) {
        let merged = (c ^ d) & mask(w);
        if merged == 0 {
            return Some(Rewrite::Existing(x));
        }
        return Some(Rewrite::BinaryConst {
            op: BinaryConstOp::Xor,
            var: x,
            value: merged,
            width: w,
        });
    }
    if let (Some(c), Some(d)) = (const_value(dag, x, w), const_value(dag, other, w)) {
        let merged = (c ^ d) & mask(w);
        if merged == 0 {
            return Some(Rewrite::Existing(y));
        }
        return Some(Rewrite::BinaryConst {
            op: BinaryConstOp::Xor,
            var: y,
            value: merged,
            width: w,
        });
    }
    None
}

fn simplify_xor(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    if let (Some(va), Some(vb)) = (const_value(dag, a, w), const_value(dag, b, w)) {
        return Some(bv_const(va ^ vb, w));
    }
    if const_value(dag, a, w) == Some(0) {
        return Some(Rewrite::Existing(b));
    }
    if const_value(dag, b, w) == Some(0) {
        return Some(Rewrite::Existing(a));
    }
    if a == b {
        return Some(bv_const(0, w));
    }
    cancel_xor(dag, a, b, w).or_else(|| cancel_xor(dag, b, a, w))
}

/// XOR `var` with a literal value without requiring that constant already be
/// interned as a DAG node (used for inverting an `ite` condition).
fn xor_with_const(dag: &ExprDag, var: DagNodeId, value: u64, width: u32) -> Rewrite {
    let value = value & mask(width);
    if let Some((c, size)) = const_any(dag, var) {
        if size == width {
            return bv_const(c ^ value, width);
        }
    }
    if value == 0 {
        return Rewrite::Existing(var);
    }
    if let Some((x, y)) = as_xor(dag, var) {
        if width_is(dag, x, width) && width_is(dag, y, width) {
            if let Some(c) = const_value(dag, y, width) {
                let merged = (c ^ value) & mask(width);
                if merged == 0 {
                    return Rewrite::Existing(x);
                }
                return Rewrite::BinaryConst {
                    op: BinaryConstOp::Xor,
                    var: x,
                    value: merged,
                    width,
                };
            }
            if let Some(c) = const_value(dag, x, width) {
                let merged = (c ^ value) & mask(width);
                if merged == 0 {
                    return Rewrite::Existing(y);
                }
                return Rewrite::BinaryConst {
                    op: BinaryConstOp::Xor,
                    var: y,
                    value: merged,
                    width,
                };
            }
        }
    }
    Rewrite::BinaryConst {
        op: BinaryConstOp::Xor,
        var,
        value,
        width,
    }
}

#[derive(Clone, Copy)]
enum Shift {
    Left,
    LogicalRight,
    ArithmeticRight,
}

fn simplify_shift(dag: &ExprDag, kind: Shift, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    let amount = const_value(dag, b, w);
    if let (Some(value), Some(amount)) = (const_value(dag, a, w), amount) {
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
        return Some(Rewrite::Existing(a));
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

fn simplify_compare(dag: &ExprDag, kind: Compare, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let w = equal_bv_width(dag, a, b)?;
    if let (Some(va), Some(vb)) = (const_value(dag, a, w), const_value(dag, b, w)) {
        let truth = match kind {
            Compare::Eq => va == vb,
            Compare::Neq => va != vb,
            Compare::Ult => va < vb,
            Compare::Ule => va <= vb,
            Compare::Slt => signed(va, w) < signed(vb, w),
            Compare::Sle => signed(va, w) <= signed(vb, w),
            Compare::Sgt => signed(va, w) > signed(vb, w),
        };
        return Some(bv_const(u64::from(truth), 1));
    }
    if a == b && width_is(dag, a, w) && width_is(dag, b, w) {
        let truth = matches!(kind, Compare::Eq | Compare::Ule | Compare::Sle);
        return Some(bv_const(u64::from(truth), 1));
    }
    None
}

fn simplify_concat(dag: &ExprDag, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let (va, wa) = const_any(dag, a)?;
    let (vb, wb) = const_any(dag, b)?;
    let width = wa.checked_add(wb)?;
    if width > 64 {
        return None;
    }
    Some(bv_const((va << wb) | vb, width))
}

fn apply_extract(dag: &ExprDag, inner: DagNodeId, lsb: u32, size: u32) -> Option<Rewrite> {
    let mut current = inner;
    let mut cur_lsb = lsb;
    let mut flattened = false;
    for _ in 0..MAX_EXTRACT_HOPS {
        let source_width = pure_width(dag, current)?;
        if !(1..=64).contains(&size) {
            return None;
        }
        let end = cur_lsb.checked_add(size)?;
        if end > source_width {
            return None;
        }
        if cur_lsb == 0 && size == source_width {
            return Some(Rewrite::Existing(current));
        }
        if let DagOp::Const { val, size: source } = dag.op(current) {
            if *source <= 64 {
                return Some(bv_const(val >> cur_lsb, size));
            }
        }
        match dag.op(current) {
            DagOp::Extract {
                expr: deeper,
                lsb: inner_lsb,
                size: inner_size,
            } if end <= *inner_size => {
                current = *deeper;
                cur_lsb = inner_lsb.checked_add(cur_lsb)?;
                flattened = true;
                continue;
            }
            DagOp::Concat(high, low) => {
                let low_width = pure_width(dag, *low)?;
                if cur_lsb >= low_width {
                    let new_lsb = cur_lsb - low_width;
                    if new_lsb.checked_add(size)? <= pure_width(dag, *high)? {
                        current = *high;
                        cur_lsb = new_lsb;
                        flattened = true;
                        continue;
                    }
                } else if end <= low_width {
                    current = *low;
                    flattened = true;
                    continue;
                }
            }
            _ => {}
        }
        break;
    }
    flattened.then_some(Rewrite::Extract {
        expr: current,
        lsb: cur_lsb,
        size,
    })
}

fn simplify_ite(dag: &ExprDag, cond: DagNodeId, t: DagNodeId, f: DagNodeId) -> Option<Rewrite> {
    if !width_is(dag, cond, 1) {
        return None;
    }
    let tw = pure_width(dag, t)?;
    let fw = pure_width(dag, f)?;
    if let Some(bit) = const_value(dag, cond, 1) {
        // Native Ite branches may differ in width; the result is the wider
        // branch's width. Selecting the wider (or equal-width) live branch
        // preserves the original sort and bits, while a narrower live branch
        // would need an explicit zero-extension.
        let (live, live_width, other_width) = if bit & 1 == 1 {
            (t, tw, fw)
        } else {
            (f, fw, tw)
        };
        if live_width < other_width {
            return None;
        }
        return Some(Rewrite::Existing(live));
    }
    if tw != fw {
        return None;
    }
    if t == f {
        return Some(Rewrite::Existing(t));
    }
    if let (Some(1), Some(0)) = (const_value(dag, t, 1), const_value(dag, f, 1)) {
        return Some(Rewrite::Existing(cond));
    }
    if let (Some(0), Some(1)) = (const_value(dag, t, 1), const_value(dag, f, 1)) {
        return Some(xor_with_const(dag, cond, 1, 1));
    }
    None
}

fn known_compare(dag: &ExprDag, kind: Compare, a: DagNodeId, b: DagNodeId) -> Option<Rewrite> {
    let width = equal_bv_width(dag, a, b)?;
    let ka = dag.known_bits(a)?;
    let kb = dag.known_bits(b)?;
    if ka.width() != width || kb.width() != width {
        return None;
    }
    let truth = match kind {
        Compare::Eq => {
            if !ka.has_known_bits() || !kb.has_known_bits() {
                return None;
            }
            if ka.provably_different(&kb) {
                false
            } else if ka.provably_equal(&kb) {
                true
            } else {
                return None;
            }
        }
        Compare::Neq => {
            if !ka.has_known_bits() || !kb.has_known_bits() {
                return None;
            }
            if ka.provably_different(&kb) {
                true
            } else if ka.provably_equal(&kb) {
                false
            } else {
                return None;
            }
        }
        Compare::Ult => {
            let (amin, amax) = ka.unsigned_bounds_u64()?;
            let (bmin, bmax) = kb.unsigned_bounds_u64()?;
            if amax < bmin {
                true
            } else if amin >= bmax {
                false
            } else {
                return None;
            }
        }
        Compare::Ule => {
            let (amin, amax) = ka.unsigned_bounds_u64()?;
            let (bmin, bmax) = kb.unsigned_bounds_u64()?;
            if amax <= bmin {
                true
            } else if amin > bmax {
                false
            } else {
                return None;
            }
        }
        Compare::Slt => {
            let (amin, amax) = ka.signed_bounds_i128()?;
            let (bmin, bmax) = kb.signed_bounds_i128()?;
            if amax < bmin {
                true
            } else if amin >= bmax {
                false
            } else {
                return None;
            }
        }
        Compare::Sle => {
            let (amin, amax) = ka.signed_bounds_i128()?;
            let (bmin, bmax) = kb.signed_bounds_i128()?;
            if amax <= bmin {
                true
            } else if amin > bmax {
                false
            } else {
                return None;
            }
        }
        Compare::Sgt => {
            let (amin, amax) = ka.signed_bounds_i128()?;
            let (bmin, bmax) = kb.signed_bounds_i128()?;
            if amin > bmax {
                true
            } else if amax <= bmin {
                false
            } else {
                return None;
            }
        }
    };
    Some(bv_const(u64::from(truth), 1))
}

fn fold_known_result(known: Option<&crate::known_bits::KnownBits>) -> Option<Rewrite> {
    let known = known?;
    if known.width() > 64 || !known.is_constant() {
        return None;
    }
    Some(bv_const(known.constant_u64_value()?, known.width()))
}

/// Known-bits rewrites run only for pure 1..=64-bit shapes so array/FP/wide
/// terms keep their exact structure and existing unsupported handling.
pub(crate) fn rewrite_with_known_bits(
    dag: &ExprDag,
    op: &DagOp,
    known: Option<&crate::known_bits::KnownBits>,
) -> Option<Rewrite> {
    if !dag.known_bits_enabled() {
        return None;
    }
    match *op {
        DagOp::Eq(a, b) => known_compare(dag, Compare::Eq, a, b),
        DagOp::Neq(a, b) => known_compare(dag, Compare::Neq, a, b),
        DagOp::Ult(a, b) => known_compare(dag, Compare::Ult, a, b),
        DagOp::Ule(a, b) => known_compare(dag, Compare::Ule, a, b),
        DagOp::Slt(a, b) => known_compare(dag, Compare::Slt, a, b),
        DagOp::Sle(a, b) => known_compare(dag, Compare::Sle, a, b),
        DagOp::Sgt(a, b) => known_compare(dag, Compare::Sgt, a, b),
        DagOp::Add(a, b)
        | DagOp::Sub(a, b)
        | DagOp::Mul(a, b)
        | DagOp::Udiv(a, b)
        | DagOp::Urem(a, b)
        | DagOp::Sdiv(a, b)
        | DagOp::Srem(a, b)
        | DagOp::Smod(a, b)
        | DagOp::And(a, b)
        | DagOp::Or(a, b)
        | DagOp::Xor(a, b)
        | DagOp::Shl(a, b)
        | DagOp::Lshr(a, b)
        | DagOp::Ashr(a, b) => {
            equal_bv_width(dag, a, b)?;
            fold_known_result(known)
        }
        DagOp::Extract { expr, lsb, size } => {
            let source_width = pure_width(dag, expr)?;
            if !(1..=64).contains(&size) || lsb.checked_add(size)? > source_width {
                return None;
            }
            fold_known_result(known)
        }
        DagOp::Concat(a, b) => {
            let wa = pure_width(dag, a)?;
            let wb = pure_width(dag, b)?;
            wa.checked_add(wb)?.le(&64).then_some(())?;
            fold_known_result(known)
        }
        DagOp::Ite { cond, t, f } => {
            width_is(dag, cond, 1).then_some(())?;
            pure_width(dag, t)?;
            pure_width(dag, f)?;
            fold_known_result(known)
        }
        _ => None,
    }
}

/// Apply the structural word-level rules (without re-running known-bits
/// analysis) to a raw DAG op.
pub(crate) fn rewrite_dag_op_existing(dag: &ExprDag, op: &DagOp) -> Option<Rewrite> {
    match *op {
        DagOp::Add(a, b) => simplify_add(dag, a, b),
        DagOp::Sub(a, b) => simplify_sub(dag, a, b),
        DagOp::Mul(a, b) => simplify_mul(dag, a, b),
        DagOp::And(a, b) => simplify_and(dag, a, b),
        DagOp::Or(a, b) => simplify_or(dag, a, b),
        DagOp::Xor(a, b) => simplify_xor(dag, a, b),
        DagOp::Shl(a, b) => simplify_shift(dag, Shift::Left, a, b),
        DagOp::Lshr(a, b) => simplify_shift(dag, Shift::LogicalRight, a, b),
        DagOp::Ashr(a, b) => simplify_shift(dag, Shift::ArithmeticRight, a, b),
        DagOp::Eq(a, b) => simplify_compare(dag, Compare::Eq, a, b),
        DagOp::Neq(a, b) => simplify_compare(dag, Compare::Neq, a, b),
        DagOp::Ult(a, b) => simplify_compare(dag, Compare::Ult, a, b),
        DagOp::Ule(a, b) => simplify_compare(dag, Compare::Ule, a, b),
        DagOp::Slt(a, b) => simplify_compare(dag, Compare::Slt, a, b),
        DagOp::Sle(a, b) => simplify_compare(dag, Compare::Sle, a, b),
        DagOp::Sgt(a, b) => simplify_compare(dag, Compare::Sgt, a, b),
        DagOp::Concat(a, b) => simplify_concat(dag, a, b),
        DagOp::Extract { expr, lsb, size } => apply_extract(dag, expr, lsb, size),
        DagOp::Ite { cond, t, f } => simplify_ite(dag, cond, t, f),
        DagOp::Const { .. }
        | DagOp::Var { .. }
        | DagOp::Udiv(..)
        | DagOp::Urem(..)
        | DagOp::Sdiv(..)
        | DagOp::Srem(..)
        | DagOp::Smod(..)
        | DagOp::FAdd(..)
        | DagOp::FSub(..)
        | DagOp::FMul(..)
        | DagOp::FDiv(..)
        | DagOp::FNeg(..)
        | DagOp::FAbs(..)
        | DagOp::FSqrt(..)
        | DagOp::FEq(..)
        | DagOp::FNeq(..)
        | DagOp::FLt(..)
        | DagOp::FLe(..)
        | DagOp::FIsNan(..)
        | DagOp::FConvert(..)
        | DagOp::FpBitcast(..)
        | DagOp::FpEval { .. }
        | DagOp::ArraySelect { .. }
        | DagOp::ArrayStore { .. } => None,
    }
}

fn range_rewriteable(dag: &ExprDag, op: &DagOp) -> Option<u32> {
    match *op {
        DagOp::Eq(a, b) | DagOp::Neq(a, b) | DagOp::Ult(a, b) | DagOp::Ule(a, b) => {
            pure_width(dag, a)?;
            pure_width(dag, b)?;
            Some(1)
        }
        DagOp::Slt(a, b) | DagOp::Sle(a, b) | DagOp::Sgt(a, b) => {
            equal_bv_width(dag, a, b)?;
            Some(1)
        }
        DagOp::Add(a, b)
        | DagOp::Sub(a, b)
        | DagOp::Mul(a, b)
        | DagOp::Udiv(a, b)
        | DagOp::Urem(a, b)
        | DagOp::And(a, b)
        | DagOp::Or(a, b)
        | DagOp::Xor(a, b) => {
            let wa = pure_width(dag, a)?;
            let wb = pure_width(dag, b)?;
            Some(wa.max(wb))
        }
        DagOp::Sdiv(a, b)
        | DagOp::Srem(a, b)
        | DagOp::Smod(a, b)
        | DagOp::Shl(a, b)
        | DagOp::Lshr(a, b)
        | DagOp::Ashr(a, b) => equal_bv_width(dag, a, b),
        DagOp::Extract { expr, lsb, size } => {
            let source = pure_width(dag, expr)?;
            if !(1..=64).contains(&size) || lsb.checked_add(size)? > source {
                return None;
            }
            Some(size)
        }
        DagOp::Concat(a, b) => {
            let wa = pure_width(dag, a)?;
            let wb = pure_width(dag, b)?;
            let width = wa.checked_add(wb)?;
            width.le(&64).then_some(width)
        }
        DagOp::Ite { cond, t, f } => {
            width_is(dag, cond, 1).then_some(())?;
            let tw = pure_width(dag, t)?;
            let fw = pure_width(dag, f)?;
            Some(tw.max(fw))
        }
        _ => None,
    }
}

pub(crate) fn rewrite_with_ranges(
    dag: &ExprDag,
    op: &DagOp,
    range: Option<&crate::range::RangeValue>,
) -> Option<Rewrite> {
    if !dag.range_enabled() {
        return None;
    }
    let range = range?;
    let expected_width = range_rewriteable(dag, op)?;
    if range.width() != expected_width {
        return None;
    }
    let value = range.singleton_value()?;
    Some(Rewrite::Const {
        val: value & mask(expected_width),
        size: expected_width,
    })
}

/// Apply one local rewrite to a raw DAG op, using canonical child nodes.
pub(crate) fn rewrite_dag_op(dag: &ExprDag, op: &DagOp) -> Option<Rewrite> {
    if let Some(rewrite) = rewrite_dag_op_existing(dag, op) {
        return Some(rewrite);
    }
    let known = if dag.known_bits_enabled() {
        crate::known_bits::analyze_op(dag, op)
    } else {
        None
    };
    if let Some(rewrite) = rewrite_with_known_bits(dag, op, known.as_ref()) {
        return Some(rewrite);
    }
    if !dag.range_enabled() {
        return None;
    }
    let range = crate::range::analyze_op(dag, op, known.as_ref())?;
    rewrite_with_ranges(dag, op, Some(&range))
}

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::SymExpr;

    #[test]
    fn simplify_expr_returns_a_materialized_canonical_tree() {
        let x = SymExpr::new_var("x", 8);
        let expr = SymExpr::Add(
            Box::new(SymExpr::Add(
                Box::new(x.clone()),
                Box::new(SymExpr::new_const(5, 8)),
            )),
            Box::new(SymExpr::new_const(3, 8)),
        );
        let simplified = simplify_expr(&expr);
        assert_eq!(
            simplified,
            SymExpr::Add(Box::new(x), Box::new(SymExpr::new_const(8, 8)))
        );
        assert_eq!(simplify_expr(&simplified), simplified);
    }
}
