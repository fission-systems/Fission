use super::AigLit;
use crate::ast::{Sort, SymExpr};
use crate::validate::{DagNodeId, DagOp};

pub(super) fn full_bits_mask(width: usize) -> u64 {
    if width == 0 {
        0
    } else if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

pub(super) fn prefix_bits_mask(mask: u64) -> u64 {
    if mask == 0 {
        0
    } else {
        full_bits_mask(64 - mask.leading_zeros() as usize)
    }
}

/// Zero-extend the u64 payload to the supported scalar width.
pub(super) fn const_to_bits(val: u64, size: u32) -> Vec<AigLit> {
    debug_assert!(size <= crate::ast::MAX_BITVECTOR_WIDTH);
    (0..size)
        .map(|i| {
            if i < 64 && (val >> i) & 1 == 1 {
                AigLit::TRUE
            } else {
                AigLit::FALSE
            }
        })
        .collect()
}

/// Clone an arbitrary expression tree iteratively. Used as the bounded public
/// simplifier fallback so a deep tree never recurses through `SymExpr::clone`.
pub(crate) fn clone_sym_expr_iterative(root: &SymExpr) -> SymExpr {
    struct Frame<'a> {
        expr: &'a SymExpr,
        next_child: u8,
        children: [Option<Box<SymExpr>>; 4],
    }
    let mut stack = vec![Frame {
        expr: root,
        next_child: 0,
        children: [None, None, None, None],
    }];
    loop {
        let frame = stack.last_mut().expect("clone stack has a frame");
        if let Some(child) = sym_child_at(frame.expr, frame.next_child) {
            frame.next_child += 1;
            stack.push(Frame {
                expr: child,
                next_child: 0,
                children: [None, None, None, None],
            });
            continue;
        }
        let done = stack.pop().expect("clone stack has a frame");
        let cloned = clone_sym_from_children(done.expr, done.children);
        if let Some(parent) = stack.last_mut() {
            let slot = usize::from(parent.next_child.checked_sub(1).expect("child pushed"));
            parent.children[slot] = Some(Box::new(cloned));
        } else {
            return cloned;
        }
    }
}

fn clone_sym_from_children(expr: &SymExpr, mut kids: [Option<Box<SymExpr>>; 4]) -> SymExpr {
    let take = |kids: &mut [Option<Box<SymExpr>>; 4], index: usize| {
        kids[index].take().expect("child cloned before parent")
    };
    match expr {
        SymExpr::Const { val, size } => SymExpr::Const {
            val: *val,
            size: *size,
        },
        SymExpr::Var { id, name, sort } => SymExpr::Var {
            id: *id,
            name: name.clone(),
            sort: sort.clone(),
        },
        SymExpr::Add(..) => SymExpr::Add(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sub(..) => SymExpr::Sub(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Mul(..) => SymExpr::Mul(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Udiv(..) => SymExpr::Udiv(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Urem(..) => SymExpr::Urem(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sdiv(..) => SymExpr::Sdiv(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Srem(..) => SymExpr::Srem(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Smod(..) => SymExpr::Smod(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::And(..) => SymExpr::And(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Or(..) => SymExpr::Or(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Xor(..) => SymExpr::Xor(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Shl(..) => SymExpr::Shl(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Lshr(..) => SymExpr::Lshr(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Ashr(..) => SymExpr::Ashr(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Eq(..) => SymExpr::Eq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Neq(..) => SymExpr::Neq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Ult(..) => SymExpr::Ult(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Ule(..) => SymExpr::Ule(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Slt(..) => SymExpr::Slt(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sle(..) => SymExpr::Sle(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::Sgt(..) => SymExpr::Sgt(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FAdd(..) => SymExpr::FAdd(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FSub(..) => SymExpr::FSub(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FMul(..) => SymExpr::FMul(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FDiv(..) => SymExpr::FDiv(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FNeg(..) => SymExpr::FNeg(take(&mut kids, 0)),
        SymExpr::FAbs(..) => SymExpr::FAbs(take(&mut kids, 0)),
        SymExpr::FSqrt(..) => SymExpr::FSqrt(take(&mut kids, 0)),
        SymExpr::FEq(..) => SymExpr::FEq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FNeq(..) => SymExpr::FNeq(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FLt(..) => SymExpr::FLt(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FLe(..) => SymExpr::FLe(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::FIsNan(..) => SymExpr::FIsNan(take(&mut kids, 0)),
        SymExpr::FConvert { conversion, .. } => SymExpr::FConvert {
            expr: take(&mut kids, 0),
            conversion: *conversion,
        },
        SymExpr::FpEval { op, flags, .. } => SymExpr::FpEval {
            op: *op,
            mode: take(&mut kids, 0),
            a: take(&mut kids, 1),
            b: kids[2].take(),
            c: kids[3].take(),
            flags: *flags,
        },
        SymExpr::FpBitcast { to_float, .. } => SymExpr::FpBitcast {
            expr: take(&mut kids, 0),
            to_float: *to_float,
        },
        SymExpr::Ite { .. } => SymExpr::Ite {
            cond: take(&mut kids, 0),
            t: take(&mut kids, 1),
            f: take(&mut kids, 2),
        },
        SymExpr::Extract { lsb, size, .. } => SymExpr::Extract {
            expr: take(&mut kids, 0),
            lsb: *lsb,
            size: *size,
        },
        SymExpr::Concat(..) => SymExpr::Concat(take(&mut kids, 0), take(&mut kids, 1)),
        SymExpr::ArraySelect { .. } => SymExpr::ArraySelect {
            array: take(&mut kids, 0),
            index: take(&mut kids, 1),
        },
        SymExpr::ArrayStore { .. } => SymExpr::ArrayStore {
            array: take(&mut kids, 0),
            index: take(&mut kids, 1),
            value: take(&mut kids, 2),
        },
    }
}

pub(crate) fn sym_child_at<'a>(expr: &'a SymExpr, index: u8) -> Option<&'a SymExpr> {
    match (expr, index) {
        (SymExpr::FpEval { mode, .. }, 0) => Some(mode.as_ref()),
        (SymExpr::FpEval { a, .. }, 1) => Some(a.as_ref()),
        (SymExpr::FpEval { b: Some(b), .. }, 2) => Some(b.as_ref()),
        (SymExpr::FpEval { c: Some(c), .. }, 3) => Some(c.as_ref()),
        (
            SymExpr::FNeg(a)
            | SymExpr::FAbs(a)
            | SymExpr::FSqrt(a)
            | SymExpr::FIsNan(a)
            | SymExpr::FConvert { expr: a, .. }
            | SymExpr::FpBitcast { expr: a, .. }
            | SymExpr::Extract { expr: a, .. },
            0,
        ) => Some(a.as_ref()),
        (
            SymExpr::Add(a, _)
            | SymExpr::Sub(a, _)
            | SymExpr::Mul(a, _)
            | SymExpr::Udiv(a, _)
            | SymExpr::Urem(a, _)
            | SymExpr::Sdiv(a, _)
            | SymExpr::Srem(a, _)
            | SymExpr::Smod(a, _)
            | SymExpr::And(a, _)
            | SymExpr::Or(a, _)
            | SymExpr::Xor(a, _)
            | SymExpr::Shl(a, _)
            | SymExpr::Lshr(a, _)
            | SymExpr::Ashr(a, _)
            | SymExpr::Eq(a, _)
            | SymExpr::Neq(a, _)
            | SymExpr::Ult(a, _)
            | SymExpr::Ule(a, _)
            | SymExpr::Slt(a, _)
            | SymExpr::Sle(a, _)
            | SymExpr::Sgt(a, _)
            | SymExpr::FAdd(a, _)
            | SymExpr::FSub(a, _)
            | SymExpr::FMul(a, _)
            | SymExpr::FDiv(a, _)
            | SymExpr::FEq(a, _)
            | SymExpr::FNeq(a, _)
            | SymExpr::FLt(a, _)
            | SymExpr::FLe(a, _)
            | SymExpr::Concat(a, _),
            0,
        )
        | (SymExpr::Ite { cond: a, .. }, 0)
        | (SymExpr::ArraySelect { array: a, .. }, 0)
        | (SymExpr::ArrayStore { array: a, .. }, 0) => Some(a.as_ref()),
        (
            SymExpr::Add(_, b)
            | SymExpr::Sub(_, b)
            | SymExpr::Mul(_, b)
            | SymExpr::Udiv(_, b)
            | SymExpr::Urem(_, b)
            | SymExpr::Sdiv(_, b)
            | SymExpr::Srem(_, b)
            | SymExpr::Smod(_, b)
            | SymExpr::And(_, b)
            | SymExpr::Or(_, b)
            | SymExpr::Xor(_, b)
            | SymExpr::Shl(_, b)
            | SymExpr::Lshr(_, b)
            | SymExpr::Ashr(_, b)
            | SymExpr::Eq(_, b)
            | SymExpr::Neq(_, b)
            | SymExpr::Ult(_, b)
            | SymExpr::Ule(_, b)
            | SymExpr::Slt(_, b)
            | SymExpr::Sle(_, b)
            | SymExpr::Sgt(_, b)
            | SymExpr::FAdd(_, b)
            | SymExpr::FSub(_, b)
            | SymExpr::FMul(_, b)
            | SymExpr::FDiv(_, b)
            | SymExpr::FEq(_, b)
            | SymExpr::FNeq(_, b)
            | SymExpr::FLt(_, b)
            | SymExpr::FLe(_, b)
            | SymExpr::Concat(_, b),
            1,
        )
        | (SymExpr::Ite { t: b, .. }, 1)
        | (SymExpr::ArraySelect { index: b, .. }, 1)
        | (SymExpr::ArrayStore { index: b, .. }, 1) => Some(b.as_ref()),
        (SymExpr::Ite { f: c, .. }, 2) | (SymExpr::ArrayStore { value: c, .. }, 2) => {
            Some(c.as_ref())
        }
        _ => None,
    }
}

/// Iterative width estimate for a native `SymExpr` branch, used only to
/// decide whether selecting a constant `Ite`'s live branch preserves the
/// original result width without traversing a dead branch recursively.
/// Returns `None` for shapes whose width cannot be established quickly.
pub(super) fn sym_expr_bv_width(root: &SymExpr) -> Option<u32> {
    const MAX_SCAN_VISITS: usize = 4096;
    enum Task<'a> {
        Visit(&'a SymExpr),
        Max,
        Sum,
        IteMax,
    }
    let mut tasks = vec![Task::Visit(root)];
    let mut values: Vec<u32> = Vec::new();
    let mut visits = 0usize;
    while let Some(task) = tasks.pop() {
        match task {
            Task::Visit(cur) => {
                visits += 1;
                if visits > MAX_SCAN_VISITS {
                    return None;
                }
                match cur {
                    SymExpr::Const { size, .. } => values.push(*size),
                    SymExpr::Var {
                        sort: Sort::BitVector(width),
                        ..
                    } => values.push(*width),
                    SymExpr::Extract { size, .. } => values.push(*size),
                    SymExpr::Eq(..)
                    | SymExpr::Neq(..)
                    | SymExpr::Ult(..)
                    | SymExpr::Ule(..)
                    | SymExpr::Slt(..)
                    | SymExpr::Sle(..)
                    | SymExpr::Sgt(..)
                    | SymExpr::FEq(..)
                    | SymExpr::FNeq(..)
                    | SymExpr::FLt(..)
                    | SymExpr::FLe(..)
                    | SymExpr::FIsNan(..) => values.push(1),
                    SymExpr::Add(a, b)
                    | SymExpr::Sub(a, b)
                    | SymExpr::Mul(a, b)
                    | SymExpr::Udiv(a, b)
                    | SymExpr::Urem(a, b)
                    | SymExpr::And(a, b)
                    | SymExpr::Or(a, b)
                    | SymExpr::Xor(a, b) => {
                        tasks.push(Task::Max);
                        tasks.push(Task::Visit(b.as_ref()));
                        tasks.push(Task::Visit(a.as_ref()));
                    }
                    SymExpr::Sdiv(a, _)
                    | SymExpr::Srem(a, _)
                    | SymExpr::Smod(a, _)
                    | SymExpr::Shl(a, _)
                    | SymExpr::Lshr(a, _)
                    | SymExpr::Ashr(a, _) => {
                        tasks.push(Task::Visit(a.as_ref()));
                    }
                    SymExpr::Concat(a, b) => {
                        tasks.push(Task::Sum);
                        tasks.push(Task::Visit(b.as_ref()));
                        tasks.push(Task::Visit(a.as_ref()));
                    }
                    SymExpr::Ite { t, f, .. } => {
                        tasks.push(Task::IteMax);
                        tasks.push(Task::Visit(f.as_ref()));
                        tasks.push(Task::Visit(t.as_ref()));
                    }
                    _ => return None,
                }
            }
            Task::Max => {
                let b = values.pop()?;
                let a = values.pop()?;
                values.push(a.max(b));
            }
            Task::Sum => {
                let b = values.pop()?;
                let a = values.pop()?;
                values.push(a.checked_add(b)?);
            }
            Task::IteMax => {
                let f = values.pop()?;
                let t = values.pop()?;
                values.push(t.max(f));
            }
        }
    }
    values.pop()
}

pub(crate) fn dag_child_at(op: &DagOp, index: u8) -> Option<DagNodeId> {
    match op {
        DagOp::Const { .. } | DagOp::Var { .. } => None,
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
        | DagOp::Ashr(a, b)
        | DagOp::Eq(a, b)
        | DagOp::Neq(a, b)
        | DagOp::Ult(a, b)
        | DagOp::Ule(a, b)
        | DagOp::Slt(a, b)
        | DagOp::Sle(a, b)
        | DagOp::Sgt(a, b)
        | DagOp::FAdd(a, b)
        | DagOp::FSub(a, b)
        | DagOp::FMul(a, b)
        | DagOp::FDiv(a, b)
        | DagOp::FEq(a, b)
        | DagOp::FNeq(a, b)
        | DagOp::FLt(a, b)
        | DagOp::FLe(a, b)
        | DagOp::Concat(a, b)
        | DagOp::ArraySelect { array: a, index: b } => match index {
            0 => Some(*a),
            1 => Some(*b),
            _ => None,
        },
        DagOp::FNeg(a)
        | DagOp::FAbs(a)
        | DagOp::FSqrt(a)
        | DagOp::FIsNan(a)
        | DagOp::FConvert(a, _)
        | DagOp::FpBitcast(a, _)
        | DagOp::Extract { expr: a, .. } => (index == 0).then_some(*a),
        DagOp::FpEval { mode, a, b, c, .. } => match index {
            0 => Some(*mode),
            1 => Some(*a),
            2 => b.as_ref().copied(),
            3 => c.as_ref().copied(),
            _ => None,
        },
        DagOp::Ite { cond, t, f } => match index {
            0 => Some(*cond),
            1 => Some(*t),
            2 => Some(*f),
            _ => None,
        },
        DagOp::ArrayStore {
            array,
            index: idx,
            value,
        } => match index {
            0 => Some(*array),
            1 => Some(*idx),
            2 => Some(*value),
            _ => None,
        },
    }
}

pub(super) fn build_sym_from_dag(
    op: DagOp,
    mut kids: [Option<Box<SymExpr>>; 4],
) -> Option<SymExpr> {
    let take = |kids: &mut [Option<Box<SymExpr>>; 4], index: usize| kids[index].take();
    Some(match op {
        DagOp::Const { val, size } => SymExpr::Const { val, size },
        DagOp::Var { id, name, sort } => SymExpr::Var { id, name, sort },
        DagOp::Add(..) => SymExpr::Add(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sub(..) => SymExpr::Sub(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Mul(..) => SymExpr::Mul(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Udiv(..) => SymExpr::Udiv(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Urem(..) => SymExpr::Urem(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sdiv(..) => SymExpr::Sdiv(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Srem(..) => SymExpr::Srem(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Smod(..) => SymExpr::Smod(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::And(..) => SymExpr::And(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Or(..) => SymExpr::Or(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Xor(..) => SymExpr::Xor(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Shl(..) => SymExpr::Shl(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Lshr(..) => SymExpr::Lshr(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Ashr(..) => SymExpr::Ashr(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Eq(..) => SymExpr::Eq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Neq(..) => SymExpr::Neq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Ult(..) => SymExpr::Ult(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Ule(..) => SymExpr::Ule(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Slt(..) => SymExpr::Slt(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sle(..) => SymExpr::Sle(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::Sgt(..) => SymExpr::Sgt(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FAdd(..) => SymExpr::FAdd(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FSub(..) => SymExpr::FSub(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FMul(..) => SymExpr::FMul(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FDiv(..) => SymExpr::FDiv(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FNeg(..) => SymExpr::FNeg(take(&mut kids, 0)?),
        DagOp::FAbs(..) => SymExpr::FAbs(take(&mut kids, 0)?),
        DagOp::FSqrt(..) => SymExpr::FSqrt(take(&mut kids, 0)?),
        DagOp::FEq(..) => SymExpr::FEq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FNeq(..) => SymExpr::FNeq(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FLt(..) => SymExpr::FLt(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FLe(..) => SymExpr::FLe(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::FIsNan(..) => SymExpr::FIsNan(take(&mut kids, 0)?),
        DagOp::FConvert(_, conversion) => SymExpr::FConvert {
            expr: take(&mut kids, 0)?,
            conversion,
        },
        DagOp::FpBitcast(_, to_float) => SymExpr::FpBitcast {
            expr: take(&mut kids, 0)?,
            to_float,
        },
        DagOp::FpEval {
            op,
            mode: _,
            a: _,
            b: _,
            c: _,
            flags,
        } => SymExpr::FpEval {
            op,
            mode: take(&mut kids, 0)?,
            a: take(&mut kids, 1)?,
            b: take(&mut kids, 2),
            c: take(&mut kids, 3),
            flags,
        },
        DagOp::Ite { .. } => SymExpr::Ite {
            cond: take(&mut kids, 0)?,
            t: take(&mut kids, 1)?,
            f: take(&mut kids, 2)?,
        },
        DagOp::Extract { lsb, size, .. } => SymExpr::Extract {
            expr: take(&mut kids, 0)?,
            lsb,
            size,
        },
        DagOp::Concat(..) => SymExpr::Concat(take(&mut kids, 0)?, take(&mut kids, 1)?),
        DagOp::ArraySelect { .. } => SymExpr::ArraySelect {
            array: take(&mut kids, 0)?,
            index: take(&mut kids, 1)?,
        },
        DagOp::ArrayStore { .. } => SymExpr::ArrayStore {
            array: take(&mut kids, 0)?,
            index: take(&mut kids, 1)?,
            value: take(&mut kids, 2)?,
        },
    })
}

pub(super) fn dag_bin_op(expr: &SymExpr, a: DagNodeId, b: DagNodeId) -> DagOp {
    match expr {
        SymExpr::Add(..) => DagOp::Add(a, b),
        SymExpr::Sub(..) => DagOp::Sub(a, b),
        SymExpr::Mul(..) => DagOp::Mul(a, b),
        SymExpr::Udiv(..) => DagOp::Udiv(a, b),
        SymExpr::Urem(..) => DagOp::Urem(a, b),
        SymExpr::Sdiv(..) => DagOp::Sdiv(a, b),
        SymExpr::Srem(..) => DagOp::Srem(a, b),
        SymExpr::Smod(..) => DagOp::Smod(a, b),
        SymExpr::And(..) => DagOp::And(a, b),
        SymExpr::Or(..) => DagOp::Or(a, b),
        SymExpr::Xor(..) => DagOp::Xor(a, b),
        SymExpr::Shl(..) => DagOp::Shl(a, b),
        SymExpr::Lshr(..) => DagOp::Lshr(a, b),
        SymExpr::Ashr(..) => DagOp::Ashr(a, b),
        SymExpr::Eq(..) => DagOp::Eq(a, b),
        SymExpr::Neq(..) => DagOp::Neq(a, b),
        SymExpr::Ult(..) => DagOp::Ult(a, b),
        SymExpr::Ule(..) => DagOp::Ule(a, b),
        SymExpr::Slt(..) => DagOp::Slt(a, b),
        SymExpr::Sle(..) => DagOp::Sle(a, b),
        SymExpr::Sgt(..) => DagOp::Sgt(a, b),
        SymExpr::FAdd(..) => DagOp::FAdd(a, b),
        SymExpr::FSub(..) => DagOp::FSub(a, b),
        SymExpr::FMul(..) => DagOp::FMul(a, b),
        SymExpr::FDiv(..) => DagOp::FDiv(a, b),
        SymExpr::FEq(..) => DagOp::FEq(a, b),
        SymExpr::FNeq(..) => DagOp::FNeq(a, b),
        SymExpr::FLt(..) => DagOp::FLt(a, b),
        SymExpr::FLe(..) => DagOp::FLe(a, b),
        _ => unreachable!("only called for binary SymExpr variants"),
    }
}
