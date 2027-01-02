//! Condition canonicalization and redundant select/return-join recovery.

use super::*;

/// Normalize condition/comparison presentation forms in place.
pub(super) fn canonicalize_presentation_conditions(
    func: &mut HirFunction,
    globals: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in &mut func.body {
        changed |= canonicalize_conditions_in_stmt(stmt, globals);
    }
    changed
}

fn canonicalize_conditions_in_stmt(stmt: &mut HirStmt, globals: &HashSet<String>) -> bool {
    let mut changed = false;
    match stmt {
        HirStmt::Assign { rhs, .. } => {
            changed |= canonicalize_conditions_in_expr(rhs, globals);
        }
        HirStmt::Expr(e, _) | HirStmt::Return(Some(e), _) | HirStmt::VaStart { va_list: e, .. } => {
            changed |= canonicalize_conditions_in_expr(e, globals);
        }
        HirStmt::Return(None, _)
        | HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => {}
        HirStmt::Block(body) => {
            for s in body.iter_mut() {
                changed |= canonicalize_conditions_in_stmt(s, globals);
            }
        }
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
            changed |= canonicalize_conditions_in_expr(cond, globals);
            for s in body.iter_mut() {
                changed |= canonicalize_conditions_in_stmt(s, globals);
            }
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            changed |= canonicalize_conditions_in_expr(cond, globals);
            for s in then_body.iter_mut() {
                changed |= canonicalize_conditions_in_stmt(s, globals);
            }
            for s in else_body.iter_mut() {
                changed |= canonicalize_conditions_in_stmt(s, globals);
            }
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(c) = cond {
                changed |= canonicalize_conditions_in_expr(c, globals);
            }
            if let Some(i) = init {
                changed |= canonicalize_conditions_in_stmt(i, globals);
            }
            if let Some(u) = update {
                changed |= canonicalize_conditions_in_stmt(u, globals);
            }
            for s in body.iter_mut() {
                changed |= canonicalize_conditions_in_stmt(s, globals);
            }
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            changed |= canonicalize_conditions_in_expr(expr, globals);
            for case in cases {
                for s in case.body.iter_mut() {
                    changed |= canonicalize_conditions_in_stmt(s, globals);
                }
            }
            for s in default.iter_mut() {
                changed |= canonicalize_conditions_in_stmt(s, globals);
            }
        }
    }
    changed
}

pub(super) fn canonicalize_conditions_in_expr(
    expr: &mut HirExpr,
    globals: &HashSet<String>,
) -> bool {
    let mut changed = false;
    match expr {
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => {
            changed |= canonicalize_conditions_in_expr(expr, globals);
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            changed |= canonicalize_conditions_in_expr(lhs, globals);
            changed |= canonicalize_conditions_in_expr(rhs, globals);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= canonicalize_conditions_in_expr(cond, globals);
            changed |= canonicalize_conditions_in_expr(then_expr, globals);
            changed |= canonicalize_conditions_in_expr(else_expr, globals);
        }
        HirExpr::Call { args, .. } => {
            for a in args {
                changed |= canonicalize_conditions_in_expr(a, globals);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => {
            changed |= canonicalize_conditions_in_expr(ptr, globals);
        }
        HirExpr::Index { base, index, .. } => {
            changed |= canonicalize_conditions_in_expr(base, globals);
            changed |= canonicalize_conditions_in_expr(index, globals);
        }
    }
    // Post-order local rewrites so nested forms normalize first.
    changed |= rewrite_presentation_condition_form(expr, globals);
    changed
}

fn simplify_presentation_bool_select(
    cond: &HirExpr,
    then_expr: &HirExpr,
    else_expr: &HirExpr,
    globals: &HashSet<String>,
) -> Option<HirExpr> {
    if !matches!(expr_result_type(cond), NirType::Bool)
        || !expr_is_presentation_pure(cond)
        || expr_reads_global(cond, globals)
    {
        return None;
    }
    let is_zero = |e: &HirExpr| matches!(e, HirExpr::Const(0, NirType::Bool | NirType::Int { .. }));
    let is_nonzero = |e: &HirExpr| {
        matches!(
            e,
            HirExpr::Const(v, NirType::Bool | NirType::Int { .. }) if *v != 0
        )
    };
    if is_zero(then_expr) && is_nonzero(else_expr) {
        Some(HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(cond.clone()),
            ty: NirType::Bool,
        })
    } else if is_nonzero(then_expr) && is_zero(else_expr) {
        Some(cond.clone())
    } else {
        None
    }
}

fn rewrite_presentation_condition_form(expr: &mut HirExpr, globals: &HashSet<String>) -> bool {
    if let HirExpr::Cast {
        ty: NirType::Bool,
        expr: inner,
    } = expr
        && let HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } = inner.as_ref()
        && let Some(next) = simplify_presentation_bool_select(cond, then_expr, else_expr, globals)
    {
        *expr = next;
        return true;
    }
    if let HirExpr::Select {
        cond,
        then_expr,
        else_expr,
        ty: NirType::Bool,
    } = expr
        && let Some(next) = simplify_presentation_bool_select(cond, then_expr, else_expr, globals)
    {
        *expr = next;
        return true;
    }
    // `!(x == 0)` → `x != 0`, `!(x != 0)` → `x == 0`.
    // `!!e` only when the outer result is Bool (value `!!x` ≠ `x` for int x∉{0,1}).
    if let HirExpr::Unary {
        op: HirUnaryOp::Not,
        expr: inner,
        ty: outer_ty,
    } = expr
    {
        if matches!(outer_ty, NirType::Bool) {
            if let HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } = inner.as_ref()
                && let Some(next) =
                    simplify_presentation_bool_select(cond, then_expr, else_expr, globals)
            {
                *expr = HirExpr::Unary {
                    op: HirUnaryOp::Not,
                    expr: Box::new(next),
                    ty: NirType::Bool,
                };
                return true;
            }
            if let HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr: inner2,
                ..
            } = inner.as_ref()
            {
                // `!!e == e` only when `e` is itself Boolean. For an integer
                // `x`, `!!x` is 0/1, not `x` (e.g. `!!2 == 1`, not 2).
                if matches!(expr_result_type(inner2), NirType::Bool) {
                    *expr = inner2.as_ref().clone();
                    return true;
                }
            }
            // De Morgan's: `!(A && B)` → `!A || !B`, `!(A || B)` → `!A && !B`.
            // Each operand still appears exactly once either way, so this
            // can't change evaluation count or order.
            if let HirExpr::Binary {
                op: op @ (HirBinaryOp::LogicalAnd | HirBinaryOp::LogicalOr),
                lhs,
                rhs,
                ty,
            } = inner.as_ref()
            {
                let pushed_op = if *op == HirBinaryOp::LogicalAnd {
                    HirBinaryOp::LogicalOr
                } else {
                    HirBinaryOp::LogicalAnd
                };
                let new_lhs = HirExpr::Unary {
                    op: HirUnaryOp::Not,
                    expr: lhs.clone(),
                    ty: NirType::Bool,
                };
                let new_rhs = HirExpr::Unary {
                    op: HirUnaryOp::Not,
                    expr: rhs.clone(),
                    ty: NirType::Bool,
                };
                *expr = HirExpr::Binary {
                    op: pushed_op,
                    lhs: Box::new(new_lhs),
                    rhs: Box::new(new_rhs),
                    ty: ty.clone(),
                };
                return true;
            }
        }
        if let HirExpr::Binary {
            op: HirBinaryOp::Eq,
            lhs,
            rhs,
            ty,
        } = inner.as_ref()
        {
            *expr = HirExpr::Binary {
                op: HirBinaryOp::Ne,
                lhs: lhs.clone(),
                rhs: rhs.clone(),
                ty: ty.clone(),
            };
            return true;
        }
        if let HirExpr::Binary {
            op: HirBinaryOp::Ne,
            lhs,
            rhs,
            ty,
        } = inner.as_ref()
        {
            *expr = HirExpr::Binary {
                op: HirBinaryOp::Eq,
                lhs: lhs.clone(),
                rhs: rhs.clone(),
                ty: ty.clone(),
            };
            return true;
        }
    }

    // Const-left comparisons → var/expr-left with flipped op.
    if let HirExpr::Binary { op, lhs, rhs, ty } = expr {
        let lhs_is_const = matches!(lhs.as_ref(), HirExpr::Const(_, _));
        let rhs_is_const = matches!(rhs.as_ref(), HirExpr::Const(_, _));
        if lhs_is_const && !rhs_is_const {
            if let Some(flipped) = flip_comparison_op(*op) {
                let new_lhs = std::mem::replace(rhs.as_mut(), HirExpr::Const(0, NirType::Unknown));
                let new_rhs = std::mem::replace(lhs.as_mut(), HirExpr::Const(0, NirType::Unknown));
                *op = flipped;
                *lhs.as_mut() = new_lhs;
                *rhs.as_mut() = new_rhs;
                let _ = ty;
                return true;
            }
            if matches!(*op, HirBinaryOp::Eq | HirBinaryOp::Ne) {
                std::mem::swap(lhs, rhs);
                return true;
            }
        }
    }

    // `(a | b) == 0` → `(a == 0) && (b == 0)`; `(a | b) != 0` → `(a != 0) || (b != 0)`.
    // A bitwise-flags check reads as boolean logic instead of a mask compare.
    // `a` and `b` each still appear exactly once, so evaluation count is
    // unchanged; only reachable once the const-left flip above has already
    // put the zero constant on the right.
    if let HirExpr::Binary {
        op: cmp_op @ (HirBinaryOp::Eq | HirBinaryOp::Ne),
        lhs,
        rhs,
        ty,
    } = expr
    {
        if let (
            HirExpr::Binary {
                op: HirBinaryOp::Or,
                lhs: a,
                rhs: b,
                ..
            },
            HirExpr::Const(0, _),
        ) = (lhs.as_ref(), rhs.as_ref())
        {
            // `&&`/`||` evaluates `b` only on one outcome of `a`: a read of a
            // global there would become conditional.
            if expr_is_presentation_pure(a)
                && expr_is_presentation_pure(b)
                && !expr_reads_global(b, globals)
            {
                let new_left = HirExpr::Binary {
                    op: *cmp_op,
                    lhs: a.clone(),
                    rhs: rhs.clone(),
                    ty: NirType::Bool,
                };
                let new_right = HirExpr::Binary {
                    op: *cmp_op,
                    lhs: b.clone(),
                    rhs: rhs.clone(),
                    ty: NirType::Bool,
                };
                let logic_op = if *cmp_op == HirBinaryOp::Eq {
                    HirBinaryOp::LogicalAnd
                } else {
                    HirBinaryOp::LogicalOr
                };
                *expr = HirExpr::Binary {
                    op: logic_op,
                    lhs: Box::new(new_left),
                    rhs: Box::new(new_right),
                    ty: ty.clone(),
                };
                return true;
            }
        }
    }

    // `Select(cond, a, b) == a` → `cond`; `Select(cond, a, b) == b` → `!cond`
    // (and negated for `!=`), restricted to `a`/`b` both being the exact
    // constant being compared against -- constants have no side effects, so
    // dropping their (and the select's) evaluation can't change observable
    // behavior, unlike doing this for arbitrary `a`/`b`.
    if let HirExpr::Binary {
        op: cmp_op @ (HirBinaryOp::Eq | HirBinaryOp::Ne),
        lhs,
        rhs,
        ..
    } = expr
    {
        if let (
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            },
            HirExpr::Const(rhs_val, _),
        ) = (lhs.as_ref(), rhs.as_ref())
        {
            let then_matches = matches!(then_expr.as_ref(), HirExpr::Const(v, _) if v == rhs_val);
            let else_matches = matches!(else_expr.as_ref(), HirExpr::Const(v, _) if v == rhs_val);
            // Folding to a constant drops `cond`; a read of a global in it is
            // a memory read the program performs.
            if then_matches
                && else_matches
                && expr_is_presentation_pure(cond)
                && !expr_reads_global(cond, globals)
            {
                let const_bool = if *cmp_op == HirBinaryOp::Eq { 1 } else { 0 };
                *expr = HirExpr::Const(const_bool, NirType::Bool);
                return true;
            }
            // The unmatched arm must be a *different constant*. `else_matches`
            // is false for a variable too, and `Select(c, K, x) == K` is
            // `c || x == K`, not `c`: it is true when `c` is false and `x == K`.
            let arms_are_constants = matches!(then_expr.as_ref(), HirExpr::Const(..))
                && matches!(else_expr.as_ref(), HirExpr::Const(..));
            let negate = match (*cmp_op, then_matches, else_matches) {
                _ if !arms_are_constants => None,
                (HirBinaryOp::Eq, true, false) => Some(false),
                (HirBinaryOp::Eq, false, true) => Some(true),
                (HirBinaryOp::Ne, true, false) => Some(true),
                (HirBinaryOp::Ne, false, true) => Some(false),
                _ => None,
            };
            if let Some(negate) = negate {
                *expr = if negate {
                    HirExpr::Unary {
                        op: HirUnaryOp::Not,
                        expr: cond.clone(),
                        ty: NirType::Bool,
                    }
                } else {
                    cond.as_ref().clone()
                };
                return true;
            }
        }
    }

    false
}

fn flip_comparison_op(op: HirBinaryOp) -> Option<HirBinaryOp> {
    Some(match op {
        HirBinaryOp::Lt => HirBinaryOp::Gt,
        HirBinaryOp::Le => HirBinaryOp::Ge,
        HirBinaryOp::Gt => HirBinaryOp::Lt,
        HirBinaryOp::Ge => HirBinaryOp::Le,
        HirBinaryOp::SLt => HirBinaryOp::SGt,
        HirBinaryOp::SLe => HirBinaryOp::SGe,
        HirBinaryOp::SGt => HirBinaryOp::SLt,
        HirBinaryOp::SGe => HirBinaryOp::SLe,
        _ => return None,
    })
}

pub(super) fn body_is_effectively_empty(stmts: &[HirStmt]) -> bool {
    stmts.iter().all(|s| match s {
        HirStmt::Block(inner) => body_is_effectively_empty(inner),
        HirStmt::Label(_) => true,
        _ => false,
    })
}

fn is_presentation_noise_stmt(stmt: &HirStmt) -> bool {
    match stmt {
        HirStmt::Label(_) => true,
        HirStmt::Block(b) if b.is_empty() => true,
        _ => false,
    }
}

pub(super) fn single_var_assign(stmts: &[HirStmt]) -> Option<(&str, &HirExpr)> {
    let meaningful: Vec<&HirStmt> = stmts
        .iter()
        .filter(|s| !is_presentation_noise_stmt(s))
        .collect();
    match meaningful.as_slice() {
        [
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                rhs,
                ..
            },
        ] => Some((name.as_str(), rhs)),
        [HirStmt::Block(inner)] => single_var_assign(inner),
        _ => None,
    }
}

pub(super) fn single_return_expr(stmts: &[HirStmt]) -> Option<&HirExpr> {
    let meaningful: Vec<&HirStmt> = stmts
        .iter()
        .filter(|s| !is_presentation_noise_stmt(s))
        .collect();
    match meaningful.as_slice() {
        [HirStmt::Return(Some(expr), _)] => Some(expr),
        [HirStmt::Block(inner)] => single_return_expr(inner),
        _ => None,
    }
}

pub(super) fn expr_result_type(expr: &HirExpr) -> NirType {
    match expr {
        HirExpr::Const(_, ty)
        | HirExpr::Unary { ty, .. }
        | HirExpr::Binary { ty, .. }
        | HirExpr::Select { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::Load { ty, .. }
        | HirExpr::Cast { ty, .. }
        | HirExpr::FieldAccess { ty, .. }
        | HirExpr::Index { elem_ty: ty, .. } => ty.clone(),
        HirExpr::PtrOffset { .. } | HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => {
            NirType::Ptr(Box::new(NirType::Unknown))
        }
        HirExpr::Var(_) | HirExpr::AggregateCopy { .. } => NirType::Unknown,
    }
}

/// Fold null-check join sugar:
/// `x = c ? a : b; return ~c ? x : a` → `return x` (then collapse even with call).
///
/// Neither fold touches an assignment to a global: it is a store the program
/// makes, which `g = e; return g;` -> `return e;` would delete.
pub(super) fn fold_redundant_select_return_join(
    stmts: &mut Vec<HirStmt>,
    globals: &std::collections::HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= fold_redundant_select_return_join(b, globals);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= fold_redundant_select_return_join(then_body, globals);
                changed |= fold_redundant_select_return_join(else_body, globals);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= fold_redundant_select_return_join(&mut case.body, globals);
                }
                changed |= fold_redundant_select_return_join(default, globals);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        let can_fold_to_x = match (&stmts[i], &stmts[i + 1]) {
            (
                HirStmt::Assign {
                    lhs: HirLValue::Var(x),
                    rhs:
                        HirExpr::Select {
                            cond: c1,
                            then_expr: t1,
                            else_expr: e1,
                            ..
                        },
                    ..
                },
                HirStmt::Return(
                    Some(HirExpr::Select {
                        cond: c2,
                        then_expr: t2,
                        else_expr: e2,
                        ..
                    }),
                    _,
                ),
            ) => {
                let x_var = |e: &HirExpr| matches!(e, HirExpr::Var(n) if n == x);
                if globals.contains(x) {
                    i += 1;
                    continue;
                }
                // Both conditions are evaluated before the joined return;
                // dropping the second evaluation is only sound when it is
                // side-effect free and reads no memory (a global read is a
                // load). Nor may either condition observe `x`, whose value
                // the assignment in between changes.
                let conditions_sound = expr_is_presentation_pure(c1)
                    && expr_is_presentation_pure(c2)
                    && !expr_reads_global(c1, globals)
                    && !expr_reads_global(c2, globals)
                    && !expr_mentions_var(c1, x)
                    && !expr_mentions_var(c2, x);
                // The expression duplicated across the two selects is
                // evaluated twice before the fold and once after it; require
                // it to be a pure, non-memory value.
                let duplicate_is_pure = |arm: &HirExpr| {
                    expr_is_presentation_pure(arm) && !expr_reads_global(arm, globals)
                };
                conditions_sound
                    && (
                        // apply_binop: x = !p ? 0 : call; return !(p==0) ? x : 0
                        // c1 nullish, c2 non-nullish, t2=x, e2=t1 (t1 is duplicated)
                        (cond_are_negations(c1, c2)
                            && x_var(t2)
                            && t1.as_ref() == e2.as_ref()
                            && duplicate_is_pure(t1))
                        // x = c ? a : b; return c ? a : x (t1 is duplicated)
                        || (cond_logically_same(c1, c2)
                            && t1.as_ref() == t2.as_ref()
                            && x_var(e2)
                            && duplicate_is_pure(t1))
                        // x = c ? a : b; return !c ? b : x (e1 is duplicated)
                        || (cond_are_negations(c1, c2)
                            && e1.as_ref() == t2.as_ref()
                            && x_var(e2)
                            && duplicate_is_pure(e1))
                    )
            }
            _ => false,
        };
        if can_fold_to_x {
            if let HirStmt::Assign {
                lhs: HirLValue::Var(x),
                ..
            } = &stmts[i]
            {
                let x = x.clone();
                stmts[i + 1] = HirStmt::Return(Some(HirExpr::Var(x)), stmts[i + 1].origin());
                changed = true;
            }
        }
        // Collapse `x = rhs; return x` for any rhs (call/select safe: single eval).
        if let (
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                rhs,
                ..
            },
            HirStmt::Return(Some(HirExpr::Var(ret_name)), _),
        ) = (&stmts[i], &stmts[i + 1])
        {
            if name == ret_name && !globals.contains(name) {
                stmts[i] = HirStmt::Return(Some(rhs.clone()), stmts[i].origin());
                stmts.remove(i + 1);
                changed = true;
                continue;
            }
        }
        i += 1;
    }
    changed
}

fn cond_logically_same(a: &HirExpr, b: &HirExpr) -> bool {
    if a == b {
        return true;
    }
    match (normalize_truthiness(a), normalize_truthiness(b)) {
        (Truthiness::Zero(x), Truthiness::Zero(y))
        | (Truthiness::NonZero(x), Truthiness::NonZero(y)) => x == y,
        _ => false,
    }
}

fn cond_are_negations(a: &HirExpr, b: &HirExpr) -> bool {
    if let Some(inner) = peel_logical_not(a) {
        if cond_logically_same(&inner, b) {
            return true;
        }
    }
    if let Some(inner) = peel_logical_not(b) {
        if cond_logically_same(&inner, a) {
            return true;
        }
    }
    match (normalize_truthiness(a), normalize_truthiness(b)) {
        (Truthiness::Zero(x), Truthiness::NonZero(y))
        | (Truthiness::NonZero(x), Truthiness::Zero(y)) => x == y,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Truthiness {
    /// Expression is true when `var == 0` / nullish.
    Zero(String),
    /// Expression is true when `var != 0` / non-null.
    NonZero(String),
    Other,
}

fn normalize_truthiness(expr: &HirExpr) -> Truthiness {
    match expr {
        HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr,
            ..
        } => match normalize_truthiness(expr) {
            Truthiness::Zero(v) => Truthiness::NonZero(v),
            Truthiness::NonZero(v) => Truthiness::Zero(v),
            Truthiness::Other => Truthiness::Other,
        },
        HirExpr::Binary {
            op: HirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (HirExpr::Var(v), HirExpr::Const(0, _)) | (HirExpr::Const(0, _), HirExpr::Var(v)) => {
                Truthiness::Zero(v.clone())
            }
            _ => Truthiness::Other,
        },
        HirExpr::Binary {
            op: HirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } => match (lhs.as_ref(), rhs.as_ref()) {
            (HirExpr::Var(v), HirExpr::Const(0, _)) | (HirExpr::Const(0, _), HirExpr::Var(v)) => {
                Truthiness::NonZero(v.clone())
            }
            _ => Truthiness::Other,
        },
        // Bare `var` used as condition ⇒ non-zero / non-null.
        HirExpr::Var(v) => Truthiness::NonZero(v.clone()),
        // `!var` handled above via Unary Not.
        // A cast only preserves zero/non-zero when its source/destination
        // widths prove it (widening/same-width integers, bool to int/pointer).
        // A narrowing cast can turn a non-zero value into zero.
        HirExpr::Cast { ty, expr } if cast_preserves_truthiness(expr, ty) => {
            normalize_truthiness(expr)
        }
        _ => Truthiness::Other,
    }
}

fn cast_preserves_truthiness(source: &HirExpr, dest: &NirType) -> bool {
    let src = expr_result_type(source);
    match (&src, dest) {
        (NirType::Unknown, _) | (_, NirType::Unknown) => false,
        (a, b) if a == b => true,
        (NirType::Bool, NirType::Int { .. } | NirType::Ptr(_)) => true,
        (NirType::Int { bits: src_bits, .. }, NirType::Int { bits: dst_bits, .. }) => {
            dst_bits >= src_bits
        }
        _ => false,
    }
}

fn peel_logical_not(expr: &HirExpr) -> Option<HirExpr> {
    match expr {
        HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr,
            ..
        } => Some(expr.as_ref().clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cond_logically_same_does_not_equate_distinct_other_expressions() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let a_lt_5 = HirExpr::Binary {
            op: HirBinaryOp::SLt,
            lhs: Box::new(HirExpr::Var("a".into())),
            rhs: Box::new(HirExpr::Const(5, i32_ty.clone())),
            ty: NirType::Bool,
        };
        let b_gt_2 = HirExpr::Binary {
            op: HirBinaryOp::SGt,
            lhs: Box::new(HirExpr::Var("b".into())),
            rhs: Box::new(HirExpr::Const(2, i32_ty)),
            ty: NirType::Bool,
        };
        assert!(!cond_logically_same(&a_lt_5, &b_gt_2));
    }

    #[test]
    fn condition_rewrite_keeps_double_negation_of_non_boolean_value() {
        let int_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let var_x = HirExpr::Var("x".into());
        let double_not = HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr: Box::new(var_x),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        let mut expr = double_not.clone();
        assert!(!canonicalize_conditions_in_expr(&mut expr, &HashSet::new()));
        assert_eq!(expr, double_not, "!!x must not drop to x for an integer x");

        // Positive control: a Boolean comparison is untouched by double-not,
        // and canonicalization still removes the redundant negation.
        let cmp = HirExpr::Binary {
            op: HirBinaryOp::Eq,
            lhs: Box::new(HirExpr::Var("x".into())),
            rhs: Box::new(HirExpr::Const(0, int_ty)),
            ty: NirType::Bool,
        };
        let mut bool_expr = HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr: Box::new(cmp.clone()),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        };
        assert!(canonicalize_conditions_in_expr(
            &mut bool_expr,
            &HashSet::new()
        ));
        assert_eq!(bool_expr, cmp);
    }

    #[test]
    fn truthiness_does_not_forget_a_narrowing_cast() {
        let var_x = HirExpr::Var("x".into());
        let narrowed = HirExpr::Cast {
            ty: NirType::Int {
                bits: 8,
                signed: false,
            },
            expr: Box::new(var_x.clone()),
        };
        assert!(
            !cond_logically_same(&narrowed, &var_x),
            "(u8)x == 0 differs from x == 0 for x = 256"
        );

        // A truthiness-preserving Bool-to-int cast may still normalize its
        // operand.
        let cmp = HirExpr::Binary {
            op: HirBinaryOp::Eq,
            lhs: Box::new(var_x),
            rhs: Box::new(HirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )),
            ty: NirType::Bool,
        };
        let widened = HirExpr::Cast {
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            expr: Box::new(cmp.clone()),
        };
        assert_eq!(normalize_truthiness(&widened), normalize_truthiness(&cmp));
    }

    fn select_pair_join_stmts(
        x: &str,
        c1: HirExpr,
        t1: HirExpr,
        e1: HirExpr,
        c2: HirExpr,
        t2: HirExpr,
        e2: HirExpr,
    ) -> Vec<HirStmt> {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var(x.into()),
                rhs: HirExpr::Select {
                    cond: Box::new(c1),
                    then_expr: Box::new(t1),
                    else_expr: Box::new(e1),
                    ty: i32_ty.clone(),
                },
            },
            HirStmt::Return(
                Some(HirExpr::Select {
                    cond: Box::new(c2),
                    then_expr: Box::new(t2),
                    else_expr: Box::new(e2),
                    ty: i32_ty,
                }),
                Default::default(),
            ),
        ]
    }

    #[test]
    fn select_return_join_rejects_conditions_with_calls() {
        let call = HirExpr::Call {
            origin: None,
            target: "next".into(),
            args: vec![],
            ty: NirType::Bool,
        };
        let mut stmts = select_pair_join_stmts(
            "x",
            call.clone(),
            HirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            ),
            HirExpr::Const(
                2,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            ),
            call,
            HirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            ),
            HirExpr::Var("x".into()),
        );
        let before = stmts.clone();
        assert!(!fold_redundant_select_return_join(
            &mut stmts,
            &HashSet::new()
        ));
        assert_eq!(stmts, before);
    }

    #[test]
    fn select_return_join_rejects_global_reads_and_duplicated_calls() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let cond = HirExpr::Var("c".into());
        let not_cond = HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(cond.clone()),
            ty: NirType::Bool,
        };
        let call = HirExpr::Call {
            origin: None,
            target: "f".into(),
            args: vec![],
            ty: i32_ty.clone(),
        };
        let mut duplicated_call = select_pair_join_stmts(
            "x",
            cond.clone(),
            call.clone(),
            HirExpr::Const(2, i32_ty.clone()),
            not_cond.clone(),
            HirExpr::Var("x".into()),
            call,
        );
        let call_before = duplicated_call.clone();
        assert!(!fold_redundant_select_return_join(
            &mut duplicated_call,
            &HashSet::new()
        ));
        assert_eq!(duplicated_call, call_before);

        let globals: HashSet<String> = ["g".to_string()].into_iter().collect();
        let mut duplicated_read = select_pair_join_stmts(
            "x",
            HirExpr::Var("g".into()),
            HirExpr::Const(1, i32_ty.clone()),
            HirExpr::Const(2, i32_ty.clone()),
            HirExpr::Var("g".into()),
            HirExpr::Const(1, i32_ty),
            HirExpr::Var("x".into()),
        );
        let read_before = duplicated_read.clone();
        assert!(!fold_redundant_select_return_join(
            &mut duplicated_read,
            &globals
        ));
        assert_eq!(duplicated_read, read_before);
    }

    #[test]
    fn select_return_join_rejects_condition_observing_the_assigned_var() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let cond = HirExpr::Binary {
            op: HirBinaryOp::Eq,
            lhs: Box::new(HirExpr::Var("x".into())),
            rhs: Box::new(HirExpr::Const(0, i32_ty.clone())),
            ty: NirType::Bool,
        };
        let mut stmts = select_pair_join_stmts(
            "x",
            cond.clone(),
            HirExpr::Const(1, i32_ty.clone()),
            HirExpr::Const(0, i32_ty.clone()),
            cond,
            HirExpr::Const(1, i32_ty),
            HirExpr::Var("x".into()),
        );
        let before = stmts.clone();
        assert!(!fold_redundant_select_return_join(
            &mut stmts,
            &HashSet::new()
        ));
        assert_eq!(stmts, before);
    }

    #[test]
    fn fold_redundant_select_return_join_preserves_unsound_negated_arm() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let cond = HirExpr::Var("cond".into());
        let not_cond = HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(cond.clone()),
            ty: NirType::Bool,
        };
        let mut stmts = vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Select {
                    cond: Box::new(cond),
                    then_expr: Box::new(HirExpr::Const(1, i32_ty.clone())),
                    else_expr: Box::new(HirExpr::Const(2, i32_ty.clone())),
                    ty: i32_ty.clone(),
                },
            },
            HirStmt::Return(
                Some(HirExpr::Select {
                    cond: Box::new(not_cond),
                    then_expr: Box::new(HirExpr::Const(1, i32_ty.clone())),
                    else_expr: Box::new(HirExpr::Var("x".into())),
                    ty: i32_ty,
                }),
                Default::default(),
            ),
        ];
        assert!(!fold_redundant_select_return_join(
            &mut stmts,
            &HashSet::new()
        ));
        assert_eq!(stmts.len(), 2);
    }

    #[test]
    fn simplifies_presentation_bool_select_and_preserves_int_select() {
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let ne_zero = HirExpr::Binary {
            op: HirBinaryOp::Ne,
            lhs: Box::new(HirExpr::Var("a1".into())),
            rhs: Box::new(HirExpr::Const(0, u32_ty.clone())),
            ty: NirType::Bool,
        };
        let int_select = HirExpr::Select {
            cond: Box::new(ne_zero.clone()),
            then_expr: Box::new(HirExpr::Const(0, u32_ty.clone())),
            else_expr: Box::new(HirExpr::Const(1, u32_ty.clone())),
            ty: u32_ty.clone(),
        };
        let mut cond_expr = HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(HirExpr::Cast {
                ty: NirType::Bool,
                expr: Box::new(int_select.clone()),
            }),
            ty: NirType::Bool,
        };
        let globals = HashSet::new();
        assert!(canonicalize_conditions_in_expr(&mut cond_expr, &globals));
        assert_eq!(cond_expr, ne_zero);

        // Full presentation firewall check.
        let mut func = HirFunction {
            name: "f".into(),
            params: Vec::new(),
            locals: Vec::new(),
            return_type: u32_ty.clone(),
            surface_return_type_name: None,
            body: vec![HirStmt::If {
                cond: HirExpr::Unary {
                    op: HirUnaryOp::Not,
                    expr: Box::new(HirExpr::Cast {
                        ty: NirType::Bool,
                        expr: Box::new(int_select.clone()),
                    }),
                    ty: NirType::Bool,
                },
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(2, u32_ty.clone())),
                    Default::default(),
                )],
                else_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(1, u32_ty.clone())),
                    Default::default(),
                )],
                origin: Default::default(),
            }],
            callee_summaries: Default::default(),
            ..Default::default()
        };
        let report = apply_hir_presentation_with_globals_reported(&mut func, &globals);
        assert!(!report.rolled_back, "{report:?}");
        assert!(
            matches!(
                &func.body[0],
                HirStmt::If { cond, .. } if cond == &ne_zero
            ) || matches!(
                &func.body[0],
                HirStmt::Return(Some(HirExpr::Select { cond, .. }), _) if cond.as_ref() == &ne_zero
            ),
            "unexpected body: {:?}",
            func.body
        );

        // Negative control: integer-typed Select without Bool cast or Not stays intact.
        let mut untouched = int_select.clone();
        assert!(!canonicalize_conditions_in_expr(&mut untouched, &globals));
        assert_eq!(untouched, int_select);
    }
}
