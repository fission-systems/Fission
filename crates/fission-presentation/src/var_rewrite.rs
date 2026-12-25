//! Variable mention queries and in-place substitution over HIR trees.

use super::*;
use fission_midend_core::util::expr_type;

pub(super) fn expr_mentions_var(expr: &HirExpr, name: &str) -> bool {
    match expr {
        HirExpr::Var(n) => n == name,
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) | HirExpr::Const(_, _) => false,
        HirExpr::Unary { expr, .. } | HirExpr::Cast { expr, .. } => expr_mentions_var(expr, name),
        HirExpr::Binary { lhs, rhs, .. } => {
            expr_mentions_var(lhs, name) || expr_mentions_var(rhs, name)
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_mentions_var(cond, name)
                || expr_mentions_var(then_expr, name)
                || expr_mentions_var(else_expr, name)
        }
        HirExpr::Call { args, .. } => args.iter().any(|a| expr_mentions_var(a, name)),
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => expr_mentions_var(ptr, name),
        HirExpr::Index { base, index, .. } => {
            expr_mentions_var(base, name) || expr_mentions_var(index, name)
        }
    }
}

pub(super) fn replace_var_in_expr(expr: &mut HirExpr, name: &str, replacement: &HirExpr) {
    match expr {
        HirExpr::Var(var) if var == name => *expr = replacement.clone(),
        HirExpr::Var(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::Const(_, _) => {}
        HirExpr::Cast { expr, .. } | HirExpr::Unary { expr, .. } => {
            replace_var_in_expr(expr, name, replacement)
        }
        HirExpr::Binary { lhs, rhs, .. } => {
            replace_var_in_expr(lhs, name, replacement);
            replace_var_in_expr(rhs, name, replacement);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            replace_var_in_expr(cond, name, replacement);
            replace_var_in_expr(then_expr, name, replacement);
            replace_var_in_expr(else_expr, name, replacement);
        }
        HirExpr::Call { args, .. } => {
            for a in args {
                replace_var_in_expr(a, name, replacement);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => replace_var_in_expr(ptr, name, replacement),
        HirExpr::Index { base, index, .. } => {
            replace_var_in_expr(base, name, replacement);
            replace_var_in_expr(index, name, replacement);
        }
    }
}

pub(super) fn replace_var_in_lvalue(lhs: &mut HirLValue, name: &str, replacement: &HirExpr) {
    match lhs {
        HirLValue::Var(_) => {}
        HirLValue::Deref { ptr, .. } => replace_var_in_expr(ptr, name, replacement),
        HirLValue::Index { base, index, .. } => {
            replace_var_in_expr(base, name, replacement);
            replace_var_in_expr(index, name, replacement);
        }
        HirLValue::FieldAccess { base, .. } => replace_var_in_expr(base, name, replacement),
    }
}

pub(super) fn replace_var_in_stmt(stmt: &mut HirStmt, name: &str, replacement: &HirExpr) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            replace_var_in_lvalue(lhs, name, replacement);
            replace_var_in_expr(rhs, name, replacement);
        }
        HirStmt::Expr(e, _) | HirStmt::Return(Some(e), _) | HirStmt::VaStart { va_list: e, .. } => {
            replace_var_in_expr(e, name, replacement)
        }
        HirStmt::Return(None, _)
        | HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => {}
        HirStmt::Block(body) => {
            for s in body {
                replace_var_in_stmt(s, name, replacement);
            }
        }
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
            replace_var_in_expr(cond, name, replacement);
            for s in body {
                replace_var_in_stmt(s, name, replacement);
            }
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            replace_var_in_expr(cond, name, replacement);
            for s in then_body {
                replace_var_in_stmt(s, name, replacement);
            }
            for s in else_body {
                replace_var_in_stmt(s, name, replacement);
            }
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                replace_var_in_stmt(i, name, replacement);
            }
            if let Some(c) = cond {
                replace_var_in_expr(c, name, replacement);
            }
            if let Some(u) = update {
                replace_var_in_stmt(u, name, replacement);
            }
            for s in body {
                replace_var_in_stmt(s, name, replacement);
            }
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            replace_var_in_expr(expr, name, replacement);
            for case in cases {
                for s in &mut case.body {
                    replace_var_in_stmt(s, name, replacement);
                }
            }
            for s in default {
                replace_var_in_stmt(s, name, replacement);
            }
        }
    }
}

/// Whether C could tell `source` from `source` converted to `declared`.
///
/// An integer conversion shows when it truncates, when it makes a negative
/// value of a narrower signed one unsigned, or when C reads the source in the
/// other signedness at that width.
pub(super) fn conversion_is_visible(
    declared: &NirType,
    source: &HirExpr,
    types: &HashMap<String, NirType>,
) -> bool {
    let NirType::Int { bits, signed } = *declared else {
        return false;
    };
    let source_ty = match source {
        HirExpr::Var(name) => types.get(name).cloned(),
        other => Some(expr_type(other)),
    };
    let Some(NirType::Int {
        bits: from,
        signed: from_signed,
    }) = source_ty
    else {
        return false;
    };
    if from < bits {
        return from_signed && !signed;
    }
    from > bits || from_signed != signed || reads_unsigned(source, types, bits) == signed
}

/// Whether C reads `expr` as unsigned at `bits`: the usual arithmetic
/// conversions over the declared types of its variables. A node's type does
/// not decide it: `a | 1` of an `unsigned long long` is one.
fn reads_unsigned(expr: &HirExpr, types: &HashMap<String, NirType>, bits: u32) -> bool {
    let unsigned = |ty: &NirType| matches!(ty, NirType::Int { bits: of, signed: false } if *of >= bits.max(32));
    match expr {
        HirExpr::Var(name) => types.get(name).is_some_and(unsigned),
        HirExpr::Cast { ty, .. }
        | HirExpr::Load { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::FieldAccess { ty, .. }
        | HirExpr::Index { elem_ty: ty, .. } => unsigned(ty),
        HirExpr::Unary { op, expr, .. } => {
            !matches!(op, HirUnaryOp::Not) && reads_unsigned(expr, types, bits)
        }
        HirExpr::Binary { op, lhs, rhs, .. } => match op {
            HirBinaryOp::Add
            | HirBinaryOp::Sub
            | HirBinaryOp::Mul
            | HirBinaryOp::Div
            | HirBinaryOp::Mod
            | HirBinaryOp::And
            | HirBinaryOp::Or
            | HirBinaryOp::Xor => {
                reads_unsigned(lhs, types, bits) || reads_unsigned(rhs, types, bits)
            }
            HirBinaryOp::Shl | HirBinaryOp::Shr | HirBinaryOp::Sar => {
                reads_unsigned(lhs, types, bits)
            }
            _ => false,
        },
        HirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => reads_unsigned(then_expr, types, bits) || reads_unsigned(else_expr, types, bits),
        HirExpr::Const(..)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::PtrOffset { .. }
        | HirExpr::AggregateCopy { .. } => false,
    }
}

/// Before `name` is replaced by its definition, keep the conversion that the
/// assignment to `name` made wherever C would notice losing it.
///
/// Under a widening cast (C extends by the operand's signedness) and under
/// `/` or `%` (C divides in the operands' signedness) each use of `name` is
/// read at `declared`: with `s: long long`, `s = a | 1` of an `unsigned long
/// long`, `(__int128)s` sign-extends and `(__int128)(a | 1)` does not.
pub(super) fn keep_declared_conversion(stmt: &mut HirStmt, name: &str, declared: &NirType) {
    let NirType::Int { bits, .. } = *declared else {
        return;
    };
    for_each_stmt_expr_mut(stmt, &mut |expr| {
        view_reads(expr, name, declared, bits, false)
    });
}

fn view_reads(expr: &mut HirExpr, name: &str, declared: &NirType, bits: u32, observed: bool) {
    match expr {
        HirExpr::Var(var) => {
            if observed && var == name {
                let read = std::mem::replace(expr, HirExpr::Const(0, NirType::Unknown));
                *expr = HirExpr::Cast {
                    ty: declared.clone(),
                    expr: Box::new(read),
                };
            }
        }
        HirExpr::Cast { ty, expr } => {
            // A cast no wider than the variable reads the same bits either way.
            let widens = matches!(ty, NirType::Int { bits: to, .. } if *to > bits);
            view_reads(expr, name, declared, bits, widens);
        }
        HirExpr::Binary { op, lhs, rhs, .. } => {
            let observed = observed || matches!(op, HirBinaryOp::Div | HirBinaryOp::Mod);
            view_reads(lhs, name, declared, bits, observed);
            view_reads(rhs, name, declared, bits, observed);
        }
        HirExpr::Unary { expr, .. } => view_reads(expr, name, declared, bits, observed),
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            view_reads(cond, name, declared, bits, false);
            view_reads(then_expr, name, declared, bits, observed);
            view_reads(else_expr, name, declared, bits, observed);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                view_reads(arg, name, declared, bits, false);
            }
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => view_reads(ptr, name, declared, bits, false),
        HirExpr::Index { base, index, .. } => {
            view_reads(base, name, declared, bits, false);
            view_reads(index, name, declared, bits, false);
        }
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) | HirExpr::Const(..) => {}
    }
}

/// Visit every expression a statement evaluates.
fn for_each_stmt_expr_mut(stmt: &mut HirStmt, visit: &mut impl FnMut(&mut HirExpr)) {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                HirLValue::Var(_) => {}
                HirLValue::Deref { ptr, .. } | HirLValue::FieldAccess { base: ptr, .. } => {
                    visit(ptr)
                }
                HirLValue::Index { base, index, .. } => {
                    visit(base);
                    visit(index);
                }
            }
            visit(rhs);
        }
        HirStmt::Expr(expr, _)
        | HirStmt::Return(Some(expr), _)
        | HirStmt::VaStart { va_list: expr, .. } => visit(expr),
        HirStmt::Return(None, _)
        | HirStmt::Label(_)
        | HirStmt::Goto(_)
        | HirStmt::Break
        | HirStmt::Continue => {}
        HirStmt::Block(body) => {
            for stmt in body {
                for_each_stmt_expr_mut(stmt, visit);
            }
        }
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
            visit(cond);
            for stmt in body {
                for_each_stmt_expr_mut(stmt, visit);
            }
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            visit(cond);
            for stmt in then_body.iter_mut().chain(else_body) {
                for_each_stmt_expr_mut(stmt, visit);
            }
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(stmt) = init {
                for_each_stmt_expr_mut(stmt, visit);
            }
            if let Some(cond) = cond {
                visit(cond);
            }
            if let Some(stmt) = update {
                for_each_stmt_expr_mut(stmt, visit);
            }
            for stmt in body {
                for_each_stmt_expr_mut(stmt, visit);
            }
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            visit(expr);
            for case in cases {
                for stmt in &mut case.body {
                    for_each_stmt_expr_mut(stmt, visit);
                }
            }
            for stmt in default {
                for_each_stmt_expr_mut(stmt, visit);
            }
        }
    }
}

/// Occurrences of `name` in `expr`.
pub(super) fn count_var_mentions(expr: &HirExpr, name: &str) -> usize {
    match expr {
        HirExpr::Var(n) => usize::from(n == name),
        HirExpr::Cast { expr, .. }
        | HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::PtrOffset { base: expr, .. }
        | HirExpr::FieldAccess { base: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => count_var_mentions(expr, name),
        HirExpr::Binary { lhs, rhs, .. } => {
            count_var_mentions(lhs, name) + count_var_mentions(rhs, name)
        }
        HirExpr::Index { base, index, .. } => {
            count_var_mentions(base, name) + count_var_mentions(index, name)
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_var_mentions(cond, name)
                + count_var_mentions(then_expr, name)
                + count_var_mentions(else_expr, name)
        }
        HirExpr::Call { args, .. } => args.iter().map(|a| count_var_mentions(a, name)).sum(),
        _ => 0,
    }
}

/// Replace every `Var(name)` in `expr` with `value`.
pub(super) fn substitute_var(expr: &mut HirExpr, name: &str, value: &HirExpr) {
    match expr {
        HirExpr::Var(n) if n == name => *expr = value.clone(),
        HirExpr::Var(_) => {}
        HirExpr::Cast { expr: inner, .. }
        | HirExpr::Unary { expr: inner, .. }
        | HirExpr::Load { ptr: inner, .. }
        | HirExpr::PtrOffset { base: inner, .. }
        | HirExpr::FieldAccess { base: inner, .. }
        | HirExpr::AggregateCopy { src: inner, .. } => substitute_var(inner, name, value),
        HirExpr::Binary { lhs, rhs, .. } => {
            substitute_var(lhs, name, value);
            substitute_var(rhs, name, value);
        }
        HirExpr::Index { base, index, .. } => {
            substitute_var(base, name, value);
            substitute_var(index, name, value);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            substitute_var(cond, name, value);
            substitute_var(then_expr, name, value);
            substitute_var(else_expr, name, value);
        }
        HirExpr::Call { args, .. } => {
            for a in args {
                substitute_var(a, name, value);
            }
        }
        _ => {}
    }
}
