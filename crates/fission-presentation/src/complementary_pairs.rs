use super::*;

/// `if (c) { A } if (!c) { B }` → `if (c) { A } else { B }` when `c` is pure and
/// `A` does not reassign any variable read by `c` (and `A` cannot mutate a
/// global/exposed variable read by `c`).
///
/// Matches predicated/conditional-move pairs emitted by ARM Thumb-2 `IT` blocks
/// and similar lowering across architectures; feeds directly into
/// [`fold_if_else_pure_same_var_assign`].
pub(crate) fn fold_complementary_if_pairs(
    stmts: &mut Vec<HirStmt>,
    globals: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= fold_complementary_if_pairs(b, globals);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= fold_complementary_if_pairs(then_body, globals);
                changed |= fold_complementary_if_pairs(else_body, globals);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= fold_complementary_if_pairs(&mut case.body, globals);
                }
                changed |= fold_complementary_if_pairs(default, globals);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        let is_pair = can_combine(&stmts[i], &stmts[i + 1], globals);
        if is_pair {
            let HirStmt::If {
                then_body: then2, ..
            } = stmts.remove(i + 1)
            else {
                unreachable!("matched immediately above")
            };
            let HirStmt::If { else_body, .. } = &mut stmts[i] else {
                unreachable!("matched immediately above")
            };
            *else_body = then2;
            changed = true;
            continue;
        }
        i += 1;
    }
    changed
}

fn conditions_are_complementary(c1: &HirExpr, c2: &HirExpr) -> bool {
    let matches_not = |neg: &HirExpr, pos: &HirExpr| match neg {
        HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr,
            ..
        } => expr.as_ref() == pos,
        _ => false,
    };
    matches_not(c1, c2) || matches_not(c2, c1)
}

fn stmts_may_alter_cond(stmts: &[HirStmt], cond: &HirExpr, globals: &HashSet<String>) -> bool {
    let mut cond_vars = HashSet::new();
    collect_expr_vars(cond, &mut cond_vars);
    let cond_mentions_global = cond_vars.iter().any(|v| globals.contains(v));
    stmts.iter().any(|stmt| {
        cond_vars.iter().any(|v| assigns_var_name(stmt, v))
            || (cond_mentions_global && stmt_has_call_or_store(stmt))
    })
}

fn collect_expr_vars(expr: &HirExpr, out: &mut HashSet<String>) {
    match expr {
        HirExpr::Var(name) => {
            out.insert(name.clone());
        }
        HirExpr::Cast { expr, .. }
        | HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::PtrOffset { base: expr, .. }
        | HirExpr::FieldAccess { base: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => collect_expr_vars(expr, out),
        HirExpr::Binary { lhs, rhs, .. } => {
            collect_expr_vars(lhs, out);
            collect_expr_vars(rhs, out);
        }
        HirExpr::Index { base, index, .. } => {
            collect_expr_vars(base, out);
            collect_expr_vars(index, out);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_expr_vars(cond, out);
            collect_expr_vars(then_expr, out);
            collect_expr_vars(else_expr, out);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_vars(arg, out);
            }
        }
        HirExpr::Const(..) | HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => {}
    }
}

fn stmt_has_call_or_store(stmt: &HirStmt) -> bool {
    match stmt {
        HirStmt::Assign {
            lhs: HirLValue::Deref { .. },
            ..
        } => true,
        HirStmt::Assign { rhs, .. } | HirStmt::Expr(rhs, _) => expr_has_call(rhs),
        HirStmt::Return(Some(rhs), _) => expr_has_call(rhs),
        HirStmt::Block(b) | HirStmt::While { body: b, .. } | HirStmt::DoWhile { body: b, .. } => {
            b.iter().any(stmt_has_call_or_store)
        }
        HirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref().is_some_and(stmt_has_call_or_store)
                || update.as_deref().is_some_and(stmt_has_call_or_store)
                || body.iter().any(stmt_has_call_or_store)
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_has_call(cond)
                || then_body.iter().any(stmt_has_call_or_store)
                || else_body.iter().any(stmt_has_call_or_store)
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_has_call(expr)
                || cases
                    .iter()
                    .any(|c| c.body.iter().any(stmt_has_call_or_store))
                || default.iter().any(stmt_has_call_or_store)
        }
        _ => false,
    }
}

fn expr_has_call(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::Call { .. } => true,
        HirExpr::Cast { expr, .. }
        | HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::PtrOffset { base: expr, .. }
        | HirExpr::FieldAccess { base: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => expr_has_call(expr),
        HirExpr::Binary { lhs, rhs, .. } => expr_has_call(lhs) || expr_has_call(rhs),
        HirExpr::Index { base, index, .. } => expr_has_call(base) || expr_has_call(index),
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => expr_has_call(cond) || expr_has_call(then_expr) || expr_has_call(else_expr),
        HirExpr::Var(_)
        | HirExpr::Const(..)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_) => false,
    }
}

fn can_combine(left: &HirStmt, right: &HirStmt, globals: &HashSet<String>) -> bool {
    match (left, right) {
        (
            HirStmt::If {
                cond: c1,
                then_body: then1,
                else_body: else1,
                ..
            },
            HirStmt::If {
                cond: c2,
                then_body: then2,
                else_body: else2,
                ..
            },
        ) if else1.is_empty()
            && else2.is_empty()
            && expr_is_presentation_pure(c1)
            && expr_is_presentation_pure(c2)
            && conditions_are_complementary(c1, c2)
            && !stmts_may_alter_cond(then1, c1, globals)
            && !then2.iter().any(|s| matches!(s, HirStmt::Label(_))) =>
        {
            true
        }
        _ => false,
    }
}
