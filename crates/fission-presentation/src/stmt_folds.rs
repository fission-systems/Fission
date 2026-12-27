//! Statement-level folds: redundant blocks, pure if/else value joins,
//! empty-arm cleanup.

use super::*;

pub(super) fn flatten_redundant_blocks(stmts: &mut Vec<HirStmt>) -> bool {
    let mut changed = false;
    let mut out = Vec::with_capacity(stmts.len());
    for stmt in std::mem::take(stmts) {
        match stmt {
            HirStmt::Block(mut body) => {
                // Recurse for its effect only: unwrapping this block below
                // sets `changed` regardless of what the recursion reports.
                flatten_redundant_blocks(&mut body);
                // Unwrap brace-only wrappers into the parent sequence for HIR.
                out.extend(body);
                changed = true;
            }
            mut other => {
                match &mut other {
                    HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                        changed |= flatten_redundant_blocks(body);
                    }
                    HirStmt::If {
                        then_body,
                        else_body,
                        ..
                    } => {
                        changed |= flatten_redundant_blocks(then_body);
                        changed |= flatten_redundant_blocks(else_body);
                    }
                    HirStmt::For { body, .. } => {
                        changed |= flatten_redundant_blocks(body);
                    }
                    HirStmt::Switch { cases, default, .. } => {
                        for case in cases {
                            changed |= flatten_redundant_blocks(&mut case.body);
                        }
                        changed |= flatten_redundant_blocks(default);
                    }
                    _ => {}
                }
                out.push(other);
            }
        }
    }
    *stmts = out;
    changed
}

/// `if (c) { A } if (!c) { B }` → `if (c) { A } else { B }` when `c` is pure and
/// `A` does not reassign any variable read by `c` (and `A` cannot mutate a
/// global/exposed variable read by `c`).
///
/// Matches predicated/conditional-move pairs emitted by ARM Thumb-2 `IT` blocks
/// and similar lowering across architectures; feeds directly into
/// [`fold_if_else_pure_same_var_assign`].
pub(super) fn fold_complementary_if_pairs(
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
        let is_pair = match (&stmts[i], &stmts[i + 1]) {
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
        };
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

/// `if (c) { x = a; } else { x = b; }` → `x = c ? a : b` when c/a/b are presentation-pure.
pub(super) fn fold_if_else_pure_same_var_assign(stmts: &mut Vec<HirStmt>) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= fold_if_else_pure_same_var_assign(b);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= fold_if_else_pure_same_var_assign(then_body);
                changed |= fold_if_else_pure_same_var_assign(else_body);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= fold_if_else_pure_same_var_assign(&mut case.body);
                }
                changed |= fold_if_else_pure_same_var_assign(default);
            }
            _ => {}
        }
    }

    for stmt in stmts.iter_mut() {
        let HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } = stmt
        else {
            continue;
        };
        if else_body.is_empty() || !expr_is_presentation_pure(cond) {
            continue;
        }
        let Some((then_name, then_rhs)) = single_var_assign(then_body) else {
            continue;
        };
        let Some((else_name, else_rhs)) = single_var_assign(else_body) else {
            continue;
        };
        if then_name != else_name {
            continue;
        }
        if !expr_is_presentation_pure(then_rhs) || !expr_is_presentation_pure(else_rhs) {
            continue;
        }
        // Avoid self-referential select: `x = c ? x : e` would be wrong if x is live-in.
        if expr_mentions_var(cond, then_name)
            || expr_mentions_var(then_rhs, then_name)
            || expr_mentions_var(else_rhs, then_name)
        {
            continue;
        }
        let ty = expr_result_type(then_rhs);
        *stmt = HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(then_name.to_string()),
            rhs: HirExpr::Select {
                cond: Box::new(cond.clone()),
                then_expr: Box::new(then_rhs.clone()),
                else_expr: Box::new(else_rhs.clone()),
                ty,
            },
        };
        changed = true;
    }
    changed
}

/// `if (c) { return a; } return b;` → `return c ? a : b` when operands are pure.
pub(super) fn fold_if_return_fallthrough_return(
    stmts: &mut Vec<HirStmt>,
    goto_targets: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= fold_if_return_fallthrough_return(b, goto_targets);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= fold_if_return_fallthrough_return(then_body, goto_targets);
                changed |= fold_if_return_fallthrough_return(else_body, goto_targets);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= fold_if_return_fallthrough_return(&mut case.body, goto_targets);
                }
                changed |= fold_if_return_fallthrough_return(default, goto_targets);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        let HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } = &stmts[i]
        else {
            i += 1;
            continue;
        };
        if !else_body.is_empty() && !body_is_effectively_empty(else_body) {
            i += 1;
            continue;
        }
        if !expr_is_presentation_pure(cond) {
            i += 1;
            continue;
        }
        let Some(then_ret) = single_return_expr(then_body) else {
            i += 1;
            continue;
        };
        if !expr_is_presentation_pure(then_ret) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let mut skips_goto_target = false;
        while j < stmts.len() {
            let HirStmt::Label(label) = &stmts[j] else {
                break;
            };
            skips_goto_target |= goto_targets.contains(label);
            j += 1;
        }
        // The fold drops these labels; a `goto` elsewhere in the function that
        // still targets one of them would be left dangling.
        if skips_goto_target {
            i += 1;
            continue;
        }
        let Some(HirStmt::Return(Some(else_ret), _)) = stmts.get(j) else {
            i += 1;
            continue;
        };
        if !expr_is_presentation_pure(else_ret) {
            i += 1;
            continue;
        }
        let ty = expr_result_type(then_ret);
        let select = HirExpr::Select {
            cond: Box::new(cond.clone()),
            then_expr: Box::new(then_ret.clone()),
            else_expr: Box::new(else_ret.clone()),
            ty,
        };
        // Drop labels between if and fallthrough return, then replace both.
        stmts.drain(i..=j);
        stmts.insert(i, HirStmt::Return(Some(select), Default::default()));
        changed = true;
        // Stay at i to allow chained folds on the new return.
        i += 1;
    }
    changed
}

/// `x = seed; if (c) { x = a; }` → `x = c ? a : seed` (presentation-pure, empty else).
/// Cond/then may mention `x`; they are rewritten with `seed` substituted.
pub(super) fn fold_seed_if_overwrite_assign(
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
                changed |= fold_seed_if_overwrite_assign(b, globals);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= fold_seed_if_overwrite_assign(then_body, globals);
                changed |= fold_seed_if_overwrite_assign(else_body, globals);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= fold_seed_if_overwrite_assign(&mut case.body, globals);
                }
                changed |= fold_seed_if_overwrite_assign(default, globals);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        let HirStmt::Assign {
            lhs: HirLValue::Var(seed_name),
            rhs: seed_rhs,
            origin,
            ..
        } = &stmts[i]
        else {
            i += 1;
            continue;
        };
        // The seed moves into the select's else arm and is substituted into
        // the condition: a read of a global would become conditional, and
        // read twice.
        if !expr_is_presentation_pure(seed_rhs)
            || expr_mentions_var(seed_rhs, seed_name)
            || expr_reads_global(seed_rhs, globals)
        {
            i += 1;
            continue;
        }
        let seed_name = seed_name.clone();
        let seed_rhs = seed_rhs.clone();
        let origin = *origin;

        let j = i + 1;
        let Some(HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        }) = stmts.get(j)
        else {
            i += 1;
            continue;
        };
        if !else_body.is_empty() && !body_is_effectively_empty(else_body) {
            i += 1;
            continue;
        }
        let Some((then_name, then_rhs)) = single_var_assign(then_body) else {
            i += 1;
            continue;
        };
        if then_name != seed_name {
            i += 1;
            continue;
        }
        if !expr_is_presentation_pure(cond) || !expr_is_presentation_pure(then_rhs) {
            i += 1;
            continue;
        }

        let mut cond = cond.clone();
        let mut then_rhs = then_rhs.clone();
        replace_var_in_expr(&mut cond, &seed_name, &seed_rhs);
        replace_var_in_expr(&mut then_rhs, &seed_name, &seed_rhs);
        // After substitution, reject residual self-reference (shouldn't happen for pure seeds).
        if expr_mentions_var(&cond, &seed_name)
            || expr_mentions_var(&then_rhs, &seed_name)
            || expr_mentions_var(&seed_rhs, &seed_name)
        {
            i += 1;
            continue;
        }
        if !expr_is_presentation_pure(&cond) || !expr_is_presentation_pure(&then_rhs) {
            i += 1;
            continue;
        }

        let ty = expr_result_type(&then_rhs);
        let select = HirExpr::Select {
            cond: Box::new(cond),
            then_expr: Box::new(then_rhs),
            else_expr: Box::new(seed_rhs),
            ty,
        };
        stmts.drain(i..=j);
        stmts.insert(
            i,
            HirStmt::Assign {
                origin,
                lhs: HirLValue::Var(seed_name),
                rhs: select,
            },
        );
        changed = true;
        i += 1;
    }
    changed
}

/// Drop empty `else {}` arms (including nested).
pub(super) fn strip_empty_else_arms(stmts: &mut Vec<HirStmt>) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= strip_empty_else_arms(b);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= strip_empty_else_arms(then_body);
                changed |= strip_empty_else_arms(else_body);
                if !else_body.is_empty() && body_is_effectively_empty(else_body) {
                    else_body.clear();
                    changed = true;
                }
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= strip_empty_else_arms(&mut case.body);
                }
                changed |= strip_empty_else_arms(default);
            }
            _ => {}
        }
    }
    changed
}

/// `if (c) {} else { body }` → `if (!c) { body }` (labels-only then counts as empty).
pub(super) fn fold_empty_then_invert_else(stmts: &mut Vec<HirStmt>) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= fold_empty_then_invert_else(b);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                changed |= fold_empty_then_invert_else(then_body);
                changed |= fold_empty_then_invert_else(else_body);
                if body_is_effectively_empty(then_body)
                    && !else_body.is_empty()
                    && !body_is_effectively_empty(else_body)
                {
                    *cond = goto_recovery::invert_cond(std::mem::replace(
                        cond,
                        HirExpr::Const(0, NirType::Bool),
                    ));
                    std::mem::swap(then_body, else_body);
                    else_body.clear();
                    changed = true;
                }
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= fold_empty_then_invert_else(&mut case.body);
                }
                changed |= fold_empty_then_invert_else(default);
            }
            _ => {}
        }
    }
    changed
}
