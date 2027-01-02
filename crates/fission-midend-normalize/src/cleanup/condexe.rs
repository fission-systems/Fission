use super::utils::expr_has_side_effects;
use super::utils::stmt_assigns_var;
use crate::HashSet;
use crate::prelude::*;

/// Simplifies a series of conditionally executed statements (Ghidra's ActionConditionalExe equivalent).
/// Merges sequential sibling Ifs with identical conditions, and uses path-sensitive propagation
/// to fold nested redundant If statement hierarchies.
///
/// `address_taken` must be the set for the whole function, not for `stmts`: the
/// cleanup driver runs this on every nested list before the top one, and a
/// `p = &a` outside a loop is what makes `*p = 0` inside it write `a`.
fn stmt_contains_if(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::If { .. } => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => body.iter().any(stmt_contains_if),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref().is_some_and(stmt_contains_if)
                || update.as_deref().is_some_and(stmt_contains_if)
                || body.iter().any(stmt_contains_if)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| c.body.iter().any(stmt_contains_if))
                || default.iter().any(stmt_contains_if)
        }
        _ => false,
    }
}

pub fn apply_condexe_folding_pass(
    stmts: &mut Vec<PreHirStmt>,
    address_taken: &HashSet<String>,
) -> bool {
    if !stmts.iter().any(stmt_contains_if) {
        return false;
    }
    let mut changed = false;

    // Run fixed-point iteration of sequential and path-sensitive folding passes
    for _ in 0..10 {
        let mut pass_changed = false;

        // 1. Sibling sequential If folding
        pass_changed |= fold_sequential_siblings(stmts, address_taken);

        // 2. Path-sensitive nested If folding
        let mut true_conds = Vec::new();
        let mut false_conds = Vec::new();
        pass_changed |= fold_conditions(stmts, &mut true_conds, &mut false_conds, address_taken);

        if !pass_changed {
            break;
        }
        changed = true;
    }

    changed
}

fn fold_sequential_siblings(stmts: &mut Vec<PreHirStmt>, address_taken: &HashSet<String>) -> bool {
    let mut changed = false;
    let mut idx = 0;

    while idx + 1 < stmts.len() {
        let is_foldable = {
            if let (
                Some(PreHirStmt::If {
                    cond: cond1,
                    then_body: then1,
                    else_body: else1,
                    ..
                }),
                Some(PreHirStmt::If {
                    cond: cond2,
                    then_body: then2,
                    else_body: else2,
                    ..
                }),
            ) = (stmts.get(idx), stmts.get(idx + 1))
            {
                if cond1 == cond2 && else1.is_empty() && else2.is_empty() {
                    // Merging evaluates the condition once instead of twice, so
                    // the second evaluation must be unobservable: no call in it
                    // (`f()` run twice may answer differently), no label allowing
                    // control to jump into/across either arm, and no memory or
                    // address-taken local that the first body could have changed.
                    if then1.iter().any(stmt_defines_a_label)
                        || then2.iter().any(stmt_defines_a_label)
                        || expr_has_side_effects(cond1)
                        || (expr_depends_on_memory(cond1, address_taken)
                            && then1.iter().any(stmt_may_write_memory))
                    {
                        false
                    } else {
                        let mut cond_vars = HashSet::default();
                        collect_var_refs_in_expr(cond1, &mut cond_vars);
                        cond_vars.is_empty()
                            || !then1
                                .iter()
                                .any(|stmt| stmt_assigns_any_var(stmt, &cond_vars))
                    }
                } else {
                    false
                }
            } else {
                false
            }
        };

        if is_foldable {
            if let PreHirStmt::If {
                then_body: mut then1,
                cond: cond1,
                ..
            } = stmts.remove(idx)
            {
                if let PreHirStmt::If {
                    then_body: then2,
                    origin,
                    ..
                } = stmts.remove(idx)
                {
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut then1)
                        .extend(std::rc::Rc::unwrap_or_clone(then2));
                    let merged_if = PreHirStmt::If {
                        origin,
                        cond: cond1,
                        then_body: then1,
                        else_body: Vec::new().into(),
                    };
                    stmts.insert(idx, merged_if);
                    changed = true;
                    // Do not increment idx to allow cascading sequential merges
                    continue;
                }
            }
        }
        idx += 1;
    }

    // Also recurse into all nested block/If structures
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                changed |= fold_sequential_siblings(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    address_taken,
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if !then_body.is_empty() {
                    changed |= fold_sequential_siblings(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                        address_taken,
                    );
                }
                if !else_body.is_empty() {
                    changed |= fold_sequential_siblings(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                        address_taken,
                    );
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    if !case.body.is_empty() {
                        changed |= fold_sequential_siblings(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                            address_taken,
                        );
                    }
                }
                if !default.is_empty() {
                    changed |= fold_sequential_siblings(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                        address_taken,
                    );
                }
            }
            _ => {}
        }
    }

    changed
}

fn fold_conditions(
    stmts: &mut Vec<PreHirStmt>,
    true_conds: &mut Vec<PreHirExpr>,
    false_conds: &mut Vec<PreHirExpr>,
    address_taken: &HashSet<String>,
) -> bool {
    let mut changed = false;
    let mut idx = 0;

    while idx < stmts.len() {
        let matched = match &stmts[idx] {
            PreHirStmt::If { cond, .. } => {
                if true_conds.contains(cond) {
                    Some(true)
                } else if false_conds.contains(cond) {
                    Some(false)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(is_true) = matched {
            if is_true {
                if let PreHirStmt::If { then_body, .. } = stmts.remove(idx) {
                    for (i, s) in std::rc::Rc::unwrap_or_clone(then_body)
                        .into_iter()
                        .enumerate()
                    {
                        stmts.insert(idx + i, s);
                    }
                    changed = true;
                    continue;
                }
            } else if let PreHirStmt::If { else_body, .. } = stmts.remove(idx) {
                for (i, s) in std::rc::Rc::unwrap_or_clone(else_body)
                    .into_iter()
                    .enumerate()
                {
                    stmts.insert(idx + i, s);
                }
                changed = true;
                continue;
            }
        } else {
            // Condition not proven or not an `If`: recurse with path context.
            match &mut stmts[idx] {
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let cond_has_side_effects = expr_has_side_effects(cond);
                    let repeatable = !cond_has_side_effects;
                    if !then_body.is_empty() {
                        let mut nested_true = true_conds.clone();
                        let mut nested_false = false_conds.clone();
                        if cond_has_side_effects {
                            nested_true.retain(|c| !expr_depends_on_memory(c, address_taken));
                            nested_false.retain(|c| !expr_depends_on_memory(c, address_taken));
                        }
                        if repeatable {
                            nested_true.push(cond.clone());
                        }
                        changed |= fold_conditions(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                            &mut nested_true,
                            &mut nested_false,
                            address_taken,
                        );
                    }
                    if !else_body.is_empty() {
                        let mut nested_true = true_conds.clone();
                        let mut nested_false = false_conds.clone();
                        if cond_has_side_effects {
                            nested_true.retain(|c| !expr_depends_on_memory(c, address_taken));
                            nested_false.retain(|c| !expr_depends_on_memory(c, address_taken));
                        }
                        if repeatable {
                            nested_false.push(cond.clone());
                        }
                        changed |= fold_conditions(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                            &mut nested_true,
                            &mut nested_false,
                            address_taken,
                        );
                    }
                }
                PreHirStmt::Block(body) => {
                    changed |= fold_conditions(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                        true_conds,
                        false_conds,
                        address_taken,
                    );
                }
                PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                    if !body.is_empty() {
                        let (mut nested_true, mut nested_false) = if true_conds.is_empty()
                            && false_conds.is_empty()
                        {
                            (Vec::new(), Vec::new())
                        } else {
                            let mut nested_true = true_conds.clone();
                            let mut nested_false = false_conds.clone();
                            let mut assigned_in_body = HashSet::default();
                            for s in body.iter() {
                                collect_assigned_var_refs_in_stmt(s, &mut assigned_in_body);
                            }
                            invalidate_assigned_vars(
                                &assigned_in_body,
                                &mut nested_true,
                                &mut nested_false,
                            );
                            if expr_has_side_effects(cond) {
                                nested_true.retain(|c| !expr_depends_on_memory(c, address_taken));
                                nested_false.retain(|c| !expr_depends_on_memory(c, address_taken));
                            }
                            // The body runs again after itself: what it writes or
                            // lets a `goto` into is already in effect at its top.
                            for stmt in body.iter() {
                                forget_what_the_statement_may_have_changed(
                                    stmt,
                                    &mut nested_true,
                                    &mut nested_false,
                                    address_taken,
                                );
                            }
                            (nested_true, nested_false)
                        };
                        changed |= fold_conditions(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                            &mut nested_true,
                            &mut nested_false,
                            address_taken,
                        );
                    }
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if !body.is_empty() {
                        let (mut nested_true, mut nested_false) = if true_conds.is_empty()
                            && false_conds.is_empty()
                        {
                            (Vec::new(), Vec::new())
                        } else {
                            let mut nested_true = true_conds.clone();
                            let mut nested_false = false_conds.clone();
                            let mut assigned = HashSet::default();
                            if let Some(i) = init {
                                collect_assigned_var_refs_in_stmt(i, &mut assigned);
                            }
                            if let Some(u) = update {
                                collect_assigned_var_refs_in_stmt(u, &mut assigned);
                            }
                            for s in body.iter() {
                                collect_assigned_var_refs_in_stmt(s, &mut assigned);
                            }
                            invalidate_assigned_vars(
                                &assigned,
                                &mut nested_true,
                                &mut nested_false,
                            );
                            if cond.as_ref().is_some_and(expr_has_side_effects) {
                                nested_true.retain(|c| !expr_depends_on_memory(c, address_taken));
                                nested_false.retain(|c| !expr_depends_on_memory(c, address_taken));
                            }
                            for stmt in init
                                .iter()
                                .chain(update.iter())
                                .map(|stmt| &**stmt)
                                .chain(body.iter())
                            {
                                forget_what_the_statement_may_have_changed(
                                    stmt,
                                    &mut nested_true,
                                    &mut nested_false,
                                    address_taken,
                                );
                            }
                            (nested_true, nested_false)
                        };
                        changed |= fold_conditions(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                            &mut nested_true,
                            &mut nested_false,
                            address_taken,
                        );
                    }
                }
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    let empty_ctx = true_conds.is_empty() && false_conds.is_empty();
                    let (base_true, base_false) = if empty_ctx {
                        (Vec::new(), Vec::new())
                    } else {
                        let mut bt = true_conds.clone();
                        let mut bf = false_conds.clone();
                        if expr_has_side_effects(expr) {
                            bt.retain(|c| !expr_depends_on_memory(c, address_taken));
                            bf.retain(|c| !expr_depends_on_memory(c, address_taken));
                        }
                        (bt, bf)
                    };
                    for case in cases {
                        if !case.body.is_empty() {
                            let mut nested_true = base_true.clone();
                            let mut nested_false = base_false.clone();
                            changed |= fold_conditions(
                                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                                &mut nested_true,
                                &mut nested_false,
                                address_taken,
                            );
                        }
                    }
                    if !default.is_empty() {
                        let mut nested_true = base_true;
                        let mut nested_false = base_false;
                        changed |= fold_conditions(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                            &mut nested_true,
                            &mut nested_false,
                            address_taken,
                        );
                    }
                }
                _ => {}
            }
        }

        // Invalidate any proven conditions referencing variables assigned by the statement at index.
        if !true_conds.is_empty() || !false_conds.is_empty() {
            let mut assigned_vars = HashSet::default();
            collect_assigned_var_refs_in_stmt(&stmts[idx], &mut assigned_vars);
            invalidate_assigned_vars(&assigned_vars, true_conds, false_conds);
            forget_what_the_statement_may_have_changed(
                &stmts[idx],
                true_conds,
                false_conds,
                address_taken,
            );
        }

        idx += 1;
    }

    changed
}

/// Drops the proven conditions `stmt` may have made untrue.
///
/// A condition is recorded when the walk enters an arm of the `if` that
/// tested it, and it is used to fold a later `if` on the same expression. It
/// stays true only while every way of reaching the current statement came
/// through that arm and nothing since could change what the expression
/// evaluates to. Assignments to the variables it names are handled by the
/// caller. Two more things end it:
///
/// - a write to memory, for a condition that reads memory or reads an
///   address-taken local. `if (*p == 0) stop(); *p = *p - 1; if (*p == 0) ...`
///   tests two different values with one expression;
/// - a label, for every condition. A `goto` from outside the arm arrives
///   there without having taken the branch.
fn forget_what_the_statement_may_have_changed(
    stmt: &PreHirStmt,
    true_conds: &mut Vec<PreHirExpr>,
    false_conds: &mut Vec<PreHirExpr>,
    address_taken: &HashSet<String>,
) {
    if true_conds.is_empty() && false_conds.is_empty() {
        return;
    }
    if stmt_defines_a_label(stmt) {
        true_conds.clear();
        false_conds.clear();
        return;
    }
    let depends_on_memory = |conds: &[PreHirExpr]| {
        conds
            .iter()
            .any(|c| expr_depends_on_memory(c, address_taken))
    };
    if (depends_on_memory(true_conds) || depends_on_memory(false_conds))
        && stmt_may_write_memory(stmt)
    {
        true_conds.retain(|cond| !expr_depends_on_memory(cond, address_taken));
        false_conds.retain(|cond| !expr_depends_on_memory(cond, address_taken));
    }
}

fn expr_depends_on_memory(expr: &PreHirExpr, address_taken: &HashSet<String>) -> bool {
    expr_reads_memory(expr)
        || (!address_taken.is_empty() && expr_mentions_any_owned_var(expr, address_taken))
}

fn expr_mentions_any_owned_var(expr: &PreHirExpr, vars: &HashSet<String>) -> bool {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => vars.contains(name),
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_mentions_any_owned_var(expr, vars),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_mentions_any_owned_var(lhs, vars) || expr_mentions_any_owned_var(rhs, vars)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_mentions_any_owned_var(base, vars) || expr_mentions_any_owned_var(index, vars)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_mentions_any_owned_var(cond, vars)
                || expr_mentions_any_owned_var(then_expr, vars)
                || expr_mentions_any_owned_var(else_expr, vars)
        }
        PreHirExpr::Call { args, .. } => args
            .iter()
            .any(|arg| expr_mentions_any_owned_var(arg, vars)),
        PreHirExpr::Const(_, _) | PreHirExpr::AddressOfGlobal(_) => false,
    }
}

fn expr_mentions_any_var_ref(expr: &PreHirExpr, vars: &HashSet<&str>) -> bool {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => vars.contains(name.as_str()),
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_mentions_any_var_ref(expr, vars),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_mentions_any_var_ref(lhs, vars) || expr_mentions_any_var_ref(rhs, vars)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_mentions_any_var_ref(base, vars) || expr_mentions_any_var_ref(index, vars)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_mentions_any_var_ref(cond, vars)
                || expr_mentions_any_var_ref(then_expr, vars)
                || expr_mentions_any_var_ref(else_expr, vars)
        }
        PreHirExpr::Call { args, .. } => {
            args.iter().any(|arg| expr_mentions_any_var_ref(arg, vars))
        }
        PreHirExpr::Const(_, _) | PreHirExpr::AddressOfGlobal(_) => false,
    }
}

/// Whether `stmt` is a label or holds one at any depth.
fn stmt_defines_a_label(stmt: &PreHirStmt) -> bool {
    let any = |body: &[PreHirStmt]| body.iter().any(stmt_defines_a_label);
    match stmt {
        PreHirStmt::Label(_) => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => any(body),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref().is_some_and(stmt_defines_a_label)
                || update.as_deref().is_some_and(stmt_defines_a_label)
                || any(body)
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => any(then_body) || any(else_body),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| any(&case.body)) || any(default)
        }
        _ => false,
    }
}

/// True when evaluating `expr` reads memory (as opposed to registers/locals).
pub(crate) fn expr_reads_memory(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. } => expr_reads_memory(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_reads_memory(lhs) || expr_reads_memory(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_reads_memory(cond) || expr_reads_memory(then_expr) || expr_reads_memory(else_expr)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(expr_reads_memory),
        // Loads, indexing, field and aggregate accesses all go through memory.
        _ => true,
    }
}

/// True unless `stmt` provably writes no memory: only plain local assignments
/// and control flow around them qualify, anything else (a store through a
/// pointer, a call, an unknown statement) may.
pub(crate) fn stmt_may_write_memory(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs,
            ..
        } => expr_has_side_effects(rhs),
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Return(None, _) => false,
        PreHirStmt::Return(Some(expr), _) => expr_has_side_effects(expr),
        PreHirStmt::Block(body) => body.iter().any(stmt_may_write_memory),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_has_side_effects(cond)
                || then_body.iter().any(stmt_may_write_memory)
                || else_body.iter().any(stmt_may_write_memory)
        }
        _ => true,
    }
}

fn get_variables_in_expr(expr: &PreHirExpr, vars: &mut HashSet<String>) {
    match expr {
        PreHirExpr::Var(name) => {
            vars.insert(name.clone());
        }
        PreHirExpr::Cast { expr, .. } => {
            get_variables_in_expr(expr, vars);
        }
        PreHirExpr::Unary { expr, .. } => {
            get_variables_in_expr(expr, vars);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            get_variables_in_expr(lhs, vars);
            get_variables_in_expr(rhs, vars);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            get_variables_in_expr(cond, vars);
            get_variables_in_expr(then_expr, vars);
            get_variables_in_expr(else_expr, vars);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                get_variables_in_expr(arg, vars);
            }
        }
        PreHirExpr::Load { ptr, .. } => {
            get_variables_in_expr(ptr, vars);
        }
        PreHirExpr::PtrOffset { base, .. } => {
            get_variables_in_expr(base, vars);
        }
        PreHirExpr::Index { base, index, .. } => {
            get_variables_in_expr(base, vars);
            get_variables_in_expr(index, vars);
        }
        PreHirExpr::FieldAccess { base, .. } => {
            get_variables_in_expr(base, vars);
        }
        PreHirExpr::AddressOfLocal(name) => {
            vars.insert(name.clone());
        }
        PreHirExpr::AggregateCopy { src, .. } => {
            get_variables_in_expr(src, vars);
        }
        _ => {}
    }
}

fn collect_var_refs_in_expr<'a>(expr: &'a PreHirExpr, vars: &mut HashSet<&'a str>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            vars.insert(name.as_str());
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_var_refs_in_expr(expr, vars),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            collect_var_refs_in_expr(lhs, vars);
            collect_var_refs_in_expr(rhs, vars);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_var_refs_in_expr(cond, vars);
            collect_var_refs_in_expr(then_expr, vars);
            collect_var_refs_in_expr(else_expr, vars);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_var_refs_in_expr(arg, vars);
            }
        }
        PreHirExpr::Index { base, index, .. } => {
            collect_var_refs_in_expr(base, vars);
            collect_var_refs_in_expr(index, vars);
        }
        PreHirExpr::Const(_, _) | PreHirExpr::AddressOfGlobal(_) => {}
    }
}

fn collect_lvalue_base_var_refs<'a>(expr: &'a PreHirExpr, vars: &mut HashSet<&'a str>) {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfLocal(name)
        | PreHirExpr::AddressOfGlobal(name) => {
            vars.insert(name.as_str());
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::Index { base: expr, .. } => collect_lvalue_base_var_refs(expr, vars),
        _ => {}
    }
}

fn lvalue_base_var_in_set(expr: &PreHirExpr, vars: &HashSet<&str>) -> bool {
    match expr {
        PreHirExpr::Var(name)
        | PreHirExpr::AddressOfLocal(name)
        | PreHirExpr::AddressOfGlobal(name) => vars.contains(name.as_str()),
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::Index { base: expr, .. } => lvalue_base_var_in_set(expr, vars),
        _ => false,
    }
}

fn stmt_assigns_any_var(stmt: &PreHirStmt, vars: &HashSet<&str>) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, .. } => match lhs {
            PreHirLValue::Var(name) => vars.contains(name.as_str()),
            PreHirLValue::FieldAccess { base, .. } | PreHirLValue::Index { base, .. } => {
                lvalue_base_var_in_set(base, vars)
            }
            PreHirLValue::Deref { .. } => false,
        },
        PreHirStmt::VaStart { va_list, .. } => lvalue_base_var_in_set(va_list, vars),
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => body.iter().any(|s| stmt_assigns_any_var(s, vars)),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            init.as_deref()
                .is_some_and(|i| stmt_assigns_any_var(i, vars))
                || update
                    .as_deref()
                    .is_some_and(|u| stmt_assigns_any_var(u, vars))
                || body.iter().any(|s| stmt_assigns_any_var(s, vars))
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            then_body.iter().any(|s| stmt_assigns_any_var(s, vars))
                || else_body.iter().any(|s| stmt_assigns_any_var(s, vars))
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|c| c.body.iter().any(|s| stmt_assigns_any_var(s, vars)))
                || default.iter().any(|s| stmt_assigns_any_var(s, vars))
        }
        _ => false,
    }
}

fn collect_assigned_var_refs_in_stmt<'a>(stmt: &'a PreHirStmt, vars: &mut HashSet<&'a str>) {
    match stmt {
        PreHirStmt::Assign { lhs, .. } => match lhs {
            PreHirLValue::Var(name) => {
                vars.insert(name.as_str());
            }
            PreHirLValue::FieldAccess { base, .. } | PreHirLValue::Index { base, .. } => {
                collect_lvalue_base_var_refs(base, vars);
            }
            PreHirLValue::Deref { .. } => {}
        },
        PreHirStmt::VaStart { va_list, .. } => {
            collect_lvalue_base_var_refs(va_list, vars);
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            for s in body.iter() {
                collect_assigned_var_refs_in_stmt(s, vars);
            }
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(i) = init {
                collect_assigned_var_refs_in_stmt(i, vars);
            }
            if let Some(u) = update {
                collect_assigned_var_refs_in_stmt(u, vars);
            }
            for s in body.iter() {
                collect_assigned_var_refs_in_stmt(s, vars);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for s in then_body.iter() {
                collect_assigned_var_refs_in_stmt(s, vars);
            }
            for s in else_body.iter() {
                collect_assigned_var_refs_in_stmt(s, vars);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for s in case.body.iter() {
                    collect_assigned_var_refs_in_stmt(s, vars);
                }
            }
            for s in default.iter() {
                collect_assigned_var_refs_in_stmt(s, vars);
            }
        }
        _ => {}
    }
}

fn invalidate_assigned_vars(
    assigned: &HashSet<&str>,
    true_conds: &mut Vec<PreHirExpr>,
    false_conds: &mut Vec<PreHirExpr>,
) {
    if assigned.is_empty() {
        return;
    }
    true_conds.retain(|cond| !expr_mentions_any_var_ref(cond, assigned));
    false_conds.retain(|cond| !expr_mentions_any_var_ref(cond, assigned));
}

// ---------------------------------------------------------------------------
// Ghidra ConditionalExecution::execute() equivalent — iblock phi elimination
// ---------------------------------------------------------------------------

/// Eliminates diamond-shaped iblock merge variables from HIR.
///
/// This mirrors Ghidra's `ConditionalExecution::execute()`: when a pair of
/// sequential if-else statements assign the same `lhs` variable in both arms,
/// and those two statements share the same condition, the merge variable pattern
/// is:
///
/// ```text
/// // block A (then): lhs = val_true;
/// // block B (else): lhs = val_false;
/// // merge block:    use(lhs);   <- iblock MULTIEQUAL in Ghidra
/// ```
///
/// At the HIR level, this appears as:
///
/// ```text
/// if cond { lhs = val_true; } else { lhs = val_false; }
/// ... use(lhs) ...
/// ```
///
/// The optimization replaces uses of `lhs` that follow the if-else block with
/// `if cond { val_true } else { val_false }` (a ternary select), then removes
/// the now-dead assignment. This allows downstream passes to further simplify
/// or inline the ternary.
///
/// `stmts` must be a whole function body: a use is only taken as the last
/// one when nothing follows it before the end of `stmts`, which is the
/// function's exit only at the top level. Nested lists are handled by the
/// recursion here.
///
/// Returns `true` if any transformation was applied.
pub fn apply_iblock_phi_elimination(stmts: &mut Vec<PreHirStmt>) -> bool {
    apply_iblock_phi_elimination_with_types(stmts, None)
}

/// Same as [`apply_iblock_phi_elimination`], preserving the `Select` result
/// type from `binding_types` (or arm expression types) instead of emitting
/// `NirType::Unknown`.
pub fn apply_iblock_phi_elimination_with_types(
    stmts: &mut Vec<PreHirStmt>,
    binding_types: Option<&HashMap<String, NirType>>,
) -> bool {
    let mut changed = false;
    // A diamond on file-scope storage writes it for the callers too.
    let storage = crate::pipeline::storage_calls_change(stmts);

    for _ in 0..8 {
        let mut address_taken: HashSet<String> = storage.iter().cloned().collect();
        collect_address_taken_in_stmts(stmts, &mut address_taken);
        let pass_changed = iblock_phi_pass(stmts, &address_taken, binding_types, true);
        if !pass_changed {
            break;
        }
        changed = true;
    }

    changed
}

fn iblock_expr_type(
    expr: &PreHirExpr,
    binding_types: Option<&HashMap<String, NirType>>,
) -> NirType {
    match expr {
        PreHirExpr::Var(name) => binding_types
            .and_then(|m| m.get(name))
            .cloned()
            .unwrap_or(NirType::Unknown),
        PreHirExpr::Const(_, ty)
        | PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Binary { ty, .. }
        | PreHirExpr::Select { ty, .. }
        | PreHirExpr::Call { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::FieldAccess { ty, .. } => ty.clone(),
        PreHirExpr::Index { elem_ty, .. } => elem_ty.clone(),
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::PtrOffset { .. } => NirType::Ptr(Box::new(NirType::Unknown)),
        PreHirExpr::AggregateCopy { .. } => NirType::Unknown,
    }
}

fn resolve_iblock_select_type(
    lhs_var: &str,
    val_true: &PreHirExpr,
    val_false: &PreHirExpr,
    binding_types: Option<&HashMap<String, NirType>>,
) -> NirType {
    if let Some(ty) = binding_types.and_then(|m| m.get(lhs_var))
        && !matches!(ty, NirType::Unknown)
    {
        return ty.clone();
    }
    let true_ty = iblock_expr_type(val_true, binding_types);
    if !matches!(true_ty, NirType::Unknown) {
        return true_ty;
    }
    let false_ty = iblock_expr_type(val_false, binding_types);
    if !matches!(false_ty, NirType::Unknown) {
        return false_ty;
    }
    NirType::Unknown
}

/// Single-pass iblock phi elimination. Scans for:
/// ```text
/// if cond { lhs = val_t; } else { lhs = val_f; }
/// ```
/// where `lhs` is a simple variable (no memory write), and replaces a single
/// subsequent use of `lhs` with `(cond ? val_t : val_f)` when no intervening
/// write or control flow can observe or invalidate `lhs` or its operands, then
/// removes the dead if-else.
fn iblock_phi_pass(
    stmts: &mut Vec<PreHirStmt>,
    address_taken: &HashSet<String>,
    binding_types: Option<&HashMap<String, NirType>>,
    is_top_level: bool,
) -> bool {
    let mut changed = false;
    let mut idx = 0;

    while idx < stmts.len() {
        // Recurse into nested blocks first
        match &mut stmts[idx] {
            PreHirStmt::Block(body) => {
                changed |= iblock_phi_pass(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    address_taken,
                    binding_types,
                    false,
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= iblock_phi_pass(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    address_taken,
                    binding_types,
                    false,
                );
                changed |= iblock_phi_pass(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    address_taken,
                    binding_types,
                    false,
                );
            }
            PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                changed |= iblock_phi_pass(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    address_taken,
                    binding_types,
                    false,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    changed |= iblock_phi_pass(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        address_taken,
                        binding_types,
                        false,
                    );
                }
                changed |= iblock_phi_pass(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    address_taken,
                    binding_types,
                    false,
                );
            }
            _ => {}
        }

        // Try to match diamond pattern at current index
        let diamond = extract_diamond_phi(&stmts[idx]);
        if let Some((cond, lhs_var, val_true, val_false)) = diamond {
            let mut dep_vars = HashSet::default();
            get_variables_in_expr(&cond, &mut dep_vars);
            get_variables_in_expr(&val_true, &mut dep_vars);
            get_variables_in_expr(&val_false, &mut dep_vars);

            if let Some(use_offset) = find_safe_single_phi_use(
                &stmts[idx + 1..],
                &lhs_var,
                &dep_vars,
                address_taken,
                is_top_level,
            ) {
                let ty = resolve_iblock_select_type(&lhs_var, &val_true, &val_false, binding_types);
                let select_expr = PreHirExpr::Select {
                    cond: Box::new(cond),
                    then_expr: Box::new(val_true),
                    else_expr: Box::new(val_false),
                    ty,
                };

                replace_var_in_stmt(&mut stmts[idx + 1 + use_offset], &lhs_var, &select_expr);

                // Remove the diamond if-else (it's now dead for lhs)
                stmts.remove(idx);
                changed = true;
                // Don't increment idx — new stmt at this position needs to be checked
                continue;
            }
        }

        idx += 1;
    }

    changed
}

fn find_safe_single_phi_use(
    rest: &[PreHirStmt],
    lhs_var: &str,
    dep_vars: &HashSet<String>,
    address_taken: &HashSet<String>,
    is_top_level: bool,
) -> Option<usize> {
    if address_taken.contains(lhs_var) {
        return None;
    }

    let mut use_offset: Option<usize> = None;

    for (k, stmt) in rest.iter().enumerate() {
        let uses = count_var_uses_in_stmt(stmt, lhs_var);
        if uses == 0 {
            let overwrites_lhs = matches!(
                stmt,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } if name == lhs_var
            );
            if overwrites_lhs {
                return use_offset;
            }
            if let Some(found) = use_offset {
                if matches!(stmt, PreHirStmt::Return(_, _)) {
                    return Some(found);
                }
                if stmt_has_nonlocal_jump_or_label(stmt) {
                    return None;
                }
                continue;
            }
            if matches!(
                stmt,
                PreHirStmt::Label(_)
                    | PreHirStmt::Goto(_)
                    | PreHirStmt::Break
                    | PreHirStmt::Continue
                    | PreHirStmt::Return(_, _)
                    | PreHirStmt::While { .. }
                    | PreHirStmt::DoWhile { .. }
                    | PreHirStmt::For { .. }
            ) || stmt_has_nonlocal_jump_or_label(stmt)
                || stmt_assigns_var(stmt, lhs_var)
                || dep_vars.iter().any(|v| stmt_assigns_var(stmt, v))
                // The diamond's variable may itself be a stack slot whose
                // address reaches a store or a call without an `&local` in
                // the tree (a frame pointer held in a register), so any write
                // to memory may change it, not only one its operands read.
                || stmt_may_write_memory(stmt)
            {
                return None;
            }
            continue;
        }

        if uses > 1 || use_offset.is_some() {
            return None;
        }

        if stmt_contains_call(stmt) {
            return None;
        }

        let safe_use = match stmt {
            PreHirStmt::Assign { lhs, .. } => {
                if matches!(lhs, PreHirLValue::Var(name) if name == lhs_var) {
                    return Some(k);
                }
                true
            }
            PreHirStmt::Return(Some(_), _) => return Some(k),
            PreHirStmt::Expr(_, _) | PreHirStmt::VaStart { .. } => true,
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                then_body
                    .iter()
                    .all(|s| !stmt_mentions_var_in_condexe(s, lhs_var))
                    && else_body
                        .iter()
                        .all(|s| !stmt_mentions_var_in_condexe(s, lhs_var))
            }
            PreHirStmt::Switch { cases, default, .. } => {
                cases.iter().all(|c| {
                    c.body
                        .iter()
                        .all(|s| !stmt_mentions_var_in_condexe(s, lhs_var))
                }) && default
                    .iter()
                    .all(|s| !stmt_mentions_var_in_condexe(s, lhs_var))
            }
            _ => false,
        };
        if !safe_use {
            return None;
        }

        use_offset = Some(k);
        if stmt_has_nonlocal_jump_or_label(stmt) {
            return None;
        }
    }

    if is_top_level { use_offset } else { None }
}

/// Attempts to extract a diamond phi assignment from an if-else statement.
/// Returns `(cond, lhs_var, val_in_then, val_in_else)` if the pattern matches:
/// - Both `then_body` and `else_body` have exactly one statement.
/// - Both are assignments to the same simple variable `lhs_var`.
/// - The condition and assigned values are pure expressions (no side effects).
fn extract_diamond_phi(stmt: &PreHirStmt) -> Option<(PreHirExpr, String, PreHirExpr, PreHirExpr)> {
    let PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    } = stmt
    else {
        return None;
    };

    // Both arms must be exactly a single assign
    if then_body.len() != 1 || else_body.len() != 1 {
        return None;
    }

    let (then_lhs, then_rhs) = extract_simple_assign(&then_body[0])?;
    let (else_lhs, else_rhs) = extract_simple_assign(&else_body[0])?;

    // Must assign to the same variable
    if then_lhs != else_lhs {
        return None;
    }

    // Condition and both RHS must be side-effect-free
    if expr_has_side_effects(cond)
        || expr_has_side_effects(then_rhs)
        || expr_has_side_effects(else_rhs)
    {
        return None;
    }

    Some((cond.clone(), then_lhs, then_rhs.clone(), else_rhs.clone()))
}

/// Extracts `(var_name, rhs_expr)` from a simple `var = expr` assignment.
/// Returns `None` if the LHS is not a simple variable or if the stmt is not an assign.
fn extract_simple_assign(stmt: &PreHirStmt) -> Option<(String, &PreHirExpr)> {
    let PreHirStmt::Assign { lhs, rhs, .. } = stmt else {
        return None;
    };
    let PreHirLValue::Var(name) = lhs else {
        return None;
    };
    Some((name.clone(), rhs))
}

fn stmt_mentions_var_in_condexe(stmt: &PreHirStmt, var_name: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_mentions_var_in_condexe(lhs, var_name)
                || expr_mentions_var_in_condexe(rhs, var_name)
        }
        PreHirStmt::VaStart { va_list, .. } | PreHirStmt::Expr(va_list, _) => {
            expr_mentions_var_in_condexe(va_list, var_name)
        }
        PreHirStmt::Return(Some(expr), _) => expr_mentions_var_in_condexe(expr, var_name),
        PreHirStmt::Return(None, _) => false,
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_mentions_var_in_condexe(cond, var_name)
                || then_body
                    .iter()
                    .any(|s| stmt_mentions_var_in_condexe(s, var_name))
                || else_body
                    .iter()
                    .any(|s| stmt_mentions_var_in_condexe(s, var_name))
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            expr_mentions_var_in_condexe(cond, var_name)
                || body
                    .iter()
                    .any(|s| stmt_mentions_var_in_condexe(s, var_name))
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_ref()
                .is_some_and(|s| stmt_mentions_var_in_condexe(s, var_name))
                || cond
                    .as_ref()
                    .is_some_and(|e| expr_mentions_var_in_condexe(e, var_name))
                || update
                    .as_ref()
                    .is_some_and(|s| stmt_mentions_var_in_condexe(s, var_name))
                || body
                    .iter()
                    .any(|s| stmt_mentions_var_in_condexe(s, var_name))
        }
        PreHirStmt::Block(body) => body
            .iter()
            .any(|s| stmt_mentions_var_in_condexe(s, var_name)),
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_mentions_var_in_condexe(expr, var_name)
                || cases.iter().any(|c| {
                    c.body
                        .iter()
                        .any(|s| stmt_mentions_var_in_condexe(s, var_name))
                })
                || default
                    .iter()
                    .any(|s| stmt_mentions_var_in_condexe(s, var_name))
        }
        _ => false,
    }
}

fn lvalue_mentions_var_in_condexe(lhs: &PreHirLValue, var_name: &str) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => expr_mentions_var_in_condexe(ptr, var_name),
        PreHirLValue::Index { base, index, .. } => {
            expr_mentions_var_in_condexe(base, var_name)
                || expr_mentions_var_in_condexe(index, var_name)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_mentions_var_in_condexe(base, var_name),
    }
}

fn expr_mentions_var_in_condexe(expr: &PreHirExpr, var_name: &str) -> bool {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => name == var_name,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => {
            expr_mentions_var_in_condexe(expr, var_name)
        }
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            expr_mentions_var_in_condexe(lhs, var_name)
                || expr_mentions_var_in_condexe(rhs, var_name)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_mentions_var_in_condexe(cond, var_name)
                || expr_mentions_var_in_condexe(then_expr, var_name)
                || expr_mentions_var_in_condexe(else_expr, var_name)
        }
        PreHirExpr::Call { args, .. } => args
            .iter()
            .any(|a| expr_mentions_var_in_condexe(a, var_name)),
        _ => false,
    }
}

/// Counts expression reads of `var_name` inside `stmt`.
fn count_var_uses_in_stmt(stmt: &PreHirStmt, var_name: &str) -> usize {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            count_var_uses_in_lvalue(lhs, var_name) + count_var_uses_in_expr(rhs, var_name)
        }
        PreHirStmt::VaStart { va_list, .. } => count_var_uses_in_expr(va_list, var_name),
        PreHirStmt::Return(Some(expr), _) => count_var_uses_in_expr(expr, var_name),
        PreHirStmt::Return(None, _) => 0,
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_var_uses_in_expr(cond, var_name)
                + then_body
                    .iter()
                    .map(|s| count_var_uses_in_stmt(s, var_name))
                    .sum::<usize>()
                + else_body
                    .iter()
                    .map(|s| count_var_uses_in_stmt(s, var_name))
                    .sum::<usize>()
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            count_var_uses_in_expr(cond, var_name)
                + body
                    .iter()
                    .map(|s| count_var_uses_in_stmt(s, var_name))
                    .sum::<usize>()
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_ref()
                .map_or(0, |s| count_var_uses_in_stmt(s, var_name))
                + cond
                    .as_ref()
                    .map_or(0, |e| count_var_uses_in_expr(e, var_name))
                + update
                    .as_ref()
                    .map_or(0, |s| count_var_uses_in_stmt(s, var_name))
                + body
                    .iter()
                    .map(|s| count_var_uses_in_stmt(s, var_name))
                    .sum::<usize>()
        }
        PreHirStmt::Block(body) => body
            .iter()
            .map(|s| count_var_uses_in_stmt(s, var_name))
            .sum::<usize>(),
        PreHirStmt::Expr(expr, _) => count_var_uses_in_expr(expr, var_name),
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            count_var_uses_in_expr(expr, var_name)
                + cases
                    .iter()
                    .map(|c| {
                        c.body
                            .iter()
                            .map(|s| count_var_uses_in_stmt(s, var_name))
                            .sum::<usize>()
                    })
                    .sum::<usize>()
                + default
                    .iter()
                    .map(|s| count_var_uses_in_stmt(s, var_name))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

fn count_var_uses_in_lvalue(lhs: &PreHirLValue, var_name: &str) -> usize {
    match lhs {
        PreHirLValue::Var(_) => 0,
        PreHirLValue::Deref { ptr, .. } => count_var_uses_in_expr(ptr, var_name),
        PreHirLValue::Index { base, index, .. } => {
            count_var_uses_in_expr(base, var_name) + count_var_uses_in_expr(index, var_name)
        }
        PreHirLValue::FieldAccess { base, .. } => count_var_uses_in_expr(base, var_name),
    }
}

fn count_var_uses_in_expr(expr: &PreHirExpr, var_name: &str) -> usize {
    match expr {
        PreHirExpr::Var(name) => usize::from(name == var_name),
        // Taking the address allows arbitrary indirect reads, so prevent substitution.
        PreHirExpr::AddressOfLocal(name) => {
            if name == var_name {
                2
            } else {
                0
            }
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => count_var_uses_in_expr(expr, var_name),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => count_var_uses_in_expr(lhs, var_name) + count_var_uses_in_expr(rhs, var_name),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_var_uses_in_expr(cond, var_name)
                + count_var_uses_in_expr(then_expr, var_name)
                + count_var_uses_in_expr(else_expr, var_name)
        }
        PreHirExpr::Call { args, .. } => args
            .iter()
            .map(|a| count_var_uses_in_expr(a, var_name))
            .sum(),
        _ => 0,
    }
}

fn collect_address_taken_in_stmts(stmts: &[PreHirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    PreHirLValue::Var(_) => {}
                    PreHirLValue::Deref { ptr, .. } => collect_address_taken_in_expr(ptr, out),
                    PreHirLValue::Index { base, index, .. } => {
                        collect_address_taken_in_expr(base, out);
                        collect_address_taken_in_expr(index, out);
                    }
                    PreHirLValue::FieldAccess { base, .. } => {
                        collect_address_taken_in_expr(base, out);
                    }
                }
                collect_address_taken_in_expr(rhs, out);
            }
            PreHirStmt::VaStart { va_list, .. } => collect_address_taken_in_expr(va_list, out),
            PreHirStmt::Return(Some(expr), _) | PreHirStmt::Expr(expr, _) => {
                collect_address_taken_in_expr(expr, out);
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => {
                collect_address_taken_in_stmts(body, out);
                if let PreHirStmt::While { cond, .. } | PreHirStmt::DoWhile { cond, .. } = stmt {
                    collect_address_taken_in_expr(cond, out);
                }
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_address_taken_in_expr(cond, out);
                collect_address_taken_in_stmts(then_body, out);
                collect_address_taken_in_stmts(else_body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(s) = init {
                    collect_address_taken_in_stmts(std::slice::from_ref(s.as_ref()), out);
                }
                if let Some(e) = cond {
                    collect_address_taken_in_expr(e, out);
                }
                if let Some(s) = update {
                    collect_address_taken_in_stmts(std::slice::from_ref(s.as_ref()), out);
                }
                collect_address_taken_in_stmts(body, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_address_taken_in_expr(expr, out);
                for case in cases {
                    collect_address_taken_in_stmts(&case.body, out);
                }
                collect_address_taken_in_stmts(default, out);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

fn collect_address_taken_in_expr(expr: &PreHirExpr, out: &mut HashSet<String>) {
    match expr {
        PreHirExpr::AddressOfLocal(name) => {
            out.insert(name.clone());
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => collect_address_taken_in_expr(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            collect_address_taken_in_expr(lhs, out);
            collect_address_taken_in_expr(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_address_taken_in_expr(cond, out);
            collect_address_taken_in_expr(then_expr, out);
            collect_address_taken_in_expr(else_expr, out);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                collect_address_taken_in_expr(arg, out);
            }
        }
        _ => {}
    }
}

fn stmt_has_nonlocal_jump_or_label(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::While { .. }
        | PreHirStmt::DoWhile { .. }
        | PreHirStmt::For { .. } => true,
        PreHirStmt::Block(body) => body.iter().any(stmt_has_nonlocal_jump_or_label),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            then_body.iter().any(stmt_has_nonlocal_jump_or_label)
                || else_body.iter().any(stmt_has_nonlocal_jump_or_label)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|c| c.body.iter().any(stmt_has_nonlocal_jump_or_label))
                || default.iter().any(stmt_has_nonlocal_jump_or_label)
        }
        _ => false,
    }
}

fn stmt_contains_call(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => lvalue_contains_call(lhs) || expr_contains_call(rhs),
        PreHirStmt::VaStart { va_list, .. } => expr_contains_call(va_list),
        PreHirStmt::Return(Some(expr), _) | PreHirStmt::Expr(expr, _) => expr_contains_call(expr),
        PreHirStmt::Block(body) => body.iter().any(stmt_contains_call),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_contains_call(cond)
                || then_body.iter().any(stmt_contains_call)
                || else_body.iter().any(stmt_contains_call)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_contains_call(expr)
                || cases.iter().any(|c| c.body.iter().any(stmt_contains_call))
                || default.iter().any(stmt_contains_call)
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            expr_contains_call(cond) || body.iter().any(stmt_contains_call)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref().is_some_and(stmt_contains_call)
                || cond.as_ref().is_some_and(expr_contains_call)
                || update.as_deref().is_some_and(stmt_contains_call)
                || body.iter().any(stmt_contains_call)
        }
        _ => false,
    }
}

fn lvalue_contains_call(lhs: &PreHirLValue) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => expr_contains_call(ptr),
        PreHirLValue::Index { base, index, .. } => {
            expr_contains_call(base) || expr_contains_call(index)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_contains_call(base),
    }
}

fn expr_contains_call(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_contains_call(expr),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => expr_contains_call(lhs) || expr_contains_call(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_call(cond)
                || expr_contains_call(then_expr)
                || expr_contains_call(else_expr)
        }
        _ => false,
    }
}

/// Replaces all reads of `var_name` in `stmt` with `replacement`.
fn replace_var_in_stmt(stmt: &mut PreHirStmt, var_name: &str, replacement: &PreHirExpr) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            replace_var_in_lvalue(lhs, var_name, replacement);
            replace_var_in_expr(rhs, var_name, replacement);
        }
        PreHirStmt::VaStart { va_list, .. } => {
            replace_var_in_expr(va_list, var_name, replacement);
        }
        PreHirStmt::Return(Some(expr), _) => {
            replace_var_in_expr(expr, var_name, replacement);
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            replace_var_in_expr(cond, var_name, replacement);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body).iter_mut() {
                replace_var_in_stmt(s, var_name, replacement);
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body).iter_mut() {
                replace_var_in_stmt(s, var_name, replacement);
            }
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            replace_var_in_expr(cond, var_name, replacement);
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body).iter_mut() {
                replace_var_in_stmt(s, var_name, replacement);
            }
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(s) = init {
                replace_var_in_stmt(s, var_name, replacement);
            }
            if let Some(e) = cond {
                replace_var_in_expr(e, var_name, replacement);
            }
            if let Some(s) = update {
                replace_var_in_stmt(s, var_name, replacement);
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body).iter_mut() {
                replace_var_in_stmt(s, var_name, replacement);
            }
        }
        PreHirStmt::Block(body) => {
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body).iter_mut() {
                replace_var_in_stmt(s, var_name, replacement);
            }
        }
        PreHirStmt::Expr(expr, _) => {
            replace_var_in_expr(expr, var_name, replacement);
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            replace_var_in_expr(expr, var_name, replacement);
            for case in cases.iter_mut() {
                for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body).iter_mut() {
                    replace_var_in_stmt(s, var_name, replacement);
                }
            }
            for s in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default).iter_mut() {
                replace_var_in_stmt(s, var_name, replacement);
            }
        }
        _ => {}
    }
}

fn replace_var_in_lvalue(lhs: &mut PreHirLValue, var_name: &str, replacement: &PreHirExpr) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => replace_var_in_expr(ptr, var_name, replacement),
        PreHirLValue::Index { base, index, .. } => {
            replace_var_in_expr(base, var_name, replacement);
            replace_var_in_expr(index, var_name, replacement);
        }
        PreHirLValue::FieldAccess { base, .. } => replace_var_in_expr(base, var_name, replacement),
    }
}

fn replace_var_in_expr(expr: &mut PreHirExpr, var_name: &str, replacement: &PreHirExpr) {
    match expr {
        PreHirExpr::Var(name) if name == var_name => {
            *expr = replacement.clone();
        }
        PreHirExpr::Cast { expr: inner, .. } => {
            replace_var_in_expr(inner, var_name, replacement);
        }
        PreHirExpr::Unary { expr: inner, .. } => {
            replace_var_in_expr(inner, var_name, replacement);
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            replace_var_in_expr(lhs, var_name, replacement);
            replace_var_in_expr(rhs, var_name, replacement);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            replace_var_in_expr(cond, var_name, replacement);
            replace_var_in_expr(then_expr, var_name, replacement);
            replace_var_in_expr(else_expr, var_name, replacement);
        }
        PreHirExpr::Call { args, .. } => {
            for a in args.iter_mut() {
                replace_var_in_expr(a, var_name, replacement);
            }
        }
        PreHirExpr::Load { ptr, .. } => {
            replace_var_in_expr(ptr, var_name, replacement);
        }
        PreHirExpr::PtrOffset { base, .. } => {
            replace_var_in_expr(base, var_name, replacement);
        }
        PreHirExpr::Index { base, index, .. } => {
            replace_var_in_expr(base, var_name, replacement);
            replace_var_in_expr(index, var_name, replacement);
        }
        PreHirExpr::FieldAccess { base, .. } => {
            replace_var_in_expr(base, var_name, replacement);
        }
        PreHirExpr::AggregateCopy { src, .. } => {
            replace_var_in_expr(src, var_name, replacement);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    #[test]
    fn nested_duplicate_if_folds_until_condition_var_is_reassigned() {
        let inner_unchanged = PreHirStmt::If {
            origin: Default::default(),
            cond: var("cond"),
            then_body: vec![assign("out", var("then_v"))].into(),
            else_body: vec![assign("out", var("else_v"))].into(),
        };
        let mut folded_stmts = vec![PreHirStmt::If {
            origin: Default::default(),
            cond: var("cond"),
            then_body: vec![assign("tmp", var("seed")), inner_unchanged].into(),
            else_body: Vec::new().into(),
        }];

        assert!(apply_condexe_folding_pass(
            &mut folded_stmts,
            &HashSet::default()
        ));
        if let PreHirStmt::If { then_body, .. } = &folded_stmts[0] {
            assert_eq!(then_body.len(), 2);
            assert!(matches!(then_body[1], PreHirStmt::Assign { .. }));
        } else {
            panic!("expected outer If after folding");
        }

        let inner_after_overwrite = PreHirStmt::If {
            origin: Default::default(),
            cond: var("cond"),
            then_body: vec![assign("out", var("then_v"))].into(),
            else_body: vec![assign("out", var("else_v"))].into(),
        };
        let mut preserved_stmts = vec![PreHirStmt::If {
            origin: Default::default(),
            cond: var("cond"),
            then_body: vec![assign("cond", var("next_cond")), inner_after_overwrite].into(),
            else_body: Vec::new().into(),
        }];

        assert!(!apply_condexe_folding_pass(
            &mut preserved_stmts,
            &HashSet::default()
        ));
    }
}
