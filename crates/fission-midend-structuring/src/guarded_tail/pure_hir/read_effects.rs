//! Variable read-kind indexing, purity/load/call-effect predicates, and execution safety.

use super::super::types::*;
use super::*;
use crate::HashMap;
use crate::HashSet;
use crate::guarded_tail_pure::{expr_contains_var, lvalue_contains_var};
use fission_midend_core::ir::NirType;
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

/// Every variable a statement reads, with the kind `classify_stmt_read_kind`
/// would report for it -- one traversal for all names instead of one per name.
///
/// `collect_guarded_tail_exported_bindings` asks that function about every
/// binding across the whole follow-tail, which is O(bindings x tail x subtree)
/// and is the top of `openssh-portable/ssh`'s `main` in `sample`.
///
/// The arms below mirror `classify_stmt_read_kind`'s exactly, in the same
/// order, and insert with `or_insert` so the first kind found wins the way
/// `find_map` does. Any divergence changes output, so keep the two in step.
/// Read kinds for one statement, merged into `out` with first-writer-wins.
///
/// `then_body` / `else_body` and the other bodies are `Rc`-shared, so the
/// statement graph is a DAG: structuring duplicates a tail by cloning the
/// `Rc`, not the statements. Walking it as a tree revisits a shared subtree
/// once per path that reaches it, which on `openssh-portable` `ssh` `main`
/// meant **61,041,035 visits over 358 distinct bodies** -- the function did
/// not finish inside an hour. The answer for a statement depends only on that
/// statement, so memoising by its address collapses the walk back to the DAG
/// and leaves the output byte-identical.
pub fn collect_stmt_read_kinds<'a>(
    stmt: &'a PreHirStmt,
    out: &mut HashMap<&'a str, GuardedTailReadKind>,
) {
    let mut memo: ReadKindMemo<'a> = HashMap::default();
    collect_stmt_read_kinds_memo(stmt, out, &mut memo);
}

/// Address of a statement -> the read kinds its subtree contributes.
///
/// Keyed by address, which is stable because nothing mutates the body while a
/// walk is in flight, and unique because two live statements cannot share one.
type ReadKindMemo<'a> = HashMap<usize, HashMap<&'a str, GuardedTailReadKind>>;

fn collect_stmt_read_kinds_memo<'a>(
    stmt: &'a PreHirStmt,
    out: &mut HashMap<&'a str, GuardedTailReadKind>,
    memo: &mut ReadKindMemo<'a>,
) {
    let key = stmt as *const PreHirStmt as usize;
    if let Some(cached) = memo.get(&key) {
        for (name, kind) in cached {
            out.entry(name).or_insert(*kind);
        }
        return;
    }
    let mut local: HashMap<&'a str, GuardedTailReadKind> = HashMap::default();
    collect_stmt_read_kinds_uncached(stmt, &mut local, memo);
    for (name, kind) in &local {
        out.entry(name).or_insert(*kind);
    }
    memo.insert(key, local);
}

fn collect_stmt_read_kinds_uncached<'a>(
    stmt: &'a PreHirStmt,
    out: &mut HashMap<&'a str, GuardedTailReadKind>,
    memo: &mut ReadKindMemo<'a>,
) {
    fn note<'a>(
        out: &mut HashMap<&'a str, GuardedTailReadKind>,
        vars: std::collections::HashSet<&'a str>,
        kind: GuardedTailReadKind,
    ) {
        for name in vars {
            out.entry(name).or_insert(kind);
        }
    }
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            note(
                out,
                crate::guarded_tail_pure::expr_var_names(rhs),
                GuardedTailReadKind::AssignRhs,
            );
            note(
                out,
                crate::guarded_tail_pure::lvalue_var_names(lhs),
                GuardedTailReadKind::NestedExpr,
            );
        }
        PreHirStmt::Expr(PreHirExpr::Call { args, .. }, _) => {
            let mut vars: std::collections::HashSet<&str> = std::collections::HashSet::new();
            for arg in args {
                vars.extend(crate::guarded_tail_pure::expr_var_names(arg));
            }
            note(out, vars, GuardedTailReadKind::CallArg);
        }
        PreHirStmt::Expr(expr, _) => note(
            out,
            crate::guarded_tail_pure::expr_var_names(expr),
            GuardedTailReadKind::NestedExpr,
        ),
        PreHirStmt::Return(Some(expr), _) => note(
            out,
            crate::guarded_tail_pure::expr_var_names(expr),
            GuardedTailReadKind::ReturnExpr,
        ),
        PreHirStmt::Return(_, _) => {}
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            note(
                out,
                crate::guarded_tail_pure::expr_var_names(cond),
                GuardedTailReadKind::ConditionExpr,
            );
            for stmt in then_body.iter().chain(else_body.iter()) {
                collect_stmt_read_kinds_memo(stmt, out, memo);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            note(
                out,
                crate::guarded_tail_pure::expr_var_names(expr),
                GuardedTailReadKind::SwitchSelector,
            );
            for stmt in cases
                .iter()
                .flat_map(|case| case.body.iter())
                .chain(default.iter())
            {
                collect_stmt_read_kinds_memo(stmt, out, memo);
            }
        }
        PreHirStmt::Block(stmts) | PreHirStmt::While { body: stmts, .. } => {
            for stmt in stmts.iter() {
                collect_stmt_read_kinds_memo(stmt, out, memo);
            }
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            for stmt in body.iter() {
                collect_stmt_read_kinds_memo(stmt, out, memo);
            }
            note(
                out,
                crate::guarded_tail_pure::expr_var_names(cond),
                GuardedTailReadKind::ConditionExpr,
            );
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            for stmt in init.iter() {
                collect_stmt_read_kinds_memo(stmt, out, memo);
            }
            if let Some(cond) = cond {
                note(
                    out,
                    crate::guarded_tail_pure::expr_var_names(cond),
                    GuardedTailReadKind::ConditionExpr,
                );
            }
            for stmt in update.iter() {
                collect_stmt_read_kinds_memo(stmt, out, memo);
            }
            for stmt in body.iter() {
                collect_stmt_read_kinds_memo(stmt, out, memo);
            }
        }
        PreHirStmt::VaStart { va_list, .. } => note(
            out,
            crate::guarded_tail_pure::expr_var_names(va_list),
            GuardedTailReadKind::NestedExpr,
        ),
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {}
    }
}

pub fn classify_stmt_read_kind(stmt: &PreHirStmt, name: &str) -> Option<GuardedTailReadKind> {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            if expr_contains_var(rhs, name) {
                Some(GuardedTailReadKind::AssignRhs)
            } else if lvalue_contains_var(lhs, name) {
                Some(GuardedTailReadKind::NestedExpr)
            } else {
                None
            }
        }
        PreHirStmt::Expr(PreHirExpr::Call { args, .. }, _)
            if args.iter().any(|arg| expr_contains_var(arg, name)) =>
        {
            Some(GuardedTailReadKind::CallArg)
        }
        PreHirStmt::Expr(expr, _) if expr_contains_var(expr, name) => {
            Some(GuardedTailReadKind::NestedExpr)
        }
        PreHirStmt::Expr(_, _) => None,
        PreHirStmt::If { cond, .. } if expr_contains_var(cond, name) => {
            Some(GuardedTailReadKind::ConditionExpr)
        }
        PreHirStmt::Switch { expr, .. } if expr_contains_var(expr, name) => {
            Some(GuardedTailReadKind::SwitchSelector)
        }
        PreHirStmt::Return(Some(expr), _) if expr_contains_var(expr, name) => {
            Some(GuardedTailReadKind::ReturnExpr)
        }
        PreHirStmt::Return(_, _) => None,
        PreHirStmt::Block(stmts) | PreHirStmt::While { body: stmts, .. } => stmts
            .iter()
            .find_map(|stmt| classify_stmt_read_kind(stmt, name)),
        PreHirStmt::DoWhile { body, cond, .. } => body
            .iter()
            .find_map(|stmt| classify_stmt_read_kind(stmt, name))
            .or_else(|| {
                if expr_contains_var(cond, name) {
                    Some(GuardedTailReadKind::ConditionExpr)
                } else {
                    None
                }
            }),
        PreHirStmt::Switch { cases, default, .. } => cases
            .iter()
            .flat_map(|case| case.body.iter())
            .chain(default.iter())
            .find_map(|stmt| classify_stmt_read_kind(stmt, name)),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => then_body
            .iter()
            .chain(else_body.iter())
            .find_map(|stmt| classify_stmt_read_kind(stmt, name)),
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => init
            .iter()
            .find_map(|stmt| classify_stmt_read_kind(stmt, name))
            .or_else(|| {
                cond.as_ref()
                    .filter(|expr| expr_contains_var(expr, name))
                    .map(|_| GuardedTailReadKind::ConditionExpr)
            })
            .or_else(|| {
                update
                    .iter()
                    .find_map(|stmt| classify_stmt_read_kind(stmt, name))
            })
            .or_else(|| {
                body.iter()
                    .find_map(|stmt| classify_stmt_read_kind(stmt, name))
            }),
        PreHirStmt::VaStart { va_list, .. } if expr_contains_var(va_list, name) => {
            Some(GuardedTailReadKind::NestedExpr)
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::VaStart { .. } => None,
    }
}

pub fn expr_is_pure_value(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => true,
        PreHirExpr::Cast { expr, .. } => expr_is_pure_value(expr),
        PreHirExpr::Unary { expr, .. } => expr_is_pure_value(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_is_pure_value(lhs) && expr_is_pure_value(rhs),
        PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
            expr_is_pure_value(base)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_is_pure_value(base) && expr_is_pure_value(index)
        }
        PreHirExpr::AggregateCopy { src, .. } => expr_is_pure_value(src),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_is_pure_value(cond)
                && expr_is_pure_value(then_expr)
                && expr_is_pure_value(else_expr)
        }
        PreHirExpr::Call { target, args, .. } => {
            guarded_tail_call_target_is_known_pure_helper(target)
                && args.iter().all(expr_is_pure_value)
        }
        PreHirExpr::Load { .. } => false,
    }
}

pub fn guarded_tail_middle_is_execution_safe(middle: &[PreHirStmt], label: &str) -> bool {
    // DAG, not a tree -- see [`crate::stmt_dag`].
    let mut memo: crate::stmt_dag::StmtMemo<bool> = Default::default();
    middle
        .iter()
        .all(|stmt| execution_safe_memo(stmt, label, &mut memo))
}

pub fn guarded_tail_stmt_is_execution_safe(stmt: &PreHirStmt, label: &str) -> bool {
    let mut memo: crate::stmt_dag::StmtMemo<bool> = Default::default();
    execution_safe_memo(stmt, label, &mut memo)
}

fn execution_safe_memo(
    stmt: &PreHirStmt,
    label: &str,
    memo: &mut crate::stmt_dag::StmtMemo<bool>,
) -> bool {
    let key = crate::stmt_dag::stmt_key(stmt);
    if let Some(cached) = memo.get(&key) {
        return *cached;
    }
    let answer = execution_safe_uncached(stmt, label, memo);
    memo.insert(key, answer);
    answer
}

fn middle_execution_safe_memo(
    middle: &[PreHirStmt],
    label: &str,
    memo: &mut crate::stmt_dag::StmtMemo<bool>,
) -> bool {
    middle
        .iter()
        .all(|stmt| execution_safe_memo(stmt, label, memo))
}

fn execution_safe_uncached(
    stmt: &PreHirStmt,
    label: &str,
    memo: &mut crate::stmt_dag::StmtMemo<bool>,
) -> bool {
    match stmt {
        PreHirStmt::Assign { .. } => true,
        PreHirStmt::VaStart { .. } => true,
        PreHirStmt::Expr(_, _) => true,
        PreHirStmt::Goto(_) => true,
        PreHirStmt::Block(body) => middle_execution_safe_memo(body, label, memo),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            middle_execution_safe_memo(then_body, label, memo)
                && middle_execution_safe_memo(else_body, label, memo)
        }
        PreHirStmt::Label(_)
        | PreHirStmt::Switch { .. }
        | PreHirStmt::While { .. }
        | PreHirStmt::DoWhile { .. }
        | PreHirStmt::For { .. }
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => true,
    }
}

pub fn stmt_is_pure_value_assign(stmt: &PreHirStmt) -> bool {
    matches!(
        stmt,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs, .. } if expr_is_pure_value(rhs) && !suffix_expr_contains_call(rhs)
    )
}

pub fn stmt_is_pure_value_expr(stmt: &PreHirStmt) -> bool {
    matches!(
        stmt,
        PreHirStmt::Expr(expr, _)
            if expr_is_pure_value(expr) && !suffix_expr_contains_call(expr)
    )
}

pub fn suffix_expr_contains_call(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => suffix_expr_contains_call(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            suffix_expr_contains_call(lhs) || suffix_expr_contains_call(rhs)
        }
        PreHirExpr::Load { ptr, .. }
        | PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. } => suffix_expr_contains_call(ptr),
        PreHirExpr::Index { base, index, .. } => {
            suffix_expr_contains_call(base) || suffix_expr_contains_call(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            suffix_expr_contains_call(cond)
                || suffix_expr_contains_call(then_expr)
                || suffix_expr_contains_call(else_expr)
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

pub fn call_target_is_control_effect(target: &str) -> bool {
    let lowered = target.to_ascii_lowercase();
    matches!(
        lowered.as_str(),
        "abort"
            | "exit"
            | "_exit"
            | "panic"
            | "__assert_fail"
            | "longjmp"
            | "_longjmp"
            | "raiseexception"
            | "__cxa_throw"
    )
}

pub fn call_target_is_known_pure_helper(target: &str) -> bool {
    guarded_tail_call_target_is_known_pure_helper(target)
}

pub fn call_target_is_memory_mutating(target: &str) -> bool {
    let lowered = target.to_ascii_lowercase();
    matches!(
        lowered.as_str(),
        "memcpy"
            | "memmove"
            | "memset"
            | "strcpy"
            | "strncpy"
            | "strcat"
            | "strncat"
            | "wcscpy"
            | "wcsncpy"
            | "wmemcpy"
            | "wmemmove"
            | "wmemset"
    )
}

pub fn classify_suffix_call_effect_shape(stmt: &PreHirStmt) -> SuffixCallEffectShapeKind {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs: PreHirExpr::Call { target, args, .. },
            ..
        }
        | PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _) => {
            if call_target_is_control_effect(target) {
                return SuffixCallEffectShapeKind::ControlEffectCall;
            }
            if call_target_is_memory_mutating(target) {
                return SuffixCallEffectShapeKind::MemoryMutatingCall;
            }
            if call_target_is_known_pure_helper(target) && args.iter().all(expr_is_pure_value) {
                return SuffixCallEffectShapeKind::PureKnownHelperCall;
            }
            match stmt {
                PreHirStmt::Assign { .. } => SuffixCallEffectShapeKind::ReturnValueAssignedLocal,
                PreHirStmt::Expr(PreHirExpr::Call { ty, .. }, _)
                    if matches!(ty, NirType::Unknown) =>
                {
                    SuffixCallEffectShapeKind::VoidUnknownCall
                }
                PreHirStmt::Expr(PreHirExpr::Call { .. }, _) => {
                    SuffixCallEffectShapeKind::ReturnValueIgnoredCall
                }
                _ => SuffixCallEffectShapeKind::UnknownCallEffect,
            }
        }
        PreHirStmt::Assign { .. } | PreHirStmt::Expr(_, _) | PreHirStmt::VaStart { .. } => {
            SuffixCallEffectShapeKind::UnknownCallEffect
        }
        _ => SuffixCallEffectShapeKind::UnknownCallEffect,
    }
}

pub fn classify_suffix_side_effect_shape(stmt: &PreHirStmt) -> SuffixSideEffectShapeKind {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Deref { .. } | PreHirLValue::Index { .. },
            ..
        } => SuffixSideEffectShapeKind::MemoryWrite,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs,
            ..
        } if suffix_expr_contains_call(rhs) => SuffixSideEffectShapeKind::CallExprSideEffect,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs,
            ..
        } if expr_is_pure_value(rhs) => match rhs {
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
                SuffixSideEffectShapeKind::PureTempAssign
            }
            _ => SuffixSideEffectShapeKind::PureRegisterAssign,
        },
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs: PreHirExpr::Load { ptr, .. },
            ..
        } if expr_is_pure_value(ptr) => SuffixSideEffectShapeKind::MemoryReadOnlyAssign,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs,
            ..
        } if expr_contains_load(rhs) => SuffixSideEffectShapeKind::VolatileOrUnknownLoad,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } if expr_contains_var(rhs, name) || matches!(rhs, PreHirExpr::AggregateCopy { .. }) => {
            SuffixSideEffectShapeKind::CompoundAssignOrPhiLike
        }
        PreHirStmt::Expr(PreHirExpr::Call { .. }, _) | PreHirStmt::VaStart { .. } => {
            SuffixSideEffectShapeKind::CallExprSideEffect
        }
        PreHirStmt::Expr(PreHirExpr::Load { .. }, _) => {
            SuffixSideEffectShapeKind::VolatileOrUnknownLoad
        }
        PreHirStmt::Expr(expr, _) if suffix_expr_contains_call(expr) => {
            SuffixSideEffectShapeKind::CallExprSideEffect
        }
        PreHirStmt::Expr(expr, _) if expr_contains_load(expr) => {
            SuffixSideEffectShapeKind::VolatileOrUnknownLoad
        }
        PreHirStmt::Assign { .. } => SuffixSideEffectShapeKind::UnknownSideEffect,
        _ => SuffixSideEffectShapeKind::UnknownSideEffect,
    }
}

pub fn expr_contains_load(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Load { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_contains_load(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_contains_load(lhs) || expr_contains_load(rhs),
        PreHirExpr::Call { args, .. } => args.iter().any(expr_contains_load),
        PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
            expr_contains_load(base)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_contains_load(base) || expr_contains_load(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_load(cond)
                || expr_contains_load(then_expr)
                || expr_contains_load(else_expr)
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

pub fn stmt_reads_binding_only_in_owned_safe_context(stmt: &PreHirStmt, name: &str) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            if lvalue_contains_var(lhs, name) {
                return false;
            }
            !expr_contains_var(rhs, name) || expr_is_pure_value(rhs)
        }
        PreHirStmt::Expr(expr, _) => !expr_contains_var(expr, name) || expr_is_pure_value(expr),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            (!expr_contains_var(cond, name) || expr_is_pure_value(cond))
                && then_body
                    .iter()
                    .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
                && else_body
                    .iter()
                    .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
        }
        PreHirStmt::Block(stmts) => stmts
            .iter()
            .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name)),
        PreHirStmt::VaStart { va_list, .. } => !expr_contains_var(va_list, name),
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            !expr_contains_var(expr, name)
                && cases.iter().all(|case| {
                    case.body
                        .iter()
                        .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
                })
                && default
                    .iter()
                    .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
        }
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
            !expr_contains_var(cond, name)
                && body
                    .iter()
                    .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.iter()
                .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
                && cond
                    .as_ref()
                    .is_none_or(|expr| !expr_contains_var(expr, name))
                && update
                    .iter()
                    .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
                && body
                    .iter()
                    .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name))
        }
        PreHirStmt::Return(Some(expr), _) => !expr_contains_var(expr, name),
        PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => true,
    }
}

pub fn suffix_call_expr(stmt: &PreHirStmt) -> Option<(&str, &[PreHirExpr], bool)> {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs: PreHirExpr::Call { target, args, .. },
            ..
        } => Some((target.as_str(), args.as_slice(), true)),
        PreHirStmt::Expr(PreHirExpr::Call { target, args, .. }, _) => {
            Some((target.as_str(), args.as_slice(), false))
        }
        _ => None,
    }
}
