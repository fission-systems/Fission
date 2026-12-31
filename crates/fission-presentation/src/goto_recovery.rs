//! Presentation-only recovery of unstructured goto/label control flow.
//!
//! This module owns the HIR cleanup that turns compiler-shaped labels and
//! gotos into structured while/if/else forms, expands shared return labels,
//! and removes unreachable or unreferenced label scaffolding.  It depends
//! only on HIR statements and the presentation owner's fixed-point driver.

use super::stmt_folds::stmts_may_alter_cond;
use super::{HirExpr, HirStmt, HirUnaryOp, NirType};
use std::collections::{HashMap, HashSet};

// ── Goto / label presentation recovery ───────────────────────────────────────

pub(super) fn invert_cond(cond: HirExpr) -> HirExpr {
    match cond {
        HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr,
            ..
        } => *expr,
        other => HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(other),
            ty: NirType::Bool,
        },
    }
}

fn if_is_single_goto(stmt: &HirStmt) -> Option<(&HirExpr, &str)> {
    match stmt {
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } if else_body.is_empty() => match then_body.as_slice() {
            [HirStmt::Goto(label)] => Some((cond, label.as_str())),
            _ => None,
        },
        _ => None,
    }
}

/// Collapse `if (c1) { if (c2) { goto L; } }` into `if (c1 && c2) { goto L; }`.
///
/// Exact same short-circuit evaluation order and effect count in C; exposes
/// the merged jump to `recover_if_else_from_gotos` so FCS-emitted guard nests
/// become `if (!c1 || !c2) { body; }`.
pub(super) fn collapse_nested_if_goto(stmts: &mut [HirStmt]) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= collapse_nested_if_goto(b);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= collapse_nested_if_goto(&mut case.body);
                }
                changed |= collapse_nested_if_goto(default);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                changed |= collapse_nested_if_goto(then_body);
                changed |= collapse_nested_if_goto(else_body);
                if else_body.is_empty()
                    && let [inner @ HirStmt::If { .. }] = then_body.as_slice()
                    && if_is_single_goto(inner).is_some()
                {
                    let Some(HirStmt::If {
                        cond: inner_cond,
                        then_body: inner_then,
                        ..
                    }) = then_body.pop()
                    else {
                        unreachable!("checked immediately above")
                    };
                    let outer_cond = std::mem::replace(cond, HirExpr::Const(0, NirType::Bool));
                    *cond = HirExpr::Binary {
                        op: super::HirBinaryOp::LogicalAnd,
                        lhs: Box::new(outer_cond),
                        rhs: Box::new(inner_cond),
                        ty: NirType::Bool,
                    };
                    *then_body = inner_then;
                    changed = true;
                }
            }
            _ => {}
        }
    }
    changed
}

fn stmts_have_label(stmts: &[HirStmt], label: &str) -> bool {
    stmts.iter().any(|s| match s {
        HirStmt::Label(l) => l == label,
        HirStmt::Block(b)
        | HirStmt::While { body: b, .. }
        | HirStmt::DoWhile { body: b, .. }
        | HirStmt::For { body: b, .. } => stmts_have_label(b, label),
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => stmts_have_label(then_body, label) || stmts_have_label(else_body, label),
        HirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| stmts_have_label(&c.body, label))
                || stmts_have_label(default, label)
        }
        _ => false,
    })
}

fn count_goto_refs(stmts: &[HirStmt], label: &str) -> usize {
    stmts.iter().map(|s| count_goto_refs_stmt(s, label)).sum()
}

fn count_goto_refs_stmt(stmt: &HirStmt, label: &str) -> usize {
    match stmt {
        HirStmt::Goto(l) => usize::from(l == label),
        HirStmt::Block(b) | HirStmt::While { body: b, .. } | HirStmt::DoWhile { body: b, .. } => {
            count_goto_refs(b, label)
        }
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => count_goto_refs(then_body, label) + count_goto_refs(else_body, label),
        HirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .map(|c| count_goto_refs(&c.body, label))
                .sum::<usize>()
                + count_goto_refs(default, label)
        }
        HirStmt::For {
            init, update, body, ..
        } => {
            init.as_ref().map_or(0, |s| count_goto_refs_stmt(s, label))
                + update
                    .as_ref()
                    .map_or(0, |s| count_goto_refs_stmt(s, label))
                + count_goto_refs(body, label)
        }
        _ => 0,
    }
}

fn replace_goto_with_return(stmts: &mut [HirStmt], label: &str, ret: &Option<HirExpr>) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Goto(l) if l == label => {
                *stmt = HirStmt::Return(ret.clone(), Default::default());
                changed = true;
            }
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. } => {
                changed |= replace_goto_with_return(b, label, ret);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= replace_goto_with_return(then_body, label, ret);
                changed |= replace_goto_with_return(else_body, label, ret);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= replace_goto_with_return(&mut case.body, label, ret);
                }
                changed |= replace_goto_with_return(default, label, ret);
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(i) = init {
                    changed |=
                        replace_goto_with_return(std::slice::from_mut(i.as_mut()), label, ret);
                }
                if let Some(u) = update {
                    changed |=
                        replace_goto_with_return(std::slice::from_mut(u.as_mut()), label, ret);
                }
                changed |= replace_goto_with_return(body, label, ret);
            }
            _ => {}
        }
    }
    changed
}

/// `…; goto L; …; L: return e;` → replace gotos with `return e` (presentation).
pub(super) fn expand_goto_shared_returns(stmts: &mut Vec<HirStmt>) -> bool {
    let mut changed = false;
    // Recurse into nested structured bodies first.
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= expand_goto_shared_returns(b);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= expand_goto_shared_returns(then_body);
                changed |= expand_goto_shared_returns(else_body);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= expand_goto_shared_returns(&mut case.body);
                }
                changed |= expand_goto_shared_returns(default);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 1 < stmts.len() {
        if let (HirStmt::Label(label), HirStmt::Return(ret, _)) = (&stmts[i], &stmts[i + 1]) {
            let label = label.clone();
            let ret = ret.clone();
            let ret_has_effect = ret.as_ref().is_some_and(|expr| {
                super::invariants::count_real_calls_in_expr(expr) > 0
                    || super::invariants::count_loads_in_expr(expr, &HashSet::new()) > 0
            });
            if !ret_has_effect && count_goto_refs(stmts, &label) > 0 {
                changed |= replace_goto_with_return(stmts, &label, &ret);
                // The label is deliberately left in place. `stmts` may be a
                // nested block, and a `goto` to a label inside it can sit
                // outside it; counting only this slice and deleting the label
                // on zero would leave that goto dangling. `remove_unreferenced_labels`
                // sees the whole function and drops it if nothing is left.
            }
        }
        i += 1;
    }
    changed
}

/// Whether `wanted` holds for a statement of `stmts`, however deeply nested.
fn any_nested_stmt(stmts: &[HirStmt], wanted: fn(&HirStmt) -> bool) -> bool {
    stmts.iter().any(|s| {
        wanted(s)
            || match s {
                HirStmt::Block(b)
                | HirStmt::While { body: b, .. }
                | HirStmt::DoWhile { body: b, .. }
                | HirStmt::For { body: b, .. } => any_nested_stmt(b, wanted),
                HirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => any_nested_stmt(then_body, wanted) || any_nested_stmt(else_body, wanted),
                HirStmt::Switch { cases, default, .. } => {
                    cases.iter().any(|c| any_nested_stmt(&c.body, wanted))
                        || any_nested_stmt(default, wanted)
                }
                _ => false,
            }
    })
}

/// Whether control can enter `stmts` somewhere other than at their start.
pub(super) fn stmts_have_any_label(stmts: &[HirStmt]) -> bool {
    any_nested_stmt(stmts, |s| matches!(s, HirStmt::Label(_)))
}

fn stmts_have_any_label_or_goto(stmts: &[HirStmt]) -> bool {
    any_nested_stmt(stmts, |s| matches!(s, HirStmt::Label(_) | HirStmt::Goto(_)))
}

fn replace_goto_with_stmts(stmts: &mut Vec<HirStmt>, label: &str, replacement: &[HirStmt]) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < stmts.len() {
        match &mut stmts[i] {
            HirStmt::Goto(target) if target == label => {
                stmts.splice(i..=i, replacement.iter().cloned());
                i += replacement.len();
                changed = true;
                continue;
            }
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= replace_goto_with_stmts(b, label, replacement);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= replace_goto_with_stmts(then_body, label, replacement);
                changed |= replace_goto_with_stmts(else_body, label, replacement);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= replace_goto_with_stmts(&mut case.body, label, replacement);
                }
                changed |= replace_goto_with_stmts(default, label, replacement);
            }
            _ => {}
        }
        i += 1;
    }
    changed
}

fn zero_check_var(expr: &HirExpr) -> Option<String> {
    match super::loop_folds::peel_not(expr)? {
        HirExpr::Var(var) => Some(var),
        _ => None,
    }
}

fn count_loop_breaks(stmts: &[HirStmt]) -> usize {
    stmts.iter().map(count_loop_breaks_stmt).sum()
}

fn count_loop_breaks_stmt(stmt: &HirStmt) -> usize {
    match stmt {
        HirStmt::Break => 1,
        HirStmt::Block(b) => count_loop_breaks(b),
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => count_loop_breaks(then_body) + count_loop_breaks(else_body),
        // Inner loops and switches own their own `break` statements.
        HirStmt::While { .. }
        | HirStmt::DoWhile { .. }
        | HirStmt::For { .. }
        | HirStmt::Switch { .. } => 0,
        _ => 0,
    }
}

/// When a `while (1)` loop has `if (!x) break;` and a later exit `goto L;`
/// jumps to `L: if (!x) { fallthrough } else { return_stmts; }`, the `goto L;`
/// path always has `x != 0`, as long as nothing between the two changes `x`.
/// `globals` names the variables a store or call can change
/// (file-scope storage and locals whose address escapes).
///
/// When `if (!x) break;` is the loop's sole `break` and `goto L;` is the sole
/// reference to `L` in the function, the terminal branch is *moved* rather than
/// duplicated and `L: if (!x) { ... }` collapses to `fallthrough`, keeping call
/// and load counts unchanged for the presentation firewall. Otherwise the
/// branch is inlined only when it contains no calls or loads.
pub(super) fn expand_loop_exit_goto_to_known_branch(
    stmts: &mut Vec<HirStmt>,
    globals: &HashSet<String>,
) -> bool {
    let mut global_goto_refs = HashMap::new();
    collect_goto_ref_counts(stmts, &mut global_goto_refs);
    expand_loop_exit_goto_to_known_branch_inner(stmts, &global_goto_refs, globals)
}

fn expand_loop_exit_goto_to_known_branch_inner(
    stmts: &mut Vec<HirStmt>,
    global_goto_refs: &HashMap<String, usize>,
    globals: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |=
                    expand_loop_exit_goto_to_known_branch_inner(b, global_goto_refs, globals);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= expand_loop_exit_goto_to_known_branch_inner(
                    then_body,
                    global_goto_refs,
                    globals,
                );
                changed |= expand_loop_exit_goto_to_known_branch_inner(
                    else_body,
                    global_goto_refs,
                    globals,
                );
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= expand_loop_exit_goto_to_known_branch_inner(
                        &mut case.body,
                        global_goto_refs,
                        globals,
                    );
                }
                changed |=
                    expand_loop_exit_goto_to_known_branch_inner(default, global_goto_refs, globals);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i + 2 < stmts.len() {
        let candidate = loop_exit_candidate(stmts, i);
        let Some((label, guard_var, replacement, fallthrough)) = candidate else {
            i += 1;
            continue;
        };

        let HirStmt::While { body, .. } = &mut stmts[i] else {
            i += 1;
            continue;
        };
        // Find the top-level `if (!guard_var) { break; }` guard.
        let Some(guard_pos) = body.iter().position(|stmt| {
            matches!(
                stmt,
                HirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } if else_body.is_empty()
                    && zero_check_var(cond).as_deref() == Some(guard_var.as_str())
                    && matches!(then_body.as_slice(), [HirStmt::Break])
            )
        }) else {
            i += 1;
            continue;
        };
        // The goto carries the guard's answer only while nothing after the
        // guard can change what it read: an assignment, or a store or call
        // when memory holds it.
        if stmts_may_alter_cond(
            &body[guard_pos + 1..],
            &HirExpr::Var(guard_var.clone()),
            globals,
        ) {
            i += 1;
            continue;
        }
        // Check that no `goto` inside `body[..=guard_pos]` jumps to `label`
        // before `guard_var != 0` is established.
        if count_goto_refs(&body[..=guard_pos], &label) != 0 {
            i += 1;
            continue;
        }
        let tail_refs = count_goto_refs(&body[guard_pos + 1..], &label);
        if tail_refs == 0 {
            i += 1;
            continue;
        }
        let total_refs = global_goto_refs.get(&label).copied().unwrap_or(0);
        let can_move = tail_refs == 1 && total_refs == 1 && count_loop_breaks(body) == 1;
        if !can_move
            && (super::invariants::count_real_calls_in_stmts(&replacement) > 0
                || super::invariants::count_loads_in_stmts(&replacement, globals) > 0)
        {
            i += 1;
            continue;
        }
        let mut tail = body.split_off(guard_pos + 1);
        let did_replace = replace_goto_with_stmts(&mut tail, &label, &replacement);
        body.extend(tail);
        if did_replace && can_move {
            // Exact move: remove the now-unreferenced label and replace the
            // branch with the fallthrough arm guaranteed by the loop's break.
            stmts.splice(i + 1..=i + 2, fallthrough);
        }
        changed |= did_replace;
        i += 1;
    }
    changed
}

fn body_is_goto_recoverable(stmts: &[HirStmt]) -> bool {
    // Fallthrough/else bodies used in recovery must not define labels (would
    // break outer label indexing). Nested if/return/assign/goto are fine.
    !stmts.iter().any(|s| matches!(s, HirStmt::Label(_)))
}

///   body…
/// Lcond:
///   if (cond) goto Lbody;
/// ```
pub(super) fn recover_while_from_gotos(stmts: &mut Vec<HirStmt>) -> bool {
    let mut global_goto_refs = HashMap::new();
    collect_goto_ref_counts(stmts, &mut global_goto_refs);
    recover_while_from_gotos_inner(stmts, &global_goto_refs)
}

fn recover_while_from_gotos_inner(
    stmts: &mut Vec<HirStmt>,
    global_goto_refs: &HashMap<String, usize>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= recover_while_from_gotos_inner(b, global_goto_refs);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= recover_while_from_gotos_inner(then_body, global_goto_refs);
                changed |= recover_while_from_gotos_inner(else_body, global_goto_refs);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= recover_while_from_gotos_inner(&mut case.body, global_goto_refs);
                }
                changed |= recover_while_from_gotos_inner(default, global_goto_refs);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        if try_recover_while_at(stmts, i, global_goto_refs) {
            changed = true;
            continue;
        }
        i += 1;
    }
    changed
}

fn try_recover_while_at(
    stmts: &mut Vec<HirStmt>,
    i: usize,
    global_goto_refs: &HashMap<String, usize>,
) -> bool {
    let HirStmt::Goto(lcond) = &stmts[i] else {
        return false;
    };
    let lcond = lcond.clone();

    let Some(c_idx) = stmts
        .iter()
        .enumerate()
        .skip(i + 1)
        .find_map(|(idx, s)| match s {
            HirStmt::Label(l) if l == &lcond => Some(idx),
            _ => None,
        })
    else {
        return false;
    };

    if c_idx + 1 >= stmts.len() {
        return false;
    }

    let body_region = &stmts[i + 1..c_idx];
    // Body must start with Lbody label targeted by the condition if.
    let Some(HirStmt::Label(lbody)) = body_region.first() else {
        return false;
    };
    let lbody = lbody.clone();

    let Some((cond, target)) = if_is_single_goto(&stmts[c_idx + 1]) else {
        return false;
    };
    if target != lbody {
        return false;
    }
    let cond = cond.clone();

    // Only this loop's back-edge should target Lbody across the entire function.
    if global_goto_refs.get(&lbody).copied() != Some(1) || count_goto_refs(stmts, &lbody) != 1 {
        return false;
    }

    let mut body: Vec<HirStmt> = body_region[1..].to_vec();
    if stmts_have_label(&body, &lcond) || stmts_have_label(&body, &lbody) {
        return false;
    }
    // No other labels inside body (would break linear while).
    if body.iter().any(|s| matches!(s, HirStmt::Label(_))) {
        return false;
    }

    // Every goto targeting Lcond must be accounted for by either the header jump
    // at `stmts[i]` or uncaptured `goto Lcond` jumps inside `body` (jumps
    // nested inside inner loops cannot be rewritten to `continue` without
    // changing their target loop).
    let internal_lcond_refs = 1 + count_uncaptured_goto_refs(&body, &lcond);
    if global_goto_refs.get(&lcond).copied() != Some(internal_lcond_refs)
        || count_goto_refs(stmts, &lcond) != internal_lcond_refs
    {
        return false;
    }

    // uncaptured `goto Lcond` inside body → continue (recheck outer condition).
    rewrite_goto_to_continue(&mut body, &lcond);

    let mut rebuilt = Vec::with_capacity(stmts.len());
    rebuilt.extend_from_slice(&stmts[..i]);
    rebuilt.push(HirStmt::While {
        origin: Default::default(),
        cond,
        body,
    });
    // Skip: goto Lcond, Lbody.., Label(Lcond), if (cond) goto Lbody
    rebuilt.extend_from_slice(&stmts[c_idx + 2..]);
    *stmts = rebuilt;
    true
}

fn count_uncaptured_goto_refs(stmts: &[HirStmt], label: &str) -> usize {
    let mut count = 0;
    for stmt in stmts {
        match stmt {
            HirStmt::Goto(l) if l == label => count += 1,
            HirStmt::Block(b) => count += count_uncaptured_goto_refs(b, label),
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                count += count_uncaptured_goto_refs(then_body, label);
                count += count_uncaptured_goto_refs(else_body, label);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    count += count_uncaptured_goto_refs(&case.body, label);
                }
                count += count_uncaptured_goto_refs(default, label);
            }
            // Inner loops capture `continue`, so jumps inside them cannot be rewritten.
            HirStmt::While { .. } | HirStmt::DoWhile { .. } | HirStmt::For { .. } => {}
            _ => {}
        }
    }
    count
}

fn rewrite_goto_to_continue(stmts: &mut [HirStmt], label: &str) {
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Goto(l) if l == label => {
                *stmt = HirStmt::Continue;
            }
            HirStmt::Block(b) => rewrite_goto_to_continue(b, label),
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                rewrite_goto_to_continue(then_body, label);
                rewrite_goto_to_continue(else_body, label);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    rewrite_goto_to_continue(&mut case.body, label);
                }
                rewrite_goto_to_continue(default, label);
            }
            HirStmt::While { .. } | HirStmt::DoWhile { .. } | HirStmt::For { .. } => {}
            _ => {}
        }
    }
}

/// Recover structured if/else from O0 `if (c) goto` / label shapes.
pub(super) fn recover_if_else_from_gotos(
    stmts: &mut Vec<HirStmt>,
    global_goto_refs: &HashMap<String, usize>,
    globals: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= recover_if_else_from_gotos(b, global_goto_refs, globals);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= recover_if_else_from_gotos(then_body, global_goto_refs, globals);
                changed |= recover_if_else_from_gotos(else_body, global_goto_refs, globals);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |=
                        recover_if_else_from_gotos(&mut case.body, global_goto_refs, globals);
                }
                changed |= recover_if_else_from_gotos(default, global_goto_refs, globals);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        if try_recover_if_else_at(stmts, i, global_goto_refs, globals) {
            changed = true;
            // Restart from i so nested/adjacent patterns can fire.
            continue;
        }
        i += 1;
    }
    changed
}

fn try_recover_if_else_at(
    stmts: &mut Vec<HirStmt>,
    i: usize,
    global_goto_refs: &HashMap<String, usize>,
    globals: &HashSet<String>,
) -> bool {
    // After goto→return expansion: `if (C) return a; return b;` → if/else.
    if try_recover_if_return_else_fallthrough(stmts, i) {
        return true;
    }

    let Some((cond, lelse)) = if_is_single_goto(&stmts[i]) else {
        return false;
    };
    let cond = cond.clone();
    let lelse = lelse.to_string();
    // Every recovery below consumes `Label(lelse)`. A recursive call operates
    // on only one subtree, so subtree-local reference counts cannot prove that
    // another arm or enclosing scope does not still jump to the label.
    if global_goto_refs.get(&lelse).copied() != Some(1) {
        return false;
    }

    // Find Label(lelse) after i.
    let Some(le_idx) = stmts
        .iter()
        .enumerate()
        .skip(i + 1)
        .find_map(|(idx, s)| match s {
            HirStmt::Label(l) if l == &lelse => Some(idx),
            _ => None,
        })
    else {
        return false;
    };

    let fallthrough = &stmts[i + 1..le_idx];
    if !body_is_goto_recoverable(fallthrough) {
        return false;
    }

    // Pattern: if (C) goto Lelse; THEN; goto Lend; Label(Lelse); ELSE; Label(Lend);
    if let Some(HirStmt::Goto(lend)) = fallthrough.last() {
        let lend = lend.clone();
        if let Some(lend_idx) = stmts
            .iter()
            .enumerate()
            .skip(le_idx + 1)
            .find_map(|(idx, s)| match s {
                HirStmt::Label(l) if l == &lend => Some(idx),
                _ => None,
            })
        {
            let else_body = &stmts[le_idx + 1..lend_idx];
            if body_is_goto_recoverable(else_body) && !stmts_have_label(else_body, &lend) {
                // if (C) { else_body } else { THEN without final goto }
                let then_for_c: Vec<HirStmt> = else_body.to_vec();
                let else_for_c: Vec<HirStmt> = fallthrough[..fallthrough.len() - 1].to_vec();
                let mut rebuilt = Vec::with_capacity(stmts.len());
                rebuilt.extend_from_slice(&stmts[..i]);
                rebuilt.push(HirStmt::If {
                    origin: Default::default(),
                    cond,
                    then_body: then_for_c,
                    else_body: else_for_c,
                });
                // Keep Label(lend) and tail for other fallthroughs.
                rebuilt.extend_from_slice(&stmts[lend_idx..]);
                *stmts = rebuilt;
                return true;
            }
        }
    }

    // Pattern: if (C) goto Lelse; THEN...; Label(Lelse); ELSE...
    // where THEN has no trailing shared lend label — both sides are self-contained
    // (typically after goto→return expansion).
    let then_body = fallthrough.to_vec();
    // ELSE runs from after Lelse until next top-level label or end. If the next
    // statement after Lelse is another Label that is not needed, take until end
    // of contiguous non-label run... Actually for:
    //   if (C) goto L; THEN; L: ELSE_STMTS...
    // ELSE is everything after L until we cannot safely absorb — use rest of list
    // only when THEN is terminal (ends with return/goto/break/continue) so control
    // never falls from THEN into ELSE without the label.
    let then_terminal = then_body.last().is_some_and(|s| {
        matches!(
            s,
            HirStmt::Return(_, _) | HirStmt::Goto(_) | HirStmt::Break | HirStmt::Continue
        )
    });
    if then_terminal {
        // Take else body as statements after label until next Label (exclusive) or end.
        let else_end = stmts[le_idx + 1..]
            .iter()
            .position(|s| matches!(s, HirStmt::Label(_)))
            .map(|p| le_idx + 1 + p)
            .unwrap_or(stmts.len());
        let else_body = stmts[le_idx + 1..else_end].to_vec();
        if body_is_goto_recoverable(&else_body) {
            // if (C) goto Lelse → when C, run else_body; when !C, run then_body
            let mut rebuilt = Vec::with_capacity(stmts.len());
            rebuilt.extend_from_slice(&stmts[..i]);
            rebuilt.push(HirStmt::If {
                origin: Default::default(),
                cond,
                then_body: else_body,
                else_body: then_body,
            });
            rebuilt.extend_from_slice(&stmts[else_end..]);
            *stmts = rebuilt;
            return true;
        }
    }

    // Pattern: if (C) goto Lskip; BODY; Label(Lskip);  (no else body — skip only)
    // → if (!C) { BODY }
    if fallthrough.is_empty()
        || le_idx + 1 == stmts.len()
        || !matches!(&stmts[le_idx + 1], HirStmt::Label(_)) && count_goto_refs(stmts, &lelse) == 1
    {
        // If there is content after the label that is not exclusively the else of
        // this if, only recover skip when nothing after label belongs to an else
        // that was meant to pair — i.e. when fallthrough is the only body and
        // label has a single goto ref.
        if count_goto_refs(stmts, &lelse) == 1 && body_is_goto_recoverable(fallthrough) {
            // Only pure skip when there is no "else" material that should pair —
            // empty after label OR after label continues sequential code that
            // both paths should reach (fallthrough from label).
            // if (!C) { fallthrough }; Label; tail
            let mut rebuilt = Vec::with_capacity(stmts.len());
            rebuilt.extend_from_slice(&stmts[..i]);
            if !fallthrough.is_empty() {
                rebuilt.push(HirStmt::If {
                    origin: Default::default(),
                    cond: invert_cond(cond),
                    then_body: fallthrough.to_vec(),
                    else_body: vec![],
                });
            } else if !super::expr_is_presentation_pure(&cond)
                || super::expr_reads_global(&cond, globals)
            {
                // Nothing branches on the condition any more, but evaluating
                // it is still a call, a load or a read of a global.
                rebuilt.push(HirStmt::Expr(cond, Default::default()));
            }
            // Keep label for fallthrough join if still needed by others; if single
            // ref (this if, now removed), drop label.
            if count_goto_refs(&stmts[le_idx + 1..], &lelse) > 0 {
                rebuilt.extend_from_slice(&stmts[le_idx..]);
            } else {
                rebuilt.extend_from_slice(&stmts[le_idx + 1..]);
            }
            *stmts = rebuilt;
            return true;
        }
    }

    false
}

/// `if (C) { return …; } <terminal fallthrough>` → if/else.
fn try_recover_if_return_else_fallthrough(stmts: &mut Vec<HirStmt>, i: usize) -> bool {
    let HirStmt::If {
        cond,
        then_body,
        else_body,
        origin,
        ..
    } = &stmts[i]
    else {
        return false;
    };
    if !else_body.is_empty() {
        return false;
    }
    let then_is_return = matches!(then_body.as_slice(), [HirStmt::Return(_, _)]);
    if !then_is_return {
        return false;
    }
    if i + 1 >= stmts.len() {
        return false;
    }
    // Absorb a straight-line terminal suffix as the else branch.
    let mut end = i + 1;
    while end < stmts.len() {
        match &stmts[end] {
            HirStmt::Label(_) => break,
            HirStmt::Return(_, _) => {
                end += 1;
                break;
            }
            HirStmt::Assign { .. } | HirStmt::Expr(_, _) => {
                end += 1;
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } if matches!(then_body.as_slice(), [HirStmt::Return(_, _)])
                && (else_body.is_empty()
                    || matches!(else_body.as_slice(), [HirStmt::Return(_, _)])) =>
            {
                // Nested already-structured if-return may be part of else.
                end += 1;
            }
            _ => break,
        }
    }
    if end == i + 1 {
        return false;
    }
    // Else must end terminal.
    if !matches!(
        stmts[end - 1],
        HirStmt::Return(_, _) | HirStmt::Break | HirStmt::Continue
    ) {
        return false;
    }
    let cond = cond.clone();
    let then_body = then_body.clone();
    let else_body = stmts[i + 1..end].to_vec();
    let mut rebuilt = Vec::with_capacity(stmts.len());
    rebuilt.extend_from_slice(&stmts[..i]);
    rebuilt.push(HirStmt::If {
        origin: *origin,
        cond,
        then_body,
        else_body,
    });
    rebuilt.extend_from_slice(&stmts[end..]);
    *stmts = rebuilt;
    true
}

/// Labels named by any `Goto` anywhere in `stmts` (recursing into nested
/// bodies) -- a goto can jump into a scope that textually follows an early
/// return elsewhere in the function, so "referenced" has to be computed
/// function-wide, not just within the segment being pruned.
pub(super) fn collect_goto_targets(stmts: &[HirStmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            HirStmt::Goto(label) => {
                out.insert(label.clone());
            }
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. } => {
                collect_goto_targets(b, out);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_goto_targets(then_body, out);
                collect_goto_targets(else_body, out);
            }
            HirStmt::Switch { cases, default, .. } => {
                for c in cases {
                    collect_goto_targets(&c.body, out);
                }
                collect_goto_targets(default, out);
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(i) = init {
                    collect_goto_targets(std::slice::from_ref(i.as_ref()), out);
                }
                if let Some(u) = update {
                    collect_goto_targets(std::slice::from_ref(u.as_ref()), out);
                }
                collect_goto_targets(body, out);
            }
            _ => {}
        }
    }
}

pub(super) fn collect_goto_ref_counts(stmts: &[HirStmt], out: &mut HashMap<String, usize>) {
    let mut targets = HashSet::new();
    collect_goto_targets(stmts, &mut targets);
    for target in targets {
        out.insert(target.clone(), count_goto_refs(stmts, &target));
    }
}

/// Drop fallthrough stmts after an if whose every branch already returns.
pub(super) fn prune_unreachable_after_total_return(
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
                changed |= prune_unreachable_after_total_return(b, goto_targets);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= prune_unreachable_after_total_return(then_body, goto_targets);
                changed |= prune_unreachable_after_total_return(else_body, goto_targets);
            }
            HirStmt::Switch { cases, default, .. } => {
                for c in cases {
                    changed |= prune_unreachable_after_total_return(&mut c.body, goto_targets);
                }
                changed |= prune_unreachable_after_total_return(default, goto_targets);
            }
            _ => {}
        }
    }

    let mut i = 0;
    while i < stmts.len() {
        if stmt_seq_always_returns(std::slice::from_ref(&stmts[i])) {
            // A `goto` elsewhere in the function may still jump into this
            // "after the return" tail (e.g. a forward jump past an early/
            // guarded return into code laid out later) -- pruning past that
            // label's target would leave the goto dangling and silently drop
            // real code from the printed tree. Only drop genuinely dead
            // filler before the first still-targeted label, and keep the
            // labeled tail itself untouched.
            let keep_from = stmts[i + 1..]
                .iter()
                .position(|s| stmt_contains_targeted_label(s, goto_targets))
                .map(|offset| i + 1 + offset);
            match keep_from {
                Some(keep_from) if keep_from > i + 1 => {
                    stmts.drain(i + 1..keep_from);
                    changed = true;
                }
                Some(_) => {}
                None => {
                    let before = stmts.len();
                    stmts.truncate(i + 1);
                    if stmts.len() != before {
                        changed = true;
                    }
                }
            }
            break;
        }
        i += 1;
    }
    changed
}

fn stmt_contains_targeted_label(stmt: &HirStmt, targets: &HashSet<String>) -> bool {
    match stmt {
        HirStmt::Label(label) => targets.contains(label),
        HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => body
            .iter()
            .any(|stmt| stmt_contains_targeted_label(stmt, targets)),
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => then_body
            .iter()
            .chain(else_body.iter())
            .any(|stmt| stmt_contains_targeted_label(stmt, targets)),
        HirStmt::For {
            init, update, body, ..
        } => init
            .iter()
            .chain(update.iter())
            .map(|stmt| stmt.as_ref())
            .chain(body.iter())
            .any(|stmt| stmt_contains_targeted_label(stmt, targets)),
        HirStmt::Switch { cases, default, .. } => cases
            .iter()
            .flat_map(|case| case.body.iter())
            .chain(default.iter())
            .any(|stmt| stmt_contains_targeted_label(stmt, targets)),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeqExit {
    /// Every path ends in `return`.
    Return,
    /// Some path falls through the end of the sequence/statement.
    Fallthrough,
    /// Some path leaves via goto/break/continue (or mixed non-return exit).
    Other,
}

fn stmt_seq_always_returns(stmts: &[HirStmt]) -> bool {
    matches!(seq_exit(stmts), SeqExit::Return)
}

fn seq_exit(stmts: &[HirStmt]) -> SeqExit {
    let mut i = 0;
    while i < stmts.len() {
        match stmt_exit(&stmts[i]) {
            SeqExit::Return => return SeqExit::Return,
            SeqExit::Other => return SeqExit::Other,
            SeqExit::Fallthrough => i += 1,
        }
    }
    SeqExit::Fallthrough
}

fn stmt_exit(stmt: &HirStmt) -> SeqExit {
    match stmt {
        HirStmt::Return(_, _) => SeqExit::Return,
        HirStmt::Goto(_) | HirStmt::Break | HirStmt::Continue => SeqExit::Other,
        HirStmt::Block(b) => seq_exit(b),
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            let t = seq_exit(then_body);
            let e = if else_body.is_empty() {
                SeqExit::Fallthrough
            } else {
                seq_exit(else_body)
            };
            merge_branch_exit(t, e)
        }
        HirStmt::Switch { cases, default, .. } => {
            if cases.is_empty() {
                return SeqExit::Fallthrough;
            }
            let mut acc = seq_exit(default);
            for case in cases {
                acc = merge_branch_exit(acc, seq_exit(&case.body));
            }
            acc
        }
        // Assigns/labels fall through; loops conservatively may fall through.
        _ => SeqExit::Fallthrough,
    }
}

fn merge_branch_exit(a: SeqExit, b: SeqExit) -> SeqExit {
    use SeqExit::*;
    match (a, b) {
        (Return, Return) => Return,
        (Fallthrough, Fallthrough) => Fallthrough,
        (Return, Fallthrough) | (Fallthrough, Return) => Fallthrough,
        _ => Other,
    }
}

pub(super) fn remove_unreferenced_labels_protecting(
    stmts: &mut Vec<HirStmt>,
    protected: &[String],
) -> bool {
    let mut labels = HashSet::new();
    collect_labels(stmts, &mut labels);
    let mut referenced: HashSet<String> = protected.iter().cloned().collect();
    for lab in &labels {
        if count_goto_refs(stmts, lab) > 0 {
            referenced.insert(lab.clone());
        }
    }
    remove_labels_not_in(stmts, &referenced)
}

fn collect_labels(stmts: &[HirStmt], out: &mut HashSet<String>) {
    for s in stmts {
        match s {
            HirStmt::Label(l) => {
                out.insert(l.clone());
            }
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => collect_labels(b, out),
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_labels(then_body, out);
                collect_labels(else_body, out);
            }
            HirStmt::Switch { cases, default, .. } => {
                for c in cases {
                    collect_labels(&c.body, out);
                }
                collect_labels(default, out);
            }
            _ => {}
        }
    }
}

fn remove_labels_not_in(stmts: &mut Vec<HirStmt>, keep: &HashSet<String>) -> bool {
    let before = stmts.len();
    stmts.retain(|s| match s {
        HirStmt::Label(l) => keep.contains(l),
        _ => true,
    });
    let mut changed = stmts.len() != before;
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(b)
            | HirStmt::While { body: b, .. }
            | HirStmt::DoWhile { body: b, .. }
            | HirStmt::For { body: b, .. } => {
                changed |= remove_labels_not_in(b, keep);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= remove_labels_not_in(then_body, keep);
                changed |= remove_labels_not_in(else_body, keep);
            }
            HirStmt::Switch { cases, default, .. } => {
                for c in cases {
                    changed |= remove_labels_not_in(&mut c.body, keep);
                }
                changed |= remove_labels_not_in(default, keep);
            }
            _ => {}
        }
    }
    changed
}
fn loop_exit_candidate(
    stmts: &[HirStmt],
    i: usize,
) -> Option<(String, String, Vec<HirStmt>, Vec<HirStmt>)> {
    let unwrapped_if = match &stmts[i + 2] {
        HirStmt::If { .. } => Some(&stmts[i + 2]),
        HirStmt::Block(inner) => match inner.as_slice() {
            [single @ HirStmt::If { .. }] => Some(single),
            _ => None,
        },
        _ => None,
    };
    match (&stmts[i], &stmts[i + 1], unwrapped_if) {
        (
            HirStmt::While {
                cond: HirExpr::Const(1, _),
                body,
                ..
            },
            HirStmt::Label(label),
            Some(HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            }),
        ) => {
            let arms = if let Some(var) = zero_check_var(cond) {
                Some((label.clone(), var, else_body.clone(), then_body.clone()))
            } else if let HirExpr::Var(var) = cond {
                Some((
                    label.clone(),
                    var.clone(),
                    then_body.clone(),
                    else_body.clone(),
                ))
            } else {
                None
            };
            arms.filter(|(_, _, branch, _)| {
                !branch.is_empty()
                    && branch.len() <= 4
                    && !stmts_have_any_label_or_goto(branch)
                    && stmt_seq_always_returns(branch)
                    // A label anywhere in the loop is a way in that skips the guard.
                    && !stmts_have_any_label(body)
            })
        }
        _ => None,
    }
}
