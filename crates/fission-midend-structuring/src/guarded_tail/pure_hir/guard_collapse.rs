//! Guard-ladder collapsing, alias-forward segment classification, and terminal sink resolution.

use super::super::types::*;
use super::alias_refs::collect_stmt_goto_counts_memo;
use super::*;
use crate::HashMap;
use crate::HashSet;
use crate::cleanup::{is_ignorable_discovery_stmt, single_goto_target};
use crate::guarded_tail_pure::expr_contains_var;
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

pub fn collapse_duplicate_top_level_guard_ladder(stmts: &mut Vec<PreHirStmt>) -> usize {
    let mut removed = 0usize;
    let mut i = 0usize;

    while i < stmts.len() {
        let Some((cond_i, target_i)) = top_level_guard_goto_signature(&stmts[i]) else {
            i += 1;
            continue;
        };

        // Keep this narrowly scoped: only allow empty blocks between duplicates.
        // Crossing labels can change ownership/fallthrough interpretation.
        let mut j = i + 1;
        while j < stmts.len() {
            match &stmts[j] {
                PreHirStmt::Block(body) if body.is_empty() => j += 1,
                _ => break,
            }
        }
        if j >= stmts.len() {
            i += 1;
            continue;
        }

        let Some((cond_j, target_j)) = top_level_guard_goto_signature(&stmts[j]) else {
            i += 1;
            continue;
        };

        if cond_i == cond_j && target_i == target_j {
            stmts.remove(j);
            removed += 1;
            // Keep `i` to fold guard ladders of length >= 3.
            continue;
        }

        i += 1;
    }

    removed
}

pub fn collapse_top_level_sink_to_return_goto_chain(
    stmts: &mut [PreHirStmt],
    full_body: &[PreHirStmt],
) -> usize {
    let mut rewritten = 0usize;

    for idx in 0..stmts.len() {
        let target = match &stmts[idx] {
            PreHirStmt::Goto(target) => target.clone(),
            _ => continue,
        };

        // Restrict to guard-only prefixes so we don't consume payload-tail
        // exits that are already handled by canonical tail logic.
        if !stmts[..idx].iter().all(stmt_is_guard_prefix_safe) {
            continue;
        }

        // Keep this narrow: collapse only when the target label is unique
        // and the existing terminal-safe resolver proves a return sink.
        if top_level_label_definition_count(full_body, &target) != 1 {
            continue;
        }

        let Some(PreHirStmt::Return(ret, _)) = resolve_terminal_tail_exit_stmt(full_body, &target)
        else {
            continue;
        };

        stmts[idx] = PreHirStmt::Return(ret, stmts[idx].origin());
        rewritten += 1;
    }

    rewritten
}

pub fn count_sink_equivalent_top_level_after_label_refs(
    body: &[PreHirStmt],
    full_body: &[PreHirStmt],
    label: &str,
    label_idx: usize,
    top_level_after_positions: &[usize],
    nested_after_label_count: usize,
    external_ref_count: usize,
) -> usize {
    if nested_after_label_count > 0 || external_ref_count > 0 {
        return 0;
    }
    top_level_after_positions
        .iter()
        .copied()
        .filter(|pos| {
            local_after_label_ref_is_sink_equivalent(body, full_body, label, label_idx, *pos)
        })
        .count()
}

pub fn effective_middle_refs_for_promotion(
    middle: &[PreHirStmt],
    label: &str,
    middle_refs: usize,
) -> usize {
    if middle_is_join_label_only_glue(middle, label) {
        return 0;
    }
    middle_refs.saturating_sub(trailing_middle_fallthrough_equivalent_refs(middle, label))
}

pub fn factor_duplicate_top_level_guard_cluster_with_trivial_gap(
    stmts: &mut Vec<PreHirStmt>,
    full_body: &[PreHirStmt],
) -> usize {
    let mut removed = 0usize;
    let mut i = 0usize;

    while i < stmts.len() {
        let Some((cond_i, target_i)) = top_level_guard_goto_signature(&stmts[i]) else {
            i += 1;
            continue;
        };

        let mut j = i + 1;
        let mut duplicate_at = None;
        while j < stmts.len() {
            if let Some((cond_j, target_j)) = top_level_guard_goto_signature(&stmts[j]) {
                if cond_i == cond_j && target_i == target_j {
                    duplicate_at = Some(j);
                }
                break;
            }
            if stmt_is_guard_cluster_trivial_gap(&stmts[j], full_body) {
                j += 1;
                continue;
            }
            break;
        }

        if let Some(j) = duplicate_at {
            stmts.remove(j);
            removed += 1;
            // Keep `i` for chains with >= 3 same-family guards.
            continue;
        }

        i += 1;
    }

    removed
}

pub fn inferred_alias_forward_target_with_after_label_refs(
    segment: &[PreHirStmt],
    label: &str,
) -> Option<String> {
    let mut inferred_target = None::<String>;
    let mut saw_forward_goto = false;

    for stmt in segment {
        if is_ignorable_discovery_stmt(stmt)
            || stmt_is_pure_value_expr(stmt)
            || stmt_is_pure_value_assign(stmt)
        {
            continue;
        }

        let PreHirStmt::Goto(target) = stmt else {
            return None;
        };
        if target == label {
            continue;
        }

        match inferred_target.as_deref() {
            Some(existing) if existing != target => return None,
            Some(_) => {}
            None => inferred_target = Some(target.clone()),
        }
        saw_forward_goto = true;
    }

    let target = inferred_target?;
    if !saw_forward_goto {
        return None;
    }
    segment
        .iter()
        .all(|stmt| stmt_is_alias_forward_safe(stmt, label, &target))
        .then_some(target)
}

pub fn is_local_alias_forward_segment(segment: &[PreHirStmt], next_label: &str) -> bool {
    let mut saw_forward_goto = false;
    for stmt in segment {
        if is_ignorable_discovery_stmt(stmt) {
            continue;
        }
        match stmt {
            PreHirStmt::Goto(label) if !saw_forward_goto && label == next_label => {
                saw_forward_goto = true;
            }
            _ => return false,
        }
    }
    saw_forward_goto
}

pub fn is_local_alias_forward_segment_with_after_label_refs(
    segment: &[PreHirStmt],
    label: &str,
    next_label: &str,
) -> bool {
    let mut saw_forward_goto = false;
    for stmt in segment {
        if matches!(stmt, PreHirStmt::Goto(target) if target == next_label) {
            saw_forward_goto = true;
        }
        if !stmt_is_alias_forward_safe(stmt, label, next_label) {
            return false;
        }
    }
    saw_forward_goto
}

pub fn is_pure_multi_goto_gap_to_label(
    body: &[PreHirStmt],
    goto_positions: &[usize],
    label_idx: usize,
    label: &str,
) -> bool {
    let Some(start) = goto_positions.iter().copied().min() else {
        return false;
    };
    if goto_positions.iter().any(|pos| *pos >= label_idx) {
        return false;
    }
    body[start + 1..label_idx].iter().all(|stmt| {
        is_ignorable_discovery_stmt(stmt)
            || stmt_is_pure_value_expr(stmt)
            || matches!(stmt, PreHirStmt::Goto(target) if target == label)
    })
}

pub fn is_trivial_join_forward_or_pure_segment(segment: &[PreHirStmt], next_label: &str) -> bool {
    for stmt in segment {
        if is_ignorable_discovery_stmt(stmt) || stmt_is_pure_value_expr(stmt) {
            continue;
        }
        match stmt {
            PreHirStmt::Goto(label) if label == next_label => {}
            _ => return false,
        }
    }
    true
}

pub fn is_trivial_join_forward_segment(segment: &[PreHirStmt], next_label: &str) -> bool {
    let mut saw_forward_goto = false;
    for stmt in segment {
        if is_ignorable_discovery_stmt(stmt) {
            continue;
        }
        match stmt {
            PreHirStmt::Goto(label) if label == next_label => {
                saw_forward_goto = true;
            }
            _ => return false,
        }
    }
    saw_forward_goto
}

pub fn local_after_label_ref_is_sink_equivalent(
    body: &[PreHirStmt],
    full_body: &[PreHirStmt],
    label: &str,
    label_idx: usize,
    after_label_pos: usize,
) -> bool {
    let Some(PreHirStmt::Goto(target)) = body.get(after_label_pos) else {
        return false;
    };
    if after_label_pos <= label_idx || target != label {
        return false;
    }
    if top_level_label_definition_count(full_body, label) != 1 {
        return false;
    }

    let Some(PreHirStmt::Return(sink_return, _)) =
        resolve_terminal_tail_exit_stmt(full_body, label)
    else {
        return false;
    };

    let next_label_idx = (after_label_pos + 1..body.len())
        .find(|pos| matches!(body[*pos], PreHirStmt::Label(_)))
        .unwrap_or(body.len());

    body[after_label_pos + 1..next_label_idx]
        .iter()
        .all(|stmt| stmt_is_sink_equivalent_after_label_gap(stmt, full_body, &sink_return))
}

pub fn local_forward_branch_target(
    then_body: &[PreHirStmt],
    else_body: &[PreHirStmt],
) -> Option<(String, bool)> {
    if let Some(label) = single_goto_target(then_body)
        && else_body.is_empty()
    {
        return Some((label.to_string(), true));
    }
    if let Some(label) = single_goto_target(else_body)
        && then_body.is_empty()
    {
        return Some((label.to_string(), false));
    }
    None
}

pub fn middle_is_join_label_only_glue(middle: &[PreHirStmt], label: &str) -> bool {
    middle.iter().all(|stmt| {
        is_ignorable_discovery_stmt(stmt)
            || matches!(stmt, PreHirStmt::Goto(target) if target == label)
    })
}

pub fn resolve_terminal_tail_exit_stmt(
    body: &[PreHirStmt],
    target_label: &str,
) -> Option<PreHirStmt> {
    let mut current: &str = target_label;
    let mut seen: HashSet<&str> = HashSet::default();
    // Variables assigned by a pure assignment the walk stepped over.
    let mut skipped_assigns: Vec<&str> = Vec::new();

    // Both per-hop questions -- how many gotos target this label, and where is
    // its `Label` statement -- are answered for *every* label by one pass, so
    // index once instead of walking the body once per hop. This function is
    // called from six sites and is one of the three roughly equal shares of
    // `openssh-portable/ssh`'s `main`.
    let mut goto_counts: HashMap<&str, usize> = HashMap::default();
    let mut label_positions: HashMap<&str, usize> = HashMap::default();
    let mut memo: crate::stmt_dag::StmtMemo<HashMap<&str, usize>> = Default::default();
    for (idx, stmt) in body.iter().enumerate() {
        collect_stmt_goto_counts_memo(stmt, &mut goto_counts, &mut memo);
        if let PreHirStmt::Label(label) = stmt {
            label_positions.entry(label.as_str()).or_insert(idx);
        }
    }

    loop {
        if !seen.insert(current) {
            return None;
        }

        // Safe subcase guard: no external re-entry into any hop label.
        // The only allowed predecessor is the unique previous hop goto.
        let ref_count = goto_counts.get(current).copied().unwrap_or(0);
        if ref_count != 1 {
            return None;
        }

        let label_idx = label_positions.get(current).copied()?;
        let next_label_idx = body[label_idx + 1..]
            .iter()
            .position(|stmt| matches!(stmt, PreHirStmt::Label(_)))
            .map(|offset| label_idx + 1 + offset)
            .unwrap_or(body.len());

        let mut terminal_return: Option<Option<PreHirExpr>> = None;
        let mut terminal_goto: Option<&str> = None;

        for stmt in &body[label_idx + 1..next_label_idx] {
            if is_ignorable_discovery_stmt(stmt)
                || stmt_is_pure_value_expr(stmt)
                || stmt_is_pure_value_assign(stmt)
            {
                // Terminal exit must be the last meaningful statement in the hop.
                if terminal_return.is_some() || terminal_goto.is_some() {
                    return None;
                }
                // The resolved exit stands in for the whole hop, so a value
                // the hop assigns is gone from it. Remember what was skipped:
                // a `return` that reads it needs that assignment.
                if let PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } = stmt
                {
                    skipped_assigns.push(name.as_str());
                }
                continue;
            }

            match stmt {
                PreHirStmt::Return(ret, _) => {
                    if terminal_return.is_some() || terminal_goto.is_some() {
                        return None;
                    }
                    // `L: x = -1; return x;` resolved to `return x` hands the
                    // caller the value `x` has where it jumps from, not the
                    // value the skipped assignment gives it.
                    if ret.as_ref().is_some_and(|expr| {
                        skipped_assigns
                            .iter()
                            .any(|name| expr_contains_var(expr, name))
                    }) {
                        return None;
                    }
                    terminal_return = Some(ret.clone());
                }
                PreHirStmt::Goto(next) => {
                    if terminal_return.is_some() || terminal_goto.is_some() {
                        return None;
                    }
                    terminal_goto = Some(next.as_str());
                }
                // Keep nested/nonlocal control-flow crossing forbidden.
                PreHirStmt::Break
                | PreHirStmt::Continue
                | PreHirStmt::If { .. }
                | PreHirStmt::Switch { .. }
                | PreHirStmt::While { .. }
                | PreHirStmt::DoWhile { .. }
                | PreHirStmt::For { .. }
                | PreHirStmt::Block(_)
                | PreHirStmt::VaStart { .. }
                | PreHirStmt::Assign { .. }
                | PreHirStmt::Expr(_, _)
                | PreHirStmt::Label(_) => return None,
            }
        }

        if let Some(ret) = terminal_return {
            return Some(PreHirStmt::Return(ret, Default::default()));
        }
        if let Some(next) = terminal_goto {
            current = next;
            continue;
        }
        return None;
    }
}

pub fn stmt_is_alias_forward_safe(stmt: &PreHirStmt, label: &str, next_label: &str) -> bool {
    if is_ignorable_discovery_stmt(stmt)
        || stmt_is_pure_value_expr(stmt)
        || stmt_is_pure_value_assign(stmt)
    {
        return true;
    }

    match stmt {
        PreHirStmt::Goto(target) => target == next_label || target == label,
        PreHirStmt::Block(body) => body
            .iter()
            .all(|stmt| stmt_is_alias_forward_safe(stmt, label, next_label)),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_is_pure_value(cond)
                && then_body
                    .iter()
                    .all(|stmt| stmt_is_alias_forward_safe(stmt, label, next_label))
                && else_body
                    .iter()
                    .all(|stmt| stmt_is_alias_forward_safe(stmt, label, next_label))
        }
        _ => false,
    }
}

pub fn stmt_is_guard_cluster_trivial_gap(stmt: &PreHirStmt, full_body: &[PreHirStmt]) -> bool {
    if matches!(stmt, PreHirStmt::Label(_)) {
        return false;
    }
    is_ignorable_discovery_stmt(stmt)
        || matches!(stmt, PreHirStmt::Block(body) if body.is_empty())
        || stmt_is_sink_safe_return_goto(stmt, full_body)
}

pub fn stmt_is_guard_prefix_safe(stmt: &PreHirStmt) -> bool {
    is_ignorable_discovery_stmt(stmt)
        || matches!(stmt, PreHirStmt::Label(_))
        || matches!(stmt, PreHirStmt::Block(body) if body.is_empty())
        || top_level_guard_goto_signature(stmt).is_some()
}

pub fn stmt_is_pure_nested_single_branch_goto_to_label(stmt: &PreHirStmt, label: &str) -> bool {
    let PreHirStmt::If {
        then_body,
        else_body,
        ..
    } = stmt
    else {
        return false;
    };

    let then_target = single_goto_target(then_body);
    let else_target = single_goto_target(else_body);
    matches!(then_target, Some(target) if target == label) && else_body.is_empty()
        || matches!(else_target, Some(target) if target == label) && then_body.is_empty()
}

pub fn stmt_is_sink_equivalent_after_label_gap(
    stmt: &PreHirStmt,
    full_body: &[PreHirStmt],
    sink_return: &Option<PreHirExpr>,
) -> bool {
    if is_ignorable_discovery_stmt(stmt)
        || matches!(stmt, PreHirStmt::Block(body) if body.is_empty())
    {
        return true;
    }
    let PreHirStmt::Goto(target) = stmt else {
        return false;
    };
    if top_level_label_definition_count(full_body, target) != 1 {
        return false;
    }
    matches!(
        resolve_terminal_tail_exit_stmt(full_body, target),
        Some(PreHirStmt::Return(ret, _)) if ret == *sink_return
    )
}

pub fn stmt_is_sink_safe_return_goto(stmt: &PreHirStmt, full_body: &[PreHirStmt]) -> bool {
    let PreHirStmt::Goto(target) = stmt else {
        return false;
    };
    if top_level_label_definition_count(full_body, target) != 1 {
        return false;
    }
    matches!(
        resolve_terminal_tail_exit_stmt(full_body, target),
        Some(PreHirStmt::Return(_, _))
    )
}

pub fn terminalizable_join_alias_target(
    body: &[PreHirStmt],
    label_idx: usize,
) -> Option<(String, usize)> {
    let PreHirStmt::Label(_) = &body[label_idx] else {
        return None;
    };
    let next_label_idx =
        (label_idx + 1..body.len()).find(|pos| matches!(body[*pos], PreHirStmt::Label(_)))?;
    let PreHirStmt::Label(next_label) = &body[next_label_idx] else {
        return None;
    };
    let segment = &body[label_idx + 1..next_label_idx];
    if is_trivial_join_forward_segment(segment, next_label)
        || is_trivial_join_forward_or_pure_segment(segment, next_label)
        || segment.iter().all(is_ignorable_discovery_stmt)
    {
        return Some((next_label.clone(), next_label_idx));
    }
    None
}

pub fn top_level_after_label_ref_is_dead_post_return(
    body: &[PreHirStmt],
    after_label_pos: usize,
    label: &str,
) -> bool {
    let Some(PreHirStmt::Goto(target)) = body.get(after_label_pos) else {
        return false;
    };
    if target != label {
        return false;
    }

    let mut saw_terminal_return = false;
    for stmt in &body[..after_label_pos] {
        if is_ignorable_discovery_stmt(stmt)
            || matches!(stmt, PreHirStmt::Block(inner) if inner.is_empty())
        {
            continue;
        }
        match stmt {
            PreHirStmt::Return(_, _) => saw_terminal_return = true,
            _ => saw_terminal_return = false,
        }
    }

    saw_terminal_return
}

pub fn top_level_guard_goto_signature(stmt: &PreHirStmt) -> Option<(&PreHirExpr, &str)> {
    let PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    } = stmt
    else {
        return None;
    };
    if !else_body.is_empty() {
        return None;
    }
    match then_body.as_slice() {
        [PreHirStmt::Goto(label)] => Some((cond, label.as_str())),
        _ => None,
    }
}

pub fn trailing_middle_fallthrough_equivalent_refs(middle: &[PreHirStmt], label: &str) -> usize {
    let mut trailing = 0usize;
    for stmt in middle.iter().rev() {
        if is_ignorable_discovery_stmt(stmt) {
            continue;
        }
        match stmt {
            PreHirStmt::Goto(target) if target == label => trailing += 1,
            _ => break,
        }
    }
    trailing
}
