//! Guard-family matching, nested-boundary entry classification, and join-owner reference counts.

use super::super::body_index::sites_within;
use super::super::types::*;
use super::*;
use crate::cleanup::{
    collect_referenced_label_counts, is_ignorable_discovery_stmt, single_goto_target,
};
use fission_midend_prehir::{PreHirExpr, PreHirStmt, PreHirUnaryOp};

pub fn internalized_guard_family_nested_before_refs_for_join_owner(
    body: &[PreHirStmt],
    if_idx: usize,
    label: &str,
    candidate_cond: &PreHirExpr,
) -> usize {
    body.iter()
        .take(if_idx)
        .filter(|stmt| {
            stmt_contains_goto_label(stmt, label) > 0
                && stmt_is_single_branch_if_to_label(stmt, label)
                    .is_some_and(|entry_cond| exprs_share_guard_family(candidate_cond, entry_cond))
        })
        .count()
}

pub fn build_nested_boundary_pair_trace(
    refs: &[NestedBoundaryRefTrace],
) -> NestedBoundaryPairTrace {
    let conds = refs
        .iter()
        .filter_map(|entry| entry.cond.clone())
        .collect::<Vec<_>>();
    let pair = refs.len() == 2
        && refs
            .iter()
            .all(|entry| entry.kind == ExternalEntryRefKind::NestedConditionalGoto)
        && conds.len() == 2;
    let (same_guard_family, relation_reason) = if pair {
        let reason = guard_family_match_reason(&conds[0], &conds[1]);
        (exprs_share_guard_family(&conds[0], &conds[1]), Some(reason))
    } else {
        (false, None)
    };

    NestedBoundaryPairTrace {
        ref_count: refs.len(),
        same_guard_family,
        relation_reason,
        conds,
    }
}

pub fn classify_external_entry_ref_kind(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    terminal_label_idx: usize,
) -> Option<(ExternalEntryRefKind, usize)> {
    for (stmt_idx, stmt) in body.iter().enumerate() {
        if stmt_contains_goto_label(stmt, label) == 0 {
            continue;
        }
        if stmt_idx == anchor_idx {
            continue;
        }
        if stmt_idx > anchor_idx
            && stmt_idx < terminal_label_idx
            && matches!(stmt, PreHirStmt::Goto(target) if target == label)
        {
            continue;
        }
        return Some((
            classify_external_entry_ref_kind_for_stmt(stmt, label),
            stmt_idx,
        ));
    }
    None
}

pub fn classify_external_entry_ref_kind_for_stmt(
    stmt: &PreHirStmt,
    label: &str,
) -> ExternalEntryRefKind {
    match stmt {
        PreHirStmt::Goto(target) if target == label => ExternalEntryRefKind::TopLevelExternalGoto,
        PreHirStmt::If { .. } if stmt_contains_goto_label(stmt, label) > 0 => {
            ExternalEntryRefKind::NestedConditionalGoto
        }
        PreHirStmt::Switch { .. }
        | PreHirStmt::While { .. }
        | PreHirStmt::DoWhile { .. }
        | PreHirStmt::For { .. }
            if stmt_contains_goto_label(stmt, label) > 0 =>
        {
            ExternalEntryRefKind::LoopSwitchDerived
        }
        PreHirStmt::Block(_) if stmt_contains_goto_label(stmt, label) > 0 => {
            ExternalEntryRefKind::AliasRedirectDerived
        }
        _ => ExternalEntryRefKind::UnknownExternalEntry,
    }
}

pub fn collect_nested_boundary_ref_traces(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    terminal_label_idx: usize,
) -> Vec<NestedBoundaryRefTrace> {
    collect_nested_boundary_ref_traces_among(body, None, label, anchor_idx, terminal_label_idx)
}

/// [`collect_nested_boundary_ref_traces`], reading only the statements
/// `jump_sites` lists when it lists any: every statement of `body` that holds
/// a jump to `label` has to be among them.
pub fn collect_nested_boundary_ref_traces_among(
    body: &[PreHirStmt],
    jump_sites: Option<&[usize]>,
    label: &str,
    anchor_idx: usize,
    terminal_label_idx: usize,
) -> Vec<NestedBoundaryRefTrace> {
    let mut refs = Vec::new();
    for stmt_idx in sites_within(jump_sites, 0..body.len()) {
        let stmt = &body[stmt_idx];
        if stmt_contains_goto_label(stmt, label) == 0 {
            continue;
        }
        if stmt_idx > anchor_idx
            && stmt_idx < terminal_label_idx
            && matches!(stmt, PreHirStmt::Goto(target) if target == label)
        {
            continue;
        }
        refs.push(NestedBoundaryRefTrace {
            stmt_idx,
            kind: classify_external_entry_ref_kind_for_stmt(stmt, label),
            cond: stmt_is_single_branch_if_to_label(stmt, label).cloned(),
        });
    }
    refs
}

pub fn count_candidate_internal_top_level_refs_in_suffix_window(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    terminal_label_idx: usize,
) -> usize {
    count_candidate_internal_top_level_refs_among(body, None, label, anchor_idx, terminal_label_idx)
}

/// [`count_candidate_internal_top_level_refs_in_suffix_window`] over the
/// statements `jump_sites` lists, on the terms of
/// [`collect_nested_boundary_ref_traces_among`].
pub fn count_candidate_internal_top_level_refs_among(
    body: &[PreHirStmt],
    jump_sites: Option<&[usize]>,
    label: &str,
    anchor_idx: usize,
    terminal_label_idx: usize,
) -> usize {
    if anchor_idx + 1 >= terminal_label_idx {
        return 0;
    }
    // The window is taken as a slice either way, so one the body does not
    // hold fails as it always did.
    let _window = &body[anchor_idx + 1..terminal_label_idx];
    sites_within(jump_sites, anchor_idx + 1..terminal_label_idx)
        .filter(|&stmt_idx| matches!(&body[stmt_idx], PreHirStmt::Goto(target) if target == label))
        .count()
}

pub fn count_internalized_guard_family_nested_conditional_entries(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
) -> usize {
    count_internalized_guard_family_nested_conditional_entries_among(
        body,
        None,
        label,
        anchor_idx,
        current_label_idx,
        terminal_label_idx,
    )
}

/// [`count_internalized_guard_family_nested_conditional_entries`] over the
/// statements `jump_sites` lists, on the terms of
/// [`collect_nested_boundary_ref_traces_among`]: an entry is an `if` whose
/// only statement jumps to `label`, so a statement with no such jump is
/// neither counted nor traced.
pub fn count_internalized_guard_family_nested_conditional_entries_among(
    body: &[PreHirStmt],
    jump_sites: Option<&[usize]>,
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
) -> usize {
    if anchor_idx + 1 >= current_label_idx {
        return 0;
    }

    let mut count = 0usize;
    for stmt_idx in sites_within(jump_sites, anchor_idx + 1..current_label_idx) {
        let internalized = nested_conditional_entry_is_guard_family_internal(
            body,
            label,
            anchor_idx,
            current_label_idx,
            terminal_label_idx,
            stmt_idx,
        );
        if guarded_tail_diag_enabled()
            && let Some(cond) = body
                .get(stmt_idx)
                .and_then(|stmt| stmt_is_single_goto_then_if_to_label(stmt, label))
        {
            eprintln!(
                "[GT-TRACE] nested-entry-probe label={} cond={:?} ref_stmt_idx={} internalized={}",
                label, cond, stmt_idx, internalized
            );
        }
        if !internalized {
            continue;
        }
        count += 1;
        if guarded_tail_diag_enabled()
            && let Some(cond) = body
                .get(stmt_idx)
                .and_then(|stmt| stmt_is_single_goto_then_if_to_label(stmt, label))
        {
            eprintln!(
                "[GT-TRACE] nested-entry-internalized label={} cond={:?} ref_stmt_idx={}",
                label, cond, stmt_idx
            );
        }
    }
    count
}

pub fn count_internalized_paired_nested_boundary_refs(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
    raw_refs: usize,
) -> usize {
    count_internalized_paired_nested_boundary_refs_among(
        body,
        None,
        label,
        anchor_idx,
        current_label_idx,
        terminal_label_idx,
        raw_refs,
    )
}

/// [`count_internalized_paired_nested_boundary_refs`] over the statements
/// `jump_sites` lists, on the terms of
/// [`collect_nested_boundary_ref_traces_among`].
pub fn count_internalized_paired_nested_boundary_refs_among(
    body: &[PreHirStmt],
    jump_sites: Option<&[usize]>,
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
    raw_refs: usize,
) -> usize {
    if raw_refs != 2 {
        return 0;
    }
    let label_idx = body
        .iter()
        .position(|stmt| matches!(stmt, PreHirStmt::Label(candidate) if candidate == label));
    if !label_idx.is_some_and(|idx| idx >= current_label_idx && idx < terminal_label_idx) {
        return 0;
    }
    if count_internalized_guard_family_nested_conditional_entries_among(
        body,
        jump_sites,
        label,
        anchor_idx,
        current_label_idx,
        terminal_label_idx,
    ) > 0
    {
        return 0;
    }

    let refs = collect_nested_boundary_ref_traces_among(
        body,
        jump_sites,
        label,
        anchor_idx,
        terminal_label_idx,
    );
    let pair_trace = build_nested_boundary_pair_trace(&refs);
    if pair_trace.ref_count != 2
        || !pair_trace.same_guard_family
        || pair_trace.relation_reason != Some("ExactExpr")
        || !refs
            .iter()
            .all(|entry| entry.kind == ExternalEntryRefKind::NestedConditionalGoto)
    {
        return 0;
    }

    if guarded_tail_diag_enabled() {
        eprintln!(
            "[GT-TRACE] paired-nested-boundary-internalized label={} refs={:?} relation={}",
            label,
            refs.iter().map(|entry| entry.stmt_idx).collect::<Vec<_>>(),
            pair_trace.relation_reason.unwrap_or("Unknown"),
        );
    }
    2
}

pub fn count_suffix_safe_self_terminal_refs_in_suffix_window(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    terminal_label_idx: usize,
) -> usize {
    count_suffix_safe_self_terminal_refs_among(body, None, label, anchor_idx, terminal_label_idx)
}

/// [`count_suffix_safe_self_terminal_refs_in_suffix_window`] over the
/// statements `jump_sites` lists, on the terms of
/// [`collect_nested_boundary_ref_traces_among`].
pub fn count_suffix_safe_self_terminal_refs_among(
    body: &[PreHirStmt],
    jump_sites: Option<&[usize]>,
    label: &str,
    anchor_idx: usize,
    terminal_label_idx: usize,
) -> usize {
    if anchor_idx + 1 >= terminal_label_idx {
        return 0;
    }

    let mut count = 0usize;
    for stmt_idx in sites_within(jump_sites, anchor_idx + 1..terminal_label_idx) {
        if !matches!(body.get(stmt_idx), Some(PreHirStmt::Goto(target)) if target == label) {
            continue;
        }
        let Some(next_label_idx) =
            (stmt_idx + 1..body.len()).find(|pos| matches!(body[*pos], PreHirStmt::Label(_)))
        else {
            continue;
        };
        if next_label_idx > terminal_label_idx {
            continue;
        }
        if suffix_stmt_is_terminal_join_owned_safe(body, stmt_idx, next_label_idx, label) {
            count += 1;
        }
    }
    count
}

pub fn exprs_share_guard_family(lhs: &PreHirExpr, rhs: &PreHirExpr) -> bool {
    if lhs == rhs {
        return true;
    }
    if let PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr,
        ..
    } = lhs
        && expr.as_ref() == rhs
    {
        return true;
    }
    if let PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr,
        ..
    } = rhs
        && expr.as_ref() == lhs
    {
        return true;
    }
    false
}

pub fn find_terminal_guard_family_match_excluding(
    body: &[PreHirStmt],
    current_label_idx: usize,
    terminal_label_idx: usize,
    entry_cond: &PreHirExpr,
    excluded_stmt_idx: Option<usize>,
) -> Option<PreHirExpr> {
    let Some(PreHirStmt::Label(terminal_label)) = body.get(terminal_label_idx) else {
        return None;
    };
    if current_label_idx + 1 >= terminal_label_idx {
        return None;
    }
    if guarded_tail_diag_enabled() {
        eprintln!(
            "[GT-TRACE] guard-family-match-scan entry_cond={:?} terminal_label={} excluded_stmt_idx={:?}",
            entry_cond, terminal_label, excluded_stmt_idx
        );
    }

    let mut candidate_count = 0usize;
    for (offset, stmt) in body[current_label_idx + 1..terminal_label_idx]
        .iter()
        .enumerate()
    {
        let absolute_idx = current_label_idx + 1 + offset;
        if excluded_stmt_idx == Some(absolute_idx) {
            continue;
        }
        let Some(suffix_cond) = stmt_is_single_branch_if_to_label(stmt, terminal_label) else {
            continue;
        };
        candidate_count += 1;
        let shares = exprs_share_guard_family(entry_cond, suffix_cond);
        let reason = guard_family_match_reason(entry_cond, suffix_cond);
        if guarded_tail_diag_enabled() {
            eprintln!(
                "[GT-TRACE] guard-family-match-candidate stmt_idx={} suffix_cond={:?} shares={} reason={}",
                absolute_idx, suffix_cond, shares, reason
            );
        }
        if shares {
            return Some(suffix_cond.clone());
        }
    }

    if guarded_tail_diag_enabled() {
        eprintln!(
            "[GT-TRACE] guard-family-match-miss entry_cond={:?} terminal_label={} candidate_count={}",
            entry_cond, terminal_label, candidate_count
        );
    }
    None
}

pub fn guard_family_match_reason(lhs: &PreHirExpr, rhs: &PreHirExpr) -> &'static str {
    if lhs == rhs {
        return "ExactExpr";
    }
    match lhs {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } if expr.as_ref() == rhs => "EntryNegatesCandidate",
        _ => match rhs {
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } if expr.as_ref() == lhs => "CandidateNegatesEntry",
            _ => "NoGuardFamilyRelation",
        },
    }
}

pub fn nested_conditional_entry_is_guard_family_internal(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
    stmt_idx: usize,
) -> bool {
    if stmt_idx <= anchor_idx || stmt_idx >= current_label_idx {
        return false;
    }
    let Some(stmt) = body.get(stmt_idx) else {
        return false;
    };
    let Some(entry_cond) = stmt_is_single_goto_then_if_to_label(stmt, label) else {
        return false;
    };
    let matched_cond = find_terminal_guard_family_match_excluding(
        body,
        current_label_idx,
        terminal_label_idx,
        entry_cond,
        None,
    );
    let result = matched_cond.is_some();
    if guarded_tail_diag_enabled() {
        eprintln!(
            "[GT-TRACE] nested-entry-guard-family-proof label={} ref_stmt_idx={} entry_cond={:?} matched_cond={:?} result={}",
            label, stmt_idx, entry_cond, matched_cond, result
        );
        if !result {
            let boundary = nested_entry_boundary_context(
                body,
                label,
                anchor_idx,
                current_label_idx,
                terminal_label_idx,
            );
            eprintln!(
                "[GT-TRACE] nested-entry-boundary label={} label_idx={:?} in_current_suffix_window={} raw_refs={} internal_candidate_refs={} suffix_safe_refs={} external_pre_guard_internalization={} external_entry_kind={:?} external_ref_stmt_idx={:?}",
                label,
                boundary.label_idx,
                boundary.label_in_current_suffix_window,
                boundary.raw_refs,
                boundary.internal_candidate_refs,
                boundary.suffix_safe_refs,
                boundary.external_pre_guard_internalization,
                boundary.external_entry_kind,
                boundary.external_entry_ref_stmt_idx,
            );
            let boundary_refs =
                collect_nested_boundary_ref_traces(body, label, anchor_idx, terminal_label_idx);
            for boundary_ref in &boundary_refs {
                if let Some(stmt) = body.get(boundary_ref.stmt_idx) {
                    eprintln!(
                        "[GT-TRACE] nested-boundary-ref label={} ref_idx={} kind={:?} cond={:?} stmt={:?}",
                        label, boundary_ref.stmt_idx, boundary_ref.kind, boundary_ref.cond, stmt
                    );
                }
            }
            let pair_trace = build_nested_boundary_pair_trace(&boundary_refs);
            eprintln!(
                "[GT-TRACE] nested-boundary-pair label={} count={} same_guard_family={} relation_reason={:?} conds={:?}",
                label,
                pair_trace.ref_count,
                pair_trace.same_guard_family,
                pair_trace.relation_reason,
                pair_trace.conds,
            );
        }
    }
    result
}

pub fn nested_entry_boundary_context(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
) -> NestedEntryBoundaryContext {
    let referenced = collect_referenced_label_counts(body);
    let raw_refs = referenced.get(label).copied().unwrap_or(0);
    let label_idx = body
        .iter()
        .position(|stmt| matches!(stmt, PreHirStmt::Label(candidate) if candidate == label));
    let label_in_current_suffix_window =
        label_idx.is_some_and(|idx| idx >= current_label_idx && idx < terminal_label_idx);
    let internal_candidate_refs = count_candidate_internal_top_level_refs_in_suffix_window(
        body,
        label,
        anchor_idx,
        terminal_label_idx,
    );
    let suffix_safe_refs = count_suffix_safe_self_terminal_refs_in_suffix_window(
        body,
        label,
        anchor_idx,
        terminal_label_idx,
    )
    .min(internal_candidate_refs);
    let (external_entry_kind, external_entry_ref_stmt_idx) =
        match classify_external_entry_ref_kind(body, label, anchor_idx, terminal_label_idx) {
            Some((kind, stmt_idx)) => (Some(kind), Some(stmt_idx)),
            None => (None, None),
        };

    NestedEntryBoundaryContext {
        label_idx,
        label_in_current_suffix_window,
        raw_refs,
        internal_candidate_refs,
        suffix_safe_refs,
        external_pre_guard_internalization: raw_refs.saturating_sub(internal_candidate_refs),
        external_entry_kind,
        external_entry_ref_stmt_idx,
    }
}

pub fn stmt_is_single_branch_if_to_label<'b>(
    stmt: &'b PreHirStmt,
    label: &str,
) -> Option<&'b PreHirExpr> {
    let PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    } = stmt
    else {
        return None;
    };
    if matches!(single_goto_target(then_body), Some(target) if target == label)
        && else_body.is_empty()
    {
        return Some(cond);
    }
    if matches!(single_goto_target(else_body), Some(target) if target == label)
        && then_body.is_empty()
    {
        return Some(cond);
    }
    None
}

pub fn stmt_is_single_goto_then_if_to_label<'b>(
    stmt: &'b PreHirStmt,
    label: &str,
) -> Option<&'b PreHirExpr> {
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
    matches!(single_goto_target(then_body), Some(target) if target == label).then_some(cond)
}

pub fn suffix_stmt_is_terminal_join_owned_safe(
    body: &[PreHirStmt],
    stmt_idx: usize,
    next_label_idx: usize,
    terminal_label: &str,
) -> bool {
    let PreHirStmt::Goto(target) = &body[stmt_idx] else {
        return false;
    };
    if target != terminal_label {
        return false;
    }
    if top_level_label_definition_count_for_owned_tail(body, terminal_label) != 1 {
        return false;
    }

    for trailing_stmt in &body[stmt_idx + 1..next_label_idx] {
        if is_ignorable_discovery_stmt(trailing_stmt)
            || matches!(trailing_stmt, PreHirStmt::Block(inner) if inner.is_empty())
            || stmt_is_pure_value_expr(trailing_stmt)
            || stmt_is_pure_value_assign(trailing_stmt)
        {
            continue;
        }

        match trailing_stmt {
            PreHirStmt::Goto(target) if target == terminal_label => continue,
            PreHirStmt::Break
            | PreHirStmt::Continue
            | PreHirStmt::Switch { .. }
            | PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. }
            | PreHirStmt::If { .. }
            | PreHirStmt::Block(_)
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Assign { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Label(_) => return false,
            PreHirStmt::Goto(_) => return false,
        }
    }

    true
}

pub fn top_level_label_definition_count_for_owned_tail(body: &[PreHirStmt], label: &str) -> usize {
    body.iter()
        .filter(|stmt| matches!(stmt, PreHirStmt::Label(candidate) if candidate == label))
        .count()
}
