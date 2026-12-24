//! Suffix-window classification, external-entry budgeting, and earliest owned join selection.

use super::super::body_index::{GuardedTailBodyIndex, sites_within};
use super::super::types::*;
use super::*;
use crate::HashMap;
use crate::HashSet;
use crate::cleanup::{has_non_ignorable_payload, is_ignorable_discovery_stmt, single_goto_target};
use crate::guarded_tail_pure::{
    slice_defines_var, slice_reads_var, stmt_defines_var, stmt_reads_var,
};
use fission_midend_core::ir::NirType;
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

pub fn candidate_window_can_shrink_to_label(
    body: &[PreHirStmt],
    anchor_idx: usize,
    candidate_label: &str,
    candidate_label_idx: usize,
    terminal_label_idx: usize,
    referenced: &HashMap<String, usize>,
) -> Result<(), SuffixTailRejection> {
    if candidate_label_idx >= terminal_label_idx {
        return Err(SuffixTailRejection::SuffixHasLabelCrossing {
            stmt_idx: candidate_label_idx,
            label: candidate_label.to_string(),
        });
    }
    let suffix_result = suffix_is_nonowned_terminal_tail(
        body,
        anchor_idx,
        candidate_label,
        candidate_label_idx,
        terminal_label_idx,
        referenced,
    );
    if !has_non_ignorable_payload(&body[anchor_idx + 1..candidate_label_idx]) {
        return match suffix_result {
            Err(SuffixTailRejection::SuffixHasExternalEntry { .. }) => suffix_result,
            _ => Err(SuffixTailRejection::SuffixHasLabelCrossing {
                stmt_idx: candidate_label_idx,
                label: candidate_label.to_string(),
            }),
        };
    }
    suffix_result
}

pub fn classify_nested_suffix_shape(
    stmt: &PreHirStmt,
    body: &[PreHirStmt],
    current_label_idx: usize,
    terminal_label_idx: usize,
    next_label: &str,
) -> NestedSuffixShapeKind {
    let Some(PreHirStmt::Label(terminal_label)) = body.get(terminal_label_idx) else {
        return NestedSuffixShapeKind::NestedUnknown;
    };
    match stmt {
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            let then_target = single_goto_target(then_body);
            let else_target = single_goto_target(else_body);
            if then_body.len() > 1 || else_body.len() > 1 {
                return NestedSuffixShapeKind::NestedMultiStmtBranch;
            }
            if then_target.is_some() && else_target.is_some() {
                return NestedSuffixShapeKind::NestedBothBranches;
            }
            if let Some(target) = then_target {
                if target == terminal_label {
                    return NestedSuffixShapeKind::NestedCrossesTerminalJoin;
                }
                if target != next_label {
                    return NestedSuffixShapeKind::NestedNonlocalTarget;
                }
                if !suffix_window_has_terminal_guard_family_match(
                    body,
                    current_label_idx,
                    terminal_label_idx,
                    cond,
                ) {
                    return NestedSuffixShapeKind::NestedGuardFamilyMismatch;
                }
                return NestedSuffixShapeKind::NestedSingleGotoThen;
            }
            if let Some(target) = else_target {
                if target == terminal_label {
                    return NestedSuffixShapeKind::NestedCrossesTerminalJoin;
                }
                if target != next_label {
                    return NestedSuffixShapeKind::NestedNonlocalTarget;
                }
                if !suffix_window_has_terminal_guard_family_match(
                    body,
                    current_label_idx,
                    terminal_label_idx,
                    cond,
                ) {
                    return NestedSuffixShapeKind::NestedGuardFamilyMismatch;
                }
                return NestedSuffixShapeKind::NestedSingleGotoElse;
            }
            NestedSuffixShapeKind::NestedUnknown
        }
        PreHirStmt::Block(inner) if !inner.is_empty() => NestedSuffixShapeKind::NestedUnknown,
        _ => NestedSuffixShapeKind::NestedUnknown,
    }
}

pub fn classify_suffix_stmt(
    stmt: &PreHirStmt,
    body: &[PreHirStmt],
    stmt_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
    next_label: &str,
) -> Result<(), SuffixTailRejection> {
    if is_ignorable_discovery_stmt(stmt)
        || matches!(stmt, PreHirStmt::Block(inner) if inner.is_empty())
    {
        return Ok(());
    }
    if stmt_is_pure_value_expr(stmt) || stmt_is_pure_value_assign(stmt) {
        return Ok(());
    }
    if let PreHirStmt::Goto(target) = stmt {
        if target == next_label || stmt_is_sink_safe_return_goto_for_owned_tail(stmt, body) {
            return Ok(());
        }
        let next_stmt_label_idx = (stmt_idx + 1..body.len())
            .find(|pos| matches!(body[*pos], PreHirStmt::Label(_)))
            .unwrap_or(body.len());
        for trailing_idx in stmt_idx + 1..next_stmt_label_idx {
            let trailing = &body[trailing_idx];
            if is_ignorable_discovery_stmt(trailing)
                || matches!(trailing, PreHirStmt::Block(inner) if inner.is_empty())
            {
                continue;
            }
            if suffix_stmt_has_nested_or_nonlocal_ref(trailing) {
                return Err(SuffixTailRejection::SuffixHasNestedOrNonlocalRef { stmt_idx });
            }
            if !stmt_is_pure_value_expr(trailing)
                && !stmt_is_pure_value_assign(trailing)
                && !matches!(trailing, PreHirStmt::Goto(target) if target == next_label)
            {
                return Err(SuffixTailRejection::SuffixHasSideEffect { stmt_idx });
            }
        }
        let label_count = top_level_label_definition_count_for_owned_tail(body, target);
        if label_count == 0 {
            let terminal_label = body
                .get(terminal_label_idx)
                .and_then(|stmt| match stmt {
                    PreHirStmt::Label(label) => Some(label.as_str()),
                    _ => None,
                })
                .unwrap_or("");
            return Err(if next_label == terminal_label {
                SuffixTailRejection::SuffixAliasRedirectUnresolved {
                    stmt_idx,
                    label: target.clone(),
                }
            } else {
                SuffixTailRejection::SuffixHasNonTerminalGoto {
                    stmt_idx,
                    target: target.clone(),
                }
            });
        }
        if label_count != 1 {
            return Err(SuffixTailRejection::SuffixAliasRedirectUnresolved {
                stmt_idx,
                label: target.clone(),
            });
        }
        if resolve_suffix_redirect_to_terminal(body, target, next_label) {
            return Ok(());
        }
        return Err(SuffixTailRejection::SuffixHasNonTerminalGoto {
            stmt_idx,
            target: target.clone(),
        });
    }
    if matches!(
        stmt,
        PreHirStmt::Switch { .. }
            | PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. }
            | PreHirStmt::Break
            | PreHirStmt::Continue
    ) {
        return Err(SuffixTailRejection::SuffixHasLoopOrSwitchCrossing { stmt_idx });
    }
    if suffix_stmt_has_nested_or_nonlocal_ref(stmt) {
        let kind = classify_nested_suffix_shape(
            stmt,
            body,
            current_label_idx,
            terminal_label_idx,
            next_label,
        );
        if kind == NestedSuffixShapeKind::NestedCrossesTerminalJoin
            && nested_terminal_join_tail_is_guard_family_owned_safe(
                body,
                stmt_idx,
                current_label_idx,
                terminal_label_idx,
            )
        {
            if guarded_tail_diag_enabled() {
                eprintln!(
                    "[GT-TRACE] nested-terminal-join-tail-internalized stmt_idx={} kind={:?} stmt={:?}",
                    stmt_idx, kind, stmt
                );
            }
            return Ok(());
        }
        if guarded_tail_diag_enabled() {
            eprintln!(
                "[GT-TRACE] nested-suffix-shape stmt_idx={} kind={:?} stmt={:?}",
                stmt_idx, kind, stmt
            );
        }
        return Err(SuffixTailRejection::SuffixHasNestedOrNonlocalRef { stmt_idx });
    }
    let side_effect_kind = classify_suffix_side_effect_shape(stmt);
    if side_effect_kind == SuffixSideEffectShapeKind::MemoryReadOnlyAssign
        && suffix_memory_read_only_assign_is_owned_safe(body, stmt_idx, terminal_label_idx)
    {
        if guarded_tail_diag_enabled() {
            eprintln!(
                "[GT-TRACE] suffix-memory-readonly-assign-internalized stmt_idx={} kind={:?} stmt={:?}",
                stmt_idx, side_effect_kind, stmt
            );
        }
        return Ok(());
    }
    if side_effect_kind == SuffixSideEffectShapeKind::CallExprSideEffect {
        let call_kind = classify_suffix_call_effect_shape(stmt);
        if call_kind == SuffixCallEffectShapeKind::PureKnownHelperCall
            && suffix_known_pure_helper_call_is_owned_safe(body, stmt_idx, terminal_label_idx)
        {
            if guarded_tail_diag_enabled() {
                eprintln!(
                    "[GT-TRACE] suffix-known-pure-helper-call-internalized stmt_idx={} kind={:?} stmt={:?}",
                    stmt_idx, call_kind, stmt
                );
            }
            return Ok(());
        }
    }
    if guarded_tail_diag_enabled() {
        if side_effect_kind == SuffixSideEffectShapeKind::CallExprSideEffect {
            let call_kind = classify_suffix_call_effect_shape(stmt);
            eprintln!(
                "[GT-TRACE] suffix-call-effect-shape stmt_idx={} kind={:?} stmt={:?}",
                stmt_idx, call_kind, stmt
            );
            if matches!(
                call_kind,
                SuffixCallEffectShapeKind::VoidUnknownCall
                    | SuffixCallEffectShapeKind::ReturnValueAssignedLocal
                    | SuffixCallEffectShapeKind::ReturnValueIgnoredCall
                    | SuffixCallEffectShapeKind::UnknownCallEffect
            ) {}
        }
        eprintln!(
            "[GT-TRACE] suffix-side-effect-shape stmt_idx={} kind={:?} stmt={:?}",
            stmt_idx, side_effect_kind, stmt
        );
    }
    Err(SuffixTailRejection::SuffixHasSideEffect { stmt_idx })
}

pub fn compute_suffix_external_entry_budget(
    body: &[PreHirStmt],
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
    raw_refs: usize,
    rewrites: usize,
) -> SuffixExternalEntryBudget {
    compute_suffix_external_entry_budget_among(
        body,
        None,
        label,
        anchor_idx,
        current_label_idx,
        terminal_label_idx,
        raw_refs,
        rewrites,
    )
}

/// [`compute_suffix_external_entry_budget`], reading only the statements
/// `jump_sites` lists when it lists any. Each of the four counts looks for
/// statements that jump to `label`, so the list has to hold every statement of
/// `body` that does ([`GuardedTailBodyIndex::jump_sites`]).
pub fn compute_suffix_external_entry_budget_among(
    body: &[PreHirStmt],
    jump_sites: Option<&[usize]>,
    label: &str,
    anchor_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
    raw_refs: usize,
    rewrites: usize,
) -> SuffixExternalEntryBudget {
    let internal_candidate_refs = count_candidate_internal_top_level_refs_among(
        body,
        jump_sites,
        label,
        anchor_idx,
        terminal_label_idx,
    );
    let suffix_safe_refs = count_suffix_safe_self_terminal_refs_among(
        body,
        jump_sites,
        label,
        anchor_idx,
        terminal_label_idx,
    )
    .min(internal_candidate_refs);
    let guard_family_internalized_refs =
        count_internalized_guard_family_nested_conditional_entries_among(
            body,
            jump_sites,
            label,
            anchor_idx,
            current_label_idx,
            terminal_label_idx,
        );
    let paired_nested_boundary_refs = count_internalized_paired_nested_boundary_refs_among(
        body,
        jump_sites,
        label,
        anchor_idx,
        current_label_idx,
        terminal_label_idx,
        raw_refs,
    );
    let internal_top_level_refs = internal_candidate_refs.saturating_sub(suffix_safe_refs);
    let effective_external_refs = raw_refs
        .saturating_sub(internal_top_level_refs)
        .saturating_sub(suffix_safe_refs);
    let effective_external_refs =
        effective_external_refs.saturating_sub(guard_family_internalized_refs);
    let effective_external_refs =
        effective_external_refs.saturating_sub(paired_nested_boundary_refs);
    let allowed_external_refs = usize::from(rewrites == 0);

    SuffixExternalEntryBudget {
        raw_refs,
        internal_top_level_refs,
        suffix_safe_refs,
        guard_family_internalized_refs,
        paired_nested_boundary_refs,
        effective_external_refs,
        allowed_external_refs,
    }
}

/// Whether a statement of `body[range]` assigns `name`.
///
/// `mentions` lists the statements of `body` that name `name`, when the caller
/// has that list ([`GuardedTailBodyIndex::mention_sites`]): a statement that
/// does not name it does not assign it, so only the listed ones are read. The
/// slice is taken either way, so a range the body does not hold fails as it
/// always did.
fn binding_is_assigned_within(
    body: &[PreHirStmt],
    mentions: Option<&[usize]>,
    range: std::ops::Range<usize>,
    name: &str,
) -> bool {
    let within = &body[range.clone()];
    match mentions {
        None => slice_defines_var(within, name),
        Some(_) => {
            sites_within(mentions, range).any(|stmt_idx| stmt_defines_var(&body[stmt_idx], name))
        }
    }
}

/// Whether a statement of `body[range]` reads `name`, on the terms of
/// [`binding_is_assigned_within`].
fn binding_is_read_within(
    body: &[PreHirStmt],
    mentions: Option<&[usize]>,
    range: std::ops::Range<usize>,
    name: &str,
) -> bool {
    let within = &body[range.clone()];
    match mentions {
        None => slice_reads_var(within, name),
        Some(_) => {
            sites_within(mentions, range).any(|stmt_idx| stmt_reads_var(&body[stmt_idx], name))
        }
    }
}

/// Whether every statement of `body[range]` reads `name` only where
/// [`stmt_reads_binding_only_in_owned_safe_context`] allows, on the terms of
/// [`binding_is_assigned_within`]: a statement that does not name it reads it
/// nowhere.
fn binding_reads_are_owned_safe_within(
    body: &[PreHirStmt],
    mentions: Option<&[usize]>,
    range: std::ops::Range<usize>,
    name: &str,
) -> bool {
    let within = &body[range.clone()];
    match mentions {
        None => within
            .iter()
            .all(|stmt| stmt_reads_binding_only_in_owned_safe_context(stmt, name)),
        Some(_) => sites_within(mentions, range)
            .all(|stmt_idx| stmt_reads_binding_only_in_owned_safe_context(&body[stmt_idx], name)),
    }
}

pub fn find_earliest_owned_join_label(
    body: &[PreHirStmt],
    anchor_idx: usize,
    terminal_label_idx: usize,
    referenced: &HashMap<String, usize>,
    trace_enabled: bool,
) -> Option<(String, usize)> {
    if anchor_idx + 1 >= terminal_label_idx {
        return None;
    }

    for candidate_label_idx in anchor_idx + 1..terminal_label_idx {
        let PreHirStmt::Label(candidate_label) = &body[candidate_label_idx] else {
            continue;
        };
        let has_payload = has_non_ignorable_payload(&body[anchor_idx + 1..candidate_label_idx]);
        let suffix_result = candidate_window_can_shrink_to_label(
            body,
            anchor_idx,
            candidate_label,
            candidate_label_idx,
            terminal_label_idx,
            referenced,
        );
        let suffix_safe = suffix_result.is_ok();
        if guarded_tail_diag_enabled() {
            eprintln!(
                "[DIAG] owned-join candidate anchor={} label={} label_idx={} terminal_idx={} payload_before={} suffix_safe={}",
                anchor_idx,
                candidate_label,
                candidate_label_idx,
                terminal_label_idx,
                has_payload,
                suffix_safe
            );
        }
        if trace_enabled
            && anchor_idx == 35
            && let Err(reason) = &suffix_result
            && let Some(stmt) = body.get(reason.stmt_idx())
        {
            eprintln!(
                "[GT-TRACE] candidate={} join_label={} early_label={} first_fail={:?} stmt_idx={} first_fail_stmt={:?}",
                anchor_idx,
                match body.get(terminal_label_idx) {
                    Some(PreHirStmt::Label(label)) => label.as_str(),
                    _ => "<missing-terminal-label>",
                },
                candidate_label,
                reason,
                reason.stmt_idx(),
                stmt
            );
        }
        if has_payload && suffix_safe {
            return Some((candidate_label.clone(), candidate_label_idx));
        }
    }

    None
}

pub fn nested_terminal_join_tail_is_guard_family_owned_safe(
    body: &[PreHirStmt],
    stmt_idx: usize,
    current_label_idx: usize,
    terminal_label_idx: usize,
) -> bool {
    let Some(PreHirStmt::Label(terminal_label)) = body.get(terminal_label_idx) else {
        return false;
    };
    let Some(stmt) = body.get(stmt_idx) else {
        return false;
    };
    let Some(entry_cond) = stmt_is_single_branch_if_to_label(stmt, terminal_label) else {
        return false;
    };
    let matched_cond = find_terminal_guard_family_match_excluding(
        body,
        current_label_idx,
        terminal_label_idx,
        entry_cond,
        Some(stmt_idx),
    );
    let result = matched_cond.is_some();
    if guarded_tail_diag_enabled() {
        eprintln!(
            "[GT-TRACE] nested-terminal-join-proof stmt_idx={} terminal_label={} entry_cond={:?} matched_cond={:?} result={}",
            stmt_idx, terminal_label, entry_cond, matched_cond, result
        );
    }
    result
}

pub fn resolve_suffix_redirect_to_terminal(
    body: &[PreHirStmt],
    target_label: &str,
    next_label: &str,
) -> bool {
    if target_label == next_label {
        return true;
    }
    if top_level_label_definition_count_for_owned_tail(body, target_label) != 1 {
        return false;
    }
    let Some(mut current_idx) = body
        .iter()
        .position(|stmt| matches!(stmt, PreHirStmt::Label(label) if label == target_label))
    else {
        return false;
    };
    let mut current = target_label.to_string();
    let mut seen = HashSet::default();

    while current != next_label {
        if !seen.insert(current.clone()) {
            return false;
        }

        let next_label_idx = (current_idx + 1..body.len())
            .find(|pos| matches!(body[*pos], PreHirStmt::Label(_)))
            .unwrap_or(body.len());

        let mut terminal_return = false;
        let mut terminal_goto = None::<String>;
        for stmt in &body[current_idx + 1..next_label_idx] {
            match stmt {
                PreHirStmt::Goto(target) => terminal_goto = Some(target.clone()),
                PreHirStmt::Return(_, _) => terminal_return = true,
                stmt if is_ignorable_discovery_stmt(stmt) => {}
                stmt if stmt_is_pure_value_expr(stmt) => {}
                stmt if stmt_is_pure_value_assign(stmt) => {}
                PreHirStmt::Block(inner) if inner.is_empty() => {}
                _ => return false,
            }
        }

        if terminal_return {
            return true;
        }
        let Some(next_target) = terminal_goto else {
            return false;
        };
        if next_target == next_label {
            return true;
        }
        let Some(next_idx) = body
            .iter()
            .position(|stmt| matches!(stmt, PreHirStmt::Label(label) if label == &next_target))
        else {
            return false;
        };
        current = next_target;
        current_idx = next_idx;
    }

    true
}

pub fn stmt_is_sink_safe_return_goto_for_owned_tail(
    stmt: &PreHirStmt,
    body: &[PreHirStmt],
) -> bool {
    let PreHirStmt::Goto(target) = stmt else {
        return false;
    };
    if top_level_label_definition_count_for_owned_tail(body, target) != 1 {
        return false;
    }
    matches!(
        resolve_terminal_tail_exit_stmt(body, target),
        Some(PreHirStmt::Return(_, _))
    )
}

pub fn suffix_is_nonowned_terminal_tail(
    body: &[PreHirStmt],
    anchor_idx: usize,
    start_label: &str,
    start_label_idx: usize,
    terminal_label_idx: usize,
    referenced: &HashMap<String, usize>,
) -> Result<(), SuffixTailRejection> {
    if start_label_idx >= terminal_label_idx {
        return Err(SuffixTailRejection::SuffixHasLabelCrossing {
            stmt_idx: start_label_idx,
            label: start_label.to_string(),
        });
    }

    let mut current_label = start_label.to_string();
    let mut current_label_idx = start_label_idx;
    let mut rewrites = 0usize;
    let mut seen = HashSet::default();

    while current_label_idx < terminal_label_idx {
        if !seen.insert(current_label.clone()) {
            return Err(SuffixTailRejection::SuffixAliasRedirectUnresolved {
                stmt_idx: current_label_idx,
                label: current_label,
            });
        }

        let raw_refs = referenced.get(&current_label).copied().unwrap_or(0);
        let budget = compute_suffix_external_entry_budget(
            body,
            &current_label,
            anchor_idx,
            current_label_idx,
            terminal_label_idx,
            raw_refs,
            rewrites,
        );
        if guarded_tail_diag_enabled() {
            eprintln!(
                "[GT-TRACE] suffix-budget label={} raw_refs={} internal_refs={} suffix_safe_refs={} guard_family_internalized_refs={} paired_nested_boundary_refs={} effective_external={} allowed_external={}",
                current_label,
                budget.raw_refs,
                budget.internal_top_level_refs,
                budget.suffix_safe_refs,
                budget.guard_family_internalized_refs,
                budget.paired_nested_boundary_refs,
                budget.effective_external_refs,
                budget.allowed_external_refs,
            );
        }
        if budget.effective_external_refs > budget.allowed_external_refs {
            if guarded_tail_diag_enabled()
                && let Some((kind, ref_stmt_idx)) = classify_external_entry_ref_kind(
                    body,
                    &current_label,
                    anchor_idx,
                    terminal_label_idx,
                )
                && let Some(ref_stmt) = body.get(ref_stmt_idx)
            {
                eprintln!(
                    "[GT-TRACE] suffix-external-entry label={} external_entry_kind={:?} ref_stmt_idx={} ref_stmt={:?}",
                    current_label, kind, ref_stmt_idx, ref_stmt
                );
            }
            return Err(SuffixTailRejection::SuffixHasExternalEntry {
                stmt_idx: current_label_idx,
                label: current_label,
            });
        }

        let Some(next_label_idx) = (current_label_idx + 1..body.len())
            .find(|pos| matches!(body[*pos], PreHirStmt::Label(_)))
        else {
            return Err(SuffixTailRejection::SuffixHasLabelCrossing {
                stmt_idx: current_label_idx,
                label: current_label,
            });
        };
        if next_label_idx > terminal_label_idx {
            return Err(SuffixTailRejection::SuffixHasLabelCrossing {
                stmt_idx: next_label_idx,
                label: current_label,
            });
        }
        let PreHirStmt::Label(terminal_label) = &body[terminal_label_idx] else {
            unreachable!();
        };
        let PreHirStmt::Label(next_label) = &body[next_label_idx] else {
            unreachable!();
        };
        for (offset, stmt) in body[current_label_idx + 1..next_label_idx]
            .iter()
            .enumerate()
        {
            let stmt_idx = current_label_idx + 1 + offset;
            if matches!(stmt, PreHirStmt::Goto(target) if target == terminal_label)
                && suffix_stmt_is_terminal_join_owned_safe(
                    body,
                    stmt_idx,
                    next_label_idx,
                    terminal_label,
                )
            {
                continue;
            }
            if rewrites == 0
                && next_label_idx == terminal_label_idx
                && !is_ignorable_discovery_stmt(stmt)
                && !matches!(stmt, PreHirStmt::Block(inner) if inner.is_empty())
            {
                return Err(SuffixTailRejection::SuffixHasSideEffect { stmt_idx });
            }
            classify_suffix_stmt(
                stmt,
                body,
                stmt_idx,
                current_label_idx,
                terminal_label_idx,
                next_label,
            )?;
        }

        current_label = next_label.clone();
        current_label_idx = next_label_idx;
        rewrites += 1;
    }

    Ok(())
}

pub fn suffix_known_pure_helper_call_is_owned_safe(
    body: &[PreHirStmt],
    stmt_idx: usize,
    terminal_label_idx: usize,
) -> bool {
    suffix_known_pure_helper_call_is_owned_safe_among(body, None, stmt_idx, terminal_label_idx)
}

/// [`suffix_known_pure_helper_call_is_owned_safe`], reading the rest of the
/// body through `index` when the caller has one of `body`.
pub fn suffix_known_pure_helper_call_is_owned_safe_among(
    body: &[PreHirStmt],
    index: Option<&GuardedTailBodyIndex<'_>>,
    stmt_idx: usize,
    terminal_label_idx: usize,
) -> bool {
    let Some(PreHirStmt::Assign {
        lhs: PreHirLValue::Var(binding_name),
        rhs: PreHirExpr::Call { target, args, .. },
        ..
    }) = body.get(stmt_idx)
    else {
        return false;
    };

    let args_pure = args.iter().all(expr_is_pure_value);
    let target_known_pure = call_target_is_known_pure_helper(target);
    // The three proofs below each walk the rest of the body, and `let` binds
    // them eagerly -- so a call that is not a known-pure helper (nearly all of
    // them) paid three full traversals to reach a `&&` that was already false.
    // The diagnostic under this only prints when both cheap tests hold, so
    // stopping here reports exactly what it did before.
    if !(target_known_pure && args_pure) {
        return false;
    }
    let mentions = index.and_then(|index| index.mention_sites(body, binding_name));
    let no_redefine =
        !binding_is_assigned_within(body, mentions, stmt_idx + 1..body.len(), binding_name);
    let pre_terminal_owned_safe = binding_reads_are_owned_safe_within(
        body,
        mentions,
        stmt_idx + 1..terminal_label_idx,
        binding_name,
    );
    let no_terminal_escape =
        !binding_is_read_within(body, mentions, terminal_label_idx..body.len(), binding_name);
    let result = target_known_pure
        && args_pure
        && no_redefine
        && pre_terminal_owned_safe
        && no_terminal_escape;

    if guarded_tail_diag_enabled() && target_known_pure && args_pure {
        eprintln!(
            "[GT-TRACE] known-pure-helper-proof stmt_idx={} target={} args_pure={} no_redefine={} pre_terminal_owned_safe={} no_terminal_escape={} result={}",
            stmt_idx,
            target,
            args_pure,
            no_redefine,
            pre_terminal_owned_safe,
            no_terminal_escape,
            result
        );
    }

    result
}

pub fn suffix_memory_read_only_assign_is_owned_safe(
    body: &[PreHirStmt],
    stmt_idx: usize,
    terminal_label_idx: usize,
) -> bool {
    suffix_memory_read_only_assign_is_owned_safe_among(body, None, stmt_idx, terminal_label_idx)
}

/// [`suffix_memory_read_only_assign_is_owned_safe`], reading the rest of the
/// body through `index` when the caller has one of `body`.
pub fn suffix_memory_read_only_assign_is_owned_safe_among(
    body: &[PreHirStmt],
    index: Option<&GuardedTailBodyIndex<'_>>,
    stmt_idx: usize,
    terminal_label_idx: usize,
) -> bool {
    let Some(PreHirStmt::Assign {
        lhs: PreHirLValue::Var(binding_name),
        rhs: PreHirExpr::Load { ptr, ty },
        ..
    }) = body.get(stmt_idx)
    else {
        return false;
    };

    if !expr_is_pure_value(ptr) || matches!(ty, NirType::Unknown) {
        return false;
    }

    let mentions = index.and_then(|index| index.mention_sites(body, binding_name));
    if binding_is_assigned_within(body, mentions, stmt_idx + 1..body.len(), binding_name) {
        return false;
    }

    if !binding_reads_are_owned_safe_within(
        body,
        mentions,
        stmt_idx + 1..terminal_label_idx,
        binding_name,
    ) {
        return false;
    }

    !binding_is_read_within(body, mentions, terminal_label_idx..body.len(), binding_name)
}

pub fn suffix_stmt_has_nested_or_nonlocal_ref(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::If { .. } => true,
        PreHirStmt::Block(inner) => !inner.is_empty(),
        _ => false,
    }
}

pub fn suffix_window_has_terminal_guard_family_match(
    body: &[PreHirStmt],
    current_label_idx: usize,
    terminal_label_idx: usize,
    entry_cond: &PreHirExpr,
) -> bool {
    find_terminal_guard_family_match_excluding(
        body,
        current_label_idx,
        terminal_label_idx,
        entry_cond,
        None,
    )
    .is_some()
}
