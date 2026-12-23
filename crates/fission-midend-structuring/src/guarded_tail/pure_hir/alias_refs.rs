//! Label/goto reference indexing, alias reference classification, and redirect helpers.

use super::super::types::*;
use super::*;
use crate::HashMap;
use crate::HashSet;
use crate::cleanup::{collect_referenced_label_counts, single_goto_target};
use fission_midend_prehir::PreHirStmt;

pub fn are_all_external_refs_top_level_goto(
    full_body: &[PreHirStmt],
    segment_start: usize,
    segment_end: usize,
    label: &str,
) -> bool {
    let (_, external_nested_before, _, external_nested_after) =
        classify_external_alias_ref_sites_detailed(full_body, segment_start, segment_end, label);
    external_nested_before == 0 && external_nested_after == 0
}

pub fn build_nested_before_alias_ownership_proof(
    full_body: &[PreHirStmt],
    segment_start: usize,
    segment_end: usize,
    label: &str,
    raw_nested_before: usize,
) -> AliasOwnershipProof {
    let witnesses = classify_nested_before_alias_witnesses(full_body, segment_start, label);
    if raw_nested_before == 0 {
        return AliasOwnershipProof {
            label: label.to_string(),
            raw_nested_before,
            internalized_nested_before: 0,
            class: NestedBeforeOwnershipClass::NestedBeforeUnknown,
            legality_reason: AliasOwnershipLegalityReason::Unknown,
            witnesses,
        };
    }

    let anchor_idx = segment_start.saturating_sub(1);
    let current_label_idx = full_body.iter().enumerate().find_map(|(idx, stmt)| {
        (idx >= segment_start
            && idx < segment_end
            && matches!(stmt, PreHirStmt::Label(candidate) if candidate == label))
        .then_some(idx)
    });
    let Some(current_label_idx) = current_label_idx else {
        return AliasOwnershipProof {
            label: label.to_string(),
            raw_nested_before,
            internalized_nested_before: 0,
            class: NestedBeforeOwnershipClass::NestedBeforeUnknown,
            legality_reason: AliasOwnershipLegalityReason::Unknown,
            witnesses,
        };
    };
    let terminal_label_idx = (current_label_idx + 1..full_body.len())
        .find(|idx| matches!(full_body[*idx], PreHirStmt::Label(_)));
    let Some(terminal_label_idx) = terminal_label_idx else {
        return AliasOwnershipProof {
            label: label.to_string(),
            raw_nested_before,
            internalized_nested_before: 0,
            class: NestedBeforeOwnershipClass::NestedBeforeUnknown,
            legality_reason: AliasOwnershipLegalityReason::Unknown,
            witnesses,
        };
    };

    let raw_refs = collect_referenced_label_counts(full_body)
        .get(label)
        .copied()
        .unwrap_or(0);
    let guard_family_internalized = count_internalized_guard_family_nested_conditional_entries(
        full_body,
        label,
        anchor_idx,
        current_label_idx,
        terminal_label_idx,
    );
    if guard_family_internalized >= raw_nested_before {
        return AliasOwnershipProof {
            label: label.to_string(),
            raw_nested_before,
            internalized_nested_before: raw_nested_before,
            class: NestedBeforeOwnershipClass::GuardFamilyInternalizable,
            legality_reason: AliasOwnershipLegalityReason::Complete,
            witnesses,
        };
    }

    let paired_boundary_internalized = count_internalized_paired_nested_boundary_refs(
        full_body,
        label,
        anchor_idx,
        current_label_idx,
        terminal_label_idx,
        raw_refs,
    );
    if paired_boundary_internalized >= raw_nested_before {
        return AliasOwnershipProof {
            label: label.to_string(),
            raw_nested_before,
            internalized_nested_before: raw_nested_before,
            class: NestedBeforeOwnershipClass::PairedBoundaryInternalizable,
            legality_reason: AliasOwnershipLegalityReason::Complete,
            witnesses,
        };
    }

    let class = if witnesses.iter().any(|w| {
        matches!(
            w.class,
            NestedBeforeOwnershipClass::NestedBeforeNonlocalPayload
        )
    }) {
        NestedBeforeOwnershipClass::NestedBeforeNonlocalPayload
    } else if witnesses.iter().all(|w| {
        matches!(
            w.class,
            NestedBeforeOwnershipClass::NestedBeforeExternalOwner
        )
    }) {
        NestedBeforeOwnershipClass::NestedBeforeExternalOwner
    } else {
        NestedBeforeOwnershipClass::NestedBeforeUnknown
    };
    let legality_reason = match class {
        NestedBeforeOwnershipClass::NestedBeforeNonlocalPayload => {
            AliasOwnershipLegalityReason::NonlocalPayload
        }
        NestedBeforeOwnershipClass::NestedBeforeCrossesTerminalJoin => {
            AliasOwnershipLegalityReason::CrossesTerminalJoin
        }
        NestedBeforeOwnershipClass::NestedBeforeExternalOwner => {
            AliasOwnershipLegalityReason::ExternalOwner
        }
        _ => AliasOwnershipLegalityReason::Unknown,
    };

    AliasOwnershipProof {
        label: label.to_string(),
        raw_nested_before,
        internalized_nested_before: 0,
        class,
        legality_reason,
        witnesses,
    }
}

fn collect_slice_goto_counts<'a>(
    stmts: &'a [PreHirStmt],
    out: &mut HashMap<&'a str, usize>,
    memo: &mut crate::stmt_dag::StmtMemo<HashMap<&'a str, usize>>,
) {
    for stmt in stmts {
        collect_stmt_goto_counts_memo(stmt, out, memo);
    }
}

pub(super) fn collect_stmt_goto_counts_memo<'a>(
    stmt: &'a PreHirStmt,
    out: &mut HashMap<&'a str, usize>,
    memo: &mut crate::stmt_dag::StmtMemo<HashMap<&'a str, usize>>,
) {
    match stmt {
        PreHirStmt::Goto(target) => {
            *out.entry(target.as_str()).or_insert(0) += 1;
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            crate::stmt_dag::memo_shared_body_counts(
                then_body,
                out,
                memo,
                collect_slice_goto_counts,
            );
            crate::stmt_dag::memo_shared_body_counts(
                else_body,
                out,
                memo,
                collect_slice_goto_counts,
            );
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            crate::stmt_dag::memo_shared_body_counts(body, out, memo, collect_slice_goto_counts);
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            for s in init.iter() {
                collect_stmt_goto_counts_memo(s, out, memo);
            }
            for s in update.iter() {
                collect_stmt_goto_counts_memo(s, out, memo);
            }
            crate::stmt_dag::memo_shared_body_counts(body, out, memo, collect_slice_goto_counts);
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                crate::stmt_dag::memo_shared_body_counts(
                    &case.body,
                    out,
                    memo,
                    collect_slice_goto_counts,
                );
            }
            crate::stmt_dag::memo_shared_body_counts(default, out, memo, collect_slice_goto_counts);
        }
        _ => {}
    }
}

/// Where each label is referenced from, built in a single pass over `body`.
///
/// Each entry is `(statement index, references in that statement, whether the
/// statement is itself a top-level `goto` to it)` -- exactly what
/// `classify_alias_ref_sites` recomputes, and the callers of that function run
/// it once per label, so a body with L labels walked itself L times.
pub type LabelRefSites = HashMap<String, Vec<(usize, usize, bool)>>;

pub fn label_ref_sites(body: &[PreHirStmt]) -> LabelRefSites {
    let mut sites: LabelRefSites = HashMap::default();
    let mut counts: HashMap<&str, usize> = HashMap::default();
    let mut memo: crate::stmt_dag::StmtMemo<HashMap<&str, usize>> = Default::default();
    for (idx, stmt) in body.iter().enumerate() {
        counts.clear();
        collect_stmt_goto_counts_memo(stmt, &mut counts, &mut memo);
        if counts.is_empty() {
            continue;
        }
        let top_level_goto = matches!(stmt, PreHirStmt::Goto(_));
        for (label, n) in counts.drain() {
            sites
                .entry(label.to_string())
                .or_default()
                .push((idx, n, top_level_goto));
        }
    }
    sites
}

/// [`classify_alias_ref_sites`] answered from a prebuilt index.
pub fn classify_alias_ref_sites_indexed(
    sites: &LabelRefSites,
    label_idx: usize,
    label: &str,
) -> (usize, usize, usize) {
    let Some(refs) = sites.get(label) else {
        return (0, 0, 0);
    };
    let mut top_level_before = 0usize;
    let mut nested_before = 0usize;
    let mut refs_after = 0usize;
    for &(idx, count, top_level_goto) in refs {
        if idx >= label_idx {
            refs_after += count;
        } else if top_level_goto {
            top_level_before += 1;
        } else {
            nested_before += count;
        }
    }
    (top_level_before, nested_before, refs_after)
}

pub fn classify_alias_ref_sites(
    body: &[PreHirStmt],
    label_idx: usize,
    label: &str,
) -> (usize, usize, usize) {
    let mut top_level_before = 0usize;
    let mut nested_before = 0usize;
    let mut refs_after = 0usize;

    for (idx, stmt) in body.iter().enumerate() {
        let ref_count = stmt_contains_goto_label(stmt, label);
        if ref_count == 0 {
            continue;
        }
        if idx >= label_idx {
            refs_after += ref_count;
            continue;
        }
        match stmt {
            PreHirStmt::Goto(target) if target == label => top_level_before += 1,
            _ => nested_before += ref_count,
        }
    }

    (top_level_before, nested_before, refs_after)
}

pub fn classify_external_alias_ref_sites(
    full_body: &[PreHirStmt],
    segment_start: usize,
    segment_end: usize,
    label: &str,
) -> (usize, usize, usize) {
    let (top_level_before, nested_before, top_level_after, nested_after) =
        classify_external_alias_ref_sites_detailed(full_body, segment_start, segment_end, label);

    (
        top_level_before,
        nested_before,
        top_level_after + nested_after,
    )
}

pub fn classify_external_alias_ref_sites_detailed(
    full_body: &[PreHirStmt],
    segment_start: usize,
    segment_end: usize,
    label: &str,
) -> (usize, usize, usize, usize) {
    let mut top_level_before = 0usize;
    let mut nested_before = 0usize;
    let mut top_level_after = 0usize;
    let mut nested_after = 0usize;

    for (idx, stmt) in full_body.iter().enumerate() {
        if idx >= segment_start && idx < segment_end {
            continue;
        }
        let ref_count = stmt_contains_goto_label(stmt, label);
        if ref_count == 0 {
            continue;
        }
        if idx < segment_start {
            match stmt {
                PreHirStmt::Goto(target) if target == label => top_level_before += 1,
                _ => nested_before += ref_count,
            }
        } else {
            match stmt {
                PreHirStmt::Goto(target) if target == label => top_level_after += 1,
                _ => nested_after += ref_count,
            }
        }
    }

    (
        top_level_before,
        nested_before,
        top_level_after,
        nested_after,
    )
}

pub fn classify_nested_before_alias_witnesses(
    full_body: &[PreHirStmt],
    segment_start: usize,
    label: &str,
) -> Vec<NestedBeforeAliasWitness> {
    let mut witnesses = Vec::new();
    for (stmt_idx, stmt) in full_body.iter().enumerate() {
        if stmt_idx >= segment_start {
            break;
        }
        if stmt_contains_goto_label(stmt, label) == 0 {
            continue;
        }
        if matches!(stmt, PreHirStmt::Goto(target) if target == label) {
            continue;
        }

        let class = if classify_nested_before_nonlocal_payload(stmt, label) {
            NestedBeforeOwnershipClass::NestedBeforeNonlocalPayload
        } else if stmt_is_single_branch_if_to_label(stmt, label).is_some() {
            NestedBeforeOwnershipClass::NestedBeforeExternalOwner
        } else {
            NestedBeforeOwnershipClass::NestedBeforeUnknown
        };
        witnesses.push(NestedBeforeAliasWitness {
            stmt_idx,
            cond: stmt_is_single_branch_if_to_label(stmt, label).cloned(),
            class,
        });
    }
    witnesses
}

pub fn classify_nested_before_nonlocal_payload(stmt: &PreHirStmt, label: &str) -> bool {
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
    if matches!(then_target, Some(target) if target == label) && else_body.is_empty() {
        return false;
    }
    if matches!(else_target, Some(target) if target == label) && then_body.is_empty() {
        return false;
    }
    stmt_contains_goto_label(stmt, label) > 0
}

pub fn count_goto_refs_in_stmt(stmt: &PreHirStmt, out: &mut HashMap<String, usize>) {
    match stmt {
        PreHirStmt::Goto(label) => {
            *out.entry(label.clone()).or_insert(0) += 1;
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for nested in then_body.iter() {
                count_goto_refs_in_stmt(nested, out);
            }
            for nested in else_body.iter() {
                count_goto_refs_in_stmt(nested, out);
            }
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            for nested in body.iter() {
                count_goto_refs_in_stmt(nested, out);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for nested in case.body.iter() {
                    count_goto_refs_in_stmt(nested, out);
                }
            }
            for nested in default.iter() {
                count_goto_refs_in_stmt(nested, out);
            }
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

pub fn count_top_level_goto_refs_in_range(
    body: &[PreHirStmt],
    label: &str,
    start_exclusive: usize,
    end_exclusive: usize,
) -> usize {
    if start_exclusive + 1 >= end_exclusive {
        return 0;
    }
    body[start_exclusive + 1..end_exclusive]
        .iter()
        .filter(|stmt| matches!(stmt, PreHirStmt::Goto(target) if target == label))
        .count()
}

pub fn find_top_level_label_after(
    body: &[PreHirStmt],
    start_idx: usize,
    label: &str,
) -> Option<usize> {
    (start_idx + 1..body.len()).find(
        |pos| matches!(body.get(*pos), Some(PreHirStmt::Label(candidate)) if candidate == label),
    )
}

pub fn goto_ref_counts(body: &[PreHirStmt]) -> HashMap<String, usize> {
    let mut out = HashMap::default();
    for stmt in body {
        count_goto_refs_in_stmt(stmt, &mut out);
    }
    out
}

pub fn local_goto_positions_by_label(body: &[PreHirStmt]) -> HashMap<String, Vec<usize>> {
    let mut refs = HashMap::default();
    for (idx, stmt) in body.iter().enumerate() {
        if let PreHirStmt::Goto(label) = stmt {
            refs.entry(label.clone()).or_insert_with(Vec::new).push(idx);
        }
    }
    refs
}

pub fn outside_refs_are_elidable_next_flow(
    body: &[PreHirStmt],
    if_idx: usize,
    label_idx: usize,
    label: &str,
) -> bool {
    let mut found = false;
    for (idx, stmt) in body.iter().enumerate() {
        if idx >= if_idx && idx <= label_idx {
            continue;
        }
        let ref_count = stmt_contains_goto_label(stmt, label);
        if ref_count == 0 {
            continue;
        }
        found = true;
        match stmt {
            PreHirStmt::Goto(target) if target == label && idx < if_idx => {}
            _ => return false,
        }
    }
    found
}

pub fn outside_refs_preserve_forward_owner(
    body: &[PreHirStmt],
    if_idx: usize,
    label_idx: usize,
    label: &str,
) -> bool {
    let mut found = false;
    for (idx, stmt) in body.iter().enumerate() {
        if idx >= if_idx && idx <= label_idx {
            continue;
        }
        let ref_count = stmt_contains_goto_label(stmt, label);
        if ref_count == 0 {
            continue;
        }
        found = true;
        match stmt {
            PreHirStmt::Goto(target) if target == label && idx < label_idx => {}
            _ => return false,
        }
    }
    found
}

pub fn resolve_alias_redirect(
    label: &str,
    redirects: &HashMap<String, Option<String>>,
) -> Option<String> {
    let mut current = label.to_string();
    let mut seen = HashSet::default();
    while let Some(next) = redirects.get(&current) {
        if !seen.insert(current.clone()) {
            return Some(current);
        }
        match next {
            Some(next_label) => current = next_label.clone(),
            None => return None,
        }
    }
    Some(current)
}

pub fn rewrite_goto_label_in_stmt(stmt: &mut PreHirStmt, from: &str, to: &str) {
    match stmt {
        PreHirStmt::Goto(label) => {
            if label == from {
                *label = to.to_string();
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for nested in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body) {
                rewrite_goto_label_in_stmt(nested, from, to);
            }
            for nested in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body) {
                rewrite_goto_label_in_stmt(nested, from, to);
            }
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => {
            for nested in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                rewrite_goto_label_in_stmt(nested, from, to);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for nested in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body) {
                    rewrite_goto_label_in_stmt(nested, from, to);
                }
            }
            for nested in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default) {
                rewrite_goto_label_in_stmt(nested, from, to);
            }
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

pub fn rewrite_goto_label_in_stmts(stmts: &mut [PreHirStmt], from: &str, to: &str) {
    for stmt in stmts {
        rewrite_goto_label_in_stmt(stmt, from, to);
    }
}

pub fn stmt_contains_goto_label(stmt: &PreHirStmt, label: &str) -> usize {
    // DAG, not a tree -- see [`crate::stmt_dag`]. `label` is fixed for the
    // whole walk, so the address alone identifies the answer.
    let mut memo: crate::stmt_dag::StmtMemo<usize> = Default::default();
    stmt_contains_goto_label_memo(stmt, label, &mut memo)
}

fn stmt_contains_goto_label_memo(
    stmt: &PreHirStmt,
    label: &str,
    memo: &mut crate::stmt_dag::StmtMemo<usize>,
) -> usize {
    let key = crate::stmt_dag::stmt_key(stmt);
    if let Some(cached) = memo.get(&key) {
        return *cached;
    }
    let answer = stmt_contains_goto_label_uncached(stmt, label, memo);
    memo.insert(key, answer);
    answer
}

fn stmt_contains_goto_label_uncached(
    stmt: &PreHirStmt,
    label: &str,
    memo: &mut crate::stmt_dag::StmtMemo<usize>,
) -> usize {
    match stmt {
        PreHirStmt::Goto(target) => usize::from(target == label),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            then_body
                .iter()
                .map(|stmt| stmt_contains_goto_label_memo(stmt, label, memo))
                .sum::<usize>()
                + else_body
                    .iter()
                    .map(|stmt| stmt_contains_goto_label_memo(stmt, label, memo))
                    .sum::<usize>()
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => body
            .iter()
            .map(|stmt| stmt_contains_goto_label_memo(stmt, label, memo))
            .sum(),
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .map(|case| {
                    case.body
                        .iter()
                        .map(|stmt| stmt_contains_goto_label_memo(stmt, label, memo))
                        .sum::<usize>()
                })
                .sum::<usize>()
                + default
                    .iter()
                    .map(|stmt| stmt_contains_goto_label_memo(stmt, label, memo))
                    .sum::<usize>()
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => 0,
    }
}

pub fn surviving_label_refs_after_guarded_tail_promotion(
    body: &[PreHirStmt],
    middle: &[PreHirStmt],
    if_idx: usize,
    label_idx: usize,
    label: &str,
) -> (usize, usize) {
    let outside_refs: usize = body
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx < if_idx || *idx > label_idx)
        .map(|(_, stmt)| stmt_contains_goto_label(stmt, label))
        .sum();
    let middle_refs: usize = middle
        .iter()
        .map(|stmt| stmt_contains_goto_label(stmt, label))
        .sum();
    (outside_refs, middle_refs)
}

pub fn top_level_label_definition_count(body: &[PreHirStmt], label: &str) -> usize {
    body.iter()
        .filter(|stmt| matches!(stmt, PreHirStmt::Label(candidate) if candidate == label))
        .count()
}
