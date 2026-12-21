//! Pure HIR helpers for guarded-tail canonicalize / execution free-fn owners.
//! Extracted from PreviewBuilder pure methods (no host state).

#![allow(clippy::all)]
#![allow(dead_code)]

use super::body_index::{GuardedTailBodyIndex, sites_within};
use super::types::*;
use crate::HashMap;
use crate::HashSet;
use crate::cleanup::{
    collect_referenced_label_counts, has_non_ignorable_payload, has_top_level_label,
    is_ignorable_discovery_stmt, single_goto_target, trim_ignorable_stmt_bounds,
};
use crate::guarded_tail_pure::{
    count_var_defs_stmt, count_var_reads_expr, count_var_reads_lvalue, count_var_reads_stmt,
    expr_contains_var, lvalue_contains_var, replace_var_in_expr, replace_var_in_lvalue,
    replace_var_in_stmt, slice_defines_var, slice_reads_var, stmt_defines_var, stmt_reads_var,
};
use crate::regions::{
    BlockGraphLegalityReason, BlockGraphRegionKind, BlockGraphRegionProof, EmitReadyDecision,
    RegionKind, RegionLegality, RegionRejectionReason,
};
use fission_midend_core::ir::{NirBindingOrigin, NirType};
use fission_midend_prehir::util::{negate_expr, simplify_logical_expr, strip_casts};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp};

pub fn guarded_tail_diag_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_GUARDED_TAIL_DIAG").is_some())
}

pub fn apply_guarded_tail_replacement_read(
    stmt: &mut PreHirStmt,
    merge: &GuardedTailSyntheticMerge,
) {
    let replacement_expr = PreHirExpr::Var(merge.replacement_target.clone());
    replace_var_in_stmt(stmt, &merge.binding_name, &replacement_expr);
}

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

fn collect_stmt_goto_counts_memo<'a>(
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

pub fn collect_guarded_tail_candidate_reads(
    body: &[PreHirStmt],
    middle: &[PreHirStmt],
    if_idx: usize,
    label_idx: usize,
    label: &str,
) -> Vec<GuardedTailReplacementRead> {
    let mut reads = Vec::new();
    for (stmt_idx, stmt) in body.iter().enumerate() {
        if stmt_idx >= if_idx && stmt_idx <= label_idx {
            continue;
        }
        let ref_count = stmt_contains_goto_label(stmt, label);
        for _ in 0..ref_count {
            reads.push(GuardedTailReplacementRead {
                stmt_idx,
                kind: GuardedTailReadKind::ExternalForwardGoto,
            });
        }
    }
    for (stmt_idx, stmt) in middle.iter().enumerate() {
        let ref_count = stmt_contains_goto_label(stmt, label);
        for _ in 0..ref_count {
            reads.push(GuardedTailReplacementRead {
                stmt_idx,
                kind: GuardedTailReadKind::MiddleGoto,
            });
        }
    }
    reads
}

pub fn condition_matches_assumption(
    expr: &PreHirExpr,
    assumption: &ConditionAssumption,
) -> Option<bool> {
    if expr == &assumption.expr {
        return Some(assumption.value);
    }
    if let PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: inner,
        ..
    } = expr
        && inner.as_ref() == &assumption.expr
    {
        return Some(!assumption.value);
    }
    if let PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: inner,
        ..
    } = &assumption.expr
        && inner.as_ref() == expr
    {
        return Some(!assumption.value);
    }
    None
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

pub fn evaluate_condition_assumptions(
    expr: &PreHirExpr,
    assumptions: &[ConditionAssumption],
) -> Option<bool> {
    assumptions
        .iter()
        .find_map(|assumption| condition_matches_assumption(expr, assumption))
}

/// Drop every assumption that running `stmts` can falsify.
///
/// An assumption is a fact about the *value* of a condition at one program
/// point, recorded as the condition's text. It stops being a fact once a
/// variable the text names is assigned, or, when the text reads memory, once
/// a statement that may write memory runs. Matching later text against it
/// without this answers about a value that no longer exists.
fn retain_assumptions_across(assumptions: &mut Vec<ConditionAssumption>, stmts: &[PreHirStmt]) {
    if assumptions.is_empty() {
        return;
    }
    assumptions.retain(|assumption| {
        let names = crate::guarded_tail_pure::expr_var_names(&assumption.expr);
        let reads_memory = expr_reads_memory(&assumption.expr);
        stmts.iter().all(|stmt| {
            !names.iter().any(|name| stmt_defines_var(stmt, name))
                && !(reads_memory && stmt_may_write_memory(stmt))
        })
    });
}

fn expr_reads_memory(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
        PreHirExpr::Load { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::Call { .. } => true,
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
    }
}

/// Whether `stmt` can change memory. Compound statements answer `true`
/// without looking inside: the caller only asks about assumptions that read
/// memory, which are rare, and a wrong `false` here would keep a stale fact.
fn stmt_may_write_memory(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, PreHirLValue::Var(_)) || expr_reads_memory(rhs)
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            false
        }
        PreHirStmt::Return(_, _) => false,
        _ => true,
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

pub fn find_guarded_tail_preexisting_source(
    body: &[PreHirStmt],
    if_idx: usize,
    binding_name: &str,
) -> Option<PreHirExpr> {
    for stmt in body[..if_idx].iter().rev() {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if name == binding_name && expr_is_pure_value(rhs) => {
                return Some(rhs.clone());
            }
            PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue
            | PreHirStmt::If { .. }
            | PreHirStmt::Switch { .. }
            | PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. } => return None,
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Block(_) => {}
        }
    }
    None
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

pub fn flatten_guarded_tail_segment(segment: &[PreHirStmt], out: &mut Vec<PreHirStmt>) {
    for stmt in segment {
        match stmt {
            PreHirStmt::Block(body) => flatten_guarded_tail_segment(body, out),
            other => out.push(other.clone()),
        }
    }
}

pub fn goto_ref_counts(body: &[PreHirStmt]) -> HashMap<String, usize> {
    let mut out = HashMap::default();
    for stmt in body {
        count_goto_refs_in_stmt(stmt, &mut out);
    }
    out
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

pub fn local_goto_positions_by_label(body: &[PreHirStmt]) -> HashMap<String, Vec<usize>> {
    let mut refs = HashMap::default();
    for (idx, stmt) in body.iter().enumerate() {
        if let PreHirStmt::Goto(label) = stmt {
            refs.entry(label.clone()).or_insert_with(Vec::new).push(idx);
        }
    }
    refs
}

pub fn middle_is_join_label_only_glue(middle: &[PreHirStmt], label: &str) -> bool {
    middle.iter().all(|stmt| {
        is_ignorable_discovery_stmt(stmt)
            || matches!(stmt, PreHirStmt::Goto(target) if target == label)
    })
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

pub fn resolve_guarded_tail_else_source(
    body: &[PreHirStmt],
    if_idx: usize,
    binding_name: &str,
    cache: &mut GuardedTailReplacementCache,
) -> Option<PreHirExpr> {
    if let Some(expr) = cache.else_sources.get(binding_name) {
        return Some(expr.clone());
    }
    let expr = find_guarded_tail_preexisting_source(body, if_idx, binding_name)?;
    cache
        .else_sources
        .insert(binding_name.to_string(), expr.clone());
    Some(expr)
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

/// How much a guarded-tail rewrite may copy before it stops.
///
/// Most rewrites copy nothing: one pass over the input. The exception is a rung
/// whose skipped span can leave for the join, where the continuation has to
/// exist once for the paths that fall into the label and once for the paths
/// that do not. Rungs of that kind nest: each one copies the rungs after it,
/// so a ladder of them copies 2^n times. Past this budget the rewrite is
/// abandoned and reports unresolved join references, so the promotion is
/// rejected (the jumps stay) rather than printed 2^n times.
///
/// Counted in statements copied, which depends on the input alone: the same
/// function stops at the same point on any machine.
struct RewriteBudget {
    copied: usize,
    limit: usize,
    exhausted: bool,
}

impl RewriteBudget {
    /// Copies allowed per input statement, on top of the floor.
    const COPY_FACTOR: usize = 4;
    const COPY_FLOOR: usize = 128;

    fn for_input(stmts: &[PreHirStmt]) -> Self {
        Self {
            copied: 0,
            limit: crate::stmt_dag::expanded_stmt_count(stmts)
                .saturating_mul(Self::COPY_FACTOR)
                .saturating_add(Self::COPY_FLOOR),
            exhausted: false,
        }
    }

    /// Records `count` copied statements; false once the budget is spent.
    fn charge(&mut self, count: usize) -> bool {
        self.copied = self.copied.saturating_add(count);
        if self.copied > self.limit {
            self.exhausted = true;
        }
        !self.exhausted
    }
}

pub fn rewrite_guarded_tail_sequence(
    stmts: &[PreHirStmt],
    join_label: &str,
    assumptions: &[ConditionAssumption],
) -> GuardedTailRewriteResult {
    let mut budget = RewriteBudget::for_input(stmts);
    let rewritten = rewrite_sequence_budgeted(stmts, join_label, assumptions, &mut budget);
    if budget.exhausted {
        // The input still jumps to the join, and says so.
        let unresolved_join_refs = stmts
            .iter()
            .map(|stmt| stmt_contains_goto_label(stmt, join_label))
            .sum::<usize>()
            .max(1);
        return GuardedTailRewriteResult {
            stmts: stmts.to_vec(),
            exits_to_join: false,
            exits_on_some_paths: false,
            unresolved_join_refs,
        };
    }
    rewritten
}

fn rewrite_sequence_budgeted(
    stmts: &[PreHirStmt],
    join_label: &str,
    incoming_assumptions: &[ConditionAssumption],
    budget: &mut RewriteBudget,
) -> GuardedTailRewriteResult {
    // What is known about a condition holds only until something it reads is
    // written. `if (v == 0) goto J; v = f(); if (v != 0) ...` tests two
    // different values of `v`: the second test must stay, whatever the first
    // one said.
    let mut assumptions: Vec<ConditionAssumption> = incoming_assumptions.to_vec();
    let mut out = Vec::with_capacity(stmts.len());
    let mut idx = 0usize;
    // Some path through `out` jumped to the join, and the rest did not.
    let mut exits_on_some_paths = false;
    while idx < stmts.len() {
        if budget.exhausted {
            break;
        }
        // A jump to the join was rewritten into running off the end of the
        // statements that held it. That is the join only if nothing comes
        // after them; if something does, it would also run on the paths that
        // jumped. Moving it into the paths that did not jump is a copy per
        // arm, which is what the ladder budget above exists to stop, so a
        // sequence that needs it is left as it was and its gotos stay.
        let something_follows = idx + 1 < stmts.len();
        match &stmts[idx] {
            PreHirStmt::Goto(target) if target == join_label => {
                return GuardedTailRewriteResult {
                    stmts: out,
                    exits_to_join: true,
                    exits_on_some_paths: false,
                    unresolved_join_refs: 0,
                };
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                origin,
                ..
            } => {
                if let Some((branch_label, branch_when_true)) =
                    local_forward_branch_target(then_body, else_body)
                    && branch_label != join_label
                    && let Some(label_pos) = (idx + 1..stmts.len()).find(|pos| {
                        matches!(
                            stmts.get(*pos),
                            Some(PreHirStmt::Label(candidate)) if candidate == &branch_label
                        )
                    })
                {
                    // `if (c) goto L; SKIPPED; L: REST`. Every path through
                    // SKIPPED that does not leave by its own jump falls into
                    // `L`, so REST is the continuation of *both* outcomes of
                    // `c`, exactly as it is in the input: one copy.
                    //
                    // This used to emit `if (c) { REST } else { SKIPPED; REST }`.
                    // REST holds every later rung of the same ladder, so each
                    // rung doubled it: a 16-rung `if (a && b && c) return k;`
                    // chain printed to 240,000 lines. The second copy was also
                    // rewritten under the assumption `c == branch_when_true`,
                    // which is false on the path that reaches it.
                    let skipped = &stmts[idx + 1..label_pos];
                    let rest = &stmts[label_pos + 1..];
                    let mut skipped_assumptions = assumptions.clone();
                    skipped_assumptions.push(ConditionAssumption {
                        expr: cond.clone(),
                        value: !branch_when_true,
                    });
                    let skipped_reaches_join = skipped
                        .iter()
                        .any(|stmt| stmt_contains_goto_label(stmt, join_label) > 0);
                    if !skipped_reaches_join {
                        let skipped_rewritten = rewrite_sequence_budgeted(
                            skipped,
                            join_label,
                            &skipped_assumptions,
                            budget,
                        );
                        let guard = if branch_when_true {
                            negate_expr(cond.clone())
                        } else {
                            cond.clone()
                        };
                        if !skipped_rewritten.stmts.is_empty() {
                            out.push(PreHirStmt::If {
                                origin: *origin,
                                cond: guard,
                                then_body: std::rc::Rc::new(skipped_rewritten.stmts),
                                else_body: std::rc::Rc::new(Vec::new()),
                            });
                        } else if !expr_is_pure_value(cond) {
                            out.push(PreHirStmt::Expr(cond.clone(), Default::default()));
                        }
                        // A jump to `L` from inside SKIPPED was not this
                        // branch's to resolve; it still needs its label.
                        if out
                            .iter()
                            .chain(rest.iter())
                            .any(|stmt| stmt_contains_goto_label(stmt, &branch_label) > 0)
                        {
                            out.push(PreHirStmt::Label(branch_label));
                        }
                        retain_assumptions_across(&mut assumptions, &stmts[idx..label_pos]);
                        idx = label_pos + 1;
                        continue;
                    }

                    // SKIPPED can leave for the join. REST must then run only
                    // on SKIPPED's paths that fall into `L`, which only a
                    // rewrite of SKIPPED and REST as one sequence places
                    // correctly: appending REST after a rewritten SKIPPED ran
                    // it on the paths that had already left.
                    // REST is rewritten for each of the two outcomes below.
                    if !budget.charge(crate::stmt_dag::expanded_stmt_count(rest)) {
                        break;
                    }
                    let mut target_assumptions = assumptions.clone();
                    target_assumptions.push(ConditionAssumption {
                        expr: cond.clone(),
                        value: branch_when_true,
                    });
                    let target_rewritten =
                        rewrite_sequence_budgeted(rest, join_label, &target_assumptions, budget);
                    let mut fallthrough_seq = skipped.to_vec();
                    fallthrough_seq.push(PreHirStmt::Label(branch_label));
                    fallthrough_seq.extend_from_slice(rest);
                    let fallthrough_rewritten = rewrite_sequence_budgeted(
                        &fallthrough_seq,
                        join_label,
                        &skipped_assumptions,
                        budget,
                    );
                    let (then_result, then_exits, else_result, else_exits) = if branch_when_true {
                        (
                            target_rewritten.stmts,
                            target_rewritten.exits_to_join,
                            fallthrough_rewritten.stmts,
                            fallthrough_rewritten.exits_to_join,
                        )
                    } else {
                        (
                            fallthrough_rewritten.stmts,
                            fallthrough_rewritten.exits_to_join,
                            target_rewritten.stmts,
                            target_rewritten.exits_to_join,
                        )
                    };

                    out.push(PreHirStmt::If {
                        origin: *origin,
                        cond: cond.clone(),
                        then_body: std::rc::Rc::new(then_result),
                        else_body: std::rc::Rc::new(else_result),
                    });
                    let some_exit = target_rewritten.exits_on_some_paths
                        || fallthrough_rewritten.exits_on_some_paths;
                    return GuardedTailRewriteResult {
                        stmts: out,
                        exits_to_join: then_exits && else_exits,
                        exits_on_some_paths: !(then_exits && else_exits)
                            && (then_exits || else_exits || some_exit),
                        unresolved_join_refs: target_rewritten.unresolved_join_refs
                            + fallthrough_rewritten.unresolved_join_refs,
                    };
                }

                if let Some(value) = evaluate_condition_assumptions(cond, &assumptions) {
                    let mut next_assumptions = assumptions.clone();
                    next_assumptions.push(ConditionAssumption {
                        expr: cond.clone(),
                        value,
                    });
                    let chosen = if value { then_body } else { else_body };
                    let rewritten =
                        rewrite_sequence_budgeted(chosen, join_label, &next_assumptions, budget);
                    out.extend(rewritten.stmts);
                    if rewritten.exits_to_join {
                        return GuardedTailRewriteResult {
                            stmts: out,
                            exits_to_join: true,
                            exits_on_some_paths: false,
                            unresolved_join_refs: rewritten.unresolved_join_refs,
                        };
                    }
                    if rewritten.exits_on_some_paths {
                        if something_follows {
                            budget.exhausted = true;
                            break;
                        }
                        exits_on_some_paths = true;
                    }
                    retain_assumptions_across(&mut assumptions, &stmts[idx..idx + 1]);
                    idx += 1;
                    continue;
                }

                let mut then_assumptions = assumptions.clone();
                then_assumptions.push(ConditionAssumption {
                    expr: cond.clone(),
                    value: true,
                });
                let then_rewritten =
                    rewrite_sequence_budgeted(then_body, join_label, &then_assumptions, budget);
                let mut else_assumptions = assumptions.clone();
                else_assumptions.push(ConditionAssumption {
                    expr: cond.clone(),
                    value: false,
                });
                let else_rewritten =
                    rewrite_sequence_budgeted(else_body, join_label, &else_assumptions, budget);

                if then_rewritten.exits_to_join || else_rewritten.exits_to_join {
                    // The arms may have written what an assumption reads.
                    let mut rest_assumptions = assumptions.clone();
                    retain_assumptions_across(&mut rest_assumptions, &stmts[idx..idx + 1]);
                    let rest = rewrite_sequence_budgeted(
                        &stmts[idx + 1..],
                        join_label,
                        &rest_assumptions,
                        budget,
                    );
                    if then_rewritten.exits_to_join && else_rewritten.exits_to_join {
                        out.push(PreHirStmt::If {
                            origin: *origin,
                            cond: cond.clone(),
                            then_body: std::rc::Rc::new(then_rewritten.stmts),
                            else_body: std::rc::Rc::new(else_rewritten.stmts),
                        });
                        return GuardedTailRewriteResult {
                            stmts: out,
                            exits_to_join: true,
                            exits_on_some_paths: false,
                            unresolved_join_refs: then_rewritten.unresolved_join_refs
                                + else_rewritten.unresolved_join_refs
                                + rest.unresolved_join_refs,
                        };
                    }

                    let continuing = if then_rewritten.exits_to_join {
                        &else_rewritten
                    } else {
                        &then_rewritten
                    };
                    if continuing.exits_on_some_paths && something_follows {
                        budget.exhausted = true;
                        break;
                    }
                    if then_rewritten.exits_to_join {
                        let mut continue_body = else_rewritten.stmts;
                        continue_body.extend(rest.stmts);
                        out.push(PreHirStmt::If {
                            origin: *origin,
                            cond: cond.clone(),
                            then_body: std::rc::Rc::new(then_rewritten.stmts),
                            else_body: std::rc::Rc::new(continue_body),
                        });
                    } else {
                        let mut continue_body = then_rewritten.stmts;
                        continue_body.extend(rest.stmts);
                        out.push(PreHirStmt::If {
                            origin: *origin,
                            cond: cond.clone(),
                            then_body: std::rc::Rc::new(continue_body),
                            else_body: std::rc::Rc::new(else_rewritten.stmts),
                        });
                    }
                    return GuardedTailRewriteResult {
                        stmts: out,
                        exits_to_join: false,
                        // One arm jumped and the other did not.
                        exits_on_some_paths: true,
                        unresolved_join_refs: then_rewritten.unresolved_join_refs
                            + else_rewritten.unresolved_join_refs
                            + rest.unresolved_join_refs,
                    };
                }

                if then_rewritten.exits_on_some_paths || else_rewritten.exits_on_some_paths {
                    if something_follows {
                        budget.exhausted = true;
                        break;
                    }
                    exits_on_some_paths = true;
                }
                out.push(PreHirStmt::If {
                    origin: *origin,
                    cond: cond.clone(),
                    then_body: std::rc::Rc::new(then_rewritten.stmts),
                    else_body: std::rc::Rc::new(else_rewritten.stmts),
                });
            }
            PreHirStmt::Goto(target) => {
                out.push(PreHirStmt::Goto(target.clone()));
            }
            PreHirStmt::Block(inner) => {
                let rewritten = rewrite_sequence_budgeted(inner, join_label, &assumptions, budget);
                out.push(PreHirStmt::Block(std::rc::Rc::new(rewritten.stmts)));
                if rewritten.exits_to_join {
                    return GuardedTailRewriteResult {
                        stmts: out,
                        exits_to_join: true,
                        exits_on_some_paths: false,
                        unresolved_join_refs: rewritten.unresolved_join_refs,
                    };
                }
                if rewritten.exits_on_some_paths {
                    if something_follows {
                        budget.exhausted = true;
                        break;
                    }
                    exits_on_some_paths = true;
                }
            }
            stmt => out.push(stmt.clone()),
        }
        retain_assumptions_across(&mut assumptions, &stmts[idx..idx + 1]);
        idx += 1;
    }

    let unresolved_join_refs = out
        .iter()
        .map(|stmt| stmt_contains_goto_label(stmt, join_label))
        .sum();
    GuardedTailRewriteResult {
        stmts: out,
        exits_to_join: false,
        exits_on_some_paths,
        unresolved_join_refs,
    }
}

pub fn statement_sequence_always_terminates(stmts: &[PreHirStmt]) -> bool {
    for stmt in stmts {
        if stmt_always_terminates(stmt) {
            return true;
        }
    }
    false
}

pub fn stmt_always_terminates(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Return(_, _) | PreHirStmt::Break | PreHirStmt::Continue => true,
        PreHirStmt::Block(inner) => statement_sequence_always_terminates(inner),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            statement_sequence_always_terminates(then_body)
                && statement_sequence_always_terminates(else_body)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .all(|case| statement_sequence_always_terminates(&case.body))
                && statement_sequence_always_terminates(default)
        }
        _ => false,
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

pub fn top_level_label_definition_count(body: &[PreHirStmt], label: &str) -> usize {
    body.iter()
        .filter(|stmt| matches!(stmt, PreHirStmt::Label(candidate) if candidate == label))
        .count()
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

#[cfg(test)]
mod read_kind_index_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_string()),
            rhs,
        }
    }

    /// The index must answer exactly what the per-name walk answers, for every
    /// name in the statement -- including the ones it does *not* read.
    fn agrees(stmt: &PreHirStmt, names: &[&str]) {
        let mut indexed = HashMap::default();
        collect_stmt_read_kinds(stmt, &mut indexed);
        for name in names {
            assert_eq!(
                classify_stmt_read_kind(stmt, name),
                indexed.get(*name).copied(),
                "disagreement on {name} in {stmt:?}"
            );
        }
    }

    #[test]
    fn assign_rhs_beats_lhs_deref_the_way_find_map_does() {
        // `a` is in both the rhs and the lhs pointer: `find_map` checks rhs
        // first, so AssignRhs must win over NestedExpr.
        let stmt = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(var("a")),
                ty: NirType::Unknown,
            },
            rhs: var("a"),
        };
        agrees(&stmt, &["a", "b"]);
        assert_eq!(
            classify_stmt_read_kind(&stmt, "a"),
            Some(GuardedTailReadKind::AssignRhs)
        );
    }

    #[test]
    fn if_condition_beats_a_read_in_the_body() {
        let stmt = PreHirStmt::If {
            origin: Default::default(),
            cond: var("a"),
            then_body: std::rc::Rc::new(vec![assign("t", var("a"))]),
            else_body: std::rc::Rc::new(Vec::new()),
        };
        agrees(&stmt, &["a", "t", "z"]);
        assert_eq!(
            classify_stmt_read_kind(&stmt, "a"),
            Some(GuardedTailReadKind::ConditionExpr)
        );
    }

    #[test]
    fn do_while_body_beats_its_condition() {
        let stmt = PreHirStmt::DoWhile {
            origin: Default::default(),
            body: std::rc::Rc::new(vec![assign("t", var("a"))]),
            cond: var("a"),
        };
        agrees(&stmt, &["a", "t"]);
        assert_eq!(
            classify_stmt_read_kind(&stmt, "a"),
            Some(GuardedTailReadKind::AssignRhs)
        );
    }

    #[test]
    fn call_args_and_plain_expr_keep_their_distinct_kinds() {
        let call = PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "f".to_string(),
                args: vec![var("a")],
                ty: NirType::Unknown,
            },
            Default::default(),
        );
        agrees(&call, &["a", "f"]);
        assert_eq!(
            classify_stmt_read_kind(&call, "a"),
            Some(GuardedTailReadKind::CallArg)
        );
        let plain = PreHirStmt::Expr(var("a"), Default::default());
        agrees(&plain, &["a"]);
        assert_eq!(
            classify_stmt_read_kind(&plain, "a"),
            Some(GuardedTailReadKind::NestedExpr)
        );
    }

    #[test]
    fn nothing_read_reports_nothing() {
        let stmt = PreHirStmt::Goto("L".to_string());
        agrees(&stmt, &["a", "L"]);
    }
}

#[cfg(test)]
mod rewrite_sequence_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn call(name: &str) -> PreHirStmt {
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: name.to_string(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        )
    }

    fn if_goto(cond: &str, label: &str) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var(cond.to_string()),
            then_body: std::rc::Rc::new(vec![PreHirStmt::Goto(label.to_string())]),
            else_body: std::rc::Rc::new(Vec::new()),
        }
    }

    fn label(name: &str) -> PreHirStmt {
        PreHirStmt::Label(name.to_string())
    }

    fn goto(name: &str) -> PreHirStmt {
        PreHirStmt::Goto(name.to_string())
    }

    const JOIN: &str = "join";

    /// Calls made by a flat goto program run from its first statement until it
    /// reaches `JOIN` (or its end), with every condition variable in `truthy`
    /// true and every other one false.
    fn run_flat(stmts: &[PreHirStmt], truthy: &HashSet<String>) -> Vec<String> {
        let mut calls = Vec::new();
        let mut pc = 0usize;
        let mut steps = 0usize;
        while pc < stmts.len() {
            steps += 1;
            assert!(steps < 10_000, "flat program does not terminate");
            let jump = match &stmts[pc] {
                PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) => {
                    calls.push(target.clone());
                    None
                }
                PreHirStmt::If {
                    cond: PreHirExpr::Var(c),
                    then_body,
                    ..
                } if truthy.contains(c) => match then_body.as_slice() {
                    [PreHirStmt::Goto(target)] => Some(target.clone()),
                    _ => unreachable!("flat programs here only branch by goto"),
                },
                PreHirStmt::Goto(target) => Some(target.clone()),
                _ => None,
            };
            match jump {
                Some(target) if target == JOIN => break,
                Some(target) => {
                    pc = stmts
                        .iter()
                        .position(|s| matches!(s, PreHirStmt::Label(l) if *l == target))
                        .expect("jump target exists");
                }
                None => pc += 1,
            }
        }
        calls
    }

    /// Same, for a rewritten sequence: falling off its end is reaching the
    /// join, and it must not jump anywhere else.
    fn run_structured(stmts: &[PreHirStmt], truthy: &HashSet<String>, calls: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) => calls.push(target.clone()),
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let value = match cond {
                        PreHirExpr::Var(c) => truthy.contains(c),
                        PreHirExpr::Unary {
                            op: PreHirUnaryOp::Not,
                            expr,
                            ..
                        } => match expr.as_ref() {
                            PreHirExpr::Var(c) => !truthy.contains(c),
                            other => panic!("unexpected condition {other:?}"),
                        },
                        other => panic!("unexpected condition {other:?}"),
                    };
                    let arm = if value { then_body } else { else_body };
                    run_structured(arm, truthy, calls);
                }
                PreHirStmt::Label(_) => {}
                PreHirStmt::Block(inner) => run_structured(inner, truthy, calls),
                other => panic!("rewritten sequence still jumps: {other:?}"),
            }
        }
    }

    fn assert_same_program(stmts: &[PreHirStmt], conds: &[&str]) -> GuardedTailRewriteResult {
        let rewritten = rewrite_guarded_tail_sequence(stmts, JOIN, &[]);
        for mask in 0u32..(1 << conds.len()) {
            let truthy: HashSet<String> = conds
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, c)| c.to_string())
                .collect();
            let mut got = Vec::new();
            run_structured(&rewritten.stmts, &truthy, &mut got);
            assert_eq!(
                got,
                run_flat(stmts, &truthy),
                "different calls with {truthy:?} true"
            );
        }
        rewritten
    }

    /// Calls a nested program makes, run in source order until it jumps to
    /// `JOIN` (`true`) or runs off its end (`false`).
    fn run_nested(stmts: &[PreHirStmt], truthy: &HashSet<String>, calls: &mut Vec<String>) -> bool {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) => calls.push(target.clone()),
                PreHirStmt::Goto(target) if target == JOIN => return true,
                PreHirStmt::If {
                    cond: PreHirExpr::Var(c),
                    then_body,
                    else_body,
                    ..
                } => {
                    let arm = if truthy.contains(c) {
                        then_body
                    } else {
                        else_body
                    };
                    if run_nested(arm, truthy, calls) {
                        return true;
                    }
                }
                PreHirStmt::Block(inner) => {
                    if run_nested(inner, truthy, calls) {
                        return true;
                    }
                }
                other => panic!("unexpected statement in a nested program: {other:?}"),
            }
        }
        false
    }

    /// The rewrite of a nested program makes the calls the program makes, on
    /// every combination of its conditions.
    fn assert_same_nested_program(
        stmts: &[PreHirStmt],
        conds: &[&str],
    ) -> GuardedTailRewriteResult {
        let rewritten = rewrite_guarded_tail_sequence(stmts, JOIN, &[]);
        if rewritten.unresolved_join_refs > 0 {
            // Declined: the sequence comes back as it was, jumps and all.
            assert_eq!(
                rewritten.stmts, stmts,
                "a declined rewrite changed the input"
            );
            return rewritten;
        }
        for mask in 0u32..(1 << conds.len()) {
            let truthy: HashSet<String> = conds
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, c)| c.to_string())
                .collect();
            let mut expected = Vec::new();
            run_nested(stmts, &truthy, &mut expected);
            let mut got = Vec::new();
            run_structured(&rewritten.stmts, &truthy, &mut got);
            assert_eq!(
                got, expected,
                "different calls with {truthy:?} true; rewritten to {:?}",
                rewritten.stmts
            );
        }
        rewritten
    }

    fn if_then(cond: &str, then_body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var(cond.to_string()),
            then_body: std::rc::Rc::new(then_body),
            else_body: std::rc::Rc::new(Vec::new()),
        }
    }

    /// A jump to the join from inside an arm skips what follows the arm. The
    /// rewrite ends the arm where the jump was, so what follows the arm has
    /// to move into the paths that did not jump: left in place it ran after a
    /// jump as well.
    #[test]
    fn a_join_jump_inside_an_arm_still_skips_what_follows_the_arm() {
        let stmts = vec![if_then("c2", vec![if_goto("c3", JOIN)]), call("after")];
        let rewritten = assert_same_nested_program(&stmts, &["c2", "c3"]);
        assert!(
            rewritten.unresolved_join_refs > 0,
            "the jump stays rather than the statement after the arm running on it"
        );
    }

    #[test]
    fn a_join_jump_inside_a_block_still_skips_what_follows_the_block() {
        let stmts = vec![
            PreHirStmt::Block(std::rc::Rc::new(vec![if_goto("c1", JOIN)])),
            call("after"),
        ];
        let rewritten = assert_same_nested_program(&stmts, &["c1"]);
        assert!(rewritten.unresolved_join_refs > 0);
    }

    /// The same jump with nothing after the arm is the end of the sequence,
    /// which is the join, and needs no goto.
    #[test]
    fn a_join_jump_inside_an_arm_at_the_end_of_the_sequence_is_resolved() {
        let stmts = vec![
            call("before"),
            if_then("c2", vec![if_goto("c3", JOIN), call("inner")]),
        ];
        let rewritten = assert_same_nested_program(&stmts, &["c2", "c3"]);
        assert_eq!(rewritten.unresolved_join_refs, 0);
    }

    /// `if (cK) goto LK; aK(); LK:` repeated: each rung's skipped call runs
    /// only when its own test fails, and every later rung runs either way.
    fn skip_ladder(rungs: usize) -> (Vec<PreHirStmt>, Vec<String>) {
        let mut stmts = Vec::new();
        let mut conds = Vec::new();
        for k in 0..rungs {
            conds.push(format!("c{k}"));
            stmts.push(if_goto(&format!("c{k}"), &format!("L{k}")));
            stmts.push(call(&format!("a{k}")));
            stmts.push(label(&format!("L{k}")));
        }
        stmts.push(call("tail"));
        stmts.push(goto(JOIN));
        (stmts, conds)
    }

    /// `if (cK) goto LK; if (dK) goto join; aK(); LK:` repeated: every rung's
    /// skipped span can leave for the join.
    fn exiting_skip_ladder(rungs: usize) -> (Vec<PreHirStmt>, Vec<String>) {
        let mut stmts = Vec::new();
        let mut conds = Vec::new();
        for k in 0..rungs {
            conds.push(format!("c{k}"));
            conds.push(format!("d{k}"));
            stmts.push(if_goto(&format!("c{k}"), &format!("L{k}")));
            stmts.push(if_goto(&format!("d{k}"), JOIN));
            stmts.push(call(&format!("a{k}")));
            stmts.push(label(&format!("L{k}")));
        }
        stmts.push(call("tail"));
        stmts.push(goto(JOIN));
        (stmts, conds)
    }

    #[test]
    fn a_short_exiting_ladder_still_keeps_every_path() {
        let (stmts, conds) = exiting_skip_ladder(3);
        let conds: Vec<&str> = conds.iter().map(String::as_str).collect();
        let rewritten = assert_same_program(&stmts, &conds);
        assert_eq!(rewritten.unresolved_join_refs, 0);
    }

    #[test]
    fn a_long_exiting_ladder_is_abandoned_not_copied_2_to_the_n_times() {
        // Each rung's skipped span can leave for the join, so the rungs after
        // it are rewritten once per outcome: 5,116 statements from 42 at ten
        // rungs, doubling every rung after. forty rungs would not fit in memory.
        let (stmts, _) = exiting_skip_ladder(16);
        let rewritten = rewrite_guarded_tail_sequence(&stmts, JOIN, &[]);
        let before = crate::stmt_dag::expanded_stmt_count(&stmts);
        let after = crate::stmt_dag::expanded_stmt_count(&rewritten.stmts);
        assert!(
            after <= before,
            "{before} input statements printed as {after}"
        );
        // Abandoned means the jumps are still there and the caller can tell.
        assert!(rewritten.unresolved_join_refs > 0);
        assert!(!rewritten.exits_to_join);
        assert_eq!(rewritten.stmts, stmts);
    }

    #[test]
    fn skip_ladder_keeps_every_path() {
        let (stmts, conds) = skip_ladder(5);
        let conds: Vec<&str> = conds.iter().map(String::as_str).collect();
        let rewritten = assert_same_program(&stmts, &conds);
        assert!(rewritten.exits_to_join);
    }

    #[test]
    fn skip_ladder_prints_each_rung_once() {
        // A rung used to be rewritten as `if (c) { REST } else { a(); REST }`,
        // which doubles REST at every rung: 2^16 copies of `tail()` here.
        let (stmts, _) = skip_ladder(16);
        let rewritten = rewrite_guarded_tail_sequence(&stmts, JOIN, &[]);
        let expanded = crate::stmt_dag::expanded_stmt_count(&rewritten.stmts);
        assert!(
            expanded <= stmts.len(),
            "{} input statements printed as {expanded}",
            stmts.len()
        );
    }

    #[test]
    fn rest_does_not_run_on_a_skipped_path_that_left_for_the_join() {
        // if (c) goto L; if (d) goto join; x(); L: y(); goto join;
        // With c false and d true the program leaves before `y()`.
        let stmts = vec![
            if_goto("c", "L"),
            if_goto("d", JOIN),
            call("x"),
            label("L"),
            call("y"),
            goto(JOIN),
        ];
        assert_same_program(&stmts, &["c", "d"]);
    }

    #[test]
    fn a_jump_to_the_label_from_inside_the_skipped_span_keeps_its_label() {
        // if (c) goto L; if (d) goto L; x(); L: y(); goto join;
        let stmts = vec![
            if_goto("c", "L"),
            if_goto("d", "L"),
            call("x"),
            label("L"),
            call("y"),
            goto(JOIN),
        ];
        let rewritten = rewrite_guarded_tail_sequence(&stmts, JOIN, &[]);
        let gotos_to_l: usize = rewritten
            .stmts
            .iter()
            .map(|s| stmt_contains_goto_label(s, "L"))
            .sum();
        // `if (d) goto L` is not this rewrite's to resolve: it stays a jump.
        assert_eq!(gotos_to_l, 1, "{:?}", rewritten.stmts);
        assert!(
            rewritten
                .stmts
                .iter()
                .any(|s| matches!(s, PreHirStmt::Label(l) if l == "L")),
            "a surviving `goto L` needs its label: {:?}",
            rewritten.stmts
        );
    }

    #[test]
    fn label_ref_sites_matches_individual_classification_on_shared_dag() {
        let shared_branch = std::rc::Rc::new(vec![goto("L_end")]);
        let stmts = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("c".to_string()),
                then_body: std::rc::Rc::clone(&shared_branch),
                else_body: shared_branch,
            },
            label("L_end"),
            goto("L_end"),
        ];
        let sites = label_ref_sites(&stmts);
        assert_eq!(
            classify_alias_ref_sites_indexed(&sites, 1, "L_end"),
            classify_alias_ref_sites(&stmts, 1, "L_end")
        );
    }
}

#[cfg(test)]
mod terminal_tail_exit_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn constant(value: i64) -> PreHirExpr {
        PreHirExpr::Const(
            value,
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )
    }

    fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_string()),
            rhs,
        }
    }

    fn ret(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Return(Some(expr), Default::default())
    }

    /// `goto L; ... L: x = -1; return x;` -- the jump reaches `return -1`, not
    /// `return x` with whatever `x` held where it jumped from.
    #[test]
    fn a_tail_that_assigns_what_it_returns_is_not_resolved_to_the_bare_return() {
        let body = vec![
            PreHirStmt::Goto("L".to_string()),
            PreHirStmt::Label("L".to_string()),
            assign("x", constant(-1)),
            ret(var("x")),
        ];
        assert_eq!(resolve_terminal_tail_exit_stmt(&body, "L"), None);
    }

    /// The same, one hop further: the assignment sits in a hop the walk
    /// passes through on the way to the `return`.
    #[test]
    fn an_assignment_in_an_earlier_hop_is_still_not_skipped() {
        let body = vec![
            PreHirStmt::Goto("L".to_string()),
            PreHirStmt::Label("L".to_string()),
            assign("x", constant(-1)),
            PreHirStmt::Goto("M".to_string()),
            PreHirStmt::Label("M".to_string()),
            ret(var("x")),
        ];
        assert_eq!(resolve_terminal_tail_exit_stmt(&body, "L"), None);
    }

    /// An assignment the `return` does not read changes nothing it returns.
    #[test]
    fn an_assignment_the_return_does_not_read_is_still_skipped() {
        let body = vec![
            PreHirStmt::Goto("L".to_string()),
            PreHirStmt::Label("L".to_string()),
            assign("scratch", constant(0)),
            ret(var("x")),
        ];
        assert_eq!(
            resolve_terminal_tail_exit_stmt(&body, "L"),
            Some(ret(var("x")))
        );
    }
}

#[cfg(test)]
mod stale_assumption_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn is_zero(name: &str) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(var(name)),
            rhs: Box::new(PreHirExpr::Const(0, ty())),
            ty: ty(),
        }
    }

    fn call(target: &str) -> PreHirExpr {
        PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args: Vec::new(),
            ty: ty(),
        }
    }

    fn assign_var(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn ret(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Return(Some(expr), Default::default())
    }

    fn goto_if(cond: PreHirExpr, label: &str) -> PreHirStmt {
        PreHirStmt::If {
            cond,
            then_body: std::rc::Rc::new(vec![PreHirStmt::Goto(label.to_string())]),
            else_body: std::rc::Rc::new(Vec::new()),
            origin: Default::default(),
        }
    }

    fn guard(cond: PreHirExpr, body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            cond,
            then_body: std::rc::Rc::new(body),
            else_body: std::rc::Rc::new(Vec::new()),
            origin: Default::default(),
        }
    }

    fn count_ifs(stmts: &[PreHirStmt]) -> usize {
        stmts
            .iter()
            .map(|stmt| match stmt {
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => 1 + count_ifs(then_body) + count_ifs(else_body),
                PreHirStmt::Block(body) => count_ifs(body),
                _ => 0,
            })
            .sum()
    }

    /// `if (v == 0) goto L; v = f(); if (!(v == 0)) return v; L: ...`
    ///
    /// The second test reads the `v` that `f()` returned, not the one the
    /// first test saw, so what the first test fell through on says nothing
    /// about it. Folding it away runs `return v` even when `f()` returned 0.
    #[test]
    fn a_test_after_its_variable_is_reassigned_is_not_folded_by_an_earlier_test() {
        let stmts = vec![
            goto_if(is_zero("v"), "L"),
            assign_var("v", call("f")),
            guard(
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(is_zero("v")),
                    ty: ty(),
                },
                vec![ret(var("v"))],
            ),
            PreHirStmt::Label("L".to_string()),
            ret(PreHirExpr::Const(0, ty())),
        ];
        let rewritten = rewrite_guarded_tail_sequence(&stmts, "J", &[]);
        assert_eq!(
            count_ifs(&rewritten.stmts),
            2,
            "the second test must survive: {:?}",
            rewritten.stmts
        );
    }

    /// The same shape with no write between the two tests: the second test
    /// restates the first and is decided by it.
    #[test]
    fn a_test_that_restates_an_earlier_one_with_nothing_written_between_is_folded() {
        let stmts = vec![
            goto_if(is_zero("v"), "L"),
            assign_var("w", call("f")),
            guard(
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(is_zero("v")),
                    ty: ty(),
                },
                vec![ret(var("w"))],
            ),
            PreHirStmt::Label("L".to_string()),
            ret(PreHirExpr::Const(0, ty())),
        ];
        let rewritten = rewrite_guarded_tail_sequence(&stmts, "J", &[]);
        assert_eq!(
            count_ifs(&rewritten.stmts),
            1,
            "only the first test remains: {:?}",
            rewritten.stmts
        );
    }
}
