//! Linear-body structuring free functions (`lower_linear_body*`, exits, conditional tails).
//!
//! Entry points take [`crate::host::StructuringHost`]. Multiblock whole-function
//! fallback and p-code trivial-op checks remain host-side in `fission-pcode`.

use crate::HashMap;
use crate::HashSet;
use crate::cfg_analysis::PostDomTree;
use crate::helpers::block_label;
use crate::host::StructuringHost;
use crate::linear_types::{
    ConditionalTailKey, ConditionalTailLoweringResult, ConditionalTailMismatchSubtype,
    IfLoweringBudget, LinearBodyCacheKey, LinearBodyCachedOutcome, LinearBodyLoweringOutcome,
    LinearBodyRejectReason, LinearExit, LoweredTerminator, MAX_LINEAR_STRUCTURING_DEPTH,
    MAX_REGION_FOLLOW_DISCOVERY_STEPS, MAX_REGION_JOIN_TRAMPOLINE_DISTANCE,
    MAX_REGION_SHARED_TAIL_STEPS, MAX_REGION_TARGET_CANONICALIZE_STEPS,
    NormalizedConditionalTailArm,
};
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_prehir::util::negate_expr;
use fission_midend_prehir::{PreHirExpr, PreHirStmt};
use std::rc::Rc;

pub fn has_linear_body_cache(
    host: &impl StructuringHost,
    start_idx: usize,
    exit: LinearExit,
) -> bool {
    host.linear_body_cache_get(&LinearBodyCacheKey {
        start_idx,
        exit,
        region_recovery: false,
    })
    .is_some()
}

pub fn lower_linear_body(
    host: &mut impl StructuringHost,
    start_idx: usize,
    exit: LinearExit,
) -> Result<Option<(Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
    lower_linear_body_with_budget(host, start_idx, exit, None)
}

pub fn lower_linear_body_with_budget(
    host: &mut impl StructuringHost,
    start_idx: usize,
    exit: LinearExit,
    budget: Option<&mut IfLoweringBudget>,
) -> Result<Option<(Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
    let mut auto_budget = None;
    let budget_ref = if let Some(b) = budget {
        b
    } else {
        let start_addr = host.block_start_address(start_idx);
        auto_budget = Some(IfLoweringBudget::new(
            host.options(),
            start_idx,
            start_addr,
            "lower_linear_body_auto",
            host.structuring_total_work_counter(),
            host.resource_usage(),
        ));
        auto_budget.as_mut().unwrap()
    };
    let detailed = lower_linear_body_cached(host, start_idx, exit, 0, Some(budget_ref), false)?;
    Ok(match &detailed {
        LinearBodyLoweringOutcome::Lowered(lowered) => Some(lowered.clone()),
        LinearBodyLoweringOutcome::Rejected(_) => None,
    })
}

pub fn lower_linear_body_for_region_recovery_detailed(
    host: &mut impl StructuringHost,
    start_idx: usize,
    exit: LinearExit,
    budget: Option<&mut IfLoweringBudget>,
) -> Result<LinearBodyLoweringOutcome, MlilPreviewError> {
    let mut auto_budget = None;
    let budget_ref = if let Some(b) = budget {
        b
    } else {
        let start_addr = host.block_start_address(start_idx);
        auto_budget = Some(IfLoweringBudget::new(
            host.options(),
            start_idx,
            start_addr,
            "lower_linear_body_detailed_auto",
            host.structuring_total_work_counter(),
            host.resource_usage(),
        ));
        auto_budget.as_mut().unwrap()
    };
    lower_linear_body_cached(host, start_idx, exit, 0, Some(budget_ref), true)
}

pub fn lower_linear_body_cached(
    host: &mut impl StructuringHost,
    start_idx: usize,
    exit: LinearExit,
    depth: usize,
    mut budget: Option<&mut IfLoweringBudget>,
    region_recovery: bool,
) -> Result<LinearBodyLoweringOutcome, MlilPreviewError> {
    let key = LinearBodyCacheKey {
        start_idx,
        exit,
        region_recovery,
    };
    if let Some(cached) = host.linear_body_cache_get(&key) {
        match cached {
            LinearBodyCachedOutcome::Lowered(lowered) => {
                return Ok(LinearBodyLoweringOutcome::Lowered(lowered.clone()));
            }
            LinearBodyCachedOutcome::Rejected(reason) => {
                return Ok(LinearBodyLoweringOutcome::Rejected(reason));
            }
        }
    }
    if !host.linear_body_active_insert(key) {
        return Ok(LinearBodyLoweringOutcome::Rejected(
            LinearBodyRejectReason::RevisitCycle,
        ));
    }

    let result = lower_linear_body_with_depth_detailed(
        host,
        start_idx,
        exit,
        depth,
        budget.as_deref_mut(),
        region_recovery,
    )?;

    host.linear_body_active_remove(&key);
    let should_cache = budget.map_or(true, |b| !b.tripped)
        || matches!(
            result,
            LinearBodyLoweringOutcome::Rejected(LinearBodyRejectReason::BudgetTripped)
        );
    if should_cache {
        let cached = match &result {
            LinearBodyLoweringOutcome::Lowered(lowered) => {
                LinearBodyCachedOutcome::Lowered(lowered.clone())
            }
            LinearBodyLoweringOutcome::Rejected(reason) => {
                LinearBodyCachedOutcome::Rejected(*reason)
            }
        };
        host.linear_body_cache_insert(key, cached);
    }
    Ok(result)
}

pub fn lower_linear_body_with_depth_detailed(
    host: &mut impl StructuringHost,
    start_idx: usize,
    exit: LinearExit,
    depth: usize,
    mut budget: Option<&mut IfLoweringBudget>,
    region_recovery: bool,
) -> Result<LinearBodyLoweringOutcome, MlilPreviewError> {
    if depth > MAX_LINEAR_STRUCTURING_DEPTH {
        return Ok(LinearBodyLoweringOutcome::Rejected(
            LinearBodyRejectReason::BudgetTripped,
        ));
    }
    if let Some(budget) = budget.as_deref_mut()
        && budget.checkpoint("lower_linear_body_depth")
    {
        return Ok(LinearBodyLoweringOutcome::Rejected(
            LinearBodyRejectReason::BudgetTripped,
        ));
    }

    if let LinearExit::Join(join_idx) = exit {
        if start_idx == join_idx {
            return Ok(LinearBodyLoweringOutcome::Lowered((
                Rc::new(Vec::new()),
                start_idx,
            )));
        }
    }

    let mut idx = start_idx;
    let mut visited = HashSet::default();
    let mut body = Vec::new();

    loop {
        if let Some(budget) = budget.as_deref_mut()
            && budget.checkpoint("lower_linear_body_loop")
        {
            return Ok(LinearBodyLoweringOutcome::Rejected(
                LinearBodyRejectReason::BudgetTripped,
            ));
        }
        if !visited.insert(idx) {
            return Ok(LinearBodyLoweringOutcome::Rejected(
                LinearBodyRejectReason::RevisitCycle,
            ));
        }

        let block_stmts = host.lower_block_stmts(idx)?;
        let terminator = host.lower_block_terminator(idx)?;
        if region_recovery
            && let LoweredTerminator::Cond {
                cond,
                true_target,
                false_target,
                origin,
            } = terminator
        {
            let tail_lowering = lower_conditional_tail(
                host,
                idx,
                cond,
                origin,
                true_target,
                false_target,
                exit,
                depth + 1,
                budget.as_deref_mut(),
                region_recovery,
            )?;
            let (tail_stmt, skip_to) = match tail_lowering {
                ConditionalTailLoweringResult::Lowered(lowered) => lowered,
                ConditionalTailLoweringResult::Mismatch(subtype) => {
                    host.record_conditional_tail_mismatch_subtype(subtype);
                    host.record_conditional_tail_mismatch_sample(
                        idx,
                        host.find_block_index_by_address(true_target),
                        false_target.and_then(|target| host.find_block_index_by_address(target)),
                        exit,
                        subtype,
                        "lower_linear_body_with_depth_detailed",
                    );
                    return Ok(LinearBodyLoweringOutcome::Rejected(
                        LinearBodyRejectReason::ConditionalTailExitMismatch,
                    ));
                }
            };
            body.extend(block_stmts);
            body.push(tail_stmt);
            return Ok(LinearBodyLoweringOutcome::Lowered((Rc::new(body), skip_to)));
        }

        body.extend(block_stmts);
        match terminator {
            LoweredTerminator::Return(expr, origin) => {
                body.push(PreHirStmt::Return(expr, origin));
                return Ok(LinearBodyLoweringOutcome::Lowered((Rc::new(body), idx + 1)));
            }
            LoweredTerminator::Fallthrough(Some(target)) | LoweredTerminator::Goto(target) => {
                let Some(next_idx) = host.find_block_index_by_address(target) else {
                    return Ok(LinearBodyLoweringOutcome::Rejected(
                        LinearBodyRejectReason::TargetIndexMissing,
                    ));
                };
                if exit == LinearExit::Join(next_idx) {
                    if let Some(expr) =
                        host.lower_return_join_expr_for_predecessor(idx, next_idx)?
                    {
                        body.push(PreHirStmt::Return(
                            Some(expr),
                            host.block_terminator_origin(next_idx),
                        ));
                    }
                    return Ok(LinearBodyLoweringOutcome::Lowered((
                        Rc::new(body),
                        next_idx,
                    )));
                }
                if host.active_switch_targets().contains(&next_idx) {
                    body.push(PreHirStmt::Goto(block_label(target)));
                    return Ok(LinearBodyLoweringOutcome::Lowered((
                        Rc::new(body),
                        next_idx,
                    )));
                }
                // An empty forwarding block may stand for the whole path to
                // `exit` only when the rest of that path prints nothing
                // either: the result carries no `goto`, so whatever
                // `next_idx` and its successors do before the exit would be
                // dropped from this path. A forwarding block in front of a
                // block with real work goes through the inline rule below.
                if body.is_empty()
                    && host.is_trivial_forwarding_block(idx, next_idx)
                    && linear_exit_with_budget(host, next_idx, budget.as_deref_mut())? == Some(exit)
                    && matches!(
                        lower_linear_body_cached(
                            host,
                            next_idx,
                            exit,
                            depth + 1,
                            budget.as_deref_mut(),
                            region_recovery,
                        )?,
                        LinearBodyLoweringOutcome::Lowered((ref rest, _)) if rest.is_empty()
                    )
                {
                    return Ok(LinearBodyLoweringOutcome::Lowered((
                        Rc::new(body),
                        next_idx,
                    )));
                }
                let can_inline = if region_recovery {
                    can_inline_linear_successor_for_region(host, idx, next_idx, &visited, exit)
                } else {
                    can_inline_linear_successor(host, idx, next_idx, &visited)
                };
                if can_inline {
                    idx = next_idx;
                    continue;
                }
                return Ok(LinearBodyLoweringOutcome::Rejected(
                    LinearBodyRejectReason::SuccessorInlineRejected,
                ));
            }
            LoweredTerminator::Fallthrough(None) => {
                if exit != LinearExit::End {
                    return Ok(LinearBodyLoweringOutcome::Rejected(
                        LinearBodyRejectReason::ExitMismatch,
                    ));
                }
                return Ok(LinearBodyLoweringOutcome::Lowered((
                    Rc::new(body),
                    host.block_count(),
                )));
            }
            LoweredTerminator::Cond {
                cond,
                true_target,
                false_target,
                origin,
            } => {
                let tail_lowering = lower_conditional_tail(
                    host,
                    idx,
                    cond,
                    origin,
                    true_target,
                    false_target,
                    exit,
                    depth + 1,
                    budget.as_deref_mut(),
                    region_recovery,
                )?;
                let (tail_stmt, skip_to) = match tail_lowering {
                    ConditionalTailLoweringResult::Lowered(lowered) => lowered,
                    ConditionalTailLoweringResult::Mismatch(subtype) => {
                        if region_recovery {
                            host.record_conditional_tail_mismatch_subtype(subtype);
                            host.record_conditional_tail_mismatch_sample(
                                idx,
                                host.find_block_index_by_address(true_target),
                                false_target
                                    .and_then(|target| host.find_block_index_by_address(target)),
                                exit,
                                subtype,
                                "lower_linear_body_with_depth_detailed",
                            );
                        }
                        return Ok(LinearBodyLoweringOutcome::Rejected(
                            LinearBodyRejectReason::ConditionalTailExitMismatch,
                        ));
                    }
                };
                body.push(tail_stmt);
                return Ok(LinearBodyLoweringOutcome::Lowered((Rc::new(body), skip_to)));
            }
            _ => {
                return Ok(LinearBodyLoweringOutcome::Rejected(
                    LinearBodyRejectReason::UnsupportedTerminator,
                ));
            }
        }
    }
}

pub fn merge_terminal_exits(
    host: &mut impl StructuringHost,
    lhs: LinearExit,
    rhs: LinearExit,
) -> Option<LinearExit> {
    match (lhs, rhs) {
        (LinearExit::Return, LinearExit::Return) | (LinearExit::End, LinearExit::End) => {
            host.bump_rule_block_if_no_exit();
            Some(lhs)
        }
        (LinearExit::Join(idx), LinearExit::Return)
        | (LinearExit::Return, LinearExit::Join(idx)) => Some(LinearExit::Join(idx)),
        (LinearExit::End, LinearExit::Return) | (LinearExit::Return, LinearExit::End) => {
            Some(LinearExit::End)
        }
        _ => None,
    }
}

pub fn shared_linear_exit(
    host: &mut impl StructuringHost,
    lhs_idx: usize,
    rhs_idx: usize,
) -> Result<Option<LinearExit>, MlilPreviewError> {
    let lhs = linear_exit(host, lhs_idx)?;
    let rhs = linear_exit(host, rhs_idx)?;

    if lhs.is_some() && lhs == rhs {
        Ok(lhs)
    } else if let (Some(l_exit), Some(r_exit)) = (lhs, rhs) {
        Ok(merge_terminal_exits(host, l_exit, r_exit))
    } else {
        Ok(None)
    }
}

pub fn shared_exit_for_indices(
    host: &mut impl StructuringHost,
    indices: &[usize],
) -> Result<Option<LinearExit>, MlilPreviewError> {
    let mut iter = indices.iter().copied();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    let mut shared = linear_exit(host, first)?;
    for idx in iter {
        if shared == Some(LinearExit::Join(idx)) {
            continue;
        }
        let exit = linear_exit(host, idx)?;
        if exit == Some(LinearExit::Join(first)) {
            shared = Some(LinearExit::Join(first));
            continue;
        }
        if shared.is_some() && shared == exit {
            continue;
        }
        if let (Some(s_exit), Some(c_exit)) = (shared, exit) {
            if let Some(merged) = merge_terminal_exits(host, s_exit, c_exit) {
                shared = Some(merged);
                continue;
            }
        }
        return Ok(None);
    }

    let mut exits_set: HashSet<usize> = HashSet::default();
    for idx in indices {
        exits_set.insert(*idx);
    }

    let mut followed: HashSet<usize> = HashSet::default();
    while let Some(LinearExit::Join(target)) = shared {
        if exits_set.contains(&target) {
            let next_exit = linear_exit(host, target)?;
            if next_exit == shared {
                break;
            }
            if !followed.insert(target) {
                // The arms join each other, so nothing outside them is the
                // exit they share.
                return Ok(None);
            }
            shared = next_exit;
        } else {
            break;
        }
    }

    Ok(shared)
}

pub fn linear_exit(
    host: &mut impl StructuringHost,
    start_idx: usize,
) -> Result<Option<LinearExit>, MlilPreviewError> {
    // Callers of this no-argument convenience wrapper (the
    // `try_lower_short_circuit_*` family) don't thread an
    // `IfLoweringBudget` through their own signatures, which otherwise
    // left this entry point's recursion bounded only by
    // `MAX_LINEAR_STRUCTURING_DEPTH` -- and `linear_exit_from`'s `Cond`
    // arm clones `visited` and explores both branches independently, so
    // depth alone permits up to ~2^depth total work for a CFG with many
    // sequential conditionals. Building a real budget here (reusing the
    // host's shared work counter, same as `try_lower_while` and friends
    // in `loops.rs`) caps it like every other entry point already is,
    // without changing the call chain's signatures. Found via a
    // multi-minute hang decompiling iproute2's real-world
    // `print_linkinfo` (159 blocks) while validating Fission against
    // held-out code outside its own 8-file synthetic test corpus.
    let block_addr = host.block_start_address(start_idx);
    let mut budget = IfLoweringBudget::new(
        host.options(),
        start_idx,
        block_addr,
        "linear_exit_standalone",
        host.structuring_total_work_counter(),
        host.resource_usage(),
    );
    linear_exit_with_budget(host, start_idx, Some(&mut budget))
}

pub fn linear_exit_with_budget(
    host: &mut impl StructuringHost,
    start_idx: usize,
    mut budget: Option<&mut IfLoweringBudget>,
) -> Result<Option<LinearExit>, MlilPreviewError> {
    if let Some(cached) = host.linear_exit_cache_get(start_idx) {
        return Ok(cached);
    }
    if let Some(budget) = budget.as_deref_mut()
        && budget.checkpoint("linear_exit_start")
    {
        return Ok(None);
    }
    let result = linear_exit_from(
        host,
        start_idx,
        &mut HashSet::default(),
        0,
        budget.as_deref_mut(),
    )?;
    let should_cache = budget.as_deref().is_none_or(|budget| !budget.tripped);
    if should_cache {
        host.linear_exit_cache_insert(start_idx, result);
    }
    Ok(result)
}

pub fn linear_exit_from(
    host: &mut impl StructuringHost,
    idx: usize,
    visited: &mut HashSet<usize>,
    depth: usize,
    mut budget: Option<&mut IfLoweringBudget>,
) -> Result<Option<LinearExit>, MlilPreviewError> {
    if depth > MAX_LINEAR_STRUCTURING_DEPTH {
        return Ok(None);
    }
    if let Some(budget) = budget.as_deref_mut()
        && budget.checkpoint("linear_exit_depth")
    {
        return Ok(None);
    }
    if !visited.insert(idx) {
        return Ok(None);
    }
    let result = match host.lower_block_terminator(idx) {
        Err(err) => {
            visited.remove(&idx);
            return Err(err);
        }
        Ok(LoweredTerminator::Return(_, _)) => Ok(Some(LinearExit::Return)),
        Ok(LoweredTerminator::Fallthrough(Some(target)) | LoweredTerminator::Goto(target)) => {
            match host.find_block_index_by_address(target) {
                None => Ok(None),
                Some(next_idx) => {
                    if can_inline_linear_successor(host, idx, next_idx, visited) {
                        linear_exit_from(host, next_idx, visited, depth + 1, budget.as_deref_mut())
                    } else {
                        Ok(Some(LinearExit::Join(next_idx)))
                    }
                }
            }
        }
        Ok(LoweredTerminator::Fallthrough(None)) => Ok(Some(LinearExit::End)),
        Ok(LoweredTerminator::Cond {
            true_target,
            false_target,
            ..
        }) => match false_target.and_then(|ft| {
            host.find_block_index_by_address(true_target)
                .zip(host.find_block_index_by_address(ft))
        }) {
            None => Ok(None),
            Some((true_idx, false_idx)) => {
                // `linear_exit_from` restores `visited` on exit (backtracking DFS),
                // so both arms see the identical path prefix without cloning `visited`.
                let true_exit = match linear_exit_from(
                    host,
                    true_idx,
                    visited,
                    depth + 1,
                    budget.as_deref_mut(),
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        visited.remove(&idx);
                        return Err(err);
                    }
                };
                let false_exit = match linear_exit_from(
                    host,
                    false_idx,
                    visited,
                    depth + 1,
                    budget.as_deref_mut(),
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        visited.remove(&idx);
                        return Err(err);
                    }
                };
                if true_exit.is_some() && true_exit == false_exit {
                    Ok(true_exit)
                } else if let (Some(t_exit), Some(f_exit)) = (true_exit, false_exit) {
                    Ok(merge_terminal_exits(host, t_exit, f_exit))
                } else {
                    Ok(None)
                }
            }
        },
        Ok(_) => Ok(None),
    };
    visited.remove(&idx);
    result
}

/// Where the layout resumes after an `if` at `origin_idx` one of whose arms is
/// the join itself.
///
/// `arm_skip` is what lowering the other arm reported. An arm that runs into
/// the join reports the join. An arm that ends in a `return` reports the
/// block after the returning one, and when that block lies past the join --
/// the arm reached it by a forward branch over the join -- that is the wrong
/// place: the caller owns `[start, skip)`, so the blocks from the join up to
/// the copied `return` are handed to this `if` and printed nowhere.
///
/// The `if` as a whole always reaches the join, through its empty arm, so the
/// layout never resumes past a join ahead of it. It may resume earlier: an arm
/// that stopped short of the join leaves the blocks in between to the walk,
/// and what it reported is kept. A join behind the `if` is a loop header, and
/// there the reported position is how the loop rules tell a body that falls
/// back into the header from one that leaves; it is left alone.
fn skip_past_one_armed_if(exit: LinearExit, origin_idx: usize, arm_skip: usize) -> usize {
    match exit {
        LinearExit::Join(join_idx) if join_idx > origin_idx => join_idx.min(arm_skip),
        _ => arm_skip,
    }
}

pub fn can_inline_linear_successor(
    host: &impl StructuringHost,
    idx: usize,
    next_idx: usize,
    visited: &HashSet<usize>,
) -> bool {
    if next_idx <= idx {
        return false;
    }
    // Dom invariant fast-path: if `idx` dominates `next_idx` in the global dominator
    // tree AND every structural predecessor of `next_idx` is either `idx`, in the current
    // visited set, or itself dominated by `idx`, then the inline is provably safe: every
    // path from the CFG entry to `next_idx` goes through `idx`.
    if host.dom_tree().dominates(idx, next_idx)
        && host.predecessors()[next_idx].iter().all(|&pred| {
            pred == idx || visited.contains(&pred) || host.dom_tree().dominates(idx, pred)
        })
    {
        return true;
    }
    if host.predecessors()[next_idx]
        .iter()
        .all(|pred| *pred == idx || visited.contains(pred))
    {
        return true;
    }
    if host.successors()[next_idx].len() == 1 {
        let forwarded = host.successors()[next_idx][0];
        if host.predecessors()[next_idx].iter().all(|pred| {
            *pred == idx
                || visited.contains(pred)
                || host.is_trivial_forwarding_block(*pred, next_idx)
        }) && host.is_trivial_forwarding_block(next_idx, forwarded)
        {
            return true;
        }
    }
    host.predecessors()[next_idx].len() == 1
        && host.predecessors()[next_idx][0] == idx
        && host.is_trivial_linear_tail(next_idx)
}

pub fn can_inline_linear_successor_for_region(
    host: &impl StructuringHost,
    idx: usize,
    next_idx: usize,
    visited: &HashSet<usize>,
    exit: LinearExit,
) -> bool {
    if next_idx <= idx {
        return false;
    }
    if can_inline_linear_successor(host, idx, next_idx, visited) {
        return true;
    }
    let LinearExit::Join(join_idx) = exit else {
        return false;
    };
    if next_idx >= join_idx {
        return false;
    }
    canonicalize_region_target_for_exit(host, idx, next_idx, exit)
        .is_some_and(|normalized| normalized == join_idx)
}

pub fn lower_conditional_tail(
    host: &mut impl StructuringHost,
    origin_idx: usize,
    cond: PreHirExpr,
    origin: fission_midend_core::ir::StmtOrigin,
    true_target: u64,
    false_target: Option<u64>,
    exit: LinearExit,
    depth: usize,
    mut budget: Option<&mut IfLoweringBudget>,
    region_recovery: bool,
) -> Result<ConditionalTailLoweringResult, MlilPreviewError> {
    if depth > MAX_LINEAR_STRUCTURING_DEPTH {
        return Ok(ConditionalTailLoweringResult::Mismatch(
            ConditionalTailMismatchSubtype::DepthOrBudgetExceeded,
        ));
    }
    if let Some(budget) = budget.as_deref_mut()
        && budget.checkpoint("lower_conditional_tail")
    {
        return Ok(ConditionalTailLoweringResult::Mismatch(
            ConditionalTailMismatchSubtype::DepthOrBudgetExceeded,
        ));
    }
    let Some(false_target) = false_target else {
        return Ok(ConditionalTailLoweringResult::Mismatch(
            ConditionalTailMismatchSubtype::ComplexArmShape,
        ));
    };
    let Some(true_idx) = host.find_block_index_by_address(true_target) else {
        return Ok(ConditionalTailLoweringResult::Mismatch(
            ConditionalTailMismatchSubtype::ComplexArmShape,
        ));
    };
    let Some(false_idx) = host.find_block_index_by_address(false_target) else {
        return Ok(ConditionalTailLoweringResult::Mismatch(
            ConditionalTailMismatchSubtype::ComplexArmShape,
        ));
    };

    let true_arm = if region_recovery {
        normalize_conditional_tail_arm_for_region(host, origin_idx, true_idx, exit)
    } else {
        NormalizedConditionalTailArm {
            canonical_idx: true_idx,
            effective_start_idx: true_idx,
            reaches_join_trivially: false,
        }
    };
    let false_arm = if region_recovery {
        normalize_conditional_tail_arm_for_region(host, origin_idx, false_idx, exit)
    } else {
        NormalizedConditionalTailArm {
            canonical_idx: false_idx,
            effective_start_idx: false_idx,
            reaches_join_trivially: false,
        }
    };

    let key = ConditionalTailKey {
        true_idx: true_arm.effective_start_idx,
        false_idx: false_arm.effective_start_idx,
        exit,
        region_recovery,
    };
    if !host.conditional_tail_active_insert(key) {
        return Ok(ConditionalTailLoweringResult::Mismatch(
            ConditionalTailMismatchSubtype::ComplexArmShape,
        ));
    }

    let result = (|| {
        if true_arm.reaches_join_trivially
            && let LinearBodyLoweringOutcome::Lowered((false_body, skip_to)) =
                lower_linear_body_cached(
                    host,
                    false_arm.effective_start_idx,
                    exit,
                    depth + 1,
                    budget.as_deref_mut(),
                    region_recovery,
                )?
        {
            return Ok(ConditionalTailLoweringResult::Lowered((
                PreHirStmt::If {
                    origin,
                    cond: negate_expr(cond.clone()),
                    then_body: false_body,
                    else_body: Rc::new(Vec::new()),
                },
                skip_past_one_armed_if(exit, origin_idx, skip_to),
            )));
        }

        if false_arm.reaches_join_trivially
            && let LinearBodyLoweringOutcome::Lowered((true_body, skip_to)) =
                lower_linear_body_cached(
                    host,
                    true_arm.effective_start_idx,
                    exit,
                    depth + 1,
                    budget.as_deref_mut(),
                    region_recovery,
                )?
        {
            return Ok(ConditionalTailLoweringResult::Lowered((
                PreHirStmt::If {
                    origin,
                    cond: cond.clone(),
                    then_body: true_body,
                    else_body: Rc::new(Vec::new()),
                },
                skip_past_one_armed_if(exit, origin_idx, skip_to),
            )));
        }

        let mut fallback_mismatch_subtype = ConditionalTailMismatchSubtype::NoCommonFollowInWindow;
        if region_recovery && let LinearExit::Join(join_idx) = exit {
            let shared_tail_entries = match find_shared_tail_entries_for_region(
                host,
                origin_idx,
                true_arm.canonical_idx,
                false_arm.canonical_idx,
                join_idx,
            ) {
                Ok(candidates) => candidates,
                Err(subtype) => {
                    fallback_mismatch_subtype = subtype;
                    if matches!(
                        subtype,
                        ConditionalTailMismatchSubtype::FollowBeyondWindow
                            | ConditionalTailMismatchSubtype::SideEntryOrExit
                            | ConditionalTailMismatchSubtype::ComplexArmShape
                            | ConditionalTailMismatchSubtype::DepthOrBudgetExceeded
                    ) {
                        return Ok(ConditionalTailLoweringResult::Mismatch(subtype));
                    }
                    Vec::new()
                }
            };
            for shared_tail_entry_idx in shared_tail_entries {
                if shared_tail_entry_idx == join_idx {
                    continue;
                }
                let shared_exit = LinearExit::Join(shared_tail_entry_idx);
                let true_branch = lower_linear_body_cached(
                    host,
                    true_arm.canonical_idx,
                    shared_exit,
                    depth + 1,
                    budget.as_deref_mut(),
                    region_recovery,
                )?;
                let false_branch = lower_linear_body_cached(
                    host,
                    false_arm.canonical_idx,
                    shared_exit,
                    depth + 1,
                    budget.as_deref_mut(),
                    region_recovery,
                )?;
                match (true_branch, false_branch) {
                    (
                        LinearBodyLoweringOutcome::Lowered((then_body, then_skip)),
                        LinearBodyLoweringOutcome::Lowered((else_body, else_skip)),
                    ) => {
                        match lower_linear_body_cached(
                            host,
                            shared_tail_entry_idx,
                            exit,
                            depth + 1,
                            budget.as_deref_mut(),
                            region_recovery,
                        )? {
                            LinearBodyLoweringOutcome::Lowered((shared_tail_body, shared_skip)) => {
                                let mut block_stmts = vec![PreHirStmt::If {
                                    origin,
                                    cond: cond.clone(),
                                    then_body,
                                    else_body,
                                }];
                                block_stmts.extend(Rc::unwrap_or_clone(shared_tail_body));
                                return Ok(ConditionalTailLoweringResult::Lowered((
                                    PreHirStmt::Block(Rc::new(block_stmts)),
                                    shared_skip.max(then_skip.max(else_skip)),
                                )));
                            }
                            LinearBodyLoweringOutcome::Rejected(_) => {
                                fallback_mismatch_subtype =
                                    ConditionalTailMismatchSubtype::FollowTailLoweringFailed;
                            }
                        }
                    }
                    (
                        LinearBodyLoweringOutcome::Rejected(_),
                        LinearBodyLoweringOutcome::Rejected(_),
                    ) => {
                        fallback_mismatch_subtype =
                            ConditionalTailMismatchSubtype::BothArmsBodyLoweringFailed;
                    }
                    _ => {
                        fallback_mismatch_subtype =
                            ConditionalTailMismatchSubtype::OneArmBodyLoweringFailed;
                    }
                }
            }

            return Ok(ConditionalTailLoweringResult::Mismatch(
                fallback_mismatch_subtype,
            ));
        }

        let true_branch = lower_linear_body_cached(
            host,
            true_arm.effective_start_idx,
            exit,
            depth + 1,
            budget.as_deref_mut(),
            region_recovery,
        )?;
        let false_branch = lower_linear_body_cached(
            host,
            false_arm.effective_start_idx,
            exit,
            depth + 1,
            budget.as_deref_mut(),
            region_recovery,
        )?;
        match (true_branch, false_branch) {
            (
                LinearBodyLoweringOutcome::Lowered((then_body, then_skip)),
                LinearBodyLoweringOutcome::Lowered((else_body, else_skip)),
            ) => {
                // An arm that lowered to nothing is the join itself, so
                // this is a one-armed `if` and resumes there, whatever the
                // other arm reported. An arm that does work and then runs
                // into the join reports the join too, and is no different:
                // the join is not the `if`'s to own while the other arm's
                // `return` is laid out beyond it. Without this the join (a
                // loop header, in the unroll-by-2 pre-step shape) was handed
                // to the `if` and printed nowhere.
                let reaches_join = |body: &Rc<Vec<PreHirStmt>>, arm_skip: usize| {
                    body.is_empty() || exit == LinearExit::Join(arm_skip)
                };
                let skip_to =
                    if reaches_join(&then_body, then_skip) || reaches_join(&else_body, else_skip) {
                        skip_past_one_armed_if(exit, origin_idx, then_skip.max(else_skip))
                    } else {
                        then_skip.max(else_skip)
                    };
                Ok(ConditionalTailLoweringResult::Lowered((
                    PreHirStmt::If {
                        origin,
                        cond,
                        then_body,
                        else_body,
                    },
                    skip_to,
                )))
            }
            (LinearBodyLoweringOutcome::Rejected(_), LinearBodyLoweringOutcome::Rejected(_)) => {
                Ok(ConditionalTailLoweringResult::Mismatch(
                    if fallback_mismatch_subtype
                        == ConditionalTailMismatchSubtype::NoCommonFollowInWindow
                    {
                        ConditionalTailMismatchSubtype::BothArmsBodyLoweringFailed
                    } else {
                        fallback_mismatch_subtype
                    },
                ))
            }
            (LinearBodyLoweringOutcome::Rejected(_), LinearBodyLoweringOutcome::Lowered(_))
            | (LinearBodyLoweringOutcome::Lowered(_), LinearBodyLoweringOutcome::Rejected(_)) => {
                Ok(ConditionalTailLoweringResult::Mismatch(
                    if fallback_mismatch_subtype
                        == ConditionalTailMismatchSubtype::NoCommonFollowInWindow
                    {
                        ConditionalTailMismatchSubtype::OneArmBodyLoweringFailed
                    } else {
                        fallback_mismatch_subtype
                    },
                ))
            }
        }
    })();
    host.conditional_tail_active_remove(&key);
    result
}

pub fn normalize_conditional_tail_arm_for_region(
    host: &impl StructuringHost,
    origin_idx: usize,
    start_idx: usize,
    exit: LinearExit,
) -> NormalizedConditionalTailArm {
    let canonical_idx =
        canonicalize_region_target_for_exit(host, origin_idx, start_idx, exit).unwrap_or(start_idx);
    if let LinearExit::Join(join_idx) = exit {
        let reaches_join_trivially =
            trivial_region_chain_reaches_join(host, origin_idx, start_idx, join_idx);
        let effective_start_idx = if reaches_join_trivially {
            start_idx
        } else {
            canonical_idx
        };
        return NormalizedConditionalTailArm {
            canonical_idx,
            effective_start_idx,
            reaches_join_trivially,
        };
    }
    NormalizedConditionalTailArm {
        canonical_idx,
        effective_start_idx: canonical_idx,
        reaches_join_trivially: false,
    }
}

pub fn find_shared_tail_entries_for_region(
    host: &impl StructuringHost,
    origin_idx: usize,
    true_start_idx: usize,
    false_start_idx: usize,
    join_idx: usize,
) -> Result<Vec<usize>, ConditionalTailMismatchSubtype> {
    let (window, reached_beyond_window) = collect_local_recovery_window_nodes(
        host,
        origin_idx,
        true_start_idx,
        false_start_idx,
        join_idx,
    )?;
    if !window.contains(&true_start_idx) || !window.contains(&false_start_idx) {
        return Err(ConditionalTailMismatchSubtype::SideEntryOrExit);
    }
    let postdom = compute_local_postdom_sets(host, &window, join_idx)?;
    let true_postdom = postdom
        .get(&true_start_idx)
        .ok_or(ConditionalTailMismatchSubtype::ComplexArmShape)?;
    let false_postdom = postdom
        .get(&false_start_idx)
        .ok_or(ConditionalTailMismatchSubtype::ComplexArmShape)?;

    let mut common_candidates = true_postdom
        .intersection(false_postdom)
        .copied()
        .filter(|idx| *idx != join_idx)
        .collect::<Vec<_>>();
    common_candidates.sort_unstable();
    common_candidates.dedup();

    if common_candidates.is_empty() {
        if reached_beyond_window {
            return Err(ConditionalTailMismatchSubtype::FollowBeyondWindow);
        }
        return Err(ConditionalTailMismatchSubtype::NoCommonFollowInWindow);
    }
    let mut viable = common_candidates
        .into_iter()
        .filter(|candidate| {
            !shared_follow_candidate_has_side_edge(host, origin_idx, &window, *candidate)
        })
        .collect::<Vec<_>>();
    if viable.is_empty() {
        return Err(ConditionalTailMismatchSubtype::SideEntryOrExit);
    }
    viable.sort_unstable_by(|a, b| b.cmp(a));
    viable.dedup();
    Ok(viable)
}

pub fn collect_local_recovery_window_nodes(
    host: &impl StructuringHost,
    origin_idx: usize,
    true_start_idx: usize,
    false_start_idx: usize,
    join_idx: usize,
) -> Result<(HashSet<usize>, bool), ConditionalTailMismatchSubtype> {
    let mut nodes = HashSet::default();
    let mut reached_beyond = false;
    for start_idx in [true_start_idx, false_start_idx] {
        if start_idx <= origin_idx {
            return Err(ConditionalTailMismatchSubtype::SideEntryOrExit);
        }
        if start_idx > join_idx {
            return Err(ConditionalTailMismatchSubtype::FollowBeyondWindow);
        }
        let mut stack = vec![(start_idx, 0usize)];
        while let Some((idx, depth)) = stack.pop() {
            if depth > MAX_REGION_FOLLOW_DISCOVERY_STEPS {
                reached_beyond = true;
                continue;
            }
            if idx <= origin_idx {
                return Err(ConditionalTailMismatchSubtype::SideEntryOrExit);
            }
            if idx > join_idx {
                reached_beyond = true;
                continue;
            }
            if !nodes.insert(idx) {
                continue;
            }
            if idx == join_idx {
                continue;
            }
            for &succ in &host.successors()[idx] {
                if succ <= origin_idx {
                    return Err(ConditionalTailMismatchSubtype::SideEntryOrExit);
                }
                if succ > join_idx {
                    reached_beyond = true;
                    continue;
                }
                stack.push((succ, depth + 1));
            }
        }
    }
    nodes.insert(join_idx);
    if window_contains_cycle(host, &nodes) {
        return Err(ConditionalTailMismatchSubtype::ComplexArmShape);
    }
    Ok((nodes, reached_beyond))
}

pub fn window_contains_cycle(host: &impl StructuringHost, window: &HashSet<usize>) -> bool {
    fn dfs(
        successors: &[Vec<usize>],
        node: usize,
        window: &HashSet<usize>,
        visiting: &mut HashSet<usize>,
        visited: &mut HashSet<usize>,
    ) -> bool {
        if visiting.contains(&node) {
            return true;
        }
        if visited.contains(&node) {
            return false;
        }
        visiting.insert(node);
        for succ in &successors[node] {
            if !window.contains(&succ) {
                continue;
            }
            if dfs(successors, *succ, window, visiting, visited) {
                return true;
            }
        }
        visiting.remove(&node);
        visited.insert(node);
        false
    }

    let successors = host.successors();
    let mut visiting = HashSet::default();
    let mut visited = HashSet::default();
    for node in window {
        if !visited.contains(node) && dfs(successors, *node, window, &mut visiting, &mut visited) {
            return true;
        }
    }
    false
}

pub fn compute_local_postdom_sets(
    host: &impl StructuringHost,
    window: &HashSet<usize>,
    join_idx: usize,
) -> Result<HashMap<usize, HashSet<usize>>, ConditionalTailMismatchSubtype> {
    let Some(postdom_tree) =
        PostDomTree::analyze_window_with_exit(host.successors(), window, join_idx)
    else {
        return Err(ConditionalTailMismatchSubtype::ComplexArmShape);
    };

    for idx in window {
        if *idx == join_idx {
            continue;
        }
        let has_window_succ = host.successors()[*idx]
            .iter()
            .copied()
            .any(|succ| window.contains(&succ));
        if !has_window_succ {
            return Err(ConditionalTailMismatchSubtype::SideEntryOrExit);
        }
    }

    Ok(postdom_tree
        .postdominators()
        .iter()
        .map(|(node, set)| (*node, set.clone()))
        .collect())
}

pub fn shared_follow_candidate_has_side_edge(
    host: &impl StructuringHost,
    origin_idx: usize,
    window: &HashSet<usize>,
    candidate_idx: usize,
) -> bool {
    for pred in &host.predecessors()[candidate_idx] {
        if *pred <= origin_idx || !window.contains(pred) {
            return true;
        }
    }
    for &succ in &host.successors()[candidate_idx] {
        if !window.contains(&succ) {
            return true;
        }
    }
    false
}

pub fn collect_region_trivial_forward_chain(
    host: &impl StructuringHost,
    origin_idx: usize,
    start_idx: usize,
    join_idx: usize,
) -> Vec<usize> {
    if start_idx <= origin_idx || start_idx > join_idx {
        return Vec::new();
    }
    let mut chain = vec![start_idx];
    let mut current = start_idx;
    let mut steps = 0usize;
    let mut seen = [start_idx].into_iter().collect::<HashSet<_>>();
    while current != join_idx && steps < MAX_REGION_SHARED_TAIL_STEPS {
        if host.successors()[current].len() != 1 {
            break;
        }
        let next_idx = host.successors()[current][0];
        if next_idx > join_idx
            || !seen.insert(next_idx)
            || !host.is_trivial_forwarding_block(current, next_idx)
        {
            break;
        }
        chain.push(next_idx);
        current = next_idx;
        steps += 1;
    }
    chain
}

pub fn trivial_region_chain_reaches_join(
    host: &impl StructuringHost,
    origin_idx: usize,
    start_idx: usize,
    join_idx: usize,
) -> bool {
    if start_idx == join_idx {
        return true;
    }
    collect_region_trivial_forward_chain(host, origin_idx, start_idx, join_idx)
        .last()
        .copied()
        == Some(join_idx)
}

pub fn canonicalize_region_target_for_exit(
    host: &impl StructuringHost,
    origin_idx: usize,
    target_idx: usize,
    exit: LinearExit,
) -> Option<usize> {
    if target_idx <= origin_idx {
        return None;
    }
    let mut current = target_idx;
    let mut steps = 0usize;
    let mut visited = [target_idx].into_iter().collect::<HashSet<_>>();
    loop {
        if let LinearExit::Join(join_idx) = exit {
            if current == join_idx {
                return Some(current);
            }
            if current < join_idx
                && join_idx - current <= MAX_REGION_JOIN_TRAMPOLINE_DISTANCE
                && host.is_trivial_forwarding_block(current, join_idx)
            {
                return Some(join_idx);
            }
        }
        if steps >= MAX_REGION_TARGET_CANONICALIZE_STEPS {
            break;
        }
        let next_idx = if host.successors()[current].len() == 1 {
            host.successors()[current][0]
        } else {
            break;
        };
        if !visited.insert(next_idx) || !host.is_trivial_forwarding_block(current, next_idx) {
            break;
        }
        current = next_idx;
        steps += 1;
    }
    Some(current)
}

pub fn find_shared_tail_entries_for_region_for_test(
    host: &impl StructuringHost,
    origin_idx: usize,
    true_start_idx: usize,
    false_start_idx: usize,
    join_idx: usize,
) -> (Vec<usize>, Option<&'static str>) {
    match find_shared_tail_entries_for_region(
        host,
        origin_idx,
        true_start_idx,
        false_start_idx,
        join_idx,
    ) {
        Ok(value) => (value, None),
        Err(ConditionalTailMismatchSubtype::NoCommonFollowInWindow) => {
            (Vec::new(), Some("NoCommonFollowInWindow"))
        }
        Err(ConditionalTailMismatchSubtype::FollowBeyondWindow) => {
            (Vec::new(), Some("FollowBeyondWindow"))
        }
        Err(ConditionalTailMismatchSubtype::SideEntryOrExit) => {
            (Vec::new(), Some("SideEntryOrExit"))
        }
        Err(ConditionalTailMismatchSubtype::ComplexArmShape) => {
            (Vec::new(), Some("ComplexArmShape"))
        }
        Err(ConditionalTailMismatchSubtype::DepthOrBudgetExceeded) => {
            (Vec::new(), Some("DepthOrBudgetExceeded"))
        }
        Err(ConditionalTailMismatchSubtype::OneArmBodyLoweringFailed) => {
            (Vec::new(), Some("OneArmBodyLoweringFailed"))
        }
        Err(ConditionalTailMismatchSubtype::BothArmsBodyLoweringFailed) => {
            (Vec::new(), Some("BothArmsBodyLoweringFailed"))
        }
        Err(ConditionalTailMismatchSubtype::FollowTailLoweringFailed) => {
            (Vec::new(), Some("FollowTailLoweringFailed"))
        }
    }
}

pub fn canonicalize_region_target_for_exit_for_test(
    host: &impl StructuringHost,
    origin_idx: usize,
    target_idx: usize,
    exit: LinearExit,
) -> Option<usize> {
    canonicalize_region_target_for_exit(host, origin_idx, target_idx, exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `if` with an empty arm falls into the join through that arm, so the
    /// join is where the layout resumes -- not behind a `return` the other
    /// arm reached by branching over it.
    #[test]
    fn a_one_armed_if_resumes_at_the_join_ahead_of_it() {
        assert_eq!(skip_past_one_armed_if(LinearExit::Join(2), 1, 5), 2);
        assert_eq!(skip_past_one_armed_if(LinearExit::Join(2), 1, 2), 2);
    }

    /// A join that is not ahead is a loop header. What the arm reported is
    /// how the loop rules tell whether the body falls back into it.
    #[test]
    fn a_join_behind_the_if_leaves_the_reported_position_alone() {
        assert_eq!(skip_past_one_armed_if(LinearExit::Join(0), 1, 3), 3);
        assert_eq!(skip_past_one_armed_if(LinearExit::Join(1), 1, 3), 3);
    }

    /// An arm that stopped before the join did not print the blocks between
    /// where it stopped and the join; the walk still has to.
    #[test]
    fn an_arm_that_stops_short_of_the_join_leaves_the_rest_to_the_walk() {
        assert_eq!(skip_past_one_armed_if(LinearExit::Join(6), 1, 3), 3);
    }

    /// With no join there is nothing to resume at but what the arm reported.
    #[test]
    fn without_a_join_the_arm_decides_where_to_resume() {
        assert_eq!(skip_past_one_armed_if(LinearExit::Return, 1, 5), 5);
        assert_eq!(skip_past_one_armed_if(LinearExit::End, 1, 5), 5);
    }

    struct MockDiamondExitHost {
        successors: Vec<Vec<usize>>,
        predecessors: Vec<Vec<usize>>,
        cfg_facts: crate::cfg_analysis::CfgFactCache,
        dom_tree: crate::cfg_analysis::DomTree,
        fas_virtual_edges: Vec<(usize, usize)>,
        irreducible_edges: HashSet<(usize, usize)>,
        virtual_block_map: Vec<usize>,
        loop_bodies: Vec<crate::loop_analysis::LoopBody>,
        follow_blocks: Vec<Option<usize>>,
        active_switch_targets: HashSet<usize>,
        options: fission_midend_core::ir::MlilPreviewOptions,
        work_counter: std::rc::Rc<std::cell::Cell<u64>>,
        resource_usage: std::rc::Rc<fission_midend_core::ir::ResourceUsage>,
        start_addrs: Vec<u64>,
        terminators: Vec<LoweredTerminator>,
        /// Each block's lowered statements; empty when not given.
        stmts: Vec<Vec<PreHirStmt>>,
        /// `(idx, next_idx)` pairs `is_trivial_forwarding_block` accepts.
        trivial_forwards: HashSet<(usize, usize)>,
        /// Order of `(stmts|term, block_idx)` calls made during lowering.
        call_log: Vec<(&'static str, usize)>,
    }

    impl MockDiamondExitHost {
        fn new(
            start_addrs: Vec<u64>,
            successors: Vec<Vec<usize>>,
            terminators: Vec<LoweredTerminator>,
        ) -> Self {
            let n = successors.len();
            let mut predecessors = vec![Vec::new(); n];
            for (u, succs) in successors.iter().enumerate() {
                for &v in succs {
                    predecessors[v].push(u);
                }
            }
            let cfg_facts = crate::cfg_analysis::CfgFactCache::analyze(&successors, &predecessors);
            let dom_tree = cfg_facts.dominators().clone();
            Self {
                successors,
                predecessors,
                cfg_facts,
                dom_tree,
                fas_virtual_edges: Vec::new(),
                irreducible_edges: HashSet::default(),
                virtual_block_map: (0..n).collect(),
                loop_bodies: Vec::new(),
                follow_blocks: vec![None; n],
                active_switch_targets: HashSet::default(),
                options: fission_midend_core::ir::MlilPreviewOptions::default(),
                work_counter: std::rc::Rc::new(std::cell::Cell::new(0)),
                resource_usage: std::rc::Rc::new(Default::default()),
                stmts: vec![Vec::new(); n],
                trivial_forwards: HashSet::default(),
                call_log: Vec::new(),
                start_addrs,
                terminators,
            }
        }
    }

    impl StructuringHost for MockDiamondExitHost {
        fn successors(&self) -> &[Vec<usize>] {
            &self.successors
        }
        fn predecessors(&self) -> &[Vec<usize>] {
            &self.predecessors
        }
        fn successors_mut(&mut self) -> &mut Vec<Vec<usize>> {
            &mut self.successors
        }
        fn predecessors_mut(&mut self) -> &mut Vec<Vec<usize>> {
            &mut self.predecessors
        }
        fn block_count(&self) -> usize {
            self.successors.len()
        }
        fn cfg_facts(&self) -> &crate::cfg_analysis::CfgFactCache {
            &self.cfg_facts
        }
        fn cfg_facts_mut(&mut self) -> &mut crate::cfg_analysis::CfgFactCache {
            &mut self.cfg_facts
        }
        fn refresh_cfg_fact_cache(&mut self) {
            self.cfg_facts =
                crate::cfg_analysis::CfgFactCache::analyze(&self.successors, &self.predecessors);
        }
        fn dom_tree(&self) -> &crate::cfg_analysis::DomTree {
            &self.dom_tree
        }
        fn set_dom_tree(&mut self, tree: crate::cfg_analysis::DomTree) {
            self.dom_tree = tree;
        }
        fn fas_virtual_edges(&self) -> &[(usize, usize)] {
            &self.fas_virtual_edges
        }
        fn fas_virtual_edges_mut(&mut self) -> &mut Vec<(usize, usize)> {
            &mut self.fas_virtual_edges
        }
        fn irreducible_edges(&self) -> &HashSet<(usize, usize)> {
            &self.irreducible_edges
        }
        fn irreducible_edges_mut(&mut self) -> &mut HashSet<(usize, usize)> {
            &mut self.irreducible_edges
        }
        fn virtual_block_map(&self) -> &[usize] {
            &self.virtual_block_map
        }
        fn loop_bodies(&self) -> &[crate::loop_analysis::LoopBody] {
            &self.loop_bodies
        }
        fn set_loop_bodies(&mut self, bodies: Vec<crate::loop_analysis::LoopBody>) {
            self.loop_bodies = bodies;
        }
        fn follow_blocks(&self) -> &[Option<usize>] {
            &self.follow_blocks
        }
        fn set_follow_blocks(&mut self, blocks: Vec<Option<usize>>) {
            self.follow_blocks = blocks;
        }
        fn active_switch_targets(&self) -> &HashSet<usize> {
            &self.active_switch_targets
        }
        fn active_switch_targets_mut(&mut self) -> &mut HashSet<usize> {
            &mut self.active_switch_targets
        }
        fn options(&self) -> &fission_midend_core::ir::MlilPreviewOptions {
            &self.options
        }
        fn function_entry_address(&self) -> u64 {
            self.start_addrs[0]
        }
        fn current_function_name(&self) -> Option<&str> {
            Some("diamond_exit_test")
        }
        fn structuring_start(&self) -> Option<std::time::Instant> {
            None
        }
        fn set_structuring_start(&mut self, _t: Option<std::time::Instant>) {}
        fn reset_sese_region_proof_budget(&mut self) {}
        fn structuring_total_work_counter(&self) -> Rc<std::cell::Cell<u64>> {
            self.work_counter.clone()
        }
        fn resource_usage(&self) -> Rc<fission_midend_core::ir::ResourceUsage> {
            self.resource_usage.clone()
        }
        fn reset_structuring_total_work_counter(&mut self) {}
        fn block_target_key(&self, idx: usize) -> u64 {
            self.start_addrs[idx]
        }
        fn block_start_address(&self, idx: usize) -> u64 {
            self.start_addrs[idx]
        }
        fn find_block_index_by_address(&self, address: u64) -> Option<usize> {
            self.start_addrs.iter().position(|&a| a == address)
        }
        fn next_block_address(&self, idx: usize) -> Option<u64> {
            self.start_addrs.get(idx + 1).copied()
        }
        fn fallthrough_index(&self, idx: usize) -> Option<usize> {
            (idx + 1 < self.start_addrs.len()).then_some(idx + 1)
        }
        fn pcode_block_idx(&self, idx: usize) -> usize {
            idx
        }
        fn lower_block_stmts(&mut self, idx: usize) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
            self.call_log.push(("stmts", idx));
            Ok(self.stmts[idx].clone())
        }
        fn lower_block_terminator(
            &mut self,
            block_idx: usize,
        ) -> Result<LoweredTerminator, MlilPreviewError> {
            self.call_log.push(("term", block_idx));
            // The exit searches have no cache here, so a search that does not
            // end shows up as an ever-growing log instead of a hung test.
            assert!(self.call_log.len() < 1_000, "the search did not end");
            Ok(self.terminators[block_idx].clone())
        }
        fn lower_isolated<T, F>(&mut self, lower: F) -> Result<Option<T>, MlilPreviewError>
        where
            Self: Sized,
            F: FnOnce(&mut Self) -> Result<Option<T>, MlilPreviewError>,
        {
            lower(self)
        }
        fn lower_observed<T, F>(&mut self, lower: F) -> Result<T, MlilPreviewError>
        where
            Self: Sized,
            F: FnOnce(&mut Self) -> Result<T, MlilPreviewError>,
        {
            lower(self)
        }
        fn lower_virtual_exit_if_else_isolated(
            &mut self,
            _: usize,
            _: crate::conditionals::VirtualExitIfElsePlan,
            _: crate::host::StructuredChildMap,
            _: crate::host::StructuredChildMap,
        ) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
            Ok(None)
        }
        fn lower_rotated_while_isolated(
            &mut self,
            _: usize,
            _: usize,
        ) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
            Ok(None)
        }
        fn lower_return_join_expr_for_predecessor(
            &mut self,
            _: usize,
            _: usize,
        ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
            Ok(None)
        }
        fn lower_linear_body(
            &mut self,
            _: usize,
            _: LinearExit,
        ) -> Result<Option<(Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
            Ok(None)
        }
        fn lower_linear_body_with_budget(
            &mut self,
            _: usize,
            _: LinearExit,
            _: Option<&mut IfLoweringBudget>,
        ) -> Result<Option<(Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
            Ok(None)
        }
        fn linear_exit(&mut self, _: usize) -> Result<Option<LinearExit>, MlilPreviewError> {
            Ok(None)
        }
        fn linear_exit_with_budget(
            &mut self,
            _: usize,
            _: Option<&mut IfLoweringBudget>,
        ) -> Result<Option<LinearExit>, MlilPreviewError> {
            Ok(None)
        }
        fn shared_linear_exit(
            &mut self,
            _: usize,
            _: usize,
        ) -> Result<Option<LinearExit>, MlilPreviewError> {
            Ok(None)
        }
        fn has_linear_body_cache(&self, _: usize, _: LinearExit) -> bool {
            false
        }
        fn linear_body_cache_get(
            &self,
            _: &LinearBodyCacheKey,
        ) -> Option<crate::linear_types::LinearBodyCachedOutcome> {
            None
        }
        fn linear_body_cache_insert(
            &mut self,
            _: LinearBodyCacheKey,
            _: crate::linear_types::LinearBodyCachedOutcome,
        ) {
        }
        fn linear_body_active_insert(&mut self, _: LinearBodyCacheKey) -> bool {
            true
        }
        fn linear_body_active_remove(&mut self, _: &LinearBodyCacheKey) {}
        fn conditional_tail_active_insert(&mut self, _: ConditionalTailKey) -> bool {
            true
        }
        fn conditional_tail_active_remove(&mut self, _: &ConditionalTailKey) {}
        fn linear_exit_cache_get(&self, _: usize) -> Option<Option<LinearExit>> {
            None
        }
        fn linear_exit_cache_insert(&mut self, _: usize, _: Option<LinearExit>) {}
        fn can_inline_linear_successor(&self, _: usize, _: usize, _: &HashSet<usize>) -> bool {
            false
        }
        fn can_inline_linear_successor_for_region(
            &self,
            _: usize,
            _: usize,
            _: &HashSet<usize>,
            _: LinearExit,
        ) -> bool {
            false
        }
        fn is_trivial_forwarding_block(&self, idx: usize, next_idx: usize) -> bool {
            self.trivial_forwards.contains(&(idx, next_idx))
        }
        fn is_trivial_linear_tail(&self, _: usize) -> bool {
            false
        }
        fn forwarding_block_defines_return_tail_live_in(&self, _: usize, _: usize) -> bool {
            false
        }
        fn record_conditional_tail_mismatch_subtype(&mut self, _: ConditionalTailMismatchSubtype) {}
        fn record_conditional_tail_mismatch_sample(
            &self,
            _: usize,
            _: Option<usize>,
            _: Option<usize>,
            _: LinearExit,
            _: ConditionalTailMismatchSubtype,
            _: &str,
        ) {
        }
        fn bump_rule_block_if_no_exit(&mut self) {}
        fn shared_exit_for_indices(
            &mut self,
            _: &[usize],
        ) -> Result<Option<LinearExit>, MlilPreviewError> {
            Ok(None)
        }
        fn collect_jump_targets(&mut self) -> Result<HashSet<u64>, MlilPreviewError> {
            Ok(HashSet::default())
        }
        fn lsda_landing_pad_labels(&self) -> HashSet<String> {
            HashSet::default()
        }
        fn accept_structured_region(&mut self, _: usize, _: usize, _: &HashSet<u64>) -> bool {
            true
        }
        fn record_extra_absorbed_member(&mut self, _: usize) {}
        fn take_extra_absorbed_members(&mut self) -> Vec<usize> {
            Vec::new()
        }
        fn sese_region_proof_budget_exceeded(&self) -> bool {
            false
        }
        fn region_has_external_entry(&self, _: &HashSet<usize>, _: usize) -> bool {
            false
        }
        fn block_writes_nothing(&self, _: usize) -> bool {
            false
        }
        fn block_only_computes(&self, _: usize) -> bool {
            false
        }
        fn head_has_only_discardable_pure_ops(&self, _: usize) -> bool {
            false
        }
        fn cached_terminator_branch_targets(&self, _: usize) -> Option<Vec<u64>> {
            None
        }
        fn lower_linear_body_for_region_recovery_detailed(
            &mut self,
            _: usize,
            _: LinearExit,
            _: Option<&mut IfLoweringBudget>,
        ) -> Result<LinearBodyLoweringOutcome, MlilPreviewError> {
            unimplemented!()
        }
        fn record_region_body_lowering_reject_reason(&mut self, _: LinearBodyRejectReason) {}
        fn bump_region_linearize_rejected_irreducible_cfg(&mut self) {}
        fn bump_region_linearize_rejected_non_structuring_failure(&mut self) {}
        fn bump_region_linearize_rejected_no_exit(&mut self) {}
        fn bump_region_linearize_rejected_body_lowering_failed(&mut self) {}
        fn bump_region_linearize_rejected_non_advancing(&mut self) {}
        fn bump_region_linearize_structuring(&mut self) {}
        fn bump_region_proof_candidate(&mut self) {}
        fn bump_region_proof_completed(&mut self) {}
        fn record_region_candidate(&mut self, _: &crate::regions::RegionProof) {}
        fn record_selected_region(&mut self, _: &crate::graph::StructureNode) {}
        fn bump_guarded_tail_candidate(&mut self) {}
        fn bump_promotion_candidate(&mut self) {}
        fn bump_promotion_rejected_by_shape(&mut self) {}
        fn bump_promotion_rejected_by_gate(&mut self) {}
        fn bump_region_emit_ready_failed(&mut self) {}
        fn bump_fas_virtual_goto(&mut self) {}
        fn bump_select_bad_edge(&mut self) {}
        fn bump_condition_fold_and(&mut self, _: usize) {}
        fn bump_condition_fold_or(&mut self, _: usize) {}
        fn bump_condition_fold_rejected_side_effect(&mut self) {}
        fn track_loop_control_rewrite_stats(&mut self, _: usize, _: usize, _: usize) {}
        fn bump_loop_control_explicit_reducer(&mut self) {}
        fn bump_loop_while_subgraph_lowered(&mut self) {}
        fn enter_loop_lowering(&mut self, _: usize) -> bool {
            true
        }
        fn leave_loop_lowering(&mut self, _: usize) {}
        fn bump_loop_multi_tail_dowhile_lowered(&mut self) {}
        fn bump_loop_for_lowered(&mut self) {}
        fn bump_loop_multi_exit_break(&mut self) {}
        fn bump_switch_fallthrough_detected(&mut self, _: usize) {}
        fn bump_switch_emit_ready_failed(&mut self) {}
        fn bump_proof_payload_direct_emit(&mut self) {}
        fn bump_sese_child_localized_linear(&mut self) {}
        fn invalidate_terminator_cache(&mut self, _: usize) {}
        fn emit_ready_trace_enabled(&self) -> bool {
            false
        }
        fn emit_ready_trace(&self, _: &str) {}
        fn guarded_tail_trace_enabled(&self) -> bool {
            false
        }
        fn log_try_lower_if_reject(&self, _: usize, _: &str) {}
        fn try_build_guarded_tail_trial(
            &mut self,
            _: &[PreHirStmt],
            _: usize,
            _: &HashMap<String, usize>,
            _: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
        ) -> Option<
            Result<
                crate::guarded_tail::types::GuardedTailTrial,
                crate::guarded_tail::types::GuardedTailWitnessRejection,
            >,
        > {
            None
        }
        fn verify_guarded_tail_trial(
            &mut self,
            _: &[PreHirStmt],
            _: usize,
            _: &crate::guarded_tail::types::GuardedTailTrial,
        ) -> crate::guarded_tail::types::GuardedTailVerification {
            unimplemented!()
        }
        fn build_guarded_tail_execution_plan(
            &mut self,
            _: &[PreHirStmt],
            _: usize,
            _: &crate::guarded_tail::types::GuardedTailTrial,
            _: &crate::guarded_tail::types::GuardedTailVerification,
        ) -> Result<
            crate::guarded_tail::types::GuardedTailExecutionPlan,
            crate::guarded_tail::types::GuardedTailExecutionRejection,
        > {
            unimplemented!()
        }
        fn execute_guarded_tail_plan(
            &mut self,
            _: &mut Vec<PreHirStmt>,
            _: usize,
            _: crate::guarded_tail::types::GuardedTailTrial,
            _: crate::guarded_tail::types::GuardedTailExecutionPlan,
            _: PreHirExpr,
        ) {
        }
        fn discover_guarded_tail_candidates_in_body(&mut self, _: &[PreHirStmt]) {}
        fn mark_promotion_shape_rejection(
            &mut self,
            _: crate::guarded_tail::types::PromotionShapeRejection,
        ) {
        }
        fn mark_promotion_gate_rejection(
            &mut self,
            _: crate::guarded_tail::types::PromotionGateRejection,
        ) {
        }
        fn mark_guarded_tail_execution_rejection(
            &mut self,
            _: crate::guarded_tail::types::GuardedTailExecutionRejection,
        ) {
        }
        fn mark_guarded_tail_canonicalization_failure(
            &mut self,
            _: crate::guarded_tail::types::GuardedTailCanonicalizationFailure,
        ) {
        }
        fn mark_alias_nonlocal_external_before(&mut self) {}
        fn mark_alias_nonlocal_from_external_sites(&mut self, _: usize, _: usize, _: usize) {}
        fn resolve_terminal_join_target(
            &mut self,
            _: &[PreHirStmt],
            _: usize,
            _: &str,
            _: &HashMap<String, usize>,
        ) -> Option<(String, usize)> {
            None
        }
        fn mark_noncanonical_layout_rejection(&mut self) {}
        fn record_guarded_tail_blockgraph_proof(
            &mut self,
            _: usize,
            _: &crate::guarded_tail::types::RegionShapeWitness,
            _: crate::regions::BlockGraphLegalityReason,
        ) {
        }
        fn guarded_tail_function_address(&self) -> u64 {
            self.start_addrs[0]
        }
        fn guarded_tail_trace_emit_snapshot(&self, _: &str, _: &[PreHirStmt], _: usize) {}
        fn bump_structuring_counter(
            &mut self,
            _: crate::guarded_tail::bodies::StructuringCounter,
            _: usize,
        ) {
        }
        fn alloc_temp_binding(
            &mut self,
            _: fission_midend_core::ir::NirType,
            _: Option<fission_midend_core::ir::NirBindingOrigin>,
        ) -> String {
            "tmp".to_string()
        }
        fn find_earliest_owned_join_label_with_diag(
            &mut self,
            _: &[PreHirStmt],
            _: usize,
            _: usize,
            _: &HashMap<String, usize>,
            _: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
            _: bool,
        ) -> Option<(String, usize)> {
            None
        }
        fn suffix_call_uses_preview_unsafe_callee(&self, _: &PreHirStmt) -> Option<String> {
            None
        }
        fn trace_suffix_unknown_call_provenance(&self, _: usize, _: &PreHirStmt) {}
        fn call_effect_summary_for_target(
            &self,
            _: &str,
        ) -> Option<fission_midend_core::ir::NirCallEffectSummary> {
            None
        }
        fn suffix_call_provenance_facts(
            &self,
            _: &str,
            _: Option<u64>,
        ) -> crate::guarded_tail::suffix_window::SuffixCallProvenanceFacts {
            Default::default()
        }
        fn note_unsupported_terminator_emit(&mut self, _: u64) {}
        fn switch_recovery_cfg_admitted(&self, _: usize) -> bool {
            false
        }
        fn has_same_start_address_peer(&self, _: usize) -> bool {
            false
        }
        fn emit_unsupported_control_surface(
            &mut self,
            _: fission_midend_core::ir::UnsupportedControlEvidence,
            _: Option<PreHirExpr>,
        ) -> PreHirStmt {
            PreHirStmt::Return(None, Default::default())
        }
    }

    #[test]
    fn linear_exit_from_backtracks_visited_across_diamond_arms() {
        // 0 -> {1, 2}; 1 -> 2; 2 -> Return
        // True arm (1) inlines 2 and returns; backtracking removes {1, 2} from `visited`
        // so the false arm (2) can still visit 2 rather than treating it as a cycle.
        let mut host = MockDiamondExitHost::new(
            vec![0x1000, 0x1010, 0x1020],
            vec![vec![1, 2], vec![2], vec![]],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".to_string()),
                    true_target: 0x1010,
                    false_target: Some(0x1020),
                },
                LoweredTerminator::Goto(0x1020),
                LoweredTerminator::Return(None, Default::default()),
            ],
        );
        let mut visited = HashSet::default();
        let exit = linear_exit_from(&mut host, 0, &mut visited, 0, None).expect("diamond exit");
        assert_eq!(exit, Some(LinearExit::Return));
        assert!(visited.is_empty());
    }

    /// 0: if (c) goto 1 else goto 2
    /// 1: goto <first>
    /// 2: goto <second>
    /// 3: return
    fn two_arm_host(first: u64, second: u64) -> MockDiamondExitHost {
        MockDiamondExitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030],
            vec![
                vec![1, 2],
                vec![((first - 0x1000) / 0x10) as usize],
                vec![((second - 0x1000) / 0x10) as usize],
                vec![],
            ],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".to_string()),
                    true_target: 0x1010,
                    false_target: Some(0x1020),
                },
                LoweredTerminator::Goto(first),
                LoweredTerminator::Goto(second),
                LoweredTerminator::Return(None, Default::default()),
            ],
        )
    }

    /// Arms that jump to each other have no exit outside themselves. Following
    /// one arm's join to the other used to go round without end.
    #[test]
    fn arms_that_join_each_other_share_no_exit() {
        let mut host = two_arm_host(0x1020, 0x1010);
        let exit = shared_exit_for_indices(&mut host, &[1, 2]).expect("shared exit");
        assert_eq!(exit, None);
    }

    /// An arm that runs into another arm is followed on to where that one
    /// goes.
    #[test]
    fn an_arm_that_runs_into_another_arm_shares_that_arms_exit() {
        let mut host = two_arm_host(0x1020, 0x1030);
        let exit = shared_exit_for_indices(&mut host, &[1, 2]).expect("shared exit");
        assert_eq!(exit, Some(LinearExit::Return));
    }

    fn assign(name: &str, value: i64) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: fission_midend_prehir::PreHirLValue::Var(name.to_string()),
            rhs: PreHirExpr::Const(
                value,
                fission_midend_core::ir::NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        }
    }

    /// `if (c) { x = 2 } else { goto L; L: x = 1 }; return` with the `goto`
    /// alone in its block, the shape a branch to the next instruction leaves
    /// (AArch64 `tbz` followed by `b .+4`):
    ///
    /// 0: if (c) goto 3          (false: 1)
    /// 1: goto 2                 (trivial forwarding block)
    /// 2: x = 1; goto 4
    /// 3: x = 2; goto 4
    /// 4: return
    fn forwarding_arm_host(arm_work: Vec<PreHirStmt>) -> MockDiamondExitHost {
        let mut host = MockDiamondExitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030, 0x1040],
            vec![vec![3, 1], vec![2], vec![4], vec![4], vec![]],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("c".to_string()),
                    true_target: 0x1030,
                    false_target: Some(0x1010),
                },
                LoweredTerminator::Goto(0x1020),
                LoweredTerminator::Goto(0x1040),
                LoweredTerminator::Goto(0x1040),
                LoweredTerminator::Return(None, Default::default()),
            ],
        );
        host.stmts[2] = arm_work;
        host.stmts[3] = vec![assign("x", 2)];
        host.trivial_forwards.insert((1, 2));
        host
    }

    /// The arm that starts at the forwarding block runs block 2 before the
    /// join, so its body has to hold block 2's work. Stopping at block 2 with
    /// an empty body (and no `goto`) made the arm look effect-free, and the
    /// short-circuit `or` rule then printed `if (c) { x = 2 }` with no else:
    /// on the other path `x` was never assigned.
    #[test]
    fn a_forwarding_block_in_front_of_real_work_keeps_that_work_in_the_body() {
        let mut host = forwarding_arm_host(vec![assign("x", 1)]);
        let (body, skip_to) = lower_linear_body(&mut host, 1, LinearExit::Join(4))
            .expect("lowering succeeds")
            .expect("the arm lowers to the join");
        assert_eq!(body.as_slice(), &[assign("x", 1)]);
        assert_eq!(skip_to, 4);
    }

    /// Control: when nothing on the path past the forwarding block prints
    /// anything, the arm is still an empty body that stops at the forwarded
    /// block, as before.
    #[test]
    fn a_forwarding_block_in_front_of_an_empty_path_is_still_an_empty_arm() {
        let mut host = forwarding_arm_host(Vec::new());
        let (body, skip_to) = lower_linear_body(&mut host, 1, LinearExit::Join(4))
            .expect("lowering succeeds")
            .expect("the arm lowers to the join");
        assert!(body.is_empty());
        assert_eq!(skip_to, 2);
    }

    #[test]
    fn lower_linear_body_lowers_block_stmts_before_terminator() {
        let mut host = forwarding_arm_host(vec![assign("x", 1)]);
        let _ = lower_linear_body(&mut host, 0, LinearExit::Join(4))
            .expect("lowering succeeds")
            .expect("diamond lowers to join");
        let first_stmts = host
            .call_log
            .iter()
            .position(|&entry| entry == ("stmts", 0))
            .expect("block 0 stmts lowered");
        let first_term = host
            .call_log
            .iter()
            .position(|&entry| entry == ("term", 0))
            .expect("block 0 terminator lowered");
        assert!(
            first_stmts < first_term,
            "block statements must lower before block terminator so materialized bindings are visible to the condition: {:?}",
            host.call_log
        );
    }
}
