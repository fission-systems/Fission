//! Loop body subgraph lowering, multi-block infloop and single-exit loops.

use super::cond_prefix::structuring_total_work_budget_exceeded;
use super::control_rewrite::LoopControlRewriteStats;
use super::control_rewrite::rewrite_loop_control_gotos_in_stmts;
use super::control_rewrite::rewrite_loop_control_gotos_multi;
use super::do_while::trivial_return_expr;
use super::do_while::try_lower_multiblock_dowhile;
use super::simple_loops::try_lower_dowhile;
use super::simple_loops::try_lower_infloop;
use super::simple_loops::try_lower_infloop_with_break;
use super::while_loop::try_lower_while;
use crate::HashSet;
use crate::conditionals::try_lower_if;
use crate::conditionals::try_lower_if_else;
use crate::conditionals::try_lower_short_circuit_if;
use crate::graph::capture_structuring_failure;
use crate::helpers::block_label;
use crate::helpers::recovered_switch_case_values;
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;
use crate::switch::try_lower_switch;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::PreHirExpr;
use fission_midend_prehir::PreHirStmt;
use fission_midend_prehir::PreHirSwitchCase;
use fission_midend_prehir::util::negate_expr;

// -----------------------------------------------------------------------
// Subgraph body lowering: lower a loop body as a CFG subgraph with
// explicit break/continue context, enabling multi-exit loops.
// -----------------------------------------------------------------------

pub(super) fn lower_loop_exit_stmt(
    host: &mut impl StructuringHost,
    pred_idx: usize,
    target: u64,
    canonical_break_addr: Option<u64>,
) -> Result<PreHirStmt, MlilPreviewError> {
    if Some(target) == canonical_break_addr {
        return Ok(PreHirStmt::Break);
    }
    if let Some(target_idx) = host.find_block_index_by_address(target) {
        let join_expr = host.lower_return_join_expr_for_predecessor(pred_idx, target_idx)?;
        if let Some(expr) = join_expr {
            return Ok(PreHirStmt::Return(
                Some(expr),
                host.block_terminator_origin(target_idx),
            ));
        }
        if let Some(term_ret_expr) = trivial_return_expr(host, target_idx)? {
            return Ok(PreHirStmt::Return(term_ret_expr, Default::default()));
        }
    }
    Ok(PreHirStmt::Goto(block_label(target)))
}

/// Structure the acyclic interior of an already-admitted cyclic owner.
/// This mirrors angr's region ordering: identify/own the loop first, then
/// run ordinary acyclic structuring inside that exact membership set.
pub(super) fn lower_loop_body_via_sese(
    host: &mut impl StructuringHost,
    body_set: &HashSet<usize>,
    start_idx: usize,
    break_idx: usize,
    head_idx: usize,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    with_active_loop_head(host, head_idx, |host| {
        lower_loop_body_via_sese_unguarded(host, body_set, start_idx, break_idx, head_idx)
    })
}

pub(super) fn lower_loop_body_via_sese_unguarded(
    host: &mut impl StructuringHost,
    body_set: &HashSet<usize>,
    start_idx: usize,
    break_idx: usize,
    head_idx: usize,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    if body_set.iter().copied().min() != Some(start_idx) {
        return Ok(None);
    }
    let (mut body, _, _) = crate::sese_driver::build_sese_region_body_for_members(
        host,
        start_idx,
        host.block_count(),
        crate::HashMap::default(),
        body_set,
    )?;
    let continue_label = block_label(host.block_target_key(head_idx));
    let break_label = block_label(host.block_target_key(break_idx));
    let mut stats = LoopControlRewriteStats::default();
    rewrite_loop_control_gotos_in_stmts(
        &mut body,
        Some(&continue_label),
        Some(&break_label),
        &mut stats,
    );
    host.track_loop_control_rewrite_stats(
        stats.break_rewrites,
        stats.continue_rewrites,
        stats.skipped_nested_scope_count,
    );
    while body.last() == Some(&PreHirStmt::Continue) {
        body.pop();
    }
    record_loop_body_ownership(host, body_set, head_idx);
    Ok(Some(body))
}

/// Rewrite control-flow labels after lowering any loop-body path.
///
/// Some structured reducers can consume the remainder of a body and return
/// directly at the loop exit. Keeping this postcondition in one helper makes
/// those early-success paths obey the same break/continue contract as the
/// ordinary residual walk below.
pub(super) fn finalize_loop_body_control(
    host: &mut impl StructuringHost,
    mut body: Vec<PreHirStmt>,
    break_idx: Option<usize>,
    head_idx: usize,
    continue_idx: usize,
) -> Vec<PreHirStmt> {
    let continue_addr = host.block_target_key(continue_idx);
    let continue_labels = std::iter::once(block_label(continue_addr)).collect();
    let break_addr = break_idx.map(|idx| host.block_target_key(idx));
    let break_labels: std::collections::HashSet<String> =
        break_addr.map(block_label).into_iter().collect();

    let mut stats = LoopControlRewriteStats::default();
    rewrite_loop_control_gotos_multi(&mut body, &continue_labels, &break_labels, &mut stats);
    host.track_loop_control_rewrite_stats(
        stats.break_rewrites,
        stats.continue_rewrites,
        stats.skipped_nested_scope_count,
    );
    while body.last() == Some(&PreHirStmt::Continue) {
        body.pop();
    }
    body
}

/// Run `lower` with `head` marked as being lowered. A loop whose head is already being lowered on the
/// current path is never lowered again: that only happens when two loop bodies contain each other (an
/// irreducible region), and each lowering would start the other one without end until the global work
/// budget ran out -- thousands of nested frames for a function a few hundred bytes long. The caller
/// treats the declined lowering like any other failed attempt and falls back to the goto form.
pub(super) fn with_active_loop_head<H: StructuringHost, T>(
    host: &mut H,
    head: usize,
    lower: impl FnOnce(&mut H) -> Result<Option<T>, MlilPreviewError>,
) -> Result<Option<T>, MlilPreviewError> {
    if !host.enter_loop_lowering(head) {
        return Ok(None);
    }
    let result = lower(host);
    host.leave_loop_lowering(head);
    result
}

/// Lower all blocks in `body_set` (the loop body excluding the head) into a HIR statement
/// sequence, treating jumps to `break_idx` as `Break` and jumps to `continue_idx` as `Continue`.
///
/// Algorithm (based on natural loop structure):
/// 1. Process body blocks in sorted index order (forward dominance order for reducible CFGs).
/// 2. For each block, attempt the same structured reducers as `build_multiblock_body`.
/// 3. At the fallback terminator level, intercept exits to break/continue targets directly.
///
/// Returns `None` if the subgraph cannot be lowered (e.g. irreducible subgraph, budget
/// exceeded). Callers should fall through to the goto-based fallback in that case.
pub fn lower_loop_body_subgraph(
    host: &mut impl StructuringHost,
    body_set: &HashSet<usize>,
    start_idx: usize,
    break_idx: Option<usize>,
    head_idx: usize,
    continue_idx: usize,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    let lowered = with_active_loop_head(host, head_idx, |host| {
        lower_loop_body_subgraph_unguarded(
            host,
            body_set,
            start_idx,
            break_idx,
            head_idx,
            continue_idx,
        )
    })?;
    if lowered.is_some() {
        record_loop_body_ownership(host, body_set, head_idx);
    }
    Ok(lowered)
}

/// Report the blocks a lowered loop body emitted past its head as owned by
/// the loop.
///
/// A loop's body set is not a contiguous index range. Loop-body extension
/// (Ghidra's `LoopBody::extend`) absorbs blocks that only lead to the exit --
/// for instance the instruction-free block GCC leaves at a `break` target --
/// and those can sit past the loop's `[head, exit)` span. A region proof built
/// from that span alone leaves such a block unowned, so the enclosing
/// reconstruction emits it a second time after the loop, and the function ends
/// up with two definitions of one label.
///
/// Body blocks laid out *before* the head (a rotated loop's body, entered by a
/// jump to the test) are not reported: the reconstruction walks the region in
/// index order, so a block before the head has already been passed by the time
/// the loop is placed, and the region that walked past it holds it in its own
/// range. Claiming it here as well would be a second owner, not a missing one.
///
/// Every caller of the subgraph lowerings commits the loop once the body has
/// been lowered, so recording here, on success only, is exact.
pub(super) fn record_loop_body_ownership(
    host: &mut impl StructuringHost,
    body_set: &HashSet<usize>,
    head_idx: usize,
) {
    let mut members: Vec<usize> = body_set
        .iter()
        .copied()
        .filter(|&member| member > head_idx)
        .collect();
    members.sort_unstable();
    for member in members {
        host.record_extra_absorbed_member(member);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RotatedLoopSkip {
    BreakExit,
    AdvanceTo(usize),
}

pub(super) fn validate_rotated_loop_skip(
    pos: usize,
    skip_to: usize,
    body_pos: &crate::HashMap<usize, usize>,
    break_indices: &HashSet<usize>,
) -> bool {
    break_indices.contains(&skip_to)
        || body_pos
            .get(&skip_to)
            .is_some_and(|&next_pos| next_pos > pos)
}

pub(super) fn apply_rotated_loop_skip(
    sorted_body: &[usize],
    body_pos: &crate::HashMap<usize, usize>,
    break_indices: &HashSet<usize>,
    pos: usize,
    skip_to: usize,
    consumed_blocks: &mut HashSet<usize>,
) -> Option<RotatedLoopSkip> {
    if break_indices.contains(&skip_to) {
        for &bi in &sorted_body[pos..] {
            consumed_blocks.insert(bi);
        }
        return Some(RotatedLoopSkip::BreakExit);
    }
    let next_pos = *body_pos.get(&skip_to)?;
    if next_pos <= pos {
        return None;
    }
    for &bi in &sorted_body[pos..next_pos] {
        consumed_blocks.insert(bi);
    }
    Some(RotatedLoopSkip::AdvanceTo(next_pos))
}

pub(super) fn lower_loop_body_subgraph_unguarded(
    host: &mut impl StructuringHost,
    body_set: &HashSet<usize>,
    start_idx: usize,
    break_idx: Option<usize>,
    head_idx: usize,
    continue_idx: usize,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    if structuring_total_work_budget_exceeded(host) {
        return Ok(None);
    }

    if body_set.is_empty() {
        return Ok(Some(Vec::new()));
    }

    let break_addr: Option<u64> = break_idx.map(|bi| host.block_target_key(bi));
    let mut exit_addrs: HashSet<u64> = host
        .get_loop_body(head_idx)
        .map(|lb| {
            lb.all_exits
                .iter()
                .filter_map(|&exit| Some(host.block_target_key(exit)))
                .collect()
        })
        .unwrap_or_default();
    if let Some(ba) = break_addr {
        exit_addrs.insert(ba);
    }

    let break_indices: HashSet<usize> = break_idx.into_iter().collect();

    let continue_addr: u64 = host.block_target_key(continue_idx);

    let targeted = host.collect_jump_targets()?;

    // Process blocks in sorted index order; this is preorder-compatible for reducible bodies.
    let mut sorted_body: Vec<usize> = body_set.iter().copied().collect();
    sorted_body.sort_unstable();

    let Some(start_pos) = sorted_body.iter().position(|&i| i == start_idx) else {
        return Ok(None);
    };
    // Rotate so the scan begins at the loop head and wraps around to any
    // body block with a *lower* raw index instead of dropping it. Loop
    // rotation codegen (routine at GCC -O1+) places the latch test before
    // the head in the instruction stream -- `jmp head; latch: ...; head:
    // ...; jcc latch` -- so the latch's block index can be lower than its
    // own head's even though it executes *after* the head on every real
    // iteration. A forward-only scan from `start_pos` silently orphaned
    // that block from this subgraph, which downstream materialized it as
    // a bogus second definition site for loop-invariant values read at
    // the head (only one of which was actually reachable, so the other
    // read them uninitialized).
    sorted_body.rotate_left(start_pos);
    let start_pos = 0;
    let body_pos: crate::HashMap<usize, usize> = sorted_body
        .iter()
        .enumerate()
        .map(|(p, &bi)| (bi, p))
        .collect();

    let mut result_stmts: Vec<PreHirStmt> = Vec::new();
    let mut emitted_labels: HashSet<u64> = HashSet::default();
    // Graph-native exclusive emission (Ghidra CollapseStructure invariant):
    // each body_set block index is lowered at most once. Nested structured
    // regions tombstone `[idx, skip_to)` so residual walk cannot re-emit.
    let mut consumed_blocks: HashSet<usize> = HashSet::default();
    // Addresses within body_set that must have a label emitted regardless of `targeted`.
    // Pre-populated by scanning:
    //   (a) terminator_cache for already-lowered terminators, and
    //   (b) raw CFG successors (always available) for body-internal edges.
    // This handles both forward and backward jump references before blocks are lowered.
    let mut force_labels: HashSet<u64> = HashSet::default();
    {
        let body_addrs: HashSet<u64> = body_set
            .iter()
            .map(|&bi| host.block_target_key(bi))
            .collect();
        for &bi in body_set.iter() {
            // (a) Cached terminator branch targets (no re-lowering).
            if let Some(targets) = host.cached_terminator_branch_targets(bi) {
                for t in targets {
                    if body_addrs.contains(&t) {
                        force_labels.insert(t);
                    }
                }
            }
            // (b) Raw CFG successors inside the body set.
            for &succ_idx in &host.successors()[bi] {
                if body_set.contains(&succ_idx) {
                    force_labels.insert(host.block_target_key(succ_idx));
                }
            }
        }
    }
    let mut last_structuring_failure = None;
    let mut pos = start_pos;

    while pos < sorted_body.len() {
        let idx = sorted_body[pos];
        if consumed_blocks.contains(&idx) {
            pos += 1;
            continue;
        }

        // --- Attempt structured reducers, but only accept if skip_to advances in rotated order ---
        macro_rules! try_reducer {
            ($call:expr) => {{
                // Ownership recorded by a nested attempt belongs to that
                // attempt: keep it only if the nested region is accepted.
                let enclosing_members = host.take_extra_absorbed_members();
                let attempt = $call;
                let attempt_members = host.take_extra_absorbed_members();
                for member in enclosing_members {
                    host.record_extra_absorbed_member(member);
                }
                if let Some((stmt, skip_to)) =
                    capture_structuring_failure(attempt, &mut last_structuring_failure)?
                {
                    if validate_rotated_loop_skip(pos, skip_to, &body_pos, &break_indices)
                        && host.accept_structured_region(idx, skip_to, &targeted)
                    {
                        for member in attempt_members {
                            host.record_extra_absorbed_member(member);
                        }
                        result_stmts.push(stmt);
                        // Exclusive emission: region owns sorted_body[pos..next_pos]
                        // in rotated loop coordinates, not raw block-ID inequalities.
                        match apply_rotated_loop_skip(
                            &sorted_body,
                            &body_pos,
                            &break_indices,
                            pos,
                            skip_to,
                            &mut consumed_blocks,
                        ) {
                            Some(RotatedLoopSkip::BreakExit) => {
                                return Ok(Some(finalize_loop_body_control(
                                    host,
                                    result_stmts,
                                    break_idx,
                                    head_idx,
                                    continue_idx,
                                )));
                            }
                            Some(RotatedLoopSkip::AdvanceTo(mut next_pos)) => {
                                while next_pos < sorted_body.len()
                                    && consumed_blocks.contains(&sorted_body[next_pos])
                                {
                                    next_pos += 1;
                                }
                                pos = next_pos;
                                continue;
                            }
                            None => {}
                        }
                    }
                }
            }};
        }

        try_reducer!(try_lower_switch(host, idx));
        try_reducer!(try_lower_dowhile(host, idx));
        try_reducer!(try_lower_while(host, idx));
        try_reducer!(try_lower_infloop_with_break(host, idx));
        try_reducer!(try_lower_infloop(host, idx));
        try_reducer!(try_lower_short_circuit_if(host, idx));
        try_reducer!(try_lower_if_else(host, idx));
        try_reducer!(try_lower_if(host, idx));

        // --- Fallback: emit block with loop-context-aware terminator ---
        // Residual emission still exclusive: one emit per block index.
        consumed_blocks.insert(idx);
        let block_key = host.block_target_key(idx);
        if (idx == start_idx || targeted.contains(&block_key) || force_labels.contains(&block_key))
            && emitted_labels.insert(block_key)
        {
            result_stmts.push(PreHirStmt::Label(block_label(block_key)));
        }
        result_stmts.extend(host.lower_block_stmts(idx)?);

        match host.lower_block_terminator(idx)? {
            LoweredTerminator::Return(expr, origin) => {
                result_stmts.push(PreHirStmt::Return(expr, origin));
            }
            LoweredTerminator::Goto(target) | LoweredTerminator::Fallthrough(Some(target)) => {
                if exit_addrs.contains(&target) {
                    let exit_stmt = lower_loop_exit_stmt(host, idx, target, break_addr)?;
                    if matches!(exit_stmt, PreHirStmt::Break) {
                        host.bump_loop_multi_exit_break();
                    }
                    result_stmts.push(exit_stmt);
                } else if target == continue_addr {
                    result_stmts.push(PreHirStmt::Continue);
                } else if host.next_block_address(idx) != Some(target) {
                    // Track this target as requiring a label if it is in the body.
                    if let Some(target_idx) = host.find_block_index_by_address(target) {
                        if body_set.contains(&target_idx) {
                            force_labels.insert(target);
                        }
                    }
                    result_stmts.push(PreHirStmt::Goto(block_label(target)));
                }
            }
            LoweredTerminator::Fallthrough(None) => {}
            LoweredTerminator::Cond {
                cond,
                true_target,
                false_target,
                origin,
                ..
            } => {
                let next_addr = host.next_block_address(idx);
                // Check if either arm is the exit or continue target
                let true_is_exit = exit_addrs.contains(&true_target);
                let false_is_exit = false_target.is_some_and(|target| exit_addrs.contains(&target));
                let true_is_continue = true_target == continue_addr;
                let false_is_continue = false_target == Some(continue_addr);

                if true_is_exit && false_is_continue {
                    let exit_stmt = lower_loop_exit_stmt(host, idx, true_target, break_addr)?;
                    let is_break = matches!(exit_stmt, PreHirStmt::Break);
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond,
                        then_body: std::rc::Rc::new(vec![exit_stmt]),
                        else_body: std::rc::Rc::new(vec![PreHirStmt::Continue]),
                    });
                    if is_break {
                        host.bump_loop_multi_exit_break();
                    }
                } else if false_is_exit && true_is_continue {
                    let false_target = false_target.expect("false exit target");
                    let exit_stmt = lower_loop_exit_stmt(host, idx, false_target, break_addr)?;
                    let is_break = matches!(exit_stmt, PreHirStmt::Break);
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond: negate_expr(cond),
                        then_body: std::rc::Rc::new(vec![exit_stmt]),
                        else_body: std::rc::Rc::new(vec![PreHirStmt::Continue]),
                    });
                    if is_break {
                        host.bump_loop_multi_exit_break();
                    }
                } else if true_is_exit && false_is_exit {
                    let false_target = false_target.expect("false exit target");
                    let true_stmt = lower_loop_exit_stmt(host, idx, true_target, break_addr)?;
                    let false_stmt = lower_loop_exit_stmt(host, idx, false_target, break_addr)?;
                    if matches!(true_stmt, PreHirStmt::Break)
                        || matches!(false_stmt, PreHirStmt::Break)
                    {
                        host.bump_loop_multi_exit_break();
                    }
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond,
                        then_body: std::rc::Rc::new(vec![true_stmt]),
                        else_body: std::rc::Rc::new(vec![false_stmt]),
                    });
                } else if true_is_exit && !false_is_exit {
                    // `if (cond) exit;` then continue with false arm
                    let exit_stmt = lower_loop_exit_stmt(host, idx, true_target, break_addr)?;
                    let is_break = matches!(exit_stmt, PreHirStmt::Break);
                    let else_body = match false_target {
                        Some(ft) if Some(ft) != next_addr => {
                            if let Some(target_idx) = host.find_block_index_by_address(ft) {
                                if body_set.contains(&target_idx) {
                                    force_labels.insert(ft);
                                }
                            }
                            vec![PreHirStmt::Goto(block_label(ft))]
                        }
                        _ => Vec::new(),
                    };
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond,
                        then_body: std::rc::Rc::new(vec![exit_stmt]),
                        else_body: std::rc::Rc::new(else_body),
                    });
                    if is_break {
                        host.bump_loop_multi_exit_break();
                    }
                } else if false_is_exit && !true_is_exit {
                    // `if (!cond) exit;` then continue with true arm
                    let false_target = false_target.expect("false exit target");
                    let exit_stmt = lower_loop_exit_stmt(host, idx, false_target, break_addr)?;
                    let is_break = matches!(exit_stmt, PreHirStmt::Break);
                    let else_body = if Some(true_target) != next_addr {
                        if let Some(target_idx) = host.find_block_index_by_address(true_target) {
                            if body_set.contains(&target_idx) {
                                force_labels.insert(true_target);
                            }
                        }
                        vec![PreHirStmt::Goto(block_label(true_target))]
                    } else {
                        Vec::new()
                    };
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond: negate_expr(cond),
                        then_body: std::rc::Rc::new(vec![exit_stmt]),
                        else_body: std::rc::Rc::new(else_body),
                    });
                    if is_break {
                        host.bump_loop_multi_exit_break();
                    }
                } else if true_is_continue && !false_is_continue {
                    let else_body = match false_target {
                        Some(ft) if Some(ft) != next_addr => {
                            if let Some(target_idx) = host.find_block_index_by_address(ft) {
                                if body_set.contains(&target_idx) {
                                    force_labels.insert(ft);
                                }
                            }
                            vec![PreHirStmt::Goto(block_label(ft))]
                        }
                        _ => Vec::new(),
                    };
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond,
                        then_body: std::rc::Rc::new(vec![PreHirStmt::Continue]),
                        else_body: std::rc::Rc::new(else_body),
                    });
                } else if false_is_continue && !true_is_continue {
                    let else_body = if Some(true_target) != next_addr {
                        if let Some(target_idx) = host.find_block_index_by_address(true_target) {
                            if body_set.contains(&target_idx) {
                                force_labels.insert(true_target);
                            }
                        }
                        vec![PreHirStmt::Goto(block_label(true_target))]
                    } else {
                        Vec::new()
                    };
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond: negate_expr(cond),
                        then_body: std::rc::Rc::new(vec![PreHirStmt::Continue]),
                        else_body: std::rc::Rc::new(else_body),
                    });
                } else {
                    // General conditional: emit as if/goto like build_multiblock_body fallback
                    let then_body: Vec<PreHirStmt> = if next_addr == Some(true_target) {
                        Vec::new()
                    } else {
                        // Track this as requiring a label if it is in the body.
                        if let Some(target_idx) = host.find_block_index_by_address(true_target) {
                            if body_set.contains(&target_idx) {
                                force_labels.insert(true_target);
                            }
                        }
                        vec![PreHirStmt::Goto(block_label(true_target))]
                    };
                    let else_body = match false_target {
                        Some(ft) if Some(ft) != next_addr => {
                            // Track this as requiring a label if it is in the body.
                            if let Some(target_idx) = host.find_block_index_by_address(ft) {
                                if body_set.contains(&target_idx) {
                                    force_labels.insert(ft);
                                }
                            }
                            vec![PreHirStmt::Goto(block_label(ft))]
                        }
                        _ => Vec::new(),
                    };
                    result_stmts.push(PreHirStmt::If {
                        origin,
                        cond,
                        then_body: std::rc::Rc::new(then_body),
                        else_body: std::rc::Rc::new(else_body),
                    });
                }
            }
            LoweredTerminator::Unsupported { .. } => {
                // Propagate as an unsupported marker; caller will fall back.
                return Ok(None);
            }
            LoweredTerminator::Switch {
                expr,
                targets,
                default_target,
                min_val,
                proof,
                origin,
                ..
            } => {
                // Switch inside loop body: emit as switch with gotos, rewrite pass will clean
                let (case_values, _used_proof_payload) =
                    recovered_switch_case_values(&targets, default_target, min_val, proof.as_ref());
                let cases = case_values
                    .into_iter()
                    .map(|(value, target)| PreHirSwitchCase {
                        values: vec![value],
                        body: std::rc::Rc::new(vec![PreHirStmt::Goto(block_label(target))]),
                    })
                    .collect();
                result_stmts.push(PreHirStmt::Switch {
                    origin,
                    expr,
                    cases,
                    default: std::rc::Rc::new(
                        default_target
                            .map(block_label)
                            .map(PreHirStmt::Goto)
                            .into_iter()
                            .collect(),
                    ),
                });
            }
        }

        pos += 1;
    }

    Ok(Some(finalize_loop_body_control(
        host,
        result_stmts,
        break_idx,
        head_idx,
        continue_idx,
    )))
}

/// Structures a **multi-block infinite loop** — a loop whose `all_exits` is empty,
/// meaning no edge inside the body ever leaves the loop.
///
/// These are not caught by `try_lower_infloop` (single-block host-loop) or
/// `try_lower_while` (requires a conditional exit at the head).  This reducer
/// detects them via `LoopBody::is_infinite_loop_candidate` and emits
/// `while(true) { body }`.
pub fn try_lower_multiblock_infloop(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let body_blocks: Vec<usize> = {
        let Some(loop_body) = host.get_loop_body(idx) else {
            return Ok(None);
        };
        if !loop_body.is_infinite_loop_candidate() {
            return Ok(None);
        }
        if loop_body.body.len() < 2 {
            // Single-block infinite loops are handled by try_lower_infloop.
            return Ok(None);
        }
        loop_body.body.clone()
    };

    // Include ALL body blocks (including the head) in the subgraph so that the head
    // block's statements are naturally emitted first.  The head block is the start.
    let body_set: HashSet<usize> = body_blocks.iter().copied().collect();

    let Some(lowered) = lower_loop_body_subgraph(
        host, &body_set, idx,  // start at the loop head
        None, // no break exit — truly infinite
        idx,  // head for continue detection
        idx,  // continue target
    )?
    else {
        return Ok(None);
    };

    let max_body_idx = body_blocks.iter().copied().max().unwrap_or(idx);
    Ok(Some((
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: std::rc::Rc::new(lowered),
        },
        max_body_idx + 1,
    )))
}

/// Structures a natural loop whose only exit leaves from the **middle** of
/// the body: `while (1) { A; if (c) break; B; }`.
///
/// `try_lower_while` needs the exit test at the head and
/// `try_lower_multiblock_dowhile` needs it at the latch. When the back edge
/// comes from an unconditional block (the "loop and a half", or a latch that
/// only reloads loop-carried values before jumping back to the head), neither
/// applies, and the loop used to surface as a backward `goto`.
///
/// Admission is a CFG fact, not a layout guess:
/// - the head has a natural loop body (`LoopBody`) with exactly one exit
///   target, which is the canonical exit;
/// - the body occupies exactly the block range `[head, exit)`, so the region
///   the collapse driver claims for the candidate (`[start, skip_to)`) is the
///   loop body and nothing else.
///
/// Every edge to the exit becomes `break` and every edge back to the head
/// `continue`, through the same subgraph lowering the other loop reducers use.
pub fn try_lower_single_exit_loop(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    if structuring_total_work_budget_exceeded(host) {
        return Ok(None);
    }
    let (exit_idx, body_set, first_member) = {
        let Some(loop_body) = host.get_loop_body(idx) else {
            return Ok(None);
        };
        let Some(exit_idx) = loop_body.exit_idx else {
            return Ok(None);
        };
        if loop_body.all_exits.as_slice() != [exit_idx] || exit_idx <= idx {
            return Ok(None);
        }
        let body_set: HashSet<usize> = loop_body.body.iter().copied().collect();
        let Some(first_member) = body_set.iter().copied().min() else {
            return Ok(None);
        };
        if body_set.len() != exit_idx - first_member
            || !(first_member..exit_idx).all(|b| body_set.contains(&b))
        {
            return Ok(None);
        }
        (exit_idx, body_set, first_member)
    };
    // A rotated layout places part of the body (typically the block that
    // reloads loop-carried values and jumps back) below the head. Those blocks
    // are outside the `[head, exit)` range the collapse driver claims, so they
    // must be claimed explicitly -- and only when no rule can have built a
    // region of its own from them: a single successor and not a loop head.
    for member in first_member..idx {
        if host.successors().get(member).map_or(0, Vec::len) != 1
            || host.get_loop_body(member).is_some()
        {
            return Ok(None);
        }
    }

    let Some(lowered) = lower_loop_body_subgraph(host, &body_set, idx, Some(exit_idx), idx, idx)?
    else {
        return Ok(None);
    };
    // A body that never reaches its `break` would make the loop's exit, and
    // everything structured after it, unreachable in the printed code.
    if !stmts_contain_break(&lowered) {
        return Ok(None);
    }
    for member in first_member..idx {
        host.record_extra_absorbed_member(member);
    }
    host.bump_loop_while_subgraph_lowered();
    Ok(Some((
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: std::rc::Rc::new(lowered),
        },
        exit_idx,
    )))
}

/// Whether `stmts` hold a `break` that leaves the loop they are the body of
/// (a `break` inside a nested loop or switch belongs to that construct).
pub(super) fn stmts_contain_break(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Break => true,
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => stmts_contain_break(then_body) || stmts_contain_break(else_body),
        PreHirStmt::Block(body) => stmts_contain_break(body),
        PreHirStmt::While { .. }
        | PreHirStmt::DoWhile { .. }
        | PreHirStmt::For { .. }
        | PreHirStmt::Switch { .. }
        | PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Continue => false,
    })
}
