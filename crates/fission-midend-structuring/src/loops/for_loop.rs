//! For-loop pattern detection and lowering.

use super::cond_prefix::count_var_refs;
use super::cond_prefix::var_read_before_write_walk;
use super::subgraph::lower_loop_body_subgraph;
use crate::HashSet;
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;
use crate::linear_types::structuring_diag_enabled;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_prehir::PreHirLValue;
use fission_midend_prehir::PreHirStmt;
use fission_midend_prehir::util::expr_has_side_effecting_call;
use fission_midend_prehir::util::negate_expr;

// -----------------------------------------------------------------------
// For-loop pattern detection
// -----------------------------------------------------------------------

/// Whether `block` ends in an unconditional transfer to `target`. Call it only
/// inside [`StructuringHost::lower_observed`]: it lowers the terminator.
pub(super) fn block_jumps_only_to(
    host: &mut impl StructuringHost,
    block: usize,
    target: u64,
) -> bool {
    // A terminator the host cannot lower proves nothing: reject the
    // candidate instead of failing the enclosing lowering.
    matches!(
        host.lower_block_terminator(block),
        Ok(LoweredTerminator::Goto(to) | LoweredTerminator::Fallthrough(Some(to))) if to == target
    )
}

/// Attempt to recognise and lower a for-loop pattern starting at `idx`.
///
/// CFG invariants that must ALL hold:
///
/// 1. `idx` is a valid while-loop head: CBranch with one arm pointing to `exit_idx`.
/// 2. **Latch invariant**: the LoopBody has exactly one tail, and the tail is dominated
///    by the head (`dom_tree.dominates(head_idx, tail_idx)`).
/// 3. **Init invariant**: the head has exactly one predecessor that is OUTSIDE the loop
///    body (the init block), and that init block lowers to a single `Assign` statement.
/// 4. **Update invariant**: the latch block (excluding its back-edge) lowers to a single
///    `Assign` statement (the loop counter update).
/// 5. **Variable invariant**: init's LHS and update's LHS name the same variable.
///
/// On success emits `PreHirStmt::For { init, cond, update, body }` and returns
/// `(stmt, exit_idx)`. The init block is skipped by returning the adjusted `skip_to`.
pub fn try_lower_for(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    // ── Invariant 1: valid while-loop head (CBranch + LoopBody with exit) ──
    // Extract all needed data from LoopBody before taking &mut host borrows.
    let (exit_idx, latch_idx, body_set) = {
        let Some(lb) = host.get_loop_body(idx) else {
            return Ok(None);
        };
        let Some(exit_idx) = lb.exit_idx else {
            return Ok(None);
        };
        if lb.tails.len() != 1 {
            return Ok(None);
        }
        let latch_idx = lb.tails[0];
        let body_set: HashSet<usize> = lb.body.iter().copied().collect();
        (exit_idx, latch_idx, body_set)
    };

    // ── Invariant 2: latch dominated by head ──
    if !host.dom_tree().dominates(idx, latch_idx) {
        return Ok(None);
    }

    // ── Confirm head has CBranch with one arm → exit ──
    let LoweredTerminator::Cond {
        cond,
        true_target,
        false_target,
        ..
    } = host.lower_block_terminator(idx)?
    else {
        return Ok(None);
    };
    let exit_addr = host.block_target_key(exit_idx);
    let head_addr = host.block_target_key(idx);
    let (while_cond, body_addr) = if true_target == exit_addr {
        let Some(body_addr) = false_target else {
            return Ok(None);
        };
        (negate_expr(cond), body_addr)
    } else if false_target == Some(exit_addr) {
        (cond, true_target)
    } else {
        return Ok(None);
    };

    // A for-loop head contributes only its condition to the resulting HIR.
    // Prove from raw p-code that lowering the discarded prefix cannot emit
    // a side effect or nested control-flow statement, and then verify that any
    // lowered variable assignments in `head` are pure and completely dead
    // across both `while_cond` and every path leaving `head`.
    if !host.head_has_only_discardable_pure_ops(idx) {
        return Ok(None);
    }
    let diag = structuring_diag_enabled();

    // ── Invariant 3: exactly one outside-loop predecessor of head (init block) ──
    let outside_preds: Vec<usize> = host.predecessors()[idx]
        .iter()
        .copied()
        .filter(|&p| !body_set.contains(&p))
        .collect();
    if outside_preds.len() != 1 {
        if diag {
            eprintln!(
                "[DIAG] try_lower_for reject: idx={} reason=outside_preds_count count={}",
                idx,
                outside_preds.len()
            );
        }
        return Ok(None);
    }
    let init_idx = outside_preds[0];
    // Init block must lower to exactly one Assign statement
    let init_stmts = host.lower_block_stmts(init_idx)?;
    if init_stmts.len() != 1 {
        if diag {
            eprintln!(
                "[DIAG] try_lower_for reject: idx={} reason=init_block_stmt_count init_idx={} count={}",
                idx,
                init_idx,
                init_stmts.len()
            );
        }
        return Ok(None);
    }
    let PreHirStmt::Assign {
        lhs: ref init_lhs, ..
    } = init_stmts[0]
    else {
        if diag {
            eprintln!(
                "[DIAG] try_lower_for reject: idx={} reason=init_stmt_not_assign",
                idx
            );
        }
        return Ok(None);
    };
    let init_var_name = match init_lhs {
        PreHirLValue::Var(name) => name.clone(),
        _ => {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_for reject: idx={} reason=init_lhs_not_var",
                    idx
                );
            }
            return Ok(None);
        }
    };

    // ── Invariant 4: latch lowers to exactly one Assign (the update) ──
    let latch_stmts = host.lower_block_stmts(latch_idx)?;
    if latch_stmts.len() != 1 {
        if diag {
            eprintln!(
                "[DIAG] try_lower_for reject: idx={} reason=latch_block_stmt_count latch_idx={} count={}",
                idx,
                latch_idx,
                latch_stmts.len()
            );
        }
        return Ok(None);
    }
    let PreHirStmt::Assign {
        lhs: ref update_lhs,
        ..
    } = latch_stmts[0]
    else {
        if diag {
            eprintln!(
                "[DIAG] try_lower_for reject: idx={} reason=latch_stmt_not_assign",
                idx
            );
        }
        return Ok(None);
    };

    // ── Invariant 5: init and update assign to the same variable ──
    let update_var_name = match update_lhs {
        PreHirLValue::Var(name) => name.clone(),
        _ => {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_for reject: idx={} reason=update_lhs_not_var",
                    idx
                );
            }
            return Ok(None);
        }
    };
    if init_var_name != update_var_name {
        if diag {
            eprintln!(
                "[DIAG] try_lower_for reject: idx={} reason=init_update_var_mismatch init_var={} update_var={}",
                idx, init_var_name, update_var_name
            );
        }
        return Ok(None);
    }

    // ── Invariant 6: the candidate absorbs init, head and latch only where
    // that changes no observable behaviour ──
    // These checks run after the init and latch lowering above, in the
    // order a candidate that fails them was always lowered: rejecting one
    // here must not change which blocks the host has lowered so far.
    //
    // The `for` header absorbs `init` only when init is entered by falling
    // through from its sole predecessor (or is the entry) and itself falls
    // straight into the head: no other edge (CFG or FAS-virtual) may reach
    // or leave it.
    //
    // The CFG successor set and the lowered terminator are separate facts
    // (a lowering can fold a branch to a plain jump while the CFG keeps the
    // edge, and a terminator branching twice to the head has one CFG
    // successor), so the init and latch checks test both.
    if host.successors()[init_idx].as_slice() != [idx]
        || host
            .fas_virtual_edges()
            .iter()
            .any(|&(from, to)| from == init_idx || to == init_idx)
    {
        return Ok(None);
    }
    let init_key = host.block_target_key(init_idx);
    let init_preds = &host.predecessors()[init_idx];
    let init_entry_safe = match init_preds.as_slice() {
        [] => true,
        [pred] => {
            host.successors()[*pred].as_slice() == [init_idx]
                && host.next_block_address(*pred) == Some(init_key)
                && init_idx + 1 == idx
        }
        _ => false,
    };
    if !init_entry_safe {
        return Ok(None);
    }

    // The latch must transfer unconditionally back to the head.
    if host.successors()[latch_idx].as_slice() != [idx]
        || host
            .fas_virtual_edges()
            .iter()
            .any(|&(from, _)| from == latch_idx)
    {
        return Ok(None);
    }

    // The init and latch terminators and the head are lowered only to
    // inspect them: the `for` keeps the head's condition and drops the rest,
    // so the lowering must not leave bindings behind. One observation covers
    // all three, because each `lower_observed` forks the host. Materializing
    // the head is costly for unrolled arithmetic loops (d3f452326), so it
    // runs last, after every cheaper guard above has passed.
    let probes_pass = host.lower_observed(|observed| {
        if !block_jumps_only_to(observed, init_idx, head_addr)
            || !block_jumps_only_to(observed, latch_idx, head_addr)
        {
            return Ok(false);
        }
        let Ok(head_stmts) = observed.lower_block_stmts(idx) else {
            return Ok(false);
        };
        let mut head_names = Vec::with_capacity(head_stmts.len());
        for stmt in &head_stmts {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } = stmt
            else {
                return Ok(false);
            };
            if expr_has_side_effecting_call(rhs) || count_var_refs(&while_cond, name) > 0 {
                return Ok(false);
            }
            head_names.push(name.as_str());
        }
        if head_names.is_empty() {
            return Ok(true);
        }
        let mut head_succs = observed.successors()[idx].clone();
        for &(from, to) in observed.fas_virtual_edges() {
            if from == idx && !head_succs.contains(&to) {
                head_succs.push(to);
            }
        }
        Ok(!var_read_before_write_walk(
            observed,
            &head_succs,
            &head_names,
        )?)
    })?;
    if !probes_pass {
        return Ok(None);
    }

    // ── Lower the loop body: body_blocks = body_set \ {head, latch} ──
    let body_blocks: HashSet<usize> = body_set
        .iter()
        .copied()
        .filter(|&b| b != idx && b != latch_idx)
        .collect();

    let Some(body_start_idx) = host.find_block_index_by_address(body_addr) else {
        return Ok(None);
    };

    let for_body = if body_blocks.is_empty() {
        // Empty body (tight counter loop)
        Vec::new()
    } else {
        let Some(lowered) = lower_loop_body_subgraph(
            host,
            &body_blocks,
            body_start_idx,
            Some(exit_idx),
            idx,
            latch_idx,
        )?
        else {
            return Ok(None);
        };
        lowered
    };

    // The init block is embedded in the for header even though it is outside
    // the candidate's contiguous region span. Mark that non-contiguous
    // ownership only after the whole candidate has succeeded, so rejected
    // attempts cannot consume the predecessor.
    host.record_extra_absorbed_member(init_idx);

    let init_box = Box::new(init_stmts.into_iter().next().unwrap());
    let update_box = Box::new(latch_stmts.into_iter().next().unwrap());

    host.bump_loop_for_lowered();

    Ok(Some((
        PreHirStmt::For {
            origin: Default::default(),
            init: Some(init_box),
            cond: Some(while_cond),
            update: Some(update_box),
            body: std::rc::Rc::new(for_body),
        },
        exit_idx,
    )))
}
