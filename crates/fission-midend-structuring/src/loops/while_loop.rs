//! While-loop lowering (`try_lower_while`, rotated while).

use super::cond_prefix::any_var_read_before_write_from;
use super::cond_prefix::loop_exit_blocks;
use super::cond_prefix::structuring_total_work_budget_exceeded;
use super::cond_prefix::try_fold_cond_prefix;
use super::control_rewrite::LoopControlRewriteStats;
use super::control_rewrite::rewrite_loop_control_gotos_in_stmts;
use super::subgraph::lower_loop_body_subgraph;
use super::subgraph::lower_loop_body_via_sese;
use crate::HashSet;
use crate::conditionals::is_trivial_structuring_stmt;
use crate::helpers::block_label;
use crate::host::StructuringHost;
use crate::linear_types::IfLoweringBudget;
use crate::linear_types::LinearExit;
use crate::linear_types::LoweredTerminator;
use crate::linear_types::structuring_diag_enabled;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::PreHirExpr;
use fission_midend_prehir::PreHirLValue;
use fission_midend_prehir::PreHirStmt;
use fission_midend_prehir::util::negate_expr;

pub fn try_lower_while(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    try_lower_while_impl(host, idx, false)
}

/// Lower an already graph-admitted rotated natural loop. Unlike the ordinary
/// speculative reducer, its body is recursively structured inside the proven
/// loop membership set before the loop node is committed.
pub fn try_lower_rotated_while(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    try_lower_while_impl(host, idx, true)
}

pub(super) fn try_lower_while_impl(
    host: &mut impl StructuringHost,
    idx: usize,
    structure_body_members: bool,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    if structuring_total_work_budget_exceeded(host) {
        return Ok(None);
    }

    let diag = structuring_diag_enabled();
    let block_addr = host.block_start_address(idx);
    let mut budget = IfLoweringBudget::new(
        host.options(),
        idx,
        block_addr,
        "try_lower_while",
        host.structuring_total_work_counter(),
        host.resource_usage(),
    );
    if diag {
        eprintln!(
            "[DIAG] try_lower_while start: idx={} block=0x{:x} x86_guard={}",
            idx, block_addr, budget.enabled
        );
    }

    let result = (|| {
        if budget.checkpoint("terminator_pre") {
            return Ok(None);
        }
        let LoweredTerminator::Cond {
            cond,
            true_target,
            false_target,
            origin,
        } = host.lower_block_terminator(idx)?
        else {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_while reject: idx={} block=0x{:x} reason=non_conditional_head",
                    idx, block_addr
                );
            }
            return Ok(None);
        };
        if budget.checkpoint("terminator_post") {
            return Ok(None);
        }

        if budget.checkpoint("cond_prefix_pre") {
            return Ok(None);
        }
        let cond_prefix = host.lower_block_stmts(idx)?;
        if budget.checkpoint("cond_prefix_post") {
            return Ok(None);
        }
        if !cond_prefix.iter().all(is_trivial_structuring_stmt) {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_while reject: idx={} block=0x{:x} reason=nontrivial_condition_prefix stmt_count={}",
                    idx,
                    block_addr,
                    cond_prefix.len()
                );
            }
            return Ok(None);
        }

        let loop_body = host.get_loop_body(idx);

        // While loops should always have an exit target
        let Some(exit_idx) = loop_body.and_then(|lb| lb.exit_idx) else {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_while reject: idx={} block=0x{:x} reason=missing_loop_exit loop_body={:?}",
                    idx, block_addr, loop_body
                );
            }
            return Ok(None);
        };

        let exit_addr = host.block_target_key(exit_idx);

        let (cond, body_addr) = if true_target == exit_addr {
            let Some(body_addr) = false_target else {
                return Ok(None);
            };
            (negate_expr(cond), body_addr)
        } else if false_target == Some(exit_addr) {
            let body_addr = true_target;
            (cond, body_addr)
        } else {
            // If neither branch goes to the computed exit edge, this is not a strictly formed while loop tail
            if diag {
                eprintln!(
                    "[DIAG] try_lower_while reject: idx={} block=0x{:x} reason=exit_target_mismatch true=0x{:x} false={:?} exit=0x{:x}",
                    idx, block_addr, true_target, false_target, exit_addr
                );
            }
            return Ok(None);
        };

        let body_idx = host
            .find_block_index_by_address(body_addr)
            .ok_or(MlilPreviewError::UnsupportedCfgRegionShape)?;

        if budget.checkpoint("body_pre") {
            return Ok(None);
        }
        let Some((body, loop_join_idx)) =
            host.lower_linear_body_with_budget(body_idx, LinearExit::Join(idx), Some(&mut budget))?
        else {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_while reject: idx={} block=0x{:x} reason=linear_body_rejected body_idx={}",
                    idx, block_addr, body_idx
                );
            }
            return Ok(None);
        };
        if budget.checkpoint("body_post") {
            return Ok(None);
        }
        if loop_join_idx != idx {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_while reject: idx={} block=0x{:x} reason=linear_body_wrong_join actual={} expected={}",
                    idx, block_addr, loop_join_idx, idx
                );
            }
            return Ok(None);
        }
        let continue_label = block_label(host.block_target_key(idx));
        let break_label = block_label(host.block_target_key(exit_idx));
        let mut body = std::rc::Rc::unwrap_or_clone(body);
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
        // A loop head may exit directly to a shared return block. In that
        // shape the return block's value is edge-sensitive: the loop edge
        // carries the updated accumulator while a bypass edge may carry the
        // entry seed. Preserve the loop edge as an actual return instead of
        // rewriting it to `break` and letting the shared return block resolve
        // the source through dominance.
        let loop_exit_return = host.lower_return_join_expr_for_predecessor(idx, exit_idx)?;
        if cond_prefix.is_empty() {
            if let Some(return_expr) = loop_exit_return {
                let mut guarded_body = vec![PreHirStmt::If {
                    origin,
                    cond: negate_expr(cond),
                    then_body: std::rc::Rc::new(vec![PreHirStmt::Return(
                        Some(return_expr),
                        host.block_terminator_origin(exit_idx),
                    )]),
                    else_body: std::rc::Rc::new(Vec::new()),
                }];
                guarded_body.extend(body);
                return Ok(Some((
                    PreHirStmt::While {
                        origin,
                        cond: PreHirExpr::Const(1, NirType::Bool),
                        body: std::rc::Rc::new(guarded_body),
                    },
                    exit_idx,
                )));
            }
            return Ok(Some((
                PreHirStmt::While {
                    origin,
                    cond,
                    body: std::rc::Rc::new(body),
                },
                exit_idx,
            )));
        }
        let prefix_names: Vec<&str> = cond_prefix
            .iter()
            .filter_map(|stmt| match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        // Folding drops the prefix assignments, so no path leaving the loop
        // -- through the head's exit or any side exit of the body -- may
        // read one of them before writing it.
        if loop_exit_return.is_none()
            && let Some(folded_cond) = try_fold_cond_prefix(&cond_prefix, &cond, &body)
            && !any_var_read_before_write_from(host, &loop_exit_blocks(host, idx), &prefix_names)?
        {
            if diag {
                eprintln!(
                    "[DIAG] try_lower_while cond_prefix_folded: idx={} block=0x{:x} prefix_stmts={}",
                    idx,
                    block_addr,
                    cond_prefix.len()
                );
            }
            return Ok(Some((
                PreHirStmt::While {
                    origin,
                    cond: folded_cond,
                    body: std::rc::Rc::new(body),
                },
                exit_idx,
            )));
        }

        let mut guarded_body = cond_prefix;
        let exit_stmt = loop_exit_return
            .map(|expr| PreHirStmt::Return(Some(expr), Default::default()))
            .unwrap_or(PreHirStmt::Break);
        guarded_body.push(PreHirStmt::If {
            origin,
            cond: negate_expr(cond),
            then_body: std::rc::Rc::new(vec![exit_stmt]),
            else_body: std::rc::Rc::new(Vec::new()),
        });
        guarded_body.extend(body);
        Ok(Some((
            PreHirStmt::While {
                origin,
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: std::rc::Rc::new(guarded_body),
            },
            exit_idx,
        )))
    })();

    // Fast path succeeded: return it directly.
    if result.is_ok() && result.as_ref().unwrap().is_some() {
        if diag {
            eprintln!(
                "[DIAG] try_lower_while done (fast path): idx={} block=0x{:x} elapsed={:.3}s",
                idx,
                block_addr,
                budget.start.elapsed().as_secs_f64(),
            );
        }
        return result;
    }

    // ------------------------------------------------------------------
    // Subgraph fallback: use the full body-set lowering when the linear
    // chain traversal failed (body has internal branching / multi-exit).
    // ------------------------------------------------------------------
    let subgraph_result = (|| -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
        // Re-derive the loop shape from LoopBody (must be valid while-loop).
        let Some(loop_body) = host.get_loop_body(idx) else {
            return Ok(None);
        };
        let Some(exit_idx) = loop_body.exit_idx else {
            return Ok(None);
        };

        let exit_addr = host.block_target_key(exit_idx);

        // Head must still have a CBranch with one arm pointing to exit.
        let LoweredTerminator::Cond {
            cond,
            true_target,
            false_target,
            origin,
        } = host.lower_block_terminator(idx)?
        else {
            return Ok(None);
        };
        let cond_prefix = host.lower_block_stmts(idx)?;
        if !cond_prefix.iter().all(is_trivial_structuring_stmt) {
            return Ok(None);
        }

        let (cond, body_addr) = if true_target == exit_addr {
            let Some(body_addr) = false_target else {
                return Ok(None);
            };
            (negate_expr(cond), body_addr)
        } else if false_target == Some(exit_addr) {
            (cond, true_target)
        } else {
            return Ok(None);
        };

        let Some(body_start_idx) = host.find_block_index_by_address(body_addr) else {
            return Ok(None);
        };

        // Build body_set: all loop body blocks except the head.
        let body_set: HashSet<usize> = {
            let Some(lb) = host.get_loop_body(idx) else {
                return Ok(None);
            };
            lb.body.iter().copied().filter(|&b| b != idx).collect()
        };

        if body_set.is_empty() {
            return Ok(None);
        }

        let Some(lowered_body) = (if structure_body_members {
            lower_loop_body_via_sese(host, &body_set, body_start_idx, exit_idx, idx)?
        } else {
            lower_loop_body_subgraph(host, &body_set, body_start_idx, Some(exit_idx), idx, idx)?
        }) else {
            return Ok(None);
        };

        host.bump_loop_while_subgraph_lowered();

        let loop_exit_return = host.lower_return_join_expr_for_predecessor(idx, exit_idx)?;

        let body = if cond_prefix.is_empty() {
            if let Some(return_expr) = loop_exit_return {
                let mut guarded_body = vec![PreHirStmt::If {
                    origin,
                    cond: negate_expr(cond),
                    then_body: std::rc::Rc::new(vec![PreHirStmt::Return(
                        Some(return_expr),
                        host.block_terminator_origin(exit_idx),
                    )]),
                    else_body: std::rc::Rc::new(Vec::new()),
                }];
                guarded_body.extend(lowered_body);
                return Ok(Some((
                    PreHirStmt::While {
                        origin,
                        cond: PreHirExpr::Const(1, NirType::Bool),
                        body: std::rc::Rc::new(guarded_body),
                    },
                    exit_idx,
                )));
            }
            lowered_body
        } else {
            let mut guarded = cond_prefix;
            let exit_stmt = loop_exit_return
                .map(|expr| PreHirStmt::Return(Some(expr), Default::default()))
                .unwrap_or(PreHirStmt::Break);
            guarded.push(PreHirStmt::If {
                origin,
                cond: negate_expr(cond.clone()),
                then_body: std::rc::Rc::new(vec![exit_stmt]),
                else_body: std::rc::Rc::new(Vec::new()),
            });
            guarded.extend(lowered_body);
            return Ok(Some((
                PreHirStmt::While {
                    origin,
                    cond: PreHirExpr::Const(1, NirType::Bool),
                    body: std::rc::Rc::new(guarded),
                },
                exit_idx,
            )));
        };

        Ok(Some((
            PreHirStmt::While {
                origin,
                cond,
                body: std::rc::Rc::new(body),
            },
            exit_idx,
        )))
    })();

    if diag {
        eprintln!(
            "[DIAG] try_lower_while done: idx={} block=0x{:x} elapsed={:.3}s success={} budget_tripped={} subgraph={}",
            idx,
            block_addr,
            budget.start.elapsed().as_secs_f64(),
            matches!(subgraph_result, Ok(Some(_))),
            budget.tripped,
            matches!(subgraph_result, Ok(Some(_))),
        );
    }
    subgraph_result
}
