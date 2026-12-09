//! Do-while region and multi-block do-while lowering.

use super::cond_prefix::structuring_total_work_budget_exceeded;
use super::subgraph::lower_loop_body_subgraph;
use super::while_loop::try_lower_while;
use crate::HashSet;
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;
use crate::linear_types::structuring_diag_enabled;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::PreHirExpr;
use fission_midend_prehir::PreHirStmt;
use fission_midend_prehir::util::negate_expr;

/// Whether `block_idx` is nothing but a bare `return <expr>;` -- i.e. a
/// do-while's embedded early-return guard target. Uses the same (cached,
/// idempotent-per-call) lowering hooks the reconstruction pass below already
/// relies on, so re-invoking it during reconstruction is safe.
pub(super) fn trivial_return_expr(
    host: &mut impl StructuringHost,
    block_idx: usize,
) -> Result<Option<Option<PreHirExpr>>, MlilPreviewError> {
    let stmts = host.lower_block_stmts(block_idx)?;
    if !stmts.is_empty() {
        return Ok(None);
    }
    match host.lower_block_terminator(block_idx)? {
        LoweredTerminator::Return(expr, _) => Ok(Some(expr)),
        _ => Ok(None),
    }
}

pub fn lower_do_while_region(
    host: &mut impl StructuringHost,
    start_idx: usize,
) -> Result<Option<(Vec<PreHirStmt>, PreHirExpr, usize, usize)>, MlilPreviewError> {
    let diag = structuring_diag_enabled();
    // Confirmed loop head (real back-edge) -- required before we allow any
    // speculative lowering of blocks reachable from `start_idx` for the
    // guard-absorption branch below, otherwise a doomed do-while attempt at
    // a non-loop `start_idx` can corrupt order-dependent builder state
    // (`materialized_vns`) via out-of-order `lower_block_stmts` calls.
    let is_confirmed_loop_head = host.get_loop_body(start_idx).is_some();
    let mut idx = start_idx;
    let mut visited = HashSet::default();
    let mut path = Vec::new();
    let mut absorbed_guards: HashSet<usize> = HashSet::default();
    let (cond_idx, exit_idx) = loop {
        if host.sese_region_proof_budget_exceeded() {
            return Ok(None);
        }
        if !visited.insert(idx) {
            return Ok(None);
        }
        path.push(idx);

        let successors = host.successors().get(idx).cloned().unwrap_or_default();
        if successors.len() == 2 && successors.contains(&start_idx) {
            if host.region_has_external_entry(&visited, start_idx) {
                return Ok(None);
            }
            let Some(exit_idx) = successors
                .into_iter()
                .find(|successor| *successor != start_idx)
            else {
                return Ok(None);
            };
            break (idx, exit_idx);
        }
        let next_idx = match successors.as_slice() {
            [next_idx] => *next_idx,
            _ if is_confirmed_loop_head && idx != start_idx && successors.len() == 2 => {
                // Embedded early-return guard: one successor continues the
                // linear do-while chain, the other is a bare `return expr;`
                // block that lies outside the loop's contiguous body.
                let mut absorbed = None;
                for (i, &succ) in successors.iter().enumerate() {
                    if visited.contains(&succ) {
                        continue;
                    }
                    if trivial_return_expr(host, succ)?.is_some() {
                        absorbed = Some((succ, successors[1 - i]));
                        break;
                    }
                }
                let Some((return_target, continue_idx)) = absorbed else {
                    return Ok(None);
                };
                host.record_extra_absorbed_member(return_target);
                absorbed_guards.insert(idx);
                continue_idx
            }
            _ => return Ok(None),
        };
        if !host.can_inline_linear_successor(idx, next_idx, &visited) {
            return Ok(None);
        }
        idx = next_idx;
    };

    if diag {
        eprintln!(
            "[DIAG] lower_do_while_region: cfg proof start={} latch={} exit={} blocks={}",
            start_idx,
            cond_idx,
            exit_idx,
            path.len()
        );
    }

    let mut body = Vec::new();
    for (path_pos, block_idx) in path.iter().copied().enumerate() {
        if host.sese_region_proof_budget_exceeded() {
            return Ok(None);
        }
        body.extend(host.lower_block_stmts(block_idx)?);
        let terminator = host.lower_block_terminator(block_idx)?;
        if block_idx != cond_idx {
            let Some(expected_next) = path.get(path_pos + 1).copied() else {
                return Ok(None);
            };
            if absorbed_guards.contains(&block_idx) {
                let LoweredTerminator::Cond {
                    cond,
                    true_target,
                    false_target,
                    origin,
                } = terminator
                else {
                    return Ok(None);
                };
                let expected_next_addr = host.block_target_key(expected_next);
                let (guard_cond, return_target_addr) = if true_target == expected_next_addr {
                    (negate_expr(cond), false_target)
                } else if false_target == Some(expected_next_addr) {
                    (cond, Some(true_target))
                } else {
                    return Ok(None);
                };
                let Some(return_target_addr) = return_target_addr else {
                    return Ok(None);
                };
                let Some(return_target_idx) = host.find_block_index_by_address(return_target_addr)
                else {
                    return Ok(None);
                };
                let Some(return_expr) = trivial_return_expr(host, return_target_idx)? else {
                    return Ok(None);
                };
                body.push(PreHirStmt::If {
                    origin,
                    cond: guard_cond,
                    then_body: std::rc::Rc::new(vec![PreHirStmt::Return(
                        return_expr,
                        Default::default(),
                    )]),
                    else_body: std::rc::Rc::new(Vec::new()),
                });
                continue;
            }
            let target = match terminator {
                LoweredTerminator::Fallthrough(Some(target)) | LoweredTerminator::Goto(target) => {
                    target
                }
                _ => return Ok(None),
            };
            if host.find_block_index_by_address(target) != Some(expected_next) {
                return Ok(None);
            }
            continue;
        }

        let LoweredTerminator::Cond {
            cond,
            true_target,
            false_target,
            ..
        } = terminator
        else {
            return Ok(None);
        };
        let start_addr = host.block_target_key(start_idx);
        let exit_addr = host.block_target_key(exit_idx);
        if true_target == start_addr && false_target == Some(exit_addr) {
            return Ok(Some((body, cond, cond_idx, exit_idx)));
        }
        if false_target == Some(start_addr) && true_target == exit_addr {
            return Ok(Some((body, negate_expr(cond), cond_idx, exit_idx)));
        }
        return Ok(None);
    }

    Ok(None)
}

pub fn try_lower_multiblock_dowhile(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    if structuring_total_work_budget_exceeded(host) {
        return Ok(None);
    }
    let diag = structuring_diag_enabled();

    // After `order_tails_by_exit()` (Ghidra LoopBody::orderTails equivalent),
    // tails[0] is the preferred latch — the tail with a direct edge to the exit
    // block.  We accept multi-tail loops here: additional tails are handled as
    // mid-body break/continue edges by the subgraph lowerer.
    let (exit_idx, latch_idx, body_set, multi_tail) = {
        let Some(loop_body) = host.get_loop_body(idx) else {
            return Ok(None);
        };
        let Some(exit_idx) = loop_body.exit_idx else {
            return Ok(None);
        };
        if loop_body.tails.is_empty() {
            return Ok(None);
        }
        let multi_tail = loop_body.tails.len() > 1;
        // tails[0] is always the preferred latch after order_tails_by_exit().
        let latch_idx = loop_body.tails[0];
        let body_set: HashSet<usize> = loop_body.body.iter().copied().collect();
        (exit_idx, latch_idx, body_set, multi_tail)
    };

    let start_addr = host.block_target_key(idx);
    let exit_addr = host.block_target_key(exit_idx);

    // If the loop head itself independently branches to the loop's
    // exit (i.e. it's a `while`-style test, not just a do-while whose
    // only test is at the latch), defer entirely to `try_lower_while`.
    // Otherwise `lower_loop_body_subgraph` below re-discovers that same
    // `while(idx){...}` shape internally (its own reducer pass tries
    // `try_lower_while` on `idx` too) and this function would wrap the
    // result in a second, redundant `while(1){...}` shell whose only
    // `break`s live on the *inner* loop -- the outer shell has no exit
    // of its own, making anything lowered after it unreachable.
    if idx != latch_idx
        && let LoweredTerminator::Cond {
            true_target,
            false_target,
            ..
        } = host.lower_block_terminator(idx)?
        && (true_target == exit_addr || false_target == Some(exit_addr))
    {
        return Ok(None);
    }

    let LoweredTerminator::Cond {
        cond,
        true_target,
        false_target,
        ..
    } = host.lower_block_terminator(latch_idx)?
    else {
        return Ok(None);
    };

    let _while_cond = if true_target == start_addr && false_target == Some(exit_addr) {
        cond
    } else if false_target == Some(start_addr) && true_target == exit_addr {
        negate_expr(cond)
    } else {
        return Ok(None);
    };

    if diag {
        eprintln!(
            "[DIAG] try_lower_multiblock_dowhile: attempting subgraph for idx={} multi_tail={}",
            idx, multi_tail
        );
    }

    let Some(lowered) = lower_loop_body_subgraph(host, &body_set, idx, Some(exit_idx), idx, idx)?
    else {
        return Ok(None);
    };

    host.bump_loop_while_subgraph_lowered();
    if multi_tail {
        host.bump_loop_multi_tail_dowhile_lowered();
    }

    // A single-tail natural do-while lowers through the loop-body subgraph as
    // `while (1) { body; if (break_cond) break; else continue; }`. When the
    // terminal conditional is the complete latch decision, it is exactly the
    // CFG shape of a do-while: the break arm is the exit edge and the continue
    // arm is the back edge. Recover that structured form here, where the loop
    // membership and preferred latch have already been proven. Multi-tail
    // loops stay in the conservative while(1) form because their terminal
    // control may describe only one of several exits.
    if !multi_tail && let Some(cond) = terminal_do_while_condition(&lowered) {
        let mut body = lowered;
        // The latch `if` whose test becomes the `while`.
        let origin = body.pop().map(|latch| latch.origin()).unwrap_or_default();
        return Ok(Some((
            PreHirStmt::DoWhile {
                origin,
                body: std::rc::Rc::new(body),
                cond,
            },
            exit_idx,
        )));
    }

    Ok(Some((
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: std::rc::Rc::new(lowered),
        },
        exit_idx,
    )))
}

/// Recover a single natural do-while's latch condition from the terminal
/// control emitted by [`lower_loop_body_subgraph`]. The helper accepts only a
/// total two-arm decision, so it cannot erase a fall-through statement or
/// reinterpret an internal one-arm break as a loop condition.
pub(super) fn terminal_do_while_condition(body: &[PreHirStmt]) -> Option<PreHirExpr> {
    let PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    } = body.last()?
    else {
        return None;
    };

    let is_control = |stmts: &[PreHirStmt], expected: &PreHirStmt| {
        stmts.len() == 1 && stmts.first() == Some(expected)
    };

    if is_control(then_body, &PreHirStmt::Break) && is_control(else_body, &PreHirStmt::Continue) {
        // `if (cond) break; else continue;` repeats while !cond.
        return Some(negate_expr(cond.clone()));
    }
    if is_control(then_body, &PreHirStmt::Continue) && is_control(else_body, &PreHirStmt::Break) {
        // `if (cond) continue; else break;` repeats while cond.
        return Some(cond.clone());
    }
    None
}
