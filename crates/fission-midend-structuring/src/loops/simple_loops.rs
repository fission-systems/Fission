//! Single-block infinite-loop and simple do-while reducers.

use super::control_rewrite::LoopControlRewriteStats;
use super::control_rewrite::rewrite_loop_control_gotos_in_stmts;
use super::do_while::lower_do_while_region;
use crate::helpers::block_label;
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::PreHirExpr;
use fission_midend_prehir::PreHirStmt;
use fission_midend_prehir::util::negate_expr;

pub fn try_lower_infloop_with_break(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let block_addr = host.block_target_key(idx);
    let LoweredTerminator::Cond {
        cond,
        true_target,
        false_target,
        ..
    } = host.lower_block_terminator(idx)?
    else {
        return Ok(None);
    };

    let candidate = if true_target == block_addr {
        false_target.map(|addr| (negate_expr(cond), addr))
    } else if false_target == Some(block_addr) {
        Some((cond, true_target))
    } else {
        None
    };
    let Some((break_cond, break_addr)) = candidate else {
        return Ok(None);
    };

    let Some(exit_idx) = host.find_block_index_by_address(break_addr) else {
        return Ok(None);
    };
    if exit_idx == idx {
        return Ok(None);
    }

    let mut body = host.lower_block_stmts(idx)?;
    body.push(PreHirStmt::If {
        origin: Default::default(),
        cond: break_cond,
        then_body: std::rc::Rc::new(vec![PreHirStmt::Break]),
        else_body: std::rc::Rc::new(Vec::new()),
    });
    host.bump_loop_control_explicit_reducer();

    Ok(Some((
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: std::rc::Rc::new(body),
        },
        exit_idx,
    )))
}

pub fn try_lower_infloop(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    if host.successors().get(idx).map(|s| s.len()).unwrap_or(0) != 1 {
        return Ok(None);
    }
    let block_addr = host.block_target_key(idx);
    let terminator = host.lower_block_terminator(idx)?;
    let loops_to_self = matches!(
        terminator,
        LoweredTerminator::Goto(target) if target == block_addr
    ) || matches!(
        terminator,
        LoweredTerminator::Fallthrough(Some(target)) if target == block_addr
    );
    if !loops_to_self {
        return Ok(None);
    }

    let body = host.lower_block_stmts(idx)?;
    let mut body = body;
    let continue_label = block_label(block_addr);
    let mut stats = LoopControlRewriteStats::default();
    rewrite_loop_control_gotos_in_stmts(&mut body, Some(&continue_label), None, &mut stats);
    host.track_loop_control_rewrite_stats(
        stats.break_rewrites,
        stats.continue_rewrites,
        stats.skipped_nested_scope_count,
    );
    Ok(Some((
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: std::rc::Rc::new(body),
        },
        idx + 1,
    )))
}

pub fn try_lower_dowhile(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let Some((mut body, cond, cond_idx, skip_to)) = lower_do_while_region(host, idx)? else {
        return Ok(None);
    };
    // The latch's conditional branch is the `while` test.
    let origin = host.lower_block_terminator(cond_idx)?.origin();
    let continue_label = block_label(host.block_target_key(cond_idx));
    let break_label = block_label(host.block_target_key(skip_to));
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
    Ok(Some((
        PreHirStmt::DoWhile {
            origin,
            body: std::rc::Rc::new(body),
            cond,
        },
        skip_to,
    )))
}
