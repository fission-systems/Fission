//! Linear multiblock fallback free functions (ADR 0012).
//!
//! P-code opcode triviality checks remain host residual; this owner assembles
//! the multiblock HIR body from host lowering primitives.

use crate::HashSet;
use crate::cleanup::{cleanup_redundant_labels_protecting, finalize_structured_body};
use crate::guarded_tail::{
    discover_guarded_tail_candidates, promote_guarded_tail_regions_until_stable,
};
use crate::helpers::{block_label, ordinal_goto_cases, recovered_switch_case_values};
use crate::host::StructuringHost;
use crate::linear_types::{LinearExit, LoweredTerminator};
use crate::regions::EmitReadyDecision;
use crate::switch::{SWITCH_CHAIN_PARSE_BUDGET_MAX, canonicalize_switch_target, try_lower_switch};
use fission_midend_core::ir::{DispatcherProofUnit, MlilPreviewError};
use fission_midend_prehir::{PreHirExpr, PreHirStmt, PreHirSwitchCase};

/// Admit switch-chain recovery from CFG shape alone (no p-code opcodes).
pub fn switch_recovery_cfg_admitted(host: &impl StructuringHost, start_idx: usize) -> bool {
    let Some(start_successors) = host.successors().get(start_idx) else {
        return false;
    };
    if start_successors.len() > 2 {
        return true;
    }
    if start_successors.len() != 2 {
        return false;
    }

    let mut cursor = start_idx;
    let mut conditional_nodes = 0usize;
    let mut visited = HashSet::default();
    let max_steps = host
        .successors()
        .len()
        .min(SWITCH_CHAIN_PARSE_BUDGET_MAX)
        .max(1);
    for _ in 0..max_steps {
        if !visited.insert(cursor) {
            return false;
        }
        let Some(successors) = host.successors().get(cursor) else {
            return false;
        };
        if successors.len() != 2 || successors.iter().any(|succ| *succ <= cursor) {
            return false;
        }
        conditional_nodes += 1;
        if conditional_nodes >= 2 {
            return true;
        }
        let Some(next_cursor) = successors.iter().copied().min() else {
            return false;
        };
        cursor = next_cursor;
    }
    false
}

/// Lower an emit-ready dispatcher proof into a structured switch statement.
pub fn lower_structured_switch_terminator(
    host: &mut impl StructuringHost,
    expr: &PreHirExpr,
    targets: &[u64],
    default_target: Option<u64>,
    min_val: i64,
    proof: Option<&DispatcherProofUnit>,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let emit_ready = EmitReadyDecision::from_dispatcher_proof(proof);
    let Some(proof) = proof else {
        return Ok(None);
    };
    if !emit_ready.emit_ready {
        return Ok(None);
    }

    let mut exits = Vec::new();
    let mut indexed_cases = Vec::new();
    let (recovered_cases, used_proof_payload) =
        recovered_switch_case_values(targets, default_target, min_val, Some(proof));
    if used_proof_payload {
        host.bump_proof_payload_direct_emit();
    }
    for (value, target) in recovered_cases {
        if Some(target) == default_target {
            continue;
        }
        let Some(case_idx) = host.find_block_index_by_address(target) else {
            return Ok(None);
        };
        let case_idx = canonicalize_switch_target(host, case_idx);
        exits.push(case_idx);
        indexed_cases.push((value, case_idx));
    }
    if indexed_cases.len() < 2 {
        return Ok(None);
    }

    let default_idx = if let Some(default_target) = default_target {
        let Some(default_idx) = host.find_block_index_by_address(default_target) else {
            return Ok(None);
        };
        let default_idx = canonicalize_switch_target(host, default_idx);
        exits.push(default_idx);
        Some(default_idx)
    } else {
        None
    };

    let Some(exit) = host.shared_exit_for_indices(&exits)? else {
        return Ok(None);
    };

    let mut cases = Vec::new();
    let mut max_skip = 0usize;
    for (value, case_idx) in indexed_cases {
        let Some((case_body, skip_to)) = host.lower_linear_body(case_idx, exit)? else {
            return Ok(None);
        };
        max_skip = max_skip.max(skip_to);
        cases.push(PreHirSwitchCase {
            values: vec![value],
            body: case_body,
        });
    }
    crate::helpers::merge_equivalent_switch_cases(&mut cases);

    let default = if let Some(default_idx) = default_idx {
        let Some((default_body, default_skip)) = host.lower_linear_body(default_idx, exit)? else {
            return Ok(None);
        };
        max_skip = max_skip.max(default_skip);
        default_body
    } else {
        std::rc::Rc::new(Vec::new())
    };

    let skip_to = match exit {
        LinearExit::Join(join_idx) => join_idx,
        LinearExit::Return | LinearExit::End => max_skip,
    };
    Ok(Some((
        PreHirStmt::Switch {
            origin: Default::default(),
            expr: expr.clone(),
            cases,
            default,
        },
        skip_to,
    )))
}

/// Whether recovering a switch at `idx` moves the walk forward.
///
/// `skip_to` is where the recovered switch's arms rejoin and the walk resumes.
/// A join that is not past the dispatcher makes the walk stand still or go
/// backwards, recover the same switch again and push another `Switch`, forever;
/// the body grows until the process is killed. Every place that resumes at a
/// recovered switch's join must ask this first.
fn switch_join_advances(idx: usize, skip_to: usize) -> bool {
    skip_to > idx
}

/// Build a linear multiblock body (optional switch recovery at admitted CFGs).
pub fn build_linear_multiblock_body(
    host: &mut impl StructuringHost,
    try_switch_recovery: bool,
) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
    walk_linear_body(host, try_switch_recovery, true)
}

/// The unstructured form: the blocks in layout order, every edge a jump.
///
/// Nothing is recovered: no comparison chain or jump table gets arms and no
/// guarded-tail region is promoted. The jump and label cleanup every body gets
/// ([`finalize_structured_body`]) still runs. It is what a function FCS
/// declines prints when FCS is the only structurer.
pub fn build_goto_body(
    host: &mut impl StructuringHost,
) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
    walk_linear_body(host, false, false)
}

/// `recover` lets jump tables take their arms and guarded tails be promoted.
fn walk_linear_body(
    host: &mut impl StructuringHost,
    try_switch_recovery: bool,
    recover: bool,
) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
    let mut body = Vec::new();
    let targeted = host.collect_jump_targets()?;
    let mut emitted_labels = HashSet::default();
    let mut idx = 0usize;
    while idx < host.block_count() {
        let block_key = host.block_target_key(idx);
        let is_orphan_unreachable = idx != 0
            && host.predecessors().get(idx).is_some_and(|p| p.is_empty())
            && !targeted.contains(&block_key);
        if is_orphan_unreachable {
            idx += 1;
            continue;
        }
        // `skip_to` is where the recovered switch's arms rejoin, and the loop
        // resumes there. A join that is not *past* this block makes the walk
        // stand still: `idx` goes backwards or stays, the same chain is
        // recovered again, and another `Switch` is pushed -- forever. It is
        // not slow, it never ends, and the body grows without bound until the
        // OS kills the process. `coreutils/seq` `main` recovered a switch at
        // block 19 whose join was block 16 and pushed 1.75 million `Switch`
        // statements in 60 seconds; no work budget can see this, because each
        // individual step is cheap and legitimate.
        //
        // Require forward progress. Without it the chain is simply not a
        // switch we can lay out linearly, and the block lowers the ordinary
        // way below.
        if try_switch_recovery
            && switch_recovery_cfg_admitted(host, idx)
            && let Some((switch_stmt, skip_to)) = try_lower_switch(host, idx)?
            && switch_join_advances(idx, skip_to)
        {
            if (idx == 0 || targeted.contains(&block_key)) && emitted_labels.insert(block_key) {
                body.push(PreHirStmt::Label(block_label(block_key)));
            }
            body.push(switch_stmt);
            idx = skip_to;
            continue;
        }
        let block_key = host.block_target_key(idx);
        let block_start = host.block_start_address(idx);
        if (idx == 0 || targeted.contains(&block_key)) && emitted_labels.insert(block_key) {
            body.push(PreHirStmt::Label(block_label(block_key)));
        }
        body.extend(host.lower_block_stmts(idx)?);
        match host.lower_block_terminator(idx)? {
            LoweredTerminator::Return(expr, origin) => body.push(PreHirStmt::Return(expr, origin)),
            LoweredTerminator::Goto(target) => {
                if let Some(target_idx) = host.find_block_index_by_address(target)
                    && let Some(expr) =
                        host.lower_return_join_expr_for_predecessor(idx, target_idx)?
                {
                    body.push(PreHirStmt::Return(
                        Some(expr),
                        host.block_terminator_origin(target_idx),
                    ));
                } else if host.next_block_address(idx) != Some(target) {
                    body.push(PreHirStmt::Goto(block_label(target)));
                }
            }
            LoweredTerminator::Fallthrough(Some(target)) => {
                if let Some(target_idx) = host.find_block_index_by_address(target)
                    && let Some(expr) =
                        host.lower_return_join_expr_for_predecessor(idx, target_idx)?
                {
                    body.push(PreHirStmt::Return(
                        Some(expr),
                        host.block_terminator_origin(target_idx),
                    ));
                } else if host.next_block_address(idx) != Some(target) {
                    body.push(PreHirStmt::Goto(block_label(target)));
                }
            }
            LoweredTerminator::Cond {
                cond,
                true_target,
                false_target,
                origin,
                ..
            } => {
                let then_body = if let Some(true_idx) =
                    host.find_block_index_by_address(true_target)
                    && let Some(expr) =
                        host.lower_return_join_expr_for_predecessor(idx, true_idx)?
                {
                    vec![PreHirStmt::Return(
                        Some(expr),
                        host.block_terminator_origin(true_idx),
                    )]
                } else {
                    vec![PreHirStmt::Goto(block_label(true_target))]
                };
                let else_body = if let Some(false_target) = false_target {
                    if let Some(false_idx) = host.find_block_index_by_address(false_target)
                        && let Some(expr) =
                            host.lower_return_join_expr_for_predecessor(idx, false_idx)?
                    {
                        vec![PreHirStmt::Return(
                            Some(expr),
                            host.block_terminator_origin(false_idx),
                        )]
                    } else {
                        vec![PreHirStmt::Goto(block_label(false_target))]
                    }
                } else {
                    Vec::new()
                };
                body.push(PreHirStmt::If {
                    origin,
                    cond,
                    then_body: std::rc::Rc::new(then_body),
                    else_body: std::rc::Rc::new(else_body),
                });
            }
            LoweredTerminator::Fallthrough(None) => {}
            LoweredTerminator::Unsupported {
                evidence,
                target_expr,
            } => {
                host.note_unsupported_terminator_emit(block_start);
                body.push(host.emit_unsupported_control_surface(evidence, target_expr));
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
                if recover
                    && let Some((switch_stmt, skip_to)) = lower_structured_switch_terminator(
                        host,
                        &expr,
                        &targets,
                        default_target,
                        min_val,
                        proof.as_ref(),
                    )?
                    && switch_join_advances(idx, skip_to)
                    && crate::switch::switch_owns_what_it_skips(host, idx, skip_to, &switch_stmt)
                {
                    body.push(switch_stmt);
                    idx = skip_to;
                    continue;
                }
                let cases = if let Some(proof) = proof.as_ref()
                    && EmitReadyDecision::from_dispatcher_proof(Some(proof)).emit_ready
                {
                    host.bump_proof_payload_direct_emit();
                    proof
                        .recovered_cases
                        .iter()
                        .filter(|(_, target)| Some(*target) != default_target)
                        .map(|(value, target)| PreHirSwitchCase {
                            values: vec![*value],
                            body: std::rc::Rc::new(vec![PreHirStmt::Goto(block_label(*target))]),
                        })
                        .collect()
                } else {
                    ordinal_goto_cases(&targets, default_target, min_val)
                };
                body.push(PreHirStmt::Switch {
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
        idx += 1;
    }
    let protected = host.lsda_landing_pad_labels();
    let mut body = cleanup_redundant_labels_protecting(body, &protected);
    if recover {
        promote_guarded_tail_regions_until_stable(host, &mut body);
        discover_guarded_tail_candidates(host, &body);
    }
    Ok(finalize_structured_body(&protected, body))
}

#[cfg(test)]
mod forward_progress_tests {
    use super::switch_join_advances;

    #[test]
    fn a_switch_join_must_lie_past_the_dispatcher() {
        assert!(switch_join_advances(3, 4));
        assert!(
            !switch_join_advances(3, 3),
            "standing still recovers it again"
        );
        assert!(
            !switch_join_advances(3, 1),
            "going backwards recovers it again"
        );
    }
}
