//! Orphan-goto repair free functions (Ghidra `ruleBlockGoto` analog).

use crate::cleanup::{finalize_structured_body, has_orphan_goto_labels, orphan_goto_labels};
use crate::helpers::{block_label, recovered_switch_case_values};
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_prehir::{PreHirStmt, PreHirSwitchCase};

/// Resolve a block index from a structured `block_<addr>` label.
pub fn find_block_index_by_label(host: &impl StructuringHost, label: &str) -> Option<usize> {
    for idx in 0..host.block_count() {
        if block_label(host.block_target_key(idx)) == label {
            return Some(idx);
        }
    }
    None
}

/// Emit a localized fragment for an orphan goto target block.
pub fn emit_orphan_target_block(
    host: &mut impl StructuringHost,
    block_idx: usize,
) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
    let label = block_label(host.block_target_key(block_idx));
    let mut stmts = vec![PreHirStmt::Label(label)];
    stmts.extend(host.lower_block_stmts(block_idx)?);
    match host.lower_block_terminator(block_idx)? {
        LoweredTerminator::Return(expr, origin) => stmts.push(PreHirStmt::Return(expr, origin)),
        LoweredTerminator::Goto(target) => {
            stmts.push(PreHirStmt::Goto(block_label(target)));
        }
        LoweredTerminator::Fallthrough(Some(target)) => {
            if let Some(target_idx) = host.find_block_index_by_address(target)
                && let Some(expr) =
                    host.lower_return_join_expr_for_predecessor(block_idx, target_idx)?
            {
                stmts.push(PreHirStmt::Return(
                    Some(expr),
                    host.block_terminator_origin(target_idx),
                ));
            } else {
                // Previously suppressed when `target` was the next block in
                // raw address order (`host.next_block_address(block_idx) ==
                // Some(target)`), on the assumption that address-adjacent
                // code would "naturally" appear right after this fragment
                // in the emitted output. That's only true if `target`'s
                // block hasn't been emitted anywhere else yet -- but an
                // orphan repair fragment is, by construction, being
                // appended standalone after code that may have already
                // rendered `target` (e.g. a loop header emitted once at the
                // top of the function, before the loop was recognized as a
                // loop). Suppressing the goto there drops the only
                // remaining link to that code, leaving this fragment with
                // no terminator at all. Always emit it; a redundant goto to
                // truly-adjacent code is harmless, a missing one isn't.
                stmts.push(PreHirStmt::Goto(block_label(target)));
            }
        }
        LoweredTerminator::Cond {
            cond,
            true_target,
            false_target,
            origin,
            ..
        } => {
            let then_body = if let Some(true_idx) = host.find_block_index_by_address(true_target)
                && let Some(expr) =
                    host.lower_return_join_expr_for_predecessor(block_idx, true_idx)?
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
                        host.lower_return_join_expr_for_predecessor(block_idx, false_idx)?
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
            stmts.push(PreHirStmt::If {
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
            stmts.push(host.emit_unsupported_control_surface(evidence, target_expr));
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
            let (case_values, _) =
                recovered_switch_case_values(&targets, default_target, min_val, proof.as_ref());
            let cases = case_values
                .into_iter()
                .map(|(value, target)| PreHirSwitchCase {
                    values: vec![value],
                    body: std::rc::Rc::new(vec![PreHirStmt::Goto(block_label(target))]),
                })
                .collect();
            let default_body = default_target
                .map(block_label)
                .map(PreHirStmt::Goto)
                .into_iter()
                .collect();
            stmts.push(PreHirStmt::Switch {
                origin,
                expr,
                cases,
                default: std::rc::Rc::new(default_body),
            });
        }
    }
    Ok(stmts)
}

/// Keep structured SESE output and localize orphan goto targets by appending
/// missing block labels/bodies instead of rebuilding the whole function.
///
/// The body is deliberately *not* searched for a structurally equal statement
/// sequence. PreHIR statements do not carry CFG block provenance, so equality
/// cannot distinguish an absorbed target block from an unrelated block that
/// happens to contain the same assignment or call. Appending a fresh localized
/// fragment is conservative tail duplication: the orphan edge reaches the
/// target's own terminator, while an existing occurrence remains on its own
/// CFG path. A later owner that preserves block provenance can replace this
/// with label insertion safely; this pass must not guess from syntax alone.
pub fn try_repair_orphan_gotos(
    host: &mut impl StructuringHost,
    body: Vec<PreHirStmt>,
) -> Option<Vec<PreHirStmt>> {
    if !has_orphan_goto_labels(&body) {
        return Some(body);
    }

    let protected = host.lsda_landing_pad_labels();
    let mut body = body;
    for _ in 0..host.block_count().saturating_add(8) {
        let orphans = orphan_goto_labels(&body);
        if orphans.is_empty() {
            return Some(finalize_structured_body(&protected, body));
        }

        let mut repaired_any = false;
        for label in orphans {
            let block_idx = find_block_index_by_label(host, &label)?;
            let fragment = emit_orphan_target_block(host, block_idx).ok()?;
            append_orphan_fragment(&mut body, fragment);
            repaired_any = true;
        }

        if !repaired_any {
            return None;
        }
        body = finalize_structured_body(&protected, body);
        if !has_orphan_goto_labels(&body) {
            return Some(body);
        }
    }

    if has_orphan_goto_labels(&body) {
        None
    } else {
        Some(body)
    }
}

fn append_orphan_fragment(body: &mut Vec<PreHirStmt>, fragment: Vec<PreHirStmt>) {
    // Never let a falling-through body (or an earlier appended
    // fragment) run straight into a label emitted only for an orphan
    // goto.
    if !tail_always_transfers(body) {
        body.push(PreHirStmt::Return(None, Default::default()));
    }
    body.extend(fragment);
}

fn tail_always_transfers(stmts: &[PreHirStmt]) -> bool {
    let after_last_label = stmts
        .iter()
        .rposition(|stmt| matches!(stmt, PreHirStmt::Label(_)))
        .map_or(stmts, |idx| &stmts[idx + 1..]);
    after_last_label.iter().any(|stmt| match stmt {
        PreHirStmt::Goto(_) => true,
        other => crate::guarded_tail::stmt_always_terminates(other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_prehir::PreHirExpr;

    #[test]
    fn tail_always_transfers_distinguishes_fallthrough_from_transfer() {
        let call = PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: Default::default(),
                target: "out_of_mem".to_string(),
                args: Vec::new(),
                ty: fission_midend_core::ir::NirType::Unknown,
            },
            Default::default(),
        );
        assert!(!tail_always_transfers(&[call.clone()]));
        assert!(tail_always_transfers(&[PreHirStmt::Goto("lbl".into())]));
        assert!(tail_always_transfers(&[PreHirStmt::Return(
            None,
            Default::default()
        )]));
        // A label after an earlier return is reachable and falls through.
        assert!(!tail_always_transfers(&[
            PreHirStmt::Return(None, Default::default()),
            PreHirStmt::Label("b".into()),
            call,
        ]));
    }
}
