//! Loop-context-aware break/continue rewriting and undefined-goto guards.

use crate::HashSet;
use fission_midend_prehir::PreHirStmt;

// ---------------------------------------------------------------------------
// Loop-context-aware break/continue rewriting
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct LoopControlRewriteStats {
    pub(super) break_rewrites: usize,
    pub(super) continue_rewrites: usize,
    pub(super) skipped_nested_scope_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ScopeFrame {
    Loop {
        continue_labels: std::collections::HashSet<String>,
        break_labels: std::collections::HashSet<String>,
    },
    Switch {
        break_labels: std::collections::HashSet<String>,
    },
}

pub(super) fn rewrite_loop_control_gotos_with_stack(
    stmts: &mut [PreHirStmt],
    stack: &mut Vec<ScopeFrame>,
    stats: &mut LoopControlRewriteStats,
) {
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Goto(label) => {
                let target_label = label.clone();
                // 1. try matching continue: scan top-to-bottom for the innermost Loop frame
                let mut continue_matched = false;
                for frame in stack.iter().rev() {
                    if let ScopeFrame::Loop {
                        continue_labels, ..
                    } = frame
                    {
                        if continue_labels.contains(&target_label) {
                            *stmt = PreHirStmt::Continue;
                            stats.continue_rewrites += 1;
                            continue_matched = true;
                        }
                        break;
                    }
                }
                if continue_matched {
                    continue;
                }

                // 2. try matching break: only check the innermost frame (top of stack)
                if let Some(innermost) = stack.last() {
                    let break_matched = match innermost {
                        ScopeFrame::Loop { break_labels, .. } => {
                            break_labels.contains(&target_label)
                        }
                        ScopeFrame::Switch { break_labels } => break_labels.contains(&target_label),
                    };
                    if break_matched {
                        *stmt = PreHirStmt::Break;
                        stats.break_rewrites += 1;
                        continue;
                    }
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                rewrite_loop_control_gotos_with_stack(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    stack,
                    stats,
                );
                rewrite_loop_control_gotos_with_stack(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    stack,
                    stats,
                );
            }
            PreHirStmt::Block(body) => {
                rewrite_loop_control_gotos_with_stack(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    stack,
                    stats,
                );
            }
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                stats.skipped_nested_scope_count += 1;
                stack.push(ScopeFrame::Loop {
                    continue_labels: std::collections::HashSet::default(),
                    break_labels: std::collections::HashSet::default(),
                });
                rewrite_loop_control_gotos_with_stack(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    stack,
                    stats,
                );
                stack.pop();
            }
            PreHirStmt::For { body, .. } => {
                stats.skipped_nested_scope_count += 1;
                stack.push(ScopeFrame::Loop {
                    continue_labels: std::collections::HashSet::default(),
                    break_labels: std::collections::HashSet::default(),
                });
                rewrite_loop_control_gotos_with_stack(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    stack,
                    stats,
                );
                stack.pop();
            }
            PreHirStmt::Switch { cases, default, .. } => {
                stats.skipped_nested_scope_count += 1;
                stack.push(ScopeFrame::Switch {
                    break_labels: std::collections::HashSet::default(),
                });
                for case in cases {
                    rewrite_loop_control_gotos_with_stack(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        stack,
                        stats,
                    );
                }
                rewrite_loop_control_gotos_with_stack(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    stack,
                    stats,
                );
                stack.pop();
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
}

pub(super) fn rewrite_loop_control_gotos_in_stmts(
    stmts: &mut [PreHirStmt],
    continue_label: Option<&str>,
    break_label: Option<&str>,
    stats: &mut LoopControlRewriteStats,
) {
    let mut continue_labels = std::collections::HashSet::default();
    if let Some(cl) = continue_label {
        continue_labels.insert(cl.to_string());
    }
    let mut break_labels = std::collections::HashSet::default();
    if let Some(bl) = break_label {
        break_labels.insert(bl.to_string());
    }

    let mut stack = vec![ScopeFrame::Loop {
        continue_labels,
        break_labels,
    }];
    rewrite_loop_control_gotos_with_stack(stmts, &mut stack, stats);
}

pub(super) fn rewrite_loop_control_gotos_multi(
    stmts: &mut [PreHirStmt],
    continue_labels: &std::collections::HashSet<String>,
    break_labels: &std::collections::HashSet<String>,
    stats: &mut LoopControlRewriteStats,
) {
    let mut stack = vec![ScopeFrame::Loop {
        continue_labels: continue_labels.clone(),
        break_labels: break_labels.clone(),
    }];
    rewrite_loop_control_gotos_with_stack(stmts, &mut stack, stats);
}

pub(super) fn collect_defined_labels(stmts: &[PreHirStmt], labels: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Label(label) => {
                labels.insert(label.clone());
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_defined_labels(then_body, labels);
                collect_defined_labels(else_body, labels);
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                collect_defined_labels(body, labels);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_defined_labels(&case.body, labels);
                }
                collect_defined_labels(default, labels);
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

pub(super) fn has_goto_to_undefined_label(stmts: &[PreHirStmt]) -> bool {
    let mut labels = HashSet::default();
    collect_defined_labels(stmts, &mut labels);
    stmts_have_goto_to_undefined_label(stmts, &labels)
}

pub(super) fn stmts_have_goto_to_undefined_label(
    stmts: &[PreHirStmt],
    labels: &HashSet<String>,
) -> bool {
    stmts
        .iter()
        .any(|stmt| stmt_has_goto_to_undefined_label(stmt, labels))
}

pub(super) fn stmt_has_goto_to_undefined_label(
    stmt: &PreHirStmt,
    labels: &HashSet<String>,
) -> bool {
    match stmt {
        PreHirStmt::Goto(label) => !labels.contains(label),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            stmts_have_goto_to_undefined_label(then_body, labels)
                || stmts_have_goto_to_undefined_label(else_body, labels)
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => stmts_have_goto_to_undefined_label(body, labels),
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|case| stmts_have_goto_to_undefined_label(&case.body, labels))
                || stmts_have_goto_to_undefined_label(default, labels)
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Return(_, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}
