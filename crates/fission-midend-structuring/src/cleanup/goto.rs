use crate::HashMap;
use crate::HashSet;
use fission_midend_core::ir::*;
use fission_midend_prehir::ir::*;
use fission_midend_prehir::util::collect_referenced_label_counts;

// ---------------------------------------------------------------------------
// Goto elimination post-pass
// ---------------------------------------------------------------------------
//
// Five fixpoint rules applied in sequence until convergence:
//
//  1. Nested fallthrough removal: a trailing `Goto(L)` in a sequential Block/If arm whose
//     enclosing successor is `Label(L)` → remove the Goto.
//  2. Empty-jump removal:   `Goto(L)` immediately followed by `Label(L)` → remove the Goto.
//  3. Single-reference inline: `Label(L)` referenced exactly once as `Goto(L)` → remove the
//     Label and the Goto (they're already adjacent after rule 1 or after inlining).
//  4. Adjacent conditional jump removal: `if (cond) { Goto(L) }` directly followed by
//     single-ref `Label(L)` runs the tail on both paths → drop the no-op branch and label
//     (preserving `cond` as an expression statement if it calls or loads).
//  5. Guard clause promotion: `if (cond) { Goto(L) }; code; L: return val` →
//     `if (cond) { return val }; code`.  Handles the extremely common early-exit guard
//     pattern where a forward goto jumps over the main body to a trailing return.
//
// Only rule 1 recurses, and it propagates an enclosing successor through sequential Block/If
// scopes only. The other rules remain top-level. After each changed pass, the whole pass
// restarts to reach a fixpoint.

/// Apply the goto-elimination rules once to a statement list.
/// Returns `(cleaned, changed)` where `changed` indicates whether any rule fired.
fn goto_elim_pass(stmts: Vec<PreHirStmt>, retain_jump_targets: bool) -> (Vec<PreHirStmt>, bool) {
    let mut changed = false;
    let stmts =
        strip_unreachable_after_unconditional_transfer(stmts, retain_jump_targets, &mut changed);
    let stmts = empty_jump_removal(stmts, &mut changed);
    let stmts = single_ref_label_inline(stmts, &mut changed);
    let stmts = guard_clause_promotion(stmts, &mut changed);
    let stmts = cond_goto_inversion(stmts, &mut changed);
    // Preserve the established top-level rewrites above when they apply; this
    // recursive rule is the fallback for sequential nesting they cannot see.
    let stmts = nested_fallthrough_removal(stmts, None, &mut changed);
    (stmts, changed)
}

/// Remove a goto whose target is the next label reached by ordinary sequential
/// fallthrough, including when the goto is nested inside a `Block` or either
/// arm of an `If`.
///
/// An enclosing successor is deliberately not propagated through loop or
/// switch boundaries: falling off a loop body begins another iteration, and a
/// switch case has case/break ownership that cannot be inferred from lexical
/// nesting alone. Local same-list adjacency is still cleaned inside those
/// bodies because it needs no enclosing-flow assumption.
fn nested_fallthrough_removal(
    stmts: Vec<PreHirStmt>,
    enclosing_successor: Option<&str>,
    changed: &mut bool,
) -> Vec<PreHirStmt> {
    let mut out = Vec::with_capacity(stmts.len());

    for idx in 0..stmts.len() {
        let successor = match stmts.get(idx + 1) {
            Some(PreHirStmt::Label(label)) => Some(label.clone()),
            Some(_) => None,
            None => enclosing_successor.map(str::to_owned),
        };

        let rewritten = match stmts[idx].clone() {
            PreHirStmt::Goto(label) if successor.as_deref() == Some(label.as_str()) => {
                *changed = true;
                continue;
            }
            PreHirStmt::Block(body) => PreHirStmt::Block(std::rc::Rc::new(
                nested_fallthrough_removal(body.as_ref().clone(), successor.as_deref(), changed),
            )),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                origin,
            } => PreHirStmt::If {
                origin,
                cond,
                then_body: std::rc::Rc::new(nested_fallthrough_removal(
                    then_body.as_ref().clone(),
                    successor.as_deref(),
                    changed,
                )),
                else_body: std::rc::Rc::new(nested_fallthrough_removal(
                    else_body.as_ref().clone(),
                    successor.as_deref(),
                    changed,
                )),
            },
            PreHirStmt::While { cond, body, origin } => PreHirStmt::While {
                origin,
                cond,
                body: std::rc::Rc::new(nested_fallthrough_removal(
                    body.as_ref().clone(),
                    None,
                    changed,
                )),
            },
            PreHirStmt::DoWhile { body, cond, origin } => PreHirStmt::DoWhile {
                origin,
                body: std::rc::Rc::new(nested_fallthrough_removal(
                    body.as_ref().clone(),
                    None,
                    changed,
                )),
                cond,
            },
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                origin,
            } => PreHirStmt::For {
                origin,
                init,
                cond,
                update,
                body: std::rc::Rc::new(nested_fallthrough_removal(
                    body.as_ref().clone(),
                    None,
                    changed,
                )),
            },
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                origin,
            } => PreHirStmt::Switch {
                origin,
                expr,
                cases: cases
                    .into_iter()
                    .map(|case| PreHirSwitchCase {
                        values: case.values,
                        body: std::rc::Rc::new(nested_fallthrough_removal(
                            case.body.as_ref().clone(),
                            None,
                            changed,
                        )),
                    })
                    .collect(),
                default: std::rc::Rc::new(nested_fallthrough_removal(
                    default.as_ref().clone(),
                    None,
                    changed,
                )),
            },
            stmt => stmt,
        };
        out.push(rewritten);
    }

    out
}

fn strip_unreachable_after_unconditional_transfer(
    stmts: Vec<PreHirStmt>,
    retain_jump_targets: bool,
    changed: &mut bool,
) -> Vec<PreHirStmt> {
    let mut out = Vec::with_capacity(stmts.len());
    let mut idx = 0usize;
    while idx < stmts.len() {
        let stmt = stmts[idx].clone();
        let skips_forward = match &stmt {
            PreHirStmt::Goto(label) => stmts[idx + 1..]
                .iter()
                .any(|candidate| matches!(candidate, PreHirStmt::Label(next) if next == label)),
            _ => false,
        };
        out.push(stmt);
        idx += 1;
        if !skips_forward {
            continue;
        }

        // Straight-line flow skips everything up to the next top-level label.
        let run_start = idx;
        let mut run_end = run_start;
        while run_end < stmts.len() && !matches!(stmts[run_end], PreHirStmt::Label(_)) {
            run_end += 1;
        }
        // Only the final layout round keeps a skipped statement that defines a
        // label some live `goto` still names. Earlier callers run while other
        // rules can still inline or relocate that code, and keeping it there
        // changes what they see.
        let first_live = if retain_jump_targets {
            first_live_in_skipped_run(&stmts, run_start, run_end)
        } else {
            run_end
        };
        if first_live > run_start {
            *changed = true;
        }
        // From the first statement something can still jump into, control can
        // fall through to everything after it, so the rest of the run stays.
        out.extend(stmts[first_live..run_end].iter().cloned());
        idx = run_end;
    }
    out
}

/// Index of the first statement in `stmts[start..end]` that must be kept, or
/// `end` when the whole run is dead.
///
/// Labels are function-scoped, so a skipped compound statement that *contains*
/// a label is reachable through any `goto` to it. But only a `goto` from code
/// that is itself reachable counts: two skipped loops that jump into each other
/// are both dead. A statement is live when it defines a label referenced from
/// outside the run, and liveness spreads backwards to any earlier statement a
/// kept one jumps to.
fn first_live_in_skipped_run(stmts: &[PreHirStmt], start: usize, end: usize) -> usize {
    let mut outside = collect_referenced_label_counts(&stmts[..start]);
    for (label, count) in collect_referenced_label_counts(&stmts[end..]) {
        *outside.entry(label).or_insert(0) += count;
    }

    let defines_referenced = |stmt: &PreHirStmt, refs: &dyn Fn(&str) -> bool| {
        super::collect_defined_labels(std::slice::from_ref(stmt))
            .iter()
            .any(|label| refs(label.as_str()))
    };

    let mut first_live = (start..end)
        .find(|&i| {
            defines_referenced(&stmts[i], &|label| {
                outside.get(label).copied().unwrap_or(0) > 0
            })
        })
        .unwrap_or(end);

    // Pull in earlier statements that the kept suffix jumps back to.
    loop {
        let kept_refs = collect_referenced_label_counts(&stmts[first_live..end]);
        let Some(earlier) = (start..first_live)
            .find(|&i| defines_referenced(&stmts[i], &|label| kept_refs.contains_key(label)))
        else {
            break;
        };
        first_live = earlier;
    }
    first_live
}

/// Rule 1: If a `Goto(L)` is immediately followed by `Label(L)`, remove the Goto.
///
/// Also when the next statement is a loop entered unconditionally -- a
/// `do { L: ... }` or a `while (1) { L: ... }` -- whose body begins at `L`:
/// falling into it reaches `L` exactly as the jump does. A rotated loop's
/// entry jump to its head is this shape once the head is the body's first
/// statement.
fn empty_jump_removal(stmts: Vec<PreHirStmt>, changed: &mut bool) -> Vec<PreHirStmt> {
    let mut out = Vec::with_capacity(stmts.len());
    let mut iter = stmts.into_iter().peekable();
    while let Some(stmt) = iter.next() {
        if let PreHirStmt::Goto(ref label) = stmt {
            if iter
                .peek()
                .is_some_and(|next| enters_unconditionally_at(next, label))
            {
                *changed = true;
                continue; // drop the Goto; Label stays
            }
        }
        out.push(stmt);
    }
    out
}

/// Whether falling into `stmt` reaches `label` before anything else runs.
fn enters_unconditionally_at(stmt: &PreHirStmt, label: &str) -> bool {
    let body_starts_at = |body: &[PreHirStmt]| {
        body.iter()
            .take_while(|stmt| matches!(stmt, PreHirStmt::Label(_)))
            .any(|stmt| matches!(stmt, PreHirStmt::Label(name) if name == label))
    };
    match stmt {
        PreHirStmt::Label(next_label) => next_label == label,
        PreHirStmt::DoWhile { body, .. } => body_starts_at(body),
        PreHirStmt::While {
            cond: PreHirExpr::Const(value, _),
            body,
            ..
        } => *value != 0 && body_starts_at(body),
        _ => false,
    }
}

/// Rule 2: If a `Label(L)` is referenced exactly once (as a `Goto(L)`) in the same list,
/// and that Goto immediately precedes the Label (after rule 1), remove both.
fn single_ref_label_inline(stmts: Vec<PreHirStmt>, changed: &mut bool) -> Vec<PreHirStmt> {
    let ref_counts = collect_referenced_label_counts(&stmts);
    let singleton_labels: HashSet<&str> = ref_counts
        .iter()
        .filter(|&(_, &count)| count == 1)
        .map(|(label, _)| label.as_str())
        .collect();
    if singleton_labels.is_empty() {
        return stmts;
    }

    let mut out = Vec::with_capacity(stmts.len());
    let mut iter = stmts.into_iter().peekable();
    while let Some(stmt) = iter.next() {
        // If we see `Goto(L)` where L has exactly one reference and the next stmt is
        // `Label(L)`, drop both (the label was already removed by rule 1 in the same
        // pass, or the Goto and Label are genuinely adjacent here).
        if let PreHirStmt::Goto(ref label) = stmt {
            if singleton_labels.contains(label.as_str()) {
                if let Some(PreHirStmt::Label(next_label)) = iter.peek() {
                    if label == next_label {
                        *changed = true;
                        let _ = iter.next(); // consume the Label
                        continue;
                    }
                }
            }
        }
        out.push(stmt);
    }
    out
}

fn expr_has_call_or_load(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } | PreHirExpr::Load { .. } => true,
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(..) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_has_call_or_load(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_has_call_or_load(lhs) || expr_has_call_or_load(rhs)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_has_call_or_load(base) || expr_has_call_or_load(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_has_call_or_load(cond)
                || expr_has_call_or_load(then_expr)
                || expr_has_call_or_load(else_expr)
        }
    }
}

/// Rule 3: `if (cond) { Goto(L) }` directly followed by single-ref `Label(L)` + rest →
/// drop the no-op branch and `Label(L)` so `rest` runs unconditionally on both paths.
fn cond_goto_inversion(stmts: Vec<PreHirStmt>, changed: &mut bool) -> Vec<PreHirStmt> {
    // Removing `Label(L)` is only sound when the guard's goto is the *only*
    // reference to `L`. Any other `goto L` -- in a branch or a loop later in
    // the list -- would be left jumping to a label that no longer exists.
    let ref_counts = collect_referenced_label_counts(&stmts);
    let mut out = Vec::with_capacity(stmts.len());
    let mut i = 0;
    while i < stmts.len() {
        // Pattern: If { cond, then=[Goto(L)], else=[] }  followed by  Label(L)  and rest
        if let PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } = &stmts[i]
        {
            if else_body.is_empty() {
                if let [PreHirStmt::Goto(goto_label)] = then_body.as_slice() {
                    // Find the immediately following Label(L) at the top level.
                    if i + 1 < stmts.len() {
                        if let PreHirStmt::Label(label) = &stmts[i + 1] {
                            if goto_label == label && ref_counts.get(label).copied() == Some(1) {
                                *changed = true;
                                if expr_has_call_or_load(cond) {
                                    out.push(PreHirStmt::Expr(cond.clone(), Default::default()));
                                }
                                i += 2;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        out.push(stmts[i].clone());
        i += 1;
    }
    out
}

/// Rule 4: Guard clause promotion.
///
/// Pattern: `if (cond) { Goto(L) }; <main_body>; L: <tail>` where `<tail>` is a
/// simple return (possibly preceded by assignments) and `L` is referenced only
/// once in the whole statement list.
///
/// Transformed to: `if (cond) { <tail> }; <main_body>`.
///
/// This is the dominant pattern for early-exit guards generated by compilers:
/// ```text
///   cmp ecx, 0
///   jle .Lreturn_zero
///   ; ... main loop body ...
///   ret
/// .Lreturn_zero:
///   xor eax, eax
///   ret
/// ```
fn guard_clause_promotion(stmts: Vec<PreHirStmt>, changed: &mut bool) -> Vec<PreHirStmt> {
    let ref_counts = collect_referenced_label_counts(&stmts);
    let mut out = Vec::with_capacity(stmts.len());
    let mut i = 0;
    while i < stmts.len() {
        // Look for: if (cond) { Goto(L) } where L is referenced exactly once.
        if let PreHirStmt::If {
            cond,
            then_body,
            else_body,
            origin,
            ..
        } = &stmts[i]
        {
            if else_body.is_empty() {
                if let [PreHirStmt::Goto(goto_label)] = then_body.as_slice() {
                    if ref_counts.get(goto_label).copied() == Some(1) {
                        // Scan forward for `Label(L)` at the top level.
                        if let Some(label_pos) = (i + 1..stmts.len())
                            .find(|&j| matches!(&stmts[j], PreHirStmt::Label(l) if l == goto_label))
                        {
                            // Collect the tail after the label.
                            let tail: Vec<PreHirStmt> = stmts[label_pos + 1..].to_vec();
                            // `ref_counts == 1` only proves no *textual* Goto/Label
                            // reference besides ours reaches `L` -- it can't see an
                            // *implicit* one: a `while (1) { ... break ... }` inside
                            // `code` (stmts[i+1..label_pos]) falls through to exactly
                            // this position on `break`, with no goto/label naming `L`
                            // anywhere. Promoting anyway would silently delete that
                            // fallthrough's only remaining route to the tail (see the
                            // `kv_lookup` "read xVar10 uninitialized" class of bug this
                            // guards against). Require `code` to be provably unable to
                            // fall through past its own end before consuming the tail.
                            let code = &stmts[(i + 1)..label_pos];
                            // Only promote if the tail is a simple return or
                            // a short sequence ending with a return (assignments + return).
                            if !stmts_may_fall_through(code) && is_promotable_guard_tail(&tail) {
                                *changed = true;
                                out.push(PreHirStmt::If {
                                    origin: *origin,
                                    cond: cond.clone(),
                                    then_body: std::rc::Rc::new(tail),
                                    else_body: std::rc::Rc::new(Vec::new()),
                                });
                                // Emit the main body between the if and the label,
                                // skipping the label and tail.
                                for j in (i + 1)..label_pos {
                                    out.push(stmts[j].clone());
                                }
                                break; // tail was consumed, stop iterating
                            }
                        }
                    }
                }
            }
        }
        out.push(stmts[i].clone());
        i += 1;
    }
    out
}

/// Conservative "can control reach past the end of `stmts`" check. Used to
/// verify `code` (the statements between a promoted `if (cond) goto L` and
/// `L` itself) cannot ALSO reach `L` by falling off its own end -- the only
/// case `guard_clause_promotion`'s `ref_counts[L] == 1` textual check can't
/// see, since a loop's own `break` reaches the position right after the
/// loop with no `Goto`/`Label` naming it at all.
///
/// Errs toward `true` (assume it may fall through, so promotion is
/// declined) for any shape not proven otherwise -- a missed optimization is
/// far cheaper than silently deleting a live return path.
fn stmts_may_fall_through(stmts: &[PreHirStmt]) -> bool {
    match stmts.last() {
        None => true,
        Some(stmt) => stmt_may_fall_through(stmt),
    }
}

fn stmt_may_fall_through(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Return(_, _)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
        PreHirStmt::Block(body) => stmts_may_fall_through(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            else_body.is_empty()
                || stmts_may_fall_through(then_body)
                || stmts_may_fall_through(else_body)
        }
        PreHirStmt::While {
            cond: PreHirExpr::Const(v, _),
            body,
            ..
        } if *v != 0 => loop_body_has_reachable_break(body),
        // Anything else (a non-infinite `While`, `DoWhile`, `For`, `Switch`,
        // or a plain statement) is conservatively assumed fall-through.
        _ => true,
    }
}

/// `true` if `stmts` contains a `Break` reachable from this loop's own body
/// -- i.e. not shadowed by a nested loop or `Switch`, which would own that
/// `Break` instead.
fn loop_body_has_reachable_break(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Break => true,
        PreHirStmt::Block(body) => loop_body_has_reachable_break(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => loop_body_has_reachable_break(then_body) || loop_body_has_reachable_break(else_body),
        PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. } => false,
        PreHirStmt::Switch { .. } => false,
        _ => false,
    })
}

/// Returns true if the tail is suitable for guard clause inlining.
/// Must be a short sequence (≤8 stmts) ending with a Return.
/// The limit is set to 8 rather than something smaller because
/// structuring runs before normalization, so dead temp cleanups
/// (assignments to variables that are never read) are still present.
fn is_promotable_guard_tail(tail: &[PreHirStmt]) -> bool {
    if tail.is_empty() || tail.len() > 8 {
        return false;
    }
    // Last statement must be a Return.
    let last = &tail[tail.len() - 1];
    if !matches!(last, PreHirStmt::Return(_, _)) {
        return false;
    }
    // All preceding statements must be simple assignments or expressions.
    tail[..tail.len() - 1]
        .iter()
        .all(|s| matches!(s, PreHirStmt::Assign { .. } | PreHirStmt::Expr(_, _)))
}

/// Apply `goto_elim_pass` to fixpoint (convergence when no rule fires).
/// Structural rules other than nested fallthrough removal operate only at the
/// top level of `stmts`.
pub fn eliminate_redundant_gotos(stmts: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    eliminate_redundant_gotos_with(stmts, false)
}

/// [`eliminate_redundant_gotos`], optionally keeping skipped code that a live
/// `goto` still jumps into (see `strip_unreachable_after_unconditional_transfer`).
pub fn eliminate_redundant_gotos_with(
    mut stmts: Vec<PreHirStmt>,
    retain_jump_targets: bool,
) -> Vec<PreHirStmt> {
    const MAX_GOTO_ELIM_ITERS: usize = 32;
    for _ in 0..MAX_GOTO_ELIM_ITERS {
        let (new_stmts, changed) = goto_elim_pass(stmts, retain_jump_targets);
        stmts = new_stmts;
        if !changed {
            break;
        }
    }
    stmts
}

#[cfg(test)]
mod loop_entry_jump_tests {
    use super::*;

    fn effect(n: i64) -> PreHirStmt {
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: format!("effect{n}"),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        )
    }

    fn loop_from(label: &str, cond: PreHirExpr) -> PreHirStmt {
        PreHirStmt::While {
            origin: Default::default(),
            cond,
            body: std::rc::Rc::new(vec![
                PreHirStmt::Label(label.to_string()),
                effect(1),
                PreHirStmt::Break,
            ]),
        }
    }

    #[test]
    fn jump_into_the_top_of_an_unconditional_loop_is_dropped() {
        let body = vec![
            effect(0),
            PreHirStmt::Goto("block_head".to_string()),
            loop_from("block_head", PreHirExpr::Const(1, NirType::Bool)),
        ];
        let mut changed = false;
        let out = empty_jump_removal(body, &mut changed);
        assert!(changed);
        assert!(!out.iter().any(|stmt| matches!(stmt, PreHirStmt::Goto(_))));
    }

    #[test]
    fn jump_into_a_conditional_loop_is_kept() {
        // Falling into `while (c)` tests `c` first; the jump to its first
        // statement does not, so the two are not the same path.
        let body = vec![
            PreHirStmt::Goto("block_head".to_string()),
            loop_from("block_head", PreHirExpr::Var("c".to_string())),
        ];
        let mut changed = false;
        let out = empty_jump_removal(body, &mut changed);
        assert!(!changed);
        assert!(matches!(out[0], PreHirStmt::Goto(_)));
    }
}
