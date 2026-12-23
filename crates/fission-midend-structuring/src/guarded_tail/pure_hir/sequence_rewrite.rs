//! Replacement-read/source resolution, condition assumptions, rewrite budget, and sequence rewriting.

use super::super::types::*;
use super::*;
use crate::guarded_tail_pure::{replace_var_in_stmt, slice_defines_var, stmt_defines_var};
use fission_midend_prehir::util::negate_expr;
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp};

pub fn apply_guarded_tail_replacement_read(
    stmt: &mut PreHirStmt,
    merge: &GuardedTailSyntheticMerge,
) {
    let replacement_expr = PreHirExpr::Var(merge.replacement_target.clone());
    replace_var_in_stmt(stmt, &merge.binding_name, &replacement_expr);
}

pub fn collect_guarded_tail_candidate_reads(
    body: &[PreHirStmt],
    middle: &[PreHirStmt],
    if_idx: usize,
    label_idx: usize,
    label: &str,
) -> Vec<GuardedTailReplacementRead> {
    let mut reads = Vec::new();
    for (stmt_idx, stmt) in body.iter().enumerate() {
        if stmt_idx >= if_idx && stmt_idx <= label_idx {
            continue;
        }
        let ref_count = stmt_contains_goto_label(stmt, label);
        for _ in 0..ref_count {
            reads.push(GuardedTailReplacementRead {
                stmt_idx,
                kind: GuardedTailReadKind::ExternalForwardGoto,
            });
        }
    }
    for (stmt_idx, stmt) in middle.iter().enumerate() {
        let ref_count = stmt_contains_goto_label(stmt, label);
        for _ in 0..ref_count {
            reads.push(GuardedTailReplacementRead {
                stmt_idx,
                kind: GuardedTailReadKind::MiddleGoto,
            });
        }
    }
    reads
}

pub fn condition_matches_assumption(
    expr: &PreHirExpr,
    assumption: &ConditionAssumption,
) -> Option<bool> {
    if expr == &assumption.expr {
        return Some(assumption.value);
    }
    if let PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: inner,
        ..
    } = expr
        && inner.as_ref() == &assumption.expr
    {
        return Some(!assumption.value);
    }
    if let PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: inner,
        ..
    } = &assumption.expr
        && inner.as_ref() == expr
    {
        return Some(!assumption.value);
    }
    None
}

pub fn evaluate_condition_assumptions(
    expr: &PreHirExpr,
    assumptions: &[ConditionAssumption],
) -> Option<bool> {
    assumptions
        .iter()
        .find_map(|assumption| condition_matches_assumption(expr, assumption))
}

/// Drop every assumption that running `stmts` can falsify.
///
/// An assumption is a fact about the *value* of a condition at one program
/// point, recorded as the condition's text. It stops being a fact once a
/// variable the text names is assigned, or, when the text reads memory, once
/// a statement that may write memory runs. Matching later text against it
/// without this answers about a value that no longer exists.
fn retain_assumptions_across(assumptions: &mut Vec<ConditionAssumption>, stmts: &[PreHirStmt]) {
    if assumptions.is_empty() {
        return;
    }
    assumptions.retain(|assumption| expr_value_survives(&assumption.expr, stmts));
}

/// Whether `expr` still has the same value after running `stmts`.
fn expr_value_survives(expr: &PreHirExpr, stmts: &[PreHirStmt]) -> bool {
    let names = crate::guarded_tail_pure::expr_var_names(expr);
    let reads_memory = expr_reads_memory(expr);
    stmts.iter().all(|stmt| {
        !names.iter().any(|name| stmt_defines_var(stmt, name))
            && !(reads_memory && stmt_may_write_memory(stmt))
    })
}

/// Whether merge variables assigned at the end of the promoted `if` hold, at
/// every read they replace, what the replaced binding holds there.
///
/// Promotion alone never needs a merge variable: `if (c) goto L; middle; L:`
/// and `if (!c) { middle } L:` leave every name with the same value. Renaming
/// the reads behind `L` is an extra step with three obligations:
///
/// - the promoted `if` runs before each renamed read, so no other jump lands
///   on the join or on a label between the join and the read;
/// - the value copied into the arm that runs the middle is unchanged between
///   its definition and the end of the middle;
/// - the value copied into the other arm is the one the binding holds at the
///   guard: nothing rewrites the binding or its operands, and no jump lands, in
///   between.
///
/// `exported` lists bindings a read behind the join needs.
pub(crate) fn guarded_tail_merges_are_exact(
    body: &[PreHirStmt],
    if_idx: usize,
    witness: &RegionShapeWitness,
    middle: &[PreHirStmt],
    exported: &[GuardedTailExportedBinding],
) -> bool {
    let Some(last_read) = exported
        .iter()
        .flat_map(|binding| binding.read_sites.iter().map(|read| read.stmt_idx))
        .max()
    else {
        return true;
    };
    let tail_start = witness.label_idx + 1;
    let sites = label_ref_sites(body);
    let is_jumped_to_from = |label: &str, counts: &dyn Fn(usize) -> bool| {
        sites
            .get(label)
            .is_some_and(|refs| refs.iter().any(|(idx, _, _)| counts(*idx)))
    };

    let mut join_labels = crate::cleanup::collect_defined_labels(&body[if_idx + 1..tail_start]);
    join_labels.insert(witness.target_label.clone());
    for (from, to) in &witness.external_redirects {
        join_labels.extend([from.clone(), to.clone()]);
    }
    if join_labels
        .iter()
        .any(|label| is_jumped_to_from(label, &|idx| idx < if_idx || idx >= tail_start))
    {
        return false;
    }

    for pos in tail_start..=tail_start + last_read {
        // A jump out of an earlier tail statement has passed the promoted `if`.
        // One from this statement or a later one may run the read again after
        // the tail has changed the binding.
        if crate::cleanup::collect_defined_labels(std::slice::from_ref(&body[pos]))
            .iter()
            .any(|label| is_jumped_to_from(label, &|idx| idx < tail_start || idx >= pos))
        {
            return false;
        }
    }

    exported.iter().all(|binding| {
        if !expr_value_survives(
            &binding.replacement_source,
            &middle[binding.def_stmt_idx + 1..],
        ) {
            return false;
        }
        let Some(def_idx) = guarded_tail_preexisting_def(body, if_idx, &binding.binding_name)
        else {
            return false;
        };
        let PreHirStmt::Assign { rhs, .. } = &body[def_idx] else {
            return false;
        };
        let between = &body[def_idx + 1..if_idx];
        expr_value_survives(rhs, between)
            && !slice_defines_var(between, &binding.binding_name)
            && !crate::cleanup::collect_defined_labels(between)
                .iter()
                .any(|label| sites.contains_key(label))
    })
}

fn expr_reads_memory(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
        PreHirExpr::Load { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. }
        | PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. } => expr_reads_memory(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_reads_memory(lhs) || expr_reads_memory(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_reads_memory(cond) || expr_reads_memory(then_expr) || expr_reads_memory(else_expr)
        }
    }
}

/// Whether `stmt` can change memory. Compound statements answer `true`
/// without looking inside: the caller only asks about assumptions that read
/// memory, which are rare, and a wrong `false` here would keep a stale fact.
fn stmt_may_write_memory(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, PreHirLValue::Var(_)) || expr_reads_memory(rhs)
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
            false
        }
        PreHirStmt::Return(_, _) => false,
        _ => true,
    }
}

pub fn find_guarded_tail_preexisting_source(
    body: &[PreHirStmt],
    if_idx: usize,
    binding_name: &str,
) -> Option<PreHirExpr> {
    match &body[guarded_tail_preexisting_def(body, if_idx, binding_name)?] {
        PreHirStmt::Assign { rhs, .. } => Some(rhs.clone()),
        _ => None,
    }
}

/// The nearest pure assignment to `binding_name` in front of the guard, with no
/// branch or loop in between.
fn guarded_tail_preexisting_def(
    body: &[PreHirStmt],
    if_idx: usize,
    binding_name: &str,
) -> Option<usize> {
    for (idx, stmt) in body[..if_idx].iter().enumerate().rev() {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if name == binding_name && expr_is_pure_value(rhs) => {
                return Some(idx);
            }
            PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue
            | PreHirStmt::If { .. }
            | PreHirStmt::Switch { .. }
            | PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. } => return None,
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Block(_) => {}
        }
    }
    None
}

pub fn flatten_guarded_tail_segment(segment: &[PreHirStmt], out: &mut Vec<PreHirStmt>) {
    for stmt in segment {
        match stmt {
            PreHirStmt::Block(body) => flatten_guarded_tail_segment(body, out),
            other => out.push(other.clone()),
        }
    }
}

pub fn resolve_guarded_tail_else_source(
    body: &[PreHirStmt],
    if_idx: usize,
    binding_name: &str,
    cache: &mut GuardedTailReplacementCache,
) -> Option<PreHirExpr> {
    if let Some(expr) = cache.else_sources.get(binding_name) {
        return Some(expr.clone());
    }
    let expr = find_guarded_tail_preexisting_source(body, if_idx, binding_name)?;
    cache
        .else_sources
        .insert(binding_name.to_string(), expr.clone());
    Some(expr)
}

/// How much a guarded-tail rewrite may copy before it stops.
///
/// Most rewrites copy nothing: one pass over the input. The exception is a rung
/// whose skipped span can leave for the join, where the continuation has to
/// exist once for the paths that fall into the label and once for the paths
/// that do not. Rungs of that kind nest: each one copies the rungs after it,
/// so a ladder of them copies 2^n times. Past this budget the rewrite is
/// abandoned and reports unresolved join references, so the promotion is
/// rejected (the jumps stay) rather than printed 2^n times.
///
/// Counted in statements copied, which depends on the input alone: the same
/// function stops at the same point on any machine.
struct RewriteBudget {
    copied: usize,
    limit: usize,
    exhausted: bool,
}

impl RewriteBudget {
    /// Copies allowed per input statement, on top of the floor.
    const COPY_FACTOR: usize = 4;
    const COPY_FLOOR: usize = 128;

    fn for_input(stmts: &[PreHirStmt]) -> Self {
        Self {
            copied: 0,
            limit: crate::stmt_dag::expanded_stmt_count(stmts)
                .saturating_mul(Self::COPY_FACTOR)
                .saturating_add(Self::COPY_FLOOR),
            exhausted: false,
        }
    }

    /// Records `count` copied statements; false once the budget is spent.
    fn charge(&mut self, count: usize) -> bool {
        self.copied = self.copied.saturating_add(count);
        if self.copied > self.limit {
            self.exhausted = true;
        }
        !self.exhausted
    }
}

pub fn rewrite_guarded_tail_sequence(
    stmts: &[PreHirStmt],
    join_label: &str,
    assumptions: &[ConditionAssumption],
) -> GuardedTailRewriteResult {
    let mut budget = RewriteBudget::for_input(stmts);
    let rewritten = rewrite_sequence_budgeted(stmts, join_label, assumptions, &mut budget);
    if budget.exhausted {
        // The input still jumps to the join, and says so.
        let unresolved_join_refs = stmts
            .iter()
            .map(|stmt| stmt_contains_goto_label(stmt, join_label))
            .sum::<usize>()
            .max(1);
        return GuardedTailRewriteResult {
            stmts: stmts.to_vec(),
            exits_to_join: false,
            exits_on_some_paths: false,
            unresolved_join_refs,
        };
    }
    rewritten
}

fn rewrite_sequence_budgeted(
    stmts: &[PreHirStmt],
    join_label: &str,
    incoming_assumptions: &[ConditionAssumption],
    budget: &mut RewriteBudget,
) -> GuardedTailRewriteResult {
    // What is known about a condition holds only until something it reads is
    // written. `if (v == 0) goto J; v = f(); if (v != 0) ...` tests two
    // different values of `v`: the second test must stay, whatever the first
    // one said.
    let mut assumptions: Vec<ConditionAssumption> = incoming_assumptions.to_vec();
    let mut out = Vec::with_capacity(stmts.len());
    let mut idx = 0usize;
    // Some path through `out` jumped to the join, and the rest did not.
    let mut exits_on_some_paths = false;
    while idx < stmts.len() {
        if budget.exhausted {
            break;
        }
        // A jump to the join was rewritten into running off the end of the
        // statements that held it. That is the join only if nothing comes
        // after them; if something does, it would also run on the paths that
        // jumped. Moving it into the paths that did not jump is a copy per
        // arm, which is what the ladder budget above exists to stop, so a
        // sequence that needs it is left as it was and its gotos stay.
        let something_follows = idx + 1 < stmts.len();
        match &stmts[idx] {
            PreHirStmt::Goto(target) if target == join_label => {
                return GuardedTailRewriteResult {
                    stmts: out,
                    exits_to_join: true,
                    exits_on_some_paths: false,
                    unresolved_join_refs: 0,
                };
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                origin,
                ..
            } => {
                if let Some((branch_label, branch_when_true)) =
                    local_forward_branch_target(then_body, else_body)
                    && branch_label != join_label
                    && let Some(label_pos) = (idx + 1..stmts.len()).find(|pos| {
                        matches!(
                            stmts.get(*pos),
                            Some(PreHirStmt::Label(candidate)) if candidate == &branch_label
                        )
                    })
                {
                    // `if (c) goto L; SKIPPED; L: REST`. Every path through
                    // SKIPPED that does not leave by its own jump falls into
                    // `L`, so REST is the continuation of *both* outcomes of
                    // `c`, exactly as it is in the input: one copy.
                    //
                    // This used to emit `if (c) { REST } else { SKIPPED; REST }`.
                    // REST holds every later rung of the same ladder, so each
                    // rung doubled it: a 16-rung `if (a && b && c) return k;`
                    // chain printed to 240,000 lines. The second copy was also
                    // rewritten under the assumption `c == branch_when_true`,
                    // which is false on the path that reaches it.
                    let skipped = &stmts[idx + 1..label_pos];
                    let rest = &stmts[label_pos + 1..];
                    let mut skipped_assumptions = assumptions.clone();
                    skipped_assumptions.push(ConditionAssumption {
                        expr: cond.clone(),
                        value: !branch_when_true,
                    });
                    let skipped_reaches_join = skipped
                        .iter()
                        .any(|stmt| stmt_contains_goto_label(stmt, join_label) > 0);
                    if !skipped_reaches_join {
                        let skipped_rewritten = rewrite_sequence_budgeted(
                            skipped,
                            join_label,
                            &skipped_assumptions,
                            budget,
                        );
                        let guard = if branch_when_true {
                            negate_expr(cond.clone())
                        } else {
                            cond.clone()
                        };
                        if !skipped_rewritten.stmts.is_empty() {
                            out.push(PreHirStmt::If {
                                origin: *origin,
                                cond: guard,
                                then_body: std::rc::Rc::new(skipped_rewritten.stmts),
                                else_body: std::rc::Rc::new(Vec::new()),
                            });
                        } else if !expr_is_pure_value(cond) {
                            out.push(PreHirStmt::Expr(cond.clone(), Default::default()));
                        }
                        // A jump to `L` from inside SKIPPED was not this
                        // branch's to resolve; it still needs its label.
                        if out
                            .iter()
                            .chain(rest.iter())
                            .any(|stmt| stmt_contains_goto_label(stmt, &branch_label) > 0)
                        {
                            out.push(PreHirStmt::Label(branch_label));
                        }
                        retain_assumptions_across(&mut assumptions, &stmts[idx..label_pos]);
                        idx = label_pos + 1;
                        continue;
                    }

                    // SKIPPED can leave for the join. REST must then run only
                    // on SKIPPED's paths that fall into `L`, which only a
                    // rewrite of SKIPPED and REST as one sequence places
                    // correctly: appending REST after a rewritten SKIPPED ran
                    // it on the paths that had already left.
                    // REST is rewritten for each of the two outcomes below.
                    if !budget.charge(crate::stmt_dag::expanded_stmt_count(rest)) {
                        break;
                    }
                    let mut target_assumptions = assumptions.clone();
                    target_assumptions.push(ConditionAssumption {
                        expr: cond.clone(),
                        value: branch_when_true,
                    });
                    let target_rewritten =
                        rewrite_sequence_budgeted(rest, join_label, &target_assumptions, budget);
                    let mut fallthrough_seq = skipped.to_vec();
                    fallthrough_seq.push(PreHirStmt::Label(branch_label));
                    fallthrough_seq.extend_from_slice(rest);
                    let fallthrough_rewritten = rewrite_sequence_budgeted(
                        &fallthrough_seq,
                        join_label,
                        &skipped_assumptions,
                        budget,
                    );
                    let (then_result, then_exits, else_result, else_exits) = if branch_when_true {
                        (
                            target_rewritten.stmts,
                            target_rewritten.exits_to_join,
                            fallthrough_rewritten.stmts,
                            fallthrough_rewritten.exits_to_join,
                        )
                    } else {
                        (
                            fallthrough_rewritten.stmts,
                            fallthrough_rewritten.exits_to_join,
                            target_rewritten.stmts,
                            target_rewritten.exits_to_join,
                        )
                    };

                    out.push(PreHirStmt::If {
                        origin: *origin,
                        cond: cond.clone(),
                        then_body: std::rc::Rc::new(then_result),
                        else_body: std::rc::Rc::new(else_result),
                    });
                    let some_exit = target_rewritten.exits_on_some_paths
                        || fallthrough_rewritten.exits_on_some_paths;
                    return GuardedTailRewriteResult {
                        stmts: out,
                        exits_to_join: then_exits && else_exits,
                        exits_on_some_paths: !(then_exits && else_exits)
                            && (then_exits || else_exits || some_exit),
                        unresolved_join_refs: target_rewritten.unresolved_join_refs
                            + fallthrough_rewritten.unresolved_join_refs,
                    };
                }

                if let Some(value) = evaluate_condition_assumptions(cond, &assumptions) {
                    let mut next_assumptions = assumptions.clone();
                    next_assumptions.push(ConditionAssumption {
                        expr: cond.clone(),
                        value,
                    });
                    let chosen = if value { then_body } else { else_body };
                    let rewritten =
                        rewrite_sequence_budgeted(chosen, join_label, &next_assumptions, budget);
                    out.extend(rewritten.stmts);
                    if rewritten.exits_to_join {
                        return GuardedTailRewriteResult {
                            stmts: out,
                            exits_to_join: true,
                            exits_on_some_paths: false,
                            unresolved_join_refs: rewritten.unresolved_join_refs,
                        };
                    }
                    if rewritten.exits_on_some_paths {
                        if something_follows {
                            budget.exhausted = true;
                            break;
                        }
                        exits_on_some_paths = true;
                    }
                    retain_assumptions_across(&mut assumptions, &stmts[idx..idx + 1]);
                    idx += 1;
                    continue;
                }

                let mut then_assumptions = assumptions.clone();
                then_assumptions.push(ConditionAssumption {
                    expr: cond.clone(),
                    value: true,
                });
                let then_rewritten =
                    rewrite_sequence_budgeted(then_body, join_label, &then_assumptions, budget);
                let mut else_assumptions = assumptions.clone();
                else_assumptions.push(ConditionAssumption {
                    expr: cond.clone(),
                    value: false,
                });
                let else_rewritten =
                    rewrite_sequence_budgeted(else_body, join_label, &else_assumptions, budget);

                if then_rewritten.exits_to_join || else_rewritten.exits_to_join {
                    // The arms may have written what an assumption reads.
                    let mut rest_assumptions = assumptions.clone();
                    retain_assumptions_across(&mut rest_assumptions, &stmts[idx..idx + 1]);
                    let rest = rewrite_sequence_budgeted(
                        &stmts[idx + 1..],
                        join_label,
                        &rest_assumptions,
                        budget,
                    );
                    if then_rewritten.exits_to_join && else_rewritten.exits_to_join {
                        out.push(PreHirStmt::If {
                            origin: *origin,
                            cond: cond.clone(),
                            then_body: std::rc::Rc::new(then_rewritten.stmts),
                            else_body: std::rc::Rc::new(else_rewritten.stmts),
                        });
                        return GuardedTailRewriteResult {
                            stmts: out,
                            exits_to_join: true,
                            exits_on_some_paths: false,
                            unresolved_join_refs: then_rewritten.unresolved_join_refs
                                + else_rewritten.unresolved_join_refs
                                + rest.unresolved_join_refs,
                        };
                    }

                    let continuing = if then_rewritten.exits_to_join {
                        &else_rewritten
                    } else {
                        &then_rewritten
                    };
                    if continuing.exits_on_some_paths && something_follows {
                        budget.exhausted = true;
                        break;
                    }
                    if then_rewritten.exits_to_join {
                        let mut continue_body = else_rewritten.stmts;
                        continue_body.extend(rest.stmts);
                        out.push(PreHirStmt::If {
                            origin: *origin,
                            cond: cond.clone(),
                            then_body: std::rc::Rc::new(then_rewritten.stmts),
                            else_body: std::rc::Rc::new(continue_body),
                        });
                    } else {
                        let mut continue_body = then_rewritten.stmts;
                        continue_body.extend(rest.stmts);
                        out.push(PreHirStmt::If {
                            origin: *origin,
                            cond: cond.clone(),
                            then_body: std::rc::Rc::new(continue_body),
                            else_body: std::rc::Rc::new(else_rewritten.stmts),
                        });
                    }
                    return GuardedTailRewriteResult {
                        stmts: out,
                        exits_to_join: false,
                        // One arm jumped and the other did not.
                        exits_on_some_paths: true,
                        unresolved_join_refs: then_rewritten.unresolved_join_refs
                            + else_rewritten.unresolved_join_refs
                            + rest.unresolved_join_refs,
                    };
                }

                if then_rewritten.exits_on_some_paths || else_rewritten.exits_on_some_paths {
                    if something_follows {
                        budget.exhausted = true;
                        break;
                    }
                    exits_on_some_paths = true;
                }
                out.push(PreHirStmt::If {
                    origin: *origin,
                    cond: cond.clone(),
                    then_body: std::rc::Rc::new(then_rewritten.stmts),
                    else_body: std::rc::Rc::new(else_rewritten.stmts),
                });
            }
            PreHirStmt::Goto(target) => {
                out.push(PreHirStmt::Goto(target.clone()));
            }
            PreHirStmt::Block(inner) => {
                let rewritten = rewrite_sequence_budgeted(inner, join_label, &assumptions, budget);
                out.push(PreHirStmt::Block(std::rc::Rc::new(rewritten.stmts)));
                if rewritten.exits_to_join {
                    return GuardedTailRewriteResult {
                        stmts: out,
                        exits_to_join: true,
                        exits_on_some_paths: false,
                        unresolved_join_refs: rewritten.unresolved_join_refs,
                    };
                }
                if rewritten.exits_on_some_paths {
                    if something_follows {
                        budget.exhausted = true;
                        break;
                    }
                    exits_on_some_paths = true;
                }
            }
            stmt => out.push(stmt.clone()),
        }
        retain_assumptions_across(&mut assumptions, &stmts[idx..idx + 1]);
        idx += 1;
    }

    let unresolved_join_refs = out
        .iter()
        .map(|stmt| stmt_contains_goto_label(stmt, join_label))
        .sum();
    GuardedTailRewriteResult {
        stmts: out,
        exits_to_join: false,
        exits_on_some_paths,
        unresolved_join_refs,
    }
}

pub fn statement_sequence_always_terminates(stmts: &[PreHirStmt]) -> bool {
    for stmt in stmts {
        if stmt_always_terminates(stmt) {
            return true;
        }
    }
    false
}

pub fn stmt_always_terminates(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Return(_, _) | PreHirStmt::Break | PreHirStmt::Continue => true,
        PreHirStmt::Block(inner) => statement_sequence_always_terminates(inner),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            statement_sequence_always_terminates(then_body)
                && statement_sequence_always_terminates(else_body)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .all(|case| statement_sequence_always_terminates(&case.body))
                && statement_sequence_always_terminates(default)
        }
        _ => false,
    }
}
