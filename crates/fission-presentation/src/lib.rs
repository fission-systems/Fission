//! HIR presentation owner — readability-only tree polish before HIR print.
//!
//! Contract: [ADR 0011](../../../docs/adr/0011-hir-presentation-contract.md)
//! and this crate's `AGENTS.md`. Extracted from `fission-pcode/src/render/presentation`
//! (ADR 0028); the printer stays in `fission-pcode::render` and calls
//! [`apply_hir_presentation_with_globals`] on a clone of the structured tree.
//!
//! - Clone-only: NIR print uses the pre-presentation tree.
//! - Preserve evaluation count/order for calls and loads (no double-eval inlines).
//! - Structural invariants only — no function/address/binary special cases.
//! - Semantic recovery stays in normalize/structuring.
//! - Post-pass structural firewall ([`invariants`]): on violation, restore pre-polish tree.
//! - Depends on `fission-midend-core` only: no printer, no normalize/structuring.

#![forbid(unsafe_code)]

mod alias_propagation;
mod cleanup;
mod condition_normalization;
mod counts;
mod frame_memory;
mod goto_recovery;
mod inline;
mod invariants;
mod loop_folds;
mod names;
mod naming;
mod positional_names;
mod purity;
mod seed_folding;
mod stmt_folds;
mod switch_recovery;
#[cfg(test)]
mod tests;
mod var_rewrite;

use alias_propagation::propagate_pure_var_aliases;
use cleanup::{
    drop_unused_presentation_locals, eliminate_pure_dead_assigns, simplify_presentation_casts,
};
use condition_normalization::{
    body_is_effectively_empty, canonicalize_presentation_conditions, expr_result_type,
    fold_redundant_select_return_join, single_return_expr, single_var_assign,
};
use counts::*;
use fission_midend_core::ir::HirSwitchCase;
use fission_midend_core::ir::{
    FixpointTermination, HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, HirUnaryOp,
    NirBindingOrigin, NirType,
};
use frame_memory::exposed_locals;
use inline::*;
use invariants::check_hir_presentation_invariants;
use loop_folds::*;
pub use positional_names::{KeptNames, PositionalNames, apply_positional_names, rename_variables};
use purity::*;
use seed_folding::{fold_seed_transform, fold_self_update_after_seed};
use std::collections::{HashMap, HashSet};
use stmt_folds::*;
use var_rewrite::*;

/// Apply HIR-facing presentation polish in place.
///
/// On structural invariant failure (use-without-def, call/load inflation, empty
/// if shells), restores the pre-polish tree so broken presentation never ships.
pub fn apply_hir_presentation(func: &mut HirFunction) {
    apply_hir_presentation_with_globals(func, &HashSet::new());
}

/// As `apply_hir_presentation`, told which names denote file-scope globals.
///
/// Presentation's dead-assignment pass reasons about values: a name nothing
/// reads back holds nothing worth printing. That is true of a local and false
/// of a global -- writing one is the observable effect, whether or not this
/// function reads it again -- so without the set it silently deleted stores
/// like `max_flush_loops = rax;` from the emitted C.
///
/// A stack variable whose address is taken is memory in the same way: a callee
/// can write it, so its value does not move across a call. Such names join the
/// set for every pass that moves a value.
///
/// Structural summary counts for one HIR snapshot before or after presentation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PresentationMetrics {
    pub stmts: usize,
    pub gotos: usize,
    pub labels: usize,
    pub locals: usize,
    pub casts: usize,
    pub calls: usize,
    pub loads: usize,
}

/// Baseline telemetry and rename output returned by
/// [`apply_hir_presentation_with_globals_reported`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationReport {
    pub renames: Vec<(String, String)>,
    pub rounds: usize,
    pub termination: FixpointTermination,
    pub rolled_back: bool,
    pub violation_codes: Vec<&'static str>,
    pub before: PresentationMetrics,
    pub after: PresentationMetrics,
}

/// Returns the semantic renames the polished tree carries, as `(old, new)`:
/// none when the firewall restored the tree.
pub fn apply_hir_presentation_with_globals(
    func: &mut HirFunction,
    globals: &HashSet<String>,
) -> Vec<(String, String)> {
    apply_hir_presentation_with_globals_reported(func, globals).renames
}

/// As [`apply_hir_presentation_with_globals`], also reporting fixed-point
/// convergence, structural firewall rollback status, violation codes, and
/// before/after tree counts for baseline telemetry (BA-00).
pub fn apply_hir_presentation_with_globals_reported(
    func: &mut HirFunction,
    globals: &HashSet<String>,
) -> PresentationReport {
    let before = func.clone();
    let before_metrics = measure_presentation_metrics(&before, globals);
    let mut memory = exposed_locals(func, globals);
    memory.extend(globals.iter().cloned());
    let (renames, rounds, termination) = apply_hir_presentation_passes(func, &memory, globals);
    // The firewall counts how often the tree names memory, not how often that
    // runs: `return local_10` copied over a `goto` still reads once. With the
    // exposed locals it would undo such polish for the whole function, so it
    // gets the globals only.
    if let Err(violations) = check_hir_presentation_invariants(&before, func, globals) {
        let mut violation_codes: Vec<&'static str> = violations.iter().map(|v| v.code).collect();
        violation_codes.sort_unstable();
        violation_codes.dedup();
        // Prefer mechanical NIR-shaped tree over observationally broken HIR polish.
        *func = before;
        #[cfg(debug_assertions)]
        {
            // Surface in debug builds without aborting release decomp paths.
            eprintln!(
                "hir presentation invariants failed; restored pre-polish tree: {violations:?}"
            );
        }
        return PresentationReport {
            renames: Vec::new(),
            rounds,
            termination,
            rolled_back: true,
            violation_codes,
            before: before_metrics,
            after: before_metrics,
        };
    }
    let after_metrics = measure_presentation_metrics(func, globals);
    PresentationReport {
        renames,
        rounds,
        termination,
        rolled_back: false,
        violation_codes: Vec::new(),
        before: before_metrics,
        after: after_metrics,
    }
}

fn measure_presentation_metrics(
    func: &HirFunction,
    globals: &HashSet<String>,
) -> PresentationMetrics {
    let mut metrics = PresentationMetrics {
        locals: func.locals.len(),
        calls: invariants::count_real_calls_in_stmts(&func.body),
        loads: invariants::count_loads_in_stmts(&func.body, globals),
        ..PresentationMetrics::default()
    };
    accumulate_stmt_metrics(&func.body, &mut metrics);
    metrics
}

fn accumulate_stmt_metrics(stmts: &[HirStmt], metrics: &mut PresentationMetrics) {
    for stmt in stmts {
        metrics.stmts += 1;
        match stmt {
            HirStmt::Assign { rhs, .. } => accumulate_expr_metrics(rhs, metrics),
            HirStmt::Expr(e, _)
            | HirStmt::Return(Some(e), _)
            | HirStmt::VaStart { va_list: e, .. } => accumulate_expr_metrics(e, metrics),
            HirStmt::Return(None, _) | HirStmt::Break | HirStmt::Continue => {}
            HirStmt::Label(_) => metrics.labels += 1,
            HirStmt::Goto(_) => metrics.gotos += 1,
            HirStmt::Block(body) => accumulate_stmt_metrics(body, metrics),
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { body, cond, .. } => {
                accumulate_expr_metrics(cond, metrics);
                accumulate_stmt_metrics(body, metrics);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                accumulate_expr_metrics(cond, metrics);
                accumulate_stmt_metrics(then_body, metrics);
                accumulate_stmt_metrics(else_body, metrics);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(i) = init {
                    accumulate_stmt_metrics(std::slice::from_ref(i.as_ref()), metrics);
                }
                if let Some(c) = cond {
                    accumulate_expr_metrics(c, metrics);
                }
                if let Some(u) = update {
                    accumulate_stmt_metrics(std::slice::from_ref(u.as_ref()), metrics);
                }
                accumulate_stmt_metrics(body, metrics);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                accumulate_expr_metrics(expr, metrics);
                for case in cases {
                    accumulate_stmt_metrics(&case.body, metrics);
                }
                accumulate_stmt_metrics(default, metrics);
            }
        }
    }
}

fn accumulate_expr_metrics(expr: &HirExpr, metrics: &mut PresentationMetrics) {
    match expr {
        HirExpr::Cast { expr, .. } => {
            metrics.casts += 1;
            accumulate_expr_metrics(expr, metrics);
        }
        HirExpr::Unary { expr, .. }
        | HirExpr::Load { ptr: expr, .. }
        | HirExpr::PtrOffset { base: expr, .. }
        | HirExpr::FieldAccess { base: expr, .. }
        | HirExpr::AggregateCopy { src: expr, .. } => accumulate_expr_metrics(expr, metrics),
        HirExpr::Binary { lhs, rhs, .. }
        | HirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            accumulate_expr_metrics(lhs, metrics);
            accumulate_expr_metrics(rhs, metrics);
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            accumulate_expr_metrics(cond, metrics);
            accumulate_expr_metrics(then_expr, metrics);
            accumulate_expr_metrics(else_expr, metrics);
        }
        HirExpr::Call { args, .. } => {
            for arg in args {
                accumulate_expr_metrics(arg, metrics);
            }
        }
        HirExpr::Var(_)
        | HirExpr::AddressOfLocal(_)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::Const(_, _) => {}
    }
}

const MAX_PRESENTATION_ROUNDS: usize = 16;

/// `globals` is what a call or a store can change: `file_globals` and the
/// exposed locals.
fn apply_hir_presentation_passes(
    func: &mut HirFunction,
    globals: &HashSet<String>,
    file_globals: &HashSet<String>,
) -> (Vec<(String, String)>, usize, FixpointTermination) {
    // Store targets (globals, stack-backed locals, address-taken and exposed
    // locals) are memory: presentation folds must not delete or move their
    // writes where that could be observed. Only a file global's write can be
    // seen with nothing run after it, so the seed folds keep every one of
    // those and may fold another slot's across pure expressions.
    let protected_stores = protected_store_targets(func, globals);
    let mut rounds = 0usize;
    let mut termination = FixpointTermination::RoundCapHit;
    for _ in 0..MAX_PRESENTATION_ROUNDS {
        rounds += 1;
        let mut changed = false;
        changed |= flatten_redundant_blocks(&mut func.body);
        changed |= propagate_pure_var_aliases(func, globals);
        changed |= fold_self_update_after_seed(&mut func.body, file_globals, &protected_stores);
        changed |= fold_seed_transform(&mut func.body, file_globals, &protected_stores);
        // Shared `goto L; ... L: return e` → direct returns (enables if-else recovery).
        changed |= goto_recovery::expand_goto_shared_returns(&mut func.body);
        changed |= collapse_trivial_assign_returns(&mut func.body, globals);
        // O0-style `if (c) goto L; body; L:` → structured if/else for readability.
        let mut global_goto_refs = HashMap::new();
        goto_recovery::collect_goto_ref_counts(&func.body, &mut global_goto_refs);
        changed |=
            goto_recovery::recover_if_else_from_gotos(&mut func.body, &global_goto_refs, globals);
        // O0 while: `goto Lcond; Lbody: …; Lcond: if (c) goto Lbody;`
        changed |= goto_recovery::recover_while_from_gotos(&mut func.body);
        // Structuring often emits `while (1) { if (!c) break; body }` → `while (c)`.
        changed |= fold_while_true_break_guard(&mut func.body);
        // `i = 0; while (i < n) { …; i = i + 1; }` → `for (i = 0; i < n; i = i + 1)`.
        changed |= fold_seed_while_to_for(&mut func.body);
        // `if (x==c1) {..} else if (x==c2) {..} else ..` → `switch(x) {..}`
        // (GCC/Clang "switch lowering": a small or sparse-case switch
        // compiled to an if-chain instead of a jump table). Runs before the
        // pure-value/return-to-select folds below, which want the same
        // 2-arm `if`/`else` shape a 3+-arm chain also matches one level at
        // a time -- letting them go first would eat the chain into nested
        // ternaries before this pass ever sees it as a chain. It merges
        // comparisons with nothing run between them, so an exposed local is
        // still one value.
        changed |=
            switch_recovery::recover_switch_from_lowered_if_chain(&mut func.body, file_globals);
        // `if (c) { x = a; } else { x = b; }` → `x = c ? a : b` (pure values only).
        changed |= fold_if_else_pure_same_var_assign(&mut func.body);
        // `if (c) { return a; } else { return b; }` is deliberately NOT folded to
        // `return c ? a : b`. The two forms are the same program, but the `if`
        // is the structure the code was written in, and the fold nests into
        // `a ? b ? x : y : z` chains that read worse than the statements they
        // replace. Measured on the benchmark with the fold removed: O0 distance
        // +0.87% -> +0.06% against the old mechanical print, O2 neutral.
        // `return x==10 ? 2 : x>10 ? DFLT : ...` → `switch (x) {..}` -- the
        // *other* real "switch lowering" shape (a binary-search-style
        // decision tree, already collapsed into one nested Select by the
        // fold just above), companion to the linear if-chain recovery
        // earlier in this loop. Must run after that fold settles the tree
        // shape, not before.
        changed |=
            switch_recovery::recover_switch_from_select_decision_tree(&mut func.body, file_globals);
        // `if (c) { return a; } return b;` → `return c ? a : b` (pure values).
        let mut fallthrough_goto_targets = HashSet::new();
        goto_recovery::collect_goto_targets(&func.body, &mut fallthrough_goto_targets);
        fallthrough_goto_targets.extend(func.protected_labels.iter().cloned());
        changed |= fold_if_return_fallthrough_return(&mut func.body, &fallthrough_goto_targets);
        // `x = seed; if (c) { x = a; }` → `x = c ? a : seed` (pure; empty else).
        changed |= fold_seed_if_overwrite_assign(&mut func.body, globals);
        // Drop empty `else {}` arms after other folds.
        changed |= strip_empty_else_arms(&mut func.body);
        // `if (c) {} else { body }` → `if (!c) { body }`.
        changed |= fold_empty_then_invert_else(&mut func.body);
        // Prefer `x op k` over `k op x` in comparisons (and peel `!(eq/ne)` etc.).
        changed |= canonicalize_presentation_conditions(func, globals);
        // `x = c ? a : b; return ~c ? x : a` (null-check join) → `return x` / fold.
        changed |= fold_redundant_select_return_join(&mut func.body, &protected_stores);
        let mut goto_targets = HashSet::new();
        goto_recovery::collect_goto_targets(&func.body, &mut goto_targets);
        goto_targets.extend(func.protected_labels.iter().cloned());
        changed |=
            goto_recovery::prune_unreachable_after_total_return(&mut func.body, &goto_targets);
        changed |= inline_single_use_pure_assigns(func, globals);
        changed |= eliminate_pure_dead_assigns(func, globals);
        changed |= goto_recovery::remove_unreferenced_labels_protecting(
            &mut func.body,
            &func.protected_labels,
        );
        if !changed {
            termination = FixpointTermination::Converged;
            break;
        }
    }
    // Once, after the structural fixed-point settles: loop-counter detection
    // needs the final While/For/DoWhile shape, and running once avoids
    // transient intermediate shapes producing conflicting guesses.
    let renames = naming::apply_semantic_naming(func);
    simplify_presentation_casts(func);
    drop_unused_presentation_locals(func);
    (renames, rounds, termination)
}
