//! Counters for midend quality-wave “quality wave” passes (merged into [`crate::ir::NirBuildStats`]).
use crate::ir::{FixpointTermination, NirBuildStats};
use std::cell::RefCell;

thread_local! {
    static WAVE: RefCell<NirBuildStats> = RefCell::new(NirBuildStats::default());
}

pub fn reset_normalize_wave_stats() {
    WAVE.with(|w| {
        *w.borrow_mut() = NirBuildStats::default();
    });
}

pub fn take_normalize_wave_stats() -> NirBuildStats {
    WAVE.with(|w| std::mem::take(&mut *w.borrow_mut()))
}

/// A copy of the counters as they stand, to be put back with
/// [`set_normalize_wave_stats`]: a lowering that is run twice and keeps one of
/// the two must not count both.
pub fn snapshot_normalize_wave_stats() -> NirBuildStats {
    WAVE.with(|w| w.borrow().clone())
}

pub fn set_normalize_wave_stats(stats: NirBuildStats) {
    WAVE.with(|w| *w.borrow_mut() = stats);
}

/// RAII guard that resets normalize wave stats on creation and ensures thread-local
/// wave stats are never leaked across pipeline failures on drop.
pub struct WaveStatsGuard {
    active: bool,
}

impl WaveStatsGuard {
    pub fn new() -> Self {
        reset_normalize_wave_stats();
        Self { active: true }
    }

    pub fn take(&mut self) -> NirBuildStats {
        self.active = false;
        take_normalize_wave_stats()
    }
}

impl Default for WaveStatsGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WaveStatsGuard {
    fn drop(&mut self) {
        if self.active {
            reset_normalize_wave_stats();
        }
    }
}

pub fn add_entry_param_promotions(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().entry_param_promotion_spill_rename_count += n);
}

pub fn add_variadic_stack_region_folds(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().variadic_stack_region_fold_count += n);
}

pub fn add_abi_slot_recoveries(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().abi_slot_recovered_count += n);
}

pub fn add_home_slot_promotions(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().home_slot_promoted_count += n);
}

pub fn add_va_start_recoveries(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().va_start_recovered_count += n);
}

pub fn add_call_signature_refinements(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().call_signature_refined_count += n);
}

pub fn add_call_prototype_exact_api_arity_pruned(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().call_prototype_exact_api_arity_pruned_count += n);
}

pub fn add_call_prototype_unknown_target_kept(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().call_prototype_unknown_target_kept_count += n);
}

pub fn add_call_prototype_wrapper_resolved(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().call_prototype_wrapper_resolved_count += n);
}

pub fn add_call_prototype_signature_missing(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().call_prototype_signature_missing_count += n);
}

pub fn add_object_shape_recoveries(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().object_shape_recovered_count += n);
}

pub fn add_object_root_recoveries(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().object_root_recovered_count += n);
}

pub fn add_typed_fact_evidences(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().typed_fact_evidence_count += n);
}

pub fn add_typed_fact_conflicts(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().typed_fact_conflict_count += n);
}

pub fn add_object_root_fact_promotions(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().object_root_fact_promotion_count += n);
}

pub fn add_typed_object_shape_refinements(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().typed_object_shape_refined_count += n);
}

pub fn add_surface_binding_promotions(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().surface_binding_promoted_count += n);
}

pub fn add_surface_fact_promotions(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().surface_fact_promotion_count += n);
}

pub fn add_prototype_summary_refinements(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().prototype_summary_refined_count += n);
}

pub fn add_prototype_summary_rounds(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().prototype_summary_round_count += n);
}

pub fn add_call_effect_summary_refinements(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().call_effect_summary_refined_count += n);
}

pub fn add_wrapper_summary_folds(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().wrapper_summary_fold_count += n);
}

pub fn add_cleanup_budget_skips(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().cleanup_budget_skip_count += n);
}

pub fn add_cleanup_family_binding_init(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().cleanup_family_binding_init_count += n);
}

pub fn add_cleanup_family_stmt_canonical(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().cleanup_family_stmt_canonical_count += n);
}

pub fn add_cleanup_stmt_fold(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().cleanup_stmt_fold_count += n);
}

pub fn add_cleanup_boundary_label(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().cleanup_boundary_label_count += n);
}

pub fn add_cleanup_loopish_rewrite(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().cleanup_loopish_rewrite_count += n);
}

pub fn add_cleanup_family_dead_binding(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().cleanup_family_dead_binding_count += n);
}

pub fn add_interproc_constraint_rounds(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().interproc_signature_constraint_rounds += n);
}

pub fn add_materialization_stabilized(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().materialization_stabilized_count += n);
}

pub fn add_representative_downgrade(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().representative_downgrade_count += n);
}

pub fn add_representative_downgrade_no_aliassafe_source(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| {
        let mut wave = w.borrow_mut();
        wave.representative_downgrade_count += n;
        wave.representative_downgrade_no_aliassafe_source_count += n;
    });
}

pub fn add_representative_downgrade_join_conflict(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| {
        let mut wave = w.borrow_mut();
        wave.representative_downgrade_count += n;
        wave.representative_downgrade_join_conflict_count += n;
    });
}

pub fn add_preserved_temp_prune_blocked(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().preserved_temp_prune_blocked_count += n);
}

pub fn add_preserved_temp_copyprop_skip(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().preserved_temp_copyprop_skip_count += n);
}

pub fn add_gvn_join_preserved(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().gvn_join_preserved_count += n);
}

pub fn add_pass_rerun_skipped_by_preservation(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().pass_rerun_skipped_by_preservation_count += n);
}

pub fn add_dispatcher_proof_units(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().dispatcher_proof_unit_count += n);
}

pub fn add_dispatcher_proof_completed(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().dispatcher_proof_completed_count += n);
}

pub fn add_dispatcher_proof_failed(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().dispatcher_proof_failed_count += n);
}

pub fn add_compare_chain_dispatcher_count(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().compare_chain_dispatcher_count += n);
}

pub fn add_candidate_scoped_jump_resolver_count(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().candidate_scoped_jump_resolver_count += n);
}

pub fn add_sccp_skipped_by_admission(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().sccp_skipped_by_admission_count += n);
}

pub fn add_wide_dead_assignment_rerun_admitted(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().wide_dead_assignment_rerun_admitted_count += n);
}

pub fn add_wide_dead_assignment_rerun_skipped_by_admission(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| {
        w.borrow_mut()
            .wide_dead_assignment_rerun_skipped_by_admission_count += n;
    });
}

pub fn add_memory_fact_prefilter_skip(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().memory_fact_prefilter_skip_count += n);
}

pub fn add_aggregate_fields_skipped_by_admission(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().aggregate_fields_skipped_by_admission_count += n);
}

pub fn add_memory_slot_cheap_exit(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().memory_slot_cheap_exit_count += n);
}

pub fn add_indirect_target_set_refinements(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().indirect_target_set_refined_count += n);
}

pub fn add_dispatcher_shape_recoveries(n: usize) {
    if n == 0 {
        return;
    }
    WAVE.with(|w| w.borrow_mut().dispatcher_shape_recovered_count += n);
}

pub fn add_pass_metric(
    name: &str,
    elapsed_ms: f64,
    changed: bool,
    before_stmts: usize,
    after_stmts: usize,
    before_locals: usize,
    after_locals: usize,
) {
    WAVE.with(|w| {
        let mut stats = w.borrow_mut();
        let stmts_delta = (before_stmts as isize) - (after_stmts as isize);
        let locals_delta = (before_locals as isize) - (after_locals as isize);
        if let Some(agg) = stats.pass_metrics.get_mut(name) {
            agg.total_time_ms += elapsed_ms;
            agg.total_invocations += 1;
            if changed {
                agg.changed_count += 1;
            }
            agg.stmts_reduced += stmts_delta;
            agg.locals_reduced += locals_delta;
        } else {
            let agg = Default::default();
            stats.pass_metrics.insert(name.to_string(), agg);
            if let Some(agg) = stats.pass_metrics.get_mut(name) {
                agg.total_time_ms += elapsed_ms;
                agg.total_invocations += 1;
                if changed {
                    agg.changed_count += 1;
                }
                agg.stmts_reduced += stmts_delta;
                agg.locals_reduced += locals_delta;
            }
        }
    });
}

/// Records one run of iterative loop `name`: `rounds` rounds, ended for
/// `termination`. Lands in `NirBuildStats::fixpoint_metrics`.
pub fn add_fixpoint_run(name: &str, rounds: usize, termination: FixpointTermination) {
    WAVE.with(|w| {
        w.borrow_mut()
            .fixpoint_metrics
            .entry(name.to_string())
            .or_default()
            .record_run(rounds, termination);
    });
}

/// Records that loop `name`'s gate refused the function.
pub fn add_fixpoint_gate_skip(name: &str) {
    WAVE.with(|w| {
        w.borrow_mut()
            .fixpoint_metrics
            .entry(name.to_string())
            .or_default()
            .gate_skipped += 1;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Group outcomes are counted per group and keep the stop reason apart:
    /// a budget stop is not a convergence.
    #[test]
    fn fixpoint_metrics_count_runs_rounds_and_stop_reasons() {
        reset_normalize_wave_stats();
        add_fixpoint_run("g", 3, FixpointTermination::Converged);
        add_fixpoint_run("g", 8, FixpointTermination::RoundCapHit);
        add_fixpoint_run("g", 2, FixpointTermination::BudgetStopped);
        add_fixpoint_run("g", 4, FixpointTermination::Cycle);
        add_fixpoint_gate_skip("g");
        add_fixpoint_run("once", 1, FixpointTermination::Once);
        let stats = take_normalize_wave_stats();

        let g = &stats.fixpoint_metrics["g"];
        assert_eq!(g.runs, 4);
        assert_eq!(g.gate_skipped, 1);
        assert_eq!(g.rounds_total, 17);
        assert_eq!(g.rounds_max, 8);
        assert_eq!(
            (g.converged, g.cycle, g.round_cap_hit, g.budget_stopped),
            (1, 1, 1, 1)
        );

        let once = &stats.fixpoint_metrics["once"];
        assert_eq!((once.runs, once.rounds_total, once.rounds_max), (1, 1, 1));
        assert_eq!(
            (
                once.converged,
                once.cycle,
                once.round_cap_hit,
                once.budget_stopped
            ),
            (0, 0, 0, 0)
        );

        assert!(take_normalize_wave_stats().fixpoint_metrics.is_empty());
    }

    /// Per-pass timing and outcome live in `NirBuildStats::pass_metrics`, the
    /// canonical telemetry contract; nothing else records them.
    #[test]
    fn pass_metrics_aggregate_per_pass_in_build_stats() {
        reset_normalize_wave_stats();
        add_pass_metric("p", 1.5, true, 10, 7, 4, 4);
        add_pass_metric("p", 2.0, false, 7, 9, 4, 3);
        add_pass_metric("q", 0.5, false, 1, 1, 0, 0);
        let stats = take_normalize_wave_stats();

        let p = &stats.pass_metrics["p"];
        assert_eq!(p.total_invocations, 2);
        assert_eq!(p.changed_count, 1);
        assert!((p.total_time_ms - 3.5).abs() < 1e-9);
        assert_eq!(p.stmts_reduced, 3 - 2);
        assert_eq!(p.locals_reduced, 1);

        let q = &stats.pass_metrics["q"];
        assert_eq!((q.total_invocations, q.changed_count), (1, 0));

        // Taking the stats resets them.
        assert!(take_normalize_wave_stats().pass_metrics.is_empty());
    }
}
