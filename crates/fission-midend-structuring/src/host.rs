//! Host trait for CFG structuring free functions.
//!
//! Structuring algorithms that need builder state take `&mut impl StructuringHost`
//! instead of living as `PreviewBuilder` methods. The production host is
//! `PreviewBuilder` in `fission-pcode`.
//!
//! # Layers
//!
//! | Layer | Examples |
//! |-------|----------|
//! | CFG facts | successors, predecessors, `CfgFactCache` |
//! | Identity | block target keys, addresses |
//! | Lowering hooks | `lower_block_stmts` (HIR only, no p-code types) |
//! | Telemetry | bump helpers |
//! | Diagnostics | optional traces |
//!
//! Pure helpers that only touch `PreHirStmt`/`PreHirExpr` do **not** use this trait.

use crate::HashMap;
use crate::HashSet;
use crate::cfg_analysis::{CfgFactCache, DomTree, SccAnalysis};
use crate::conditionals::VirtualExitIfElsePlan;
use crate::guarded_tail::types::{
    GuardedTailCanonicalizationFailure, GuardedTailExecutionPlan, GuardedTailExecutionRejection,
    GuardedTailTrial, GuardedTailVerification, PromotionGateRejection, PromotionShapeRejection,
};
use crate::linear_types::{
    ConditionalTailKey, ConditionalTailMismatchSubtype, IfLoweringBudget, LinearBodyCacheKey,
    LinearBodyCachedOutcome, LinearBodyLoweringOutcome, LinearBodyRejectReason, LinearExit,
    LoweredTerminator,
};
use crate::loop_analysis::LoopBody;
use fission_midend_core::ir::{MlilPreviewError, MlilPreviewOptions};
use fission_midend_prehir::{PreHirExpr, PreHirStmt};

pub type StructuredChildMap = std::collections::HashMap<
    usize,
    (Vec<PreHirStmt>, usize, crate::regions::RegionProof),
    rustc_hash::FxBuildHasher,
>;

/// Context required by free-function structuring algorithms.
pub trait StructuringHost {
    // ── CFG graph ──────────────────────────────────────────────────────────
    fn successors(&self) -> &[Vec<usize>];
    fn predecessors(&self) -> &[Vec<usize>];
    fn successors_mut(&mut self) -> &mut Vec<Vec<usize>>;
    fn predecessors_mut(&mut self) -> &mut Vec<Vec<usize>>;
    fn block_count(&self) -> usize;
    fn cfg_facts(&self) -> &CfgFactCache;
    fn cfg_facts_mut(&mut self) -> &mut CfgFactCache;
    fn refresh_cfg_fact_cache(&mut self);
    fn dom_tree(&self) -> &DomTree;
    fn set_dom_tree(&mut self, tree: DomTree);
    fn fas_virtual_edges(&self) -> &[(usize, usize)];
    fn fas_virtual_edges_mut(&mut self) -> &mut Vec<(usize, usize)>;
    fn irreducible_edges(&self) -> &HashSet<(usize, usize)>;
    fn irreducible_edges_mut(&mut self) -> &mut HashSet<(usize, usize)>;
    fn virtual_block_map(&self) -> &[usize];
    fn loop_bodies(&self) -> &[LoopBody];
    fn set_loop_bodies(&mut self, bodies: Vec<LoopBody>);
    fn follow_blocks(&self) -> &[Option<usize>];
    fn set_follow_blocks(&mut self, blocks: Vec<Option<usize>>);
    fn active_switch_targets(&self) -> &HashSet<usize>;
    fn active_switch_targets_mut(&mut self) -> &mut HashSet<usize>;

    // ── Options / identity ─────────────────────────────────────────────────
    fn options(&self) -> &MlilPreviewOptions;
    fn function_entry_address(&self) -> u64;
    fn current_function_name(&self) -> Option<&str>;
    fn structuring_start(&self) -> Option<std::time::Instant>;
    fn set_structuring_start(&mut self, t: Option<std::time::Instant>);
    /// Resets the deterministic call-count budget consumed by
    /// `sese_region_proof_budget_exceeded()`. Call once per structuring
    /// attempt, alongside `set_structuring_start`.
    fn reset_sese_region_proof_budget(&mut self);
    /// Shared, live-updating checkpoint counter for the whole structuring
    /// attempt's total-work budget (`STRUCTURING_TOTAL_WORK_BUDGET`).
    /// `IfLoweringBudget` instances hold a clone of this handle so their
    /// `checkpoint()` calls (which don't have `&host` in scope) can still
    /// contribute to and observe one shared total across the many
    /// `try_lower_if`/`try_lower_while` attempts a single function's
    /// structuring makes. Reset alongside `reset_sese_region_proof_budget`.
    fn structuring_total_work_counter(&self) -> std::rc::Rc<std::cell::Cell<u64>>;
    /// Observed use of the work limits (telemetry; never read to decide).
    fn resource_usage(&self) -> std::rc::Rc<fission_midend_core::ir::ResourceUsage>;
    fn reset_structuring_total_work_counter(&mut self);

    // ── Address / block identity ───────────────────────────────────────────
    fn block_target_key(&self, idx: usize) -> u64;
    fn block_start_address(&self, idx: usize) -> u64;
    fn find_block_index_by_address(&self, address: u64) -> Option<usize>;
    fn next_block_address(&self, idx: usize) -> Option<u64>;
    fn fallthrough_index(&self, idx: usize) -> Option<usize>;
    fn pcode_block_idx(&self, idx: usize) -> usize;

    // ── Lowering hooks (HIR-only surface; p-code stays in the host) ────────
    fn lower_block_stmts(&mut self, block_idx: usize) -> Result<Vec<PreHirStmt>, MlilPreviewError>;
    fn lower_block_terminator(
        &mut self,
        block_idx: usize,
    ) -> Result<LoweredTerminator, MlilPreviewError>;
    /// What `lower_block_terminator` returns for `block_idx` when the block
    /// is already lowered, so that asking again only reads a memo.
    ///
    /// `None` when it is not: lowering it now would mint names and record
    /// bindings (see `lower_isolated`), so a caller that must not change the
    /// host cannot learn the answer. Hosts without a memo answer `None`.
    /// The instruction that ends `block_idx` (its branch, dispatch or
    /// return), read without lowering anything. A statement standing for that
    /// transfer -- a `return` emitted where a jump reaches a return block --
    /// takes it as its origin. Hosts that cannot tell answer `NONE`.
    fn block_terminator_origin(&self, _block_idx: usize) -> fission_midend_core::ir::StmtOrigin {
        fission_midend_core::ir::StmtOrigin::NONE
    }
    fn cached_block_terminator(&self, _block_idx: usize) -> Option<LoweredTerminator> {
        None
    }
    /// Run a speculative lowering against forked host state, committing only
    /// if it succeeds.
    ///
    /// `lower` receives a fork of the host. On `Ok(Some(_))` the semantic
    /// identities the fork minted -- locals, temps, parameter bindings, call
    /// results, register origins -- are merged back, and everything else it
    /// touched (CFG, fact caches, terminator memoisation, trial ordering) is
    /// discarded. On `Ok(None)` or `Err` nothing is merged: the host is left
    /// as a caller that never attempted the lowering would find it.
    ///
    /// This exists because **lowering is not a query.** `lower_block_stmts`
    /// and `lower_block_terminator` mint names and record bindings as a side
    /// effect, so a driver that lowers a candidate in order to decide whether
    /// to keep it has already changed the host by the time it declines. That
    /// leak is what forced the recursive complex-arm work to be reverted, and
    /// it reappeared in the match-fold driver -- measurably, as regressions in
    /// functions that driver *declined*. Any structuring pass that lowers
    /// before it commits must route through here.
    ///
    /// The fork shares the structuring work counter, so trial lowering is
    /// still charged against the total-work budget and unbounded speculation
    /// is stopped by it.
    fn lower_isolated<T, F>(&mut self, lower: F) -> Result<Option<T>, MlilPreviewError>
    where
        Self: Sized,
        F: FnOnce(&mut Self) -> Result<Option<T>, MlilPreviewError>;

    /// Run a lowering purely to observe what it would produce, discarding
    /// everything it touched on every outcome.
    ///
    /// For pricing a candidate -- counting the jumps some alternative would
    /// cost -- before choosing between it and another. Unlike
    /// [`Self::lower_isolated`] there is no success path that commits, so the
    /// result may be inspected but never emitted: its identity bindings do not
    /// exist on the host that will do the real lowering.
    ///
    /// Free of consequence, but not free: the work counter is shared, so a
    /// caller that observes without bound still exhausts the total-work
    /// budget.
    fn lower_observed<T, F>(&mut self, lower: F) -> Result<T, MlilPreviewError>
    where
        Self: Sized,
        F: FnOnce(&mut Self) -> Result<T, MlilPreviewError>;

    /// Execute an already-admitted virtual-exit if/else candidate on isolated
    /// host state. The production host commits the fork only on success.
    fn lower_virtual_exit_if_else_isolated(
        &mut self,
        idx: usize,
        plan: VirtualExitIfElsePlan,
        first_children: StructuredChildMap,
        second_children: StructuredChildMap,
    ) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError>;
    /// Execute an already graph-admitted rotated natural loop on isolated
    /// host state. The production host commits the fork only on success.
    fn lower_rotated_while_isolated(
        &mut self,
        head_idx: usize,
        entry_pred_idx: usize,
    ) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError>;
    fn lower_return_join_expr_for_predecessor(
        &mut self,
        pred_idx: usize,
        join_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError>;
    fn lower_linear_body(
        &mut self,
        start_idx: usize,
        exit: LinearExit,
    ) -> Result<Option<(std::rc::Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError>;
    fn lower_linear_body_with_budget(
        &mut self,
        start_idx: usize,
        exit: LinearExit,
        budget: Option<&mut IfLoweringBudget>,
    ) -> Result<Option<(std::rc::Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError>;
    fn linear_exit(&mut self, idx: usize) -> Result<Option<LinearExit>, MlilPreviewError>;
    fn linear_exit_with_budget(
        &mut self,
        idx: usize,
        budget: Option<&mut IfLoweringBudget>,
    ) -> Result<Option<LinearExit>, MlilPreviewError>;
    fn shared_linear_exit(
        &mut self,
        lhs_idx: usize,
        rhs_idx: usize,
    ) -> Result<Option<LinearExit>, MlilPreviewError>;
    fn has_linear_body_cache(&self, start_idx: usize, exit: LinearExit) -> bool;
    fn linear_body_cache_get(&self, key: &LinearBodyCacheKey) -> Option<LinearBodyCachedOutcome>;
    fn linear_body_cache_insert(&mut self, key: LinearBodyCacheKey, value: LinearBodyCachedOutcome);
    /// Returns `false` if `key` is already active (revisit cycle).
    fn linear_body_active_insert(&mut self, key: LinearBodyCacheKey) -> bool;
    fn linear_body_active_remove(&mut self, key: &LinearBodyCacheKey);
    /// Returns `false` if `key` is already active.
    fn conditional_tail_active_insert(&mut self, key: ConditionalTailKey) -> bool;
    fn conditional_tail_active_remove(&mut self, key: &ConditionalTailKey);
    fn linear_exit_cache_get(&self, idx: usize) -> Option<Option<LinearExit>>;
    fn linear_exit_cache_insert(&mut self, idx: usize, exit: Option<LinearExit>);
    fn can_inline_linear_successor(
        &self,
        from_idx: usize,
        next_idx: usize,
        visited: &HashSet<usize>,
    ) -> bool;
    fn can_inline_linear_successor_for_region(
        &self,
        from_idx: usize,
        next_idx: usize,
        visited: &HashSet<usize>,
        exit: LinearExit,
    ) -> bool;
    fn is_trivial_forwarding_block(&self, idx: usize, next_idx: usize) -> bool;
    fn is_trivial_linear_tail(&self, idx: usize) -> bool;
    fn forwarding_block_defines_return_tail_live_in(&self, idx: usize, join_idx: usize) -> bool;
    fn record_conditional_tail_mismatch_subtype(&mut self, subtype: ConditionalTailMismatchSubtype);
    fn record_conditional_tail_mismatch_sample(
        &self,
        origin_idx: usize,
        true_idx: Option<usize>,
        false_idx: Option<usize>,
        exit: LinearExit,
        subtype: ConditionalTailMismatchSubtype,
        stage: &str,
    );
    fn bump_rule_block_if_no_exit(&mut self);
    fn shared_exit_for_indices(
        &mut self,
        indices: &[usize],
    ) -> Result<Option<LinearExit>, MlilPreviewError>;
    fn collect_jump_targets(&mut self) -> Result<HashSet<u64>, MlilPreviewError>;
    /// Labels of blocks reachable only via an out-of-band edge with no
    /// textual `Goto` representation at all -- currently just C++ exception
    /// landing pads (see `fission_loader::loader::gcc_lsda`), reachable
    /// only via the personality routine unwinding into them at runtime.
    /// `cleanup_redundant_labels`/`collect_referenced_labels` treat any
    /// label with zero referencing `Goto` as dead and drop it -- correct
    /// for ordinary code, wrong here, since the label is a real entry point
    /// that just has no `PreHirStmt::Goto` anywhere pointing at it. Callers
    /// that clean up labels must union this set into their "referenced"
    /// set rather than relying on `collect_referenced_labels` alone.
    fn lsda_landing_pad_labels(&self) -> HashSet<String>;
    fn accept_structured_region(
        &mut self,
        start_idx: usize,
        skip_to: usize,
        targeted: &HashSet<u64>,
    ) -> bool;
    /// Report a block index absorbed into the in-progress region candidate
    /// but lying outside its own `[start, skip_to)` span (e.g. a do-while's
    /// embedded early-return guard target). Drained by the caller that
    /// decides whether the candidate is accepted; a rejected candidate's
    /// pushes must not leak into a different rule's attempt for the same idx.
    fn record_extra_absorbed_member(&mut self, block_idx: usize);
    /// Drain all block indices recorded via [`Self::record_extra_absorbed_member`]
    /// since the last drain.
    fn take_extra_absorbed_members(&mut self) -> Vec<usize>;
    fn sese_region_proof_budget_exceeded(&self) -> bool;
    fn region_has_external_entry(&self, region: &HashSet<usize>, header_idx: usize) -> bool;
    /// Whether no op of the block writes anything: stepping over it loses
    /// nothing, and that can be said without lowering it.
    fn block_writes_nothing(&self, block_idx: usize) -> bool;
    /// Whether the block stores nothing and calls nothing: registers and
    /// temporaries are all it writes, so a statement of it that assigns a
    /// name has written nothing a later read could reach except by that name.
    fn block_only_computes(&self, block_idx: usize) -> bool;
    /// How many bits the integer or pointer variable `name` of a lowered block is
    /// declared to have. `None` when it is of another type, or when the
    /// declaration is missing or not certain: nothing else is asked then.
    fn variable_bits(&self, _name: &str) -> Option<u32> {
        None
    }
    /// Whether the condition head block has only pure ops discardable for for-loop form.
    fn head_has_only_discardable_pure_ops(&self, block_idx: usize) -> bool;
    /// Peek cached terminator branch targets for label pre-seeding (no lowering).
    fn cached_terminator_branch_targets(&self, block_idx: usize) -> Option<Vec<u64>>;
    /// Region-recovery linear body lowering (detailed reject reasons).
    fn lower_linear_body_for_region_recovery_detailed(
        &mut self,
        start_idx: usize,
        exit: LinearExit,
        budget: Option<&mut IfLoweringBudget>,
    ) -> Result<LinearBodyLoweringOutcome, MlilPreviewError>;
    fn record_region_body_lowering_reject_reason(&mut self, reason: LinearBodyRejectReason);
    fn bump_region_linearize_rejected_irreducible_cfg(&mut self);
    fn bump_region_linearize_rejected_non_structuring_failure(&mut self);
    fn bump_region_linearize_rejected_no_exit(&mut self);
    fn bump_region_linearize_rejected_body_lowering_failed(&mut self);
    fn bump_region_linearize_rejected_non_advancing(&mut self);
    fn bump_region_linearize_structuring(&mut self);

    // ── Telemetry ──────────────────────────────────────────────────────────
    fn bump_region_proof_candidate(&mut self);
    fn bump_region_proof_completed(&mut self);
    /// Record a completed structured-region candidate (proof telemetry).
    fn record_region_candidate(&mut self, proof: &crate::regions::RegionProof);
    /// Record that a structured candidate was selected for collapse insertion.
    fn record_selected_region(&mut self, node: &crate::graph::StructureNode);
    fn bump_guarded_tail_candidate(&mut self);
    fn bump_promotion_candidate(&mut self);
    fn bump_promotion_rejected_by_shape(&mut self);
    fn bump_promotion_rejected_by_gate(&mut self);
    fn bump_region_emit_ready_failed(&mut self);
    fn bump_fas_virtual_goto(&mut self);
    fn bump_select_bad_edge(&mut self);
    fn bump_condition_fold_and(&mut self, fold_count: usize);
    fn bump_condition_fold_or(&mut self, fold_count: usize);
    fn bump_condition_fold_rejected_side_effect(&mut self);
    fn track_loop_control_rewrite_stats(
        &mut self,
        break_rewrites: usize,
        continue_rewrites: usize,
        skipped_nested_scope_count: usize,
    );
    fn bump_loop_control_explicit_reducer(&mut self);
    fn bump_loop_while_subgraph_lowered(&mut self);
    /// Mark `head` as being lowered on the current path. Returns `false` -- and records a declined
    /// re-entry -- when it already is, in which case the caller must not lower that loop again.
    fn enter_loop_lowering(&mut self, head: usize) -> bool;
    /// Undo the matching successful `enter_loop_lowering`.
    fn leave_loop_lowering(&mut self, head: usize);
    fn bump_loop_multi_tail_dowhile_lowered(&mut self);
    fn bump_loop_for_lowered(&mut self);
    fn bump_loop_multi_exit_break(&mut self);
    fn bump_switch_fallthrough_detected(&mut self, count: usize);
    fn bump_switch_emit_ready_failed(&mut self);
    fn bump_proof_payload_direct_emit(&mut self);
    fn bump_sese_child_localized_linear(&mut self);

    // ── Caches ─────────────────────────────────────────────────────────────
    /// Drop any cached terminator lowering for `block_idx` after CFG mutation.
    fn invalidate_terminator_cache(&mut self, block_idx: usize);

    // ── Diagnostics ────────────────────────────────────────────────────────
    fn emit_ready_trace_enabled(&self) -> bool;
    fn emit_ready_trace(&self, message: &str);
    fn guarded_tail_trace_enabled(&self) -> bool;
    fn log_try_lower_if_reject(&self, idx: usize, reason: &str);

    // ── Guarded-tail residual hooks ─────────────────────────────────────────
    /// Free-fn pipeline entry (implemented by calling midend free owners).
    fn try_build_guarded_tail_trial(
        &mut self,
        body: &[PreHirStmt],
        idx: usize,
        referenced: &HashMap<String, usize>,
        index: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
    ) -> Option<Result<GuardedTailTrial, crate::guarded_tail::types::GuardedTailWitnessRejection>>;
    fn verify_guarded_tail_trial(
        &mut self,
        body: &[PreHirStmt],
        idx: usize,
        trial: &GuardedTailTrial,
    ) -> GuardedTailVerification;
    fn build_guarded_tail_execution_plan(
        &mut self,
        body: &[PreHirStmt],
        idx: usize,
        trial: &GuardedTailTrial,
        verification: &GuardedTailVerification,
    ) -> Result<GuardedTailExecutionPlan, GuardedTailExecutionRejection>;
    fn execute_guarded_tail_plan(
        &mut self,
        body: &mut Vec<PreHirStmt>,
        idx: usize,
        trial: GuardedTailTrial,
        plan: GuardedTailExecutionPlan,
        cond: PreHirExpr,
    );
    fn discover_guarded_tail_candidates_in_body(&mut self, body: &[PreHirStmt]);
    fn mark_promotion_shape_rejection(&mut self, reason: PromotionShapeRejection);
    fn mark_promotion_gate_rejection(&mut self, reason: PromotionGateRejection);
    fn mark_guarded_tail_execution_rejection(&mut self, reason: GuardedTailExecutionRejection);
    fn mark_guarded_tail_canonicalization_failure(
        &mut self,
        failure: GuardedTailCanonicalizationFailure,
    );

    // Residual PreviewBuilder-only GT helpers used by free-fn bodies.
    fn mark_alias_nonlocal_external_before(&mut self);
    fn mark_alias_nonlocal_from_external_sites(
        &mut self,
        external_top_level_before: usize,
        external_nested_before: usize,
        external_refs_after: usize,
    );
    fn resolve_terminal_join_target(
        &mut self,
        body: &[PreHirStmt],
        anchor_idx: usize,
        target_label: &str,
        referenced: &HashMap<String, usize>,
    ) -> Option<(String, usize)>;
    fn mark_noncanonical_layout_rejection(&mut self);
    fn record_guarded_tail_blockgraph_proof(
        &mut self,
        candidate_idx: usize,
        witness: &crate::guarded_tail::types::RegionShapeWitness,
        legality_reason: crate::regions::BlockGraphLegalityReason,
    );
    fn guarded_tail_function_address(&self) -> u64;
    fn guarded_tail_trace_emit_snapshot(&self, prefix: &str, stmts: &[PreHirStmt], limit: usize);
    fn bump_structuring_counter(
        &mut self,
        counter: crate::guarded_tail::bodies::StructuringCounter,
        amount: usize,
    );
    fn alloc_temp_binding(
        &mut self,
        ty: fission_midend_core::ir::NirType,
        origin: Option<fission_midend_core::ir::NirBindingOrigin>,
    ) -> String;
    fn find_earliest_owned_join_label_with_diag(
        &mut self,
        body: &[PreHirStmt],
        anchor_idx: usize,
        terminal_label_idx: usize,
        referenced: &HashMap<String, usize>,
        index: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
        trace_enabled: bool,
    ) -> Option<(String, usize)>;

    /// Residual: preview callee-analysis summary for unsafe suffix call reject.
    fn suffix_call_uses_preview_unsafe_callee(&self, stmt: &PreHirStmt) -> Option<String>;
    /// Residual: optional GT-TRACE provenance dump for unknown suffix calls.
    fn trace_suffix_unknown_call_provenance(&self, stmt_idx: usize, stmt: &PreHirStmt);
    /// Residual: look up NIR call-effect summary by callee name.
    fn call_effect_summary_for_target(
        &self,
        target: &str,
    ) -> Option<fission_midend_core::ir::NirCallEffectSummary>;
    /// Residual: binary / type-context facts for suffix call provenance traces.
    fn suffix_call_provenance_facts(
        &self,
        target: &str,
        target_addr: Option<u64>,
    ) -> crate::guarded_tail::suffix_window::SuffixCallProvenanceFacts;
    /// Residual: inventory note when linear multiblock emits unsupported terminator.
    fn note_unsupported_terminator_emit(&mut self, block_addr: u64);
    /// Residual: admit switch recovery from CFG shape at `idx`.
    fn switch_recovery_cfg_admitted(&self, idx: usize) -> bool;

    /// True when another p-code block shares this virtual block's start address.
    fn has_same_start_address_peer(&self, idx: usize) -> bool;
    /// Emit residual unsupported control as HIR (call/return surface polish).
    fn emit_unsupported_control_surface(
        &mut self,
        evidence: fission_midend_core::ir::UnsupportedControlEvidence,
        target_expr: Option<PreHirExpr>,
    ) -> PreHirStmt;

    // ── Derived CFG helpers ────────────────────────────────────────────────
    fn analyze_cfg_scc(&self) -> SccAnalysis {
        self.cfg_facts().scc().clone()
    }
    fn analyze_cfg_dominators(&self) -> DomTree {
        self.cfg_facts().dominators().clone()
    }
    fn get_loop_body(&self, head_idx: usize) -> Option<&LoopBody> {
        self.loop_bodies().iter().find(|lb| lb.head == head_idx)
    }
}
