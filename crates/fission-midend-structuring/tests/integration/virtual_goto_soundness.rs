//! Regression tests for virtualized `Cond` and `Fallthrough` FAS edges
//! across `collapse_driver` and `reaching_driver` (#904 item 5).

use fission_midend_core::ir::{
    MlilPreviewError, MlilPreviewOptions, NirBindingOrigin, NirCallEffectSummary, NirType,
    ResourceUsage, UnsupportedControlEvidence,
};
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};
use fission_midend_structuring::apply_virtual_goto_edge;
use fission_midend_structuring::build_sese_region_body_for_arm;
use fission_midend_structuring::cfg_analysis::{CfgFactCache, DomTree};
use fission_midend_structuring::collapse_driver::structure_by_match_fold;
use fission_midend_structuring::conditionals::VirtualExitIfElsePlan;
use fission_midend_structuring::graph::StructureNode;
use fission_midend_structuring::guarded_tail::bodies::StructuringCounter;
use fission_midend_structuring::guarded_tail::suffix_window::SuffixCallProvenanceFacts;
use fission_midend_structuring::guarded_tail::types::{
    GuardedTailCanonicalizationFailure, GuardedTailExecutionPlan, GuardedTailExecutionRejection,
    GuardedTailTrial, GuardedTailVerification, PromotionGateRejection, PromotionShapeRejection,
    RegionShapeWitness,
};
use fission_midend_structuring::helpers::block_label;
use fission_midend_structuring::host::{StructuredChildMap, StructuringHost};
use fission_midend_structuring::linear_types::{
    ConditionalTailKey, ConditionalTailMismatchSubtype, IfLoweringBudget, LinearBodyCacheKey,
    LinearBodyCachedOutcome, LinearBodyLoweringOutcome, LinearBodyRejectReason, LinearExit,
    LoweredTerminator,
};
use fission_midend_structuring::loop_analysis::LoopBody;
use fission_midend_structuring::reaching_driver::{
    structure_by_reaching_conditions, structure_by_reaching_conditions_with_virtual_gotos,
    virtual_gotos_absent_without_lowering,
};
use fission_midend_structuring::regions::{BlockGraphLegalityReason, RegionProof};
use std::collections::{HashMap as StdHashMap, HashSet as StdHashSet};

type FxHashMap<K, V> = StdHashMap<K, V, rustc_hash::FxBuildHasher>;
type FxHashSet<K> = StdHashSet<K, rustc_hash::FxBuildHasher>;

#[derive(Clone)]
pub(crate) struct MockVirtualGotoHost {
    options: MlilPreviewOptions,
    work_counter: std::rc::Rc<std::cell::Cell<u64>>,
    resource_usage: std::rc::Rc<ResourceUsage>,
    successors: Vec<Vec<usize>>,
    predecessors: Vec<Vec<usize>>,
    cfg_facts: CfgFactCache,
    dom_tree: DomTree,
    fas_virtual_edges: Vec<(usize, usize)>,
    irreducible_edges: FxHashSet<(usize, usize)>,
    virtual_block_map: Vec<usize>,
    loop_bodies: Vec<LoopBody>,
    follow_blocks: Vec<Option<usize>>,
    active_switch_targets: FxHashSet<usize>,
    active_loops: FxHashSet<usize>,
    extra_absorbed: Vec<usize>,
    block_addrs: Vec<u64>,
    pub(crate) stmts: Vec<Vec<PreHirStmt>>,
    terminators: Vec<LoweredTerminator>,
    cache_terminators: bool,
    next_temp: usize,
    /// The value the edge `(pred, join)` carries into the `return` at `join`.
    pub(crate) return_values: std::collections::HashMap<(usize, usize), PreHirExpr>,
    /// Blocks that store nothing and call nothing.
    pub(crate) computing_blocks: FxHashSet<usize>,
    /// What [`StructuringHost::variable_bits`] says of every name.
    pub(crate) variable_bits: Option<u32>,
    /// Labels of the blocks the unwinder enters.
    pub(crate) landing_pads: FxHashSet<String>,
    /// Make of a jump a call without a `return`, as the real host does for a
    /// block that has successors.
    pub(crate) bare_surface: bool,
}

impl MockVirtualGotoHost {
    pub(crate) fn replace_terminator(&mut self, block: usize, terminator: LoweredTerminator) {
        self.terminators[block] = terminator;
    }

    pub(crate) fn new(
        successors: Vec<Vec<usize>>,
        block_addrs: Vec<u64>,
        stmts: Vec<Vec<PreHirStmt>>,
        terminators: Vec<LoweredTerminator>,
    ) -> Self {
        let n = successors.len();
        let mut predecessors = vec![Vec::new(); n];
        for (u, succs) in successors.iter().enumerate() {
            for &v in succs {
                if v < n {
                    predecessors[v].push(u);
                }
            }
        }
        let cfg_facts = CfgFactCache::analyze(&successors, &predecessors);
        let dom_tree = cfg_facts.dominators().clone();
        Self {
            options: MlilPreviewOptions::default(),
            work_counter: std::rc::Rc::new(std::cell::Cell::new(0)),
            resource_usage: std::rc::Rc::new(ResourceUsage::default()),
            successors,
            predecessors,
            cfg_facts,
            dom_tree,
            fas_virtual_edges: Vec::new(),
            irreducible_edges: FxHashSet::default(),
            virtual_block_map: (0..n).collect(),
            loop_bodies: Vec::new(),
            follow_blocks: vec![None; n],
            active_switch_targets: FxHashSet::default(),
            active_loops: FxHashSet::default(),
            extra_absorbed: Vec::new(),
            block_addrs,
            stmts,
            terminators,
            cache_terminators: true,
            next_temp: 0,
            return_values: Default::default(),
            computing_blocks: FxHashSet::default(),
            variable_bits: None,
            landing_pads: FxHashSet::default(),
            bare_surface: false,
        }
    }
}

impl StructuringHost for MockVirtualGotoHost {
    fn successors(&self) -> &[Vec<usize>] {
        &self.successors
    }
    fn predecessors(&self) -> &[Vec<usize>] {
        &self.predecessors
    }
    fn successors_mut(&mut self) -> &mut Vec<Vec<usize>> {
        &mut self.successors
    }
    fn predecessors_mut(&mut self) -> &mut Vec<Vec<usize>> {
        &mut self.predecessors
    }
    fn block_count(&self) -> usize {
        self.successors.len()
    }
    fn cfg_facts(&self) -> &CfgFactCache {
        &self.cfg_facts
    }
    fn cfg_facts_mut(&mut self) -> &mut CfgFactCache {
        &mut self.cfg_facts
    }
    fn refresh_cfg_fact_cache(&mut self) {
        self.cfg_facts = CfgFactCache::analyze(&self.successors, &self.predecessors);
    }
    fn dom_tree(&self) -> &DomTree {
        &self.dom_tree
    }
    fn set_dom_tree(&mut self, tree: DomTree) {
        self.dom_tree = tree;
    }
    fn fas_virtual_edges(&self) -> &[(usize, usize)] {
        &self.fas_virtual_edges
    }
    fn fas_virtual_edges_mut(&mut self) -> &mut Vec<(usize, usize)> {
        &mut self.fas_virtual_edges
    }
    fn irreducible_edges(&self) -> &FxHashSet<(usize, usize)> {
        &self.irreducible_edges
    }
    fn irreducible_edges_mut(&mut self) -> &mut FxHashSet<(usize, usize)> {
        &mut self.irreducible_edges
    }
    fn virtual_block_map(&self) -> &[usize] {
        &self.virtual_block_map
    }
    fn loop_bodies(&self) -> &[LoopBody] {
        &self.loop_bodies
    }
    fn set_loop_bodies(&mut self, bodies: Vec<LoopBody>) {
        self.loop_bodies = bodies;
    }
    fn follow_blocks(&self) -> &[Option<usize>] {
        &self.follow_blocks
    }
    fn set_follow_blocks(&mut self, blocks: Vec<Option<usize>>) {
        self.follow_blocks = blocks;
    }
    fn active_switch_targets(&self) -> &FxHashSet<usize> {
        &self.active_switch_targets
    }
    fn active_switch_targets_mut(&mut self) -> &mut FxHashSet<usize> {
        &mut self.active_switch_targets
    }
    fn options(&self) -> &MlilPreviewOptions {
        &self.options
    }
    fn function_entry_address(&self) -> u64 {
        self.block_addrs[0]
    }
    fn current_function_name(&self) -> Option<&str> {
        Some("virtual_goto_test")
    }
    fn structuring_start(&self) -> Option<std::time::Instant> {
        None
    }
    fn set_structuring_start(&mut self, _t: Option<std::time::Instant>) {}
    fn reset_sese_region_proof_budget(&mut self) {}
    fn structuring_total_work_counter(&self) -> std::rc::Rc<std::cell::Cell<u64>> {
        self.work_counter.clone()
    }
    fn resource_usage(&self) -> std::rc::Rc<ResourceUsage> {
        self.resource_usage.clone()
    }
    fn reset_structuring_total_work_counter(&mut self) {}
    fn block_target_key(&self, idx: usize) -> u64 {
        self.block_addrs[idx]
    }
    fn block_start_address(&self, idx: usize) -> u64 {
        self.block_addrs[idx]
    }
    fn find_block_index_by_address(&self, address: u64) -> Option<usize> {
        self.block_addrs.iter().position(|&a| a == address)
    }
    fn next_block_address(&self, idx: usize) -> Option<u64> {
        self.block_addrs.get(idx + 1).copied()
    }
    fn fallthrough_index(&self, idx: usize) -> Option<usize> {
        (idx + 1 < self.block_addrs.len()).then_some(idx + 1)
    }
    fn pcode_block_idx(&self, idx: usize) -> usize {
        idx
    }
    fn lower_block_stmts(&mut self, block_idx: usize) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        Ok(self.stmts[block_idx].clone())
    }
    fn lower_block_terminator(
        &mut self,
        block_idx: usize,
    ) -> Result<LoweredTerminator, MlilPreviewError> {
        Ok(self.terminators[block_idx].clone())
    }
    fn cached_block_terminator(&self, block_idx: usize) -> Option<LoweredTerminator> {
        self.cache_terminators
            .then(|| self.terminators[block_idx].clone())
    }
    fn lower_isolated<T, F>(&mut self, lower: F) -> Result<Option<T>, MlilPreviewError>
    where
        Self: Sized,
        F: FnOnce(&mut Self) -> Result<Option<T>, MlilPreviewError>,
    {
        lower(self)
    }
    fn lower_observed<T, F>(&mut self, lower: F) -> Result<T, MlilPreviewError>
    where
        Self: Sized,
        F: FnOnce(&mut Self) -> Result<T, MlilPreviewError>,
    {
        lower(self)
    }
    fn lower_virtual_exit_if_else_isolated(
        &mut self,
        _idx: usize,
        _plan: VirtualExitIfElsePlan,
        _first: StructuredChildMap,
        _second: StructuredChildMap,
    ) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
        Ok(None)
    }
    fn lower_rotated_while_isolated(
        &mut self,
        _head_idx: usize,
        _entry_pred_idx: usize,
    ) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
        Ok(None)
    }
    fn lower_return_join_expr_for_predecessor(
        &mut self,
        pred_idx: usize,
        join_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        Ok(self.return_values.get(&(pred_idx, join_idx)).cloned())
    }
    fn lower_linear_body(
        &mut self,
        _start_idx: usize,
        _exit: LinearExit,
    ) -> Result<Option<(std::rc::Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
        Ok(None)
    }
    fn lower_linear_body_with_budget(
        &mut self,
        _start_idx: usize,
        _exit: LinearExit,
        _budget: Option<&mut IfLoweringBudget>,
    ) -> Result<Option<(std::rc::Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
        Ok(None)
    }
    fn linear_exit(&mut self, _idx: usize) -> Result<Option<LinearExit>, MlilPreviewError> {
        Ok(None)
    }
    fn linear_exit_with_budget(
        &mut self,
        _idx: usize,
        _budget: Option<&mut IfLoweringBudget>,
    ) -> Result<Option<LinearExit>, MlilPreviewError> {
        Ok(None)
    }
    fn shared_linear_exit(
        &mut self,
        _lhs_idx: usize,
        _rhs_idx: usize,
    ) -> Result<Option<LinearExit>, MlilPreviewError> {
        Ok(None)
    }
    fn has_linear_body_cache(&self, _start_idx: usize, _exit: LinearExit) -> bool {
        false
    }
    fn linear_body_cache_get(&self, _key: &LinearBodyCacheKey) -> Option<LinearBodyCachedOutcome> {
        None
    }
    fn linear_body_cache_insert(
        &mut self,
        _key: LinearBodyCacheKey,
        _value: LinearBodyCachedOutcome,
    ) {
    }
    fn linear_body_active_insert(&mut self, _key: LinearBodyCacheKey) -> bool {
        true
    }
    fn linear_body_active_remove(&mut self, _key: &LinearBodyCacheKey) {}
    fn conditional_tail_active_insert(&mut self, _key: ConditionalTailKey) -> bool {
        true
    }
    fn conditional_tail_active_remove(&mut self, _key: &ConditionalTailKey) {}
    fn linear_exit_cache_get(&self, _idx: usize) -> Option<Option<LinearExit>> {
        None
    }
    fn linear_exit_cache_insert(&mut self, _idx: usize, _exit: Option<LinearExit>) {}
    fn can_inline_linear_successor(
        &self,
        _from_idx: usize,
        _next_idx: usize,
        _visited: &FxHashSet<usize>,
    ) -> bool {
        false
    }
    fn can_inline_linear_successor_for_region(
        &self,
        _from_idx: usize,
        _next_idx: usize,
        _visited: &FxHashSet<usize>,
        _exit: LinearExit,
    ) -> bool {
        false
    }
    fn is_trivial_forwarding_block(&self, _idx: usize, _next_idx: usize) -> bool {
        false
    }
    fn is_trivial_linear_tail(&self, _idx: usize) -> bool {
        false
    }
    fn forwarding_block_defines_return_tail_live_in(&self, _idx: usize, _join_idx: usize) -> bool {
        false
    }
    fn record_conditional_tail_mismatch_subtype(
        &mut self,
        _subtype: ConditionalTailMismatchSubtype,
    ) {
    }
    fn record_conditional_tail_mismatch_sample(
        &self,
        _origin_idx: usize,
        _true_idx: Option<usize>,
        _false_idx: Option<usize>,
        _exit: LinearExit,
        _subtype: ConditionalTailMismatchSubtype,
        _stage: &str,
    ) {
    }
    fn bump_rule_block_if_no_exit(&mut self) {}
    fn shared_exit_for_indices(
        &mut self,
        _indices: &[usize],
    ) -> Result<Option<LinearExit>, MlilPreviewError> {
        Ok(None)
    }
    fn collect_jump_targets(&mut self) -> Result<FxHashSet<u64>, MlilPreviewError> {
        Ok(FxHashSet::default())
    }
    fn lsda_landing_pad_labels(&self) -> FxHashSet<String> {
        self.landing_pads.clone()
    }
    fn accept_structured_region(
        &mut self,
        _start_idx: usize,
        _skip_to: usize,
        _targeted: &FxHashSet<u64>,
    ) -> bool {
        true
    }
    fn record_extra_absorbed_member(&mut self, block_idx: usize) {
        self.extra_absorbed.push(block_idx);
    }
    fn take_extra_absorbed_members(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.extra_absorbed)
    }
    fn sese_region_proof_budget_exceeded(&self) -> bool {
        false
    }
    fn region_has_external_entry(&self, _region: &FxHashSet<usize>, _header_idx: usize) -> bool {
        false
    }
    fn block_writes_nothing(&self, _block_idx: usize) -> bool {
        false
    }
    fn variable_bits(&self, _name: &str) -> Option<u32> {
        self.variable_bits
    }
    fn block_only_computes(&self, block_idx: usize) -> bool {
        self.computing_blocks.contains(&block_idx)
    }
    fn head_has_only_discardable_pure_ops(&self, _block_idx: usize) -> bool {
        false
    }
    fn cached_terminator_branch_targets(&self, _block_idx: usize) -> Option<Vec<u64>> {
        None
    }
    fn lower_linear_body_for_region_recovery_detailed(
        &mut self,
        _start_idx: usize,
        _exit: LinearExit,
        _budget: Option<&mut IfLoweringBudget>,
    ) -> Result<LinearBodyLoweringOutcome, MlilPreviewError> {
        unimplemented!()
    }
    fn record_region_body_lowering_reject_reason(&mut self, _reason: LinearBodyRejectReason) {}
    fn bump_region_linearize_rejected_irreducible_cfg(&mut self) {}
    fn bump_region_linearize_rejected_non_structuring_failure(&mut self) {}
    fn bump_region_linearize_rejected_no_exit(&mut self) {}
    fn bump_region_linearize_rejected_body_lowering_failed(&mut self) {}
    fn bump_region_linearize_rejected_non_advancing(&mut self) {}
    fn bump_region_linearize_structuring(&mut self) {}
    fn bump_region_proof_candidate(&mut self) {}
    fn bump_region_proof_completed(&mut self) {}
    fn record_region_candidate(&mut self, _proof: &RegionProof) {}
    fn record_selected_region(&mut self, _node: &StructureNode) {}
    fn bump_guarded_tail_candidate(&mut self) {}
    fn bump_promotion_candidate(&mut self) {}
    fn bump_promotion_rejected_by_shape(&mut self) {}
    fn bump_promotion_rejected_by_gate(&mut self) {}
    fn bump_region_emit_ready_failed(&mut self) {}
    fn bump_fas_virtual_goto(&mut self) {}
    fn bump_select_bad_edge(&mut self) {}
    fn bump_condition_fold_and(&mut self, _fold_count: usize) {}
    fn bump_condition_fold_or(&mut self, _fold_count: usize) {}
    fn bump_condition_fold_rejected_side_effect(&mut self) {}
    fn track_loop_control_rewrite_stats(
        &mut self,
        _break_rewrites: usize,
        _continue_rewrites: usize,
        _skipped_nested_scope_count: usize,
    ) {
    }
    fn bump_loop_control_explicit_reducer(&mut self) {}
    fn bump_loop_while_subgraph_lowered(&mut self) {}
    fn enter_loop_lowering(&mut self, head: usize) -> bool {
        self.active_loops.insert(head)
    }
    fn leave_loop_lowering(&mut self, head: usize) {
        self.active_loops.remove(&head);
    }
    fn bump_loop_multi_tail_dowhile_lowered(&mut self) {}
    fn bump_loop_for_lowered(&mut self) {}
    fn bump_loop_multi_exit_break(&mut self) {}
    fn bump_switch_fallthrough_detected(&mut self, _count: usize) {}
    fn bump_switch_emit_ready_failed(&mut self) {}
    fn bump_proof_payload_direct_emit(&mut self) {}
    fn bump_sese_child_localized_linear(&mut self) {}
    fn invalidate_terminator_cache(&mut self, _block_idx: usize) {}
    fn emit_ready_trace_enabled(&self) -> bool {
        false
    }
    fn emit_ready_trace(&self, _message: &str) {}
    fn guarded_tail_trace_enabled(&self) -> bool {
        false
    }
    fn log_try_lower_if_reject(&self, _idx: usize, _reason: &str) {}
    fn try_build_guarded_tail_trial(
        &mut self,
        _body: &[PreHirStmt],
        _idx: usize,
        _referenced: &FxHashMap<String, usize>,
        _index: &fission_midend_structuring::guarded_tail::GuardedTailBodyIndex<'_>,
    ) -> Option<
        Result<
            GuardedTailTrial,
            fission_midend_structuring::guarded_tail::types::GuardedTailWitnessRejection,
        >,
    > {
        None
    }
    fn verify_guarded_tail_trial(
        &mut self,
        _body: &[PreHirStmt],
        _idx: usize,
        _trial: &GuardedTailTrial,
    ) -> GuardedTailVerification {
        unimplemented!()
    }
    fn build_guarded_tail_execution_plan(
        &mut self,
        _body: &[PreHirStmt],
        _idx: usize,
        _trial: &GuardedTailTrial,
        _verification: &GuardedTailVerification,
    ) -> Result<GuardedTailExecutionPlan, GuardedTailExecutionRejection> {
        unimplemented!()
    }
    fn execute_guarded_tail_plan(
        &mut self,
        _body: &mut Vec<PreHirStmt>,
        _idx: usize,
        _trial: GuardedTailTrial,
        _plan: GuardedTailExecutionPlan,
        _cond: PreHirExpr,
    ) {
    }
    fn discover_guarded_tail_candidates_in_body(&mut self, _body: &[PreHirStmt]) {}
    fn mark_promotion_shape_rejection(&mut self, _reason: PromotionShapeRejection) {}
    fn mark_promotion_gate_rejection(&mut self, _reason: PromotionGateRejection) {}
    fn mark_guarded_tail_execution_rejection(&mut self, _reason: GuardedTailExecutionRejection) {}
    fn mark_guarded_tail_canonicalization_failure(
        &mut self,
        _failure: GuardedTailCanonicalizationFailure,
    ) {
    }
    fn mark_alias_nonlocal_external_before(&mut self) {}
    fn mark_alias_nonlocal_from_external_sites(
        &mut self,
        _external_top_level_before: usize,
        _external_nested_before: usize,
        _external_refs_after: usize,
    ) {
    }
    fn resolve_terminal_join_target(
        &mut self,
        _body: &[PreHirStmt],
        _anchor_idx: usize,
        _target_label: &str,
        _referenced: &FxHashMap<String, usize>,
    ) -> Option<(String, usize)> {
        None
    }
    fn mark_noncanonical_layout_rejection(&mut self) {}
    fn record_guarded_tail_blockgraph_proof(
        &mut self,
        _candidate_idx: usize,
        _witness: &RegionShapeWitness,
        _legality_reason: BlockGraphLegalityReason,
    ) {
    }
    fn guarded_tail_function_address(&self) -> u64 {
        self.block_addrs[0]
    }
    fn guarded_tail_trace_emit_snapshot(
        &self,
        _prefix: &str,
        _stmts: &[PreHirStmt],
        _limit: usize,
    ) {
    }
    fn bump_structuring_counter(&mut self, _counter: StructuringCounter, _amount: usize) {}
    fn alloc_temp_binding(&mut self, _ty: NirType, _origin: Option<NirBindingOrigin>) -> String {
        let name = format!("guard_{}", self.next_temp);
        self.next_temp += 1;
        name
    }
    fn find_earliest_owned_join_label_with_diag(
        &mut self,
        _body: &[PreHirStmt],
        _anchor_idx: usize,
        _terminal_label_idx: usize,
        _referenced: &FxHashMap<String, usize>,
        _index: &fission_midend_structuring::guarded_tail::GuardedTailBodyIndex<'_>,
        _trace_enabled: bool,
    ) -> Option<(String, usize)> {
        None
    }
    fn suffix_call_uses_preview_unsafe_callee(&self, _stmt: &PreHirStmt) -> Option<String> {
        None
    }
    fn trace_suffix_unknown_call_provenance(&self, _stmt_idx: usize, _stmt: &PreHirStmt) {}
    fn call_effect_summary_for_target(&self, _target: &str) -> Option<NirCallEffectSummary> {
        None
    }
    fn suffix_call_provenance_facts(
        &self,
        _target: &str,
        _target_addr: Option<u64>,
    ) -> SuffixCallProvenanceFacts {
        SuffixCallProvenanceFacts::default()
    }
    fn note_unsupported_terminator_emit(&mut self, _block_addr: u64) {}
    fn switch_recovery_cfg_admitted(&self, _idx: usize) -> bool {
        false
    }
    fn has_same_start_address_peer(&self, _idx: usize) -> bool {
        false
    }
    fn emit_unsupported_control_surface(
        &mut self,
        _evidence: UnsupportedControlEvidence,
        target_expr: Option<PreHirExpr>,
    ) -> PreHirStmt {
        // As the real host: a recovered tail call returns the callee's value.
        match target_expr {
            Some(e) if self.bare_surface => PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "jump".into(),
                    args: vec![e],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            Some(e) => PreHirStmt::Return(Some(e), Default::default()),
            None => PreHirStmt::Break,
        }
    }
}

pub(crate) fn assign_const(var: &str, value: i64) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(var.to_string()),
        rhs: PreHirExpr::Const(
            value,
            NirType::Int {
                bits: 32,
                signed: true,
            },
        ),
    }
}

fn contains_goto(stmts: &[PreHirStmt], target: &str) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Goto(label) => label == target,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => contains_goto(body, target),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_goto(then_body, target) || contains_goto(else_body, target),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| contains_goto(&c.body, target)) || contains_goto(default, target)
        }
        _ => false,
    })
}

fn contains_label(stmts: &[PreHirStmt], target: &str) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Label(label) => label == target,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => contains_label(body, target),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_label(then_body, target) || contains_label(else_body, target),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| contains_label(&c.body, target)) || contains_label(default, target)
        }
        _ => false,
    })
}

fn contains_var_assign(stmts: &[PreHirStmt], var: &str) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } => name == var,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => contains_var_assign(body, var),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_var_assign(then_body, var) || contains_var_assign(else_body, var),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| contains_var_assign(&c.body, var))
                || contains_var_assign(default, var)
        }
        _ => false,
    })
}

fn contains_if_with_goto(stmts: &[PreHirStmt], expected_cond: &PreHirExpr, target: &str) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            (cond == expected_cond && contains_goto(then_body, target))
                || contains_if_with_goto(then_body, expected_cond, target)
                || contains_if_with_goto(else_body, expected_cond, target)
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => contains_if_with_goto(body, expected_cond, target),
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|c| contains_if_with_goto(&c.body, expected_cond, target))
                || contains_if_with_goto(default, expected_cond, target)
        }
        _ => false,
    })
}

#[test]
fn virtualized_cond_true_branch_is_declined_without_materialization_and_preserved_with_virtual_gotos()
 {
    let cond0 = PreHirExpr::Var("c0".to_string());
    let cond1 = PreHirExpr::Var("c1".to_string());
    let mut host = MockVirtualGotoHost::new(
        vec![vec![1, 2], vec![2, 3], vec![], vec![]],
        vec![0x1000, 0x1010, 0x1020, 0x1030],
        vec![
            vec![assign_const("b0", 0)],
            vec![assign_const("b1", 1)],
            vec![assign_const("b2", 2)],
            vec![assign_const("b3", 3)],
        ],
        vec![
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: cond0,
                true_target: 0x1010,
                false_target: Some(0x1020),
            },
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: cond1.clone(),
                true_target: 0x1020,
                false_target: Some(0x1030),
            },
            LoweredTerminator::Return(None, Default::default()),
            LoweredTerminator::Return(None, Default::default()),
        ],
    );
    assert!(apply_virtual_goto_edge(&mut host, 1, 2));

    // Plain drivers without virtual-goto materialization must decline rather than
    // silently dropping `if (c1) goto loc_1020;`.
    assert!(
        structure_by_match_fold(&mut host.clone())
            .unwrap()
            .is_none()
    );
    assert!(
        structure_by_reaching_conditions(&mut host.clone())
            .unwrap()
            .is_none()
    );
    assert!(!virtual_gotos_absent_without_lowering(&mut host.clone()));

    let candidate = structure_by_reaching_conditions_with_virtual_gotos(&mut host)
        .unwrap()
        .expect("virtual-goto DREAM should materialize the virtualized Cond branch");
    let target_label = block_label(0x1020);
    assert!(contains_if_with_goto(
        &candidate.body,
        &cond1,
        &target_label
    ));
    assert!(contains_label(&candidate.body, &target_label));
    assert!(contains_var_assign(&candidate.body, "b3"));
}

#[test]
fn virtualized_cond_false_branch_negates_guard_and_preserves_target() {
    let cond0 = PreHirExpr::Var("c0".to_string());
    let cond1 = PreHirExpr::Var("c1".to_string());
    let mut host = MockVirtualGotoHost::new(
        vec![vec![1, 2], vec![2, 3], vec![], vec![]],
        vec![0x1000, 0x1010, 0x1020, 0x1030],
        vec![
            vec![assign_const("b0", 0)],
            vec![assign_const("b1", 1)],
            vec![assign_const("b2", 2)],
            vec![assign_const("b3", 3)],
        ],
        vec![
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: cond0,
                true_target: 0x1010,
                false_target: Some(0x1020),
            },
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: cond1.clone(),
                true_target: 0x1020,
                false_target: Some(0x1030),
            },
            LoweredTerminator::Return(None, Default::default()),
            LoweredTerminator::Return(None, Default::default()),
        ],
    );
    // Virtualize false branch (1 -> 3) while 0 also reaches 3 through no other edge? Wait:
    // keep 3 reachable from 0 so cover check holds: add edge 0 -> 3 via false branch or keep 2->3.
    host.successors = vec![vec![1, 3], vec![2, 3], vec![], vec![]];
    host.predecessors = vec![vec![], vec![0], vec![1], vec![0, 1]];
    host.terminators[0] = LoweredTerminator::Cond {
        origin: Default::default(),
        cond: PreHirExpr::Var("c0".to_string()),
        true_target: 0x1010,
        false_target: Some(0x1030),
    };
    host.refresh_cfg_fact_cache();
    assert!(apply_virtual_goto_edge(&mut host, 1, 3));

    assert!(
        structure_by_match_fold(&mut host.clone())
            .unwrap()
            .is_none()
    );
    assert!(!virtual_gotos_absent_without_lowering(&mut host.clone()));

    let candidate = structure_by_reaching_conditions_with_virtual_gotos(&mut host)
        .unwrap()
        .expect("virtual-goto DREAM should materialize false-branch virtual goto");
    let negated = fission_midend_prehir::util::negate_expr(cond1);
    let target_label = block_label(0x1030);
    assert!(contains_if_with_goto(
        &candidate.body,
        &negated,
        &target_label
    ));
    assert!(contains_label(&candidate.body, &target_label));
    assert!(contains_var_assign(&candidate.body, "b2"));
}

#[test]
fn virtualized_fallthrough_edge_is_declined_without_materialization_and_preserved_with_virtual_gotos()
 {
    let cond0 = PreHirExpr::Var("c0".to_string());
    let mut host = MockVirtualGotoHost::new(
        vec![vec![1, 2], vec![2], vec![]],
        vec![0x2000, 0x2010, 0x2020],
        vec![
            vec![assign_const("b0", 0)],
            vec![assign_const("b1", 1)],
            vec![assign_const("b2", 2)],
        ],
        vec![
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: cond0,
                true_target: 0x2010,
                false_target: Some(0x2020),
            },
            LoweredTerminator::Fallthrough(Some(0x2020)),
            LoweredTerminator::Return(None, Default::default()),
        ],
    );
    assert!(apply_virtual_goto_edge(&mut host, 1, 2));

    assert!(
        structure_by_match_fold(&mut host.clone())
            .unwrap()
            .is_none()
    );
    assert!(
        structure_by_reaching_conditions(&mut host.clone())
            .unwrap()
            .is_none()
    );
    assert!(!virtual_gotos_absent_without_lowering(&mut host.clone()));

    let candidate = structure_by_reaching_conditions_with_virtual_gotos(&mut host)
        .unwrap()
        .expect("virtual-goto DREAM should materialize virtualized Fallthrough");
    let target_label = block_label(0x2020);
    assert!(contains_goto(&candidate.body, &target_label));
    assert!(contains_label(&candidate.body, &target_label));
    assert!(contains_var_assign(&candidate.body, "b1"));
    assert!(contains_var_assign(&candidate.body, "b2"));
}

#[test]
fn virtualized_both_cond_edges_materialize_conditional_and_fallback_goto() {
    let cond1 = PreHirExpr::Var("c1".to_string());
    // 0 -> {1, 4}, 4 -> {2, 3}, 1 -> {2, 3}; virtualizing both edges out of 1 keeps
    // every block reachable via 0 -> 4 -> {2, 3} while leaving every node <= 2-way.
    let mut host = MockVirtualGotoHost::new(
        vec![vec![1, 4], vec![2, 3], vec![], vec![], vec![2, 3]],
        vec![0x3000, 0x3010, 0x3020, 0x3030, 0x3040],
        vec![
            vec![assign_const("b0", 0)],
            vec![assign_const("b1", 1)],
            vec![assign_const("b2", 2)],
            vec![assign_const("b3", 3)],
            vec![assign_const("b4", 4)],
        ],
        vec![
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: PreHirExpr::Var("c0".to_string()),
                true_target: 0x3010,
                false_target: Some(0x3040),
            },
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: cond1.clone(),
                true_target: 0x3020,
                false_target: Some(0x3030),
            },
            LoweredTerminator::Return(None, Default::default()),
            LoweredTerminator::Return(None, Default::default()),
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: PreHirExpr::Var("c4".to_string()),
                true_target: 0x3020,
                false_target: Some(0x3030),
            },
        ],
    );
    assert!(apply_virtual_goto_edge(&mut host, 1, 2));
    assert!(apply_virtual_goto_edge(&mut host, 1, 3));

    assert!(
        structure_by_match_fold(&mut host.clone())
            .unwrap()
            .is_none()
    );
    assert!(!virtual_gotos_absent_without_lowering(&mut host.clone()));

    let candidate = structure_by_reaching_conditions_with_virtual_gotos(&mut host)
        .unwrap()
        .expect("virtual-goto DREAM should materialize both virtualized Cond edges");
    let true_label = block_label(0x3020);
    let false_label = block_label(0x3030);
    assert!(contains_if_with_goto(&candidate.body, &cond1, &true_label));
    assert!(contains_goto(&candidate.body, &false_label));
    assert!(contains_label(&candidate.body, &true_label));
    assert!(contains_label(&candidate.body, &false_label));
}

/// One arm of a conditional whose join lies outside the arm. Block 0 chooses
/// between a block that goes on to the join and a block that returns on its own;
/// `order` places those two blocks (and the join between them or after them) in
/// layout order.
///
/// Layout `[entry, goes_to_join, join, own_exit]`: the arm is `{0, 1, 3}` and the
/// join (2) sits between its last two members.
fn arm_with_join_between_members() -> MockVirtualGotoHost {
    let join = 0x4020;
    MockVirtualGotoHost::new(
        vec![vec![1, 3], vec![2], vec![], vec![]],
        vec![0x4000, 0x4010, join, 0x4030],
        vec![
            vec![assign_const("entry", 0)],
            vec![assign_const("goes_to_join", 1)],
            vec![assign_const("join", 2)],
            vec![assign_const("own_exit", 3)],
        ],
        vec![
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: PreHirExpr::Var("c0".to_string()),
                true_target: 0x4030,
                false_target: Some(0x4010),
            },
            LoweredTerminator::Goto(join),
            LoweredTerminator::Return(None, Default::default()),
            LoweredTerminator::Return(None, Default::default()),
        ],
    )
}

/// The jump to a block outside the arm is printed as "fall off the end of the
/// block". With another block of the arm laid out after the join, that block
/// runs next, so the arm would print `{ goes_to_join; own_exit }` and the path
/// that reached the join would execute the exit that belongs to the other path.
#[test]
fn an_arm_whose_jump_to_the_join_would_run_into_a_later_arm_block_is_refused() {
    let mut host = arm_with_join_between_members();
    let members: FxHashSet<usize> = [0, 1, 3].into_iter().collect();

    let built = build_sese_region_body_for_arm(&mut host, 0, 4, FxHashMap::default(), &members);

    assert!(
        matches!(built, Err(MlilPreviewError::UnsupportedCfgRegionShape)),
        "the arm must be refused, not printed with the join elided: {built:?}"
    );
}

/// Positive control for the test above: the same arm with its exit laid out
/// before the block that jumps to the join. Nothing follows that block, so
/// falling off its end really does leave the arm.
#[test]
fn an_arm_whose_last_block_jumps_to_the_join_keeps_the_jump_implicit() {
    let join = 0x4030;
    let mut host = MockVirtualGotoHost::new(
        vec![vec![1, 2], vec![], vec![3], vec![]],
        vec![0x4000, 0x4010, 0x4020, join],
        vec![
            vec![assign_const("entry", 0)],
            vec![assign_const("own_exit", 1)],
            vec![assign_const("goes_to_join", 2)],
            vec![assign_const("join", 3)],
        ],
        vec![
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: PreHirExpr::Var("c0".to_string()),
                true_target: 0x4010,
                false_target: Some(0x4020),
            },
            LoweredTerminator::Return(None, Default::default()),
            LoweredTerminator::Goto(join),
            LoweredTerminator::Return(None, Default::default()),
        ],
    );
    let members: FxHashSet<usize> = [0, 1, 2].into_iter().collect();

    let (body, _, _) =
        build_sese_region_body_for_arm(&mut host, 0, 3, FxHashMap::default(), &members)
            .expect("an arm that ends on its jump to the join is a candidate");

    assert!(contains_var_assign(&body, "goes_to_join"));
    assert!(contains_var_assign(&body, "own_exit"));
    assert!(
        !contains_goto(&body, &block_label(join)),
        "the jump to the join stays implicit: {body:?}"
    );
}
