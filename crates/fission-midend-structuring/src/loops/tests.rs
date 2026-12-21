//! Unit tests for the loop structuring reducers.

use super::cond_prefix::any_var_read_before_write_from;
use super::cond_prefix::try_fold_cond_prefix;
use super::control_rewrite::LoopControlRewriteStats;
use super::control_rewrite::has_goto_to_undefined_label;
use super::control_rewrite::rewrite_loop_control_gotos_in_stmts;
use super::do_while::terminal_do_while_condition;
use super::for_loop::try_lower_for;
use super::subgraph::RotatedLoopSkip;
use super::subgraph::apply_rotated_loop_skip;
use super::subgraph::lower_loop_body_subgraph;
use super::subgraph::validate_rotated_loop_skip;
use super::while_loop::try_lower_while;
use crate::HashSet;
use crate::conditionals::try_lower_if;
use crate::host::StructuringHost;
use crate::linear_types::IfLoweringBudget;
use crate::linear_types::LinearExit;
use crate::linear_types::LoweredTerminator;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::PreHirSwitchCase;
use fission_midend_prehir::util::negate_expr;
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt};

#[test]
fn rewrite_loop_control_gotos_converts_break_and_continue_targets() {
    let mut body = vec![
        PreHirStmt::Goto("block_header".to_string()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            then_body: vec![PreHirStmt::Goto("block_header".to_string())].into(),
            else_body: vec![PreHirStmt::Goto("block_exit".to_string())].into(),
        },
    ];

    let mut stats = LoopControlRewriteStats::default();
    rewrite_loop_control_gotos_in_stmts(
        &mut body,
        Some("block_header"),
        Some("block_exit"),
        &mut stats,
    );

    assert!(matches!(body[0], PreHirStmt::Continue));
    assert!(matches!(body[1], PreHirStmt::Break));
    let PreHirStmt::If {
        then_body,
        else_body,
        ..
    } = &body[2]
    else {
        panic!("expected if statement in rewritten loop body");
    };
    assert!(matches!(then_body.as_slice(), [PreHirStmt::Continue]));
    assert!(matches!(else_body.as_slice(), [PreHirStmt::Break]));
    assert_eq!(stats.break_rewrites, 2);
    assert_eq!(stats.continue_rewrites, 2);
    assert_eq!(stats.skipped_nested_scope_count, 0);
}

#[test]
fn rewrite_loop_control_gotos_does_not_rewrite_inside_nested_loop_or_switch() {
    let mut body = vec![
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: vec![PreHirStmt::Goto("block_header".to_string())].into(),
        },
        PreHirStmt::Switch {
            origin: Default::default(),
            expr: PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
            cases: vec![PreHirSwitchCase {
                values: vec![1],
                body: vec![PreHirStmt::Goto("block_exit".to_string())].into(),
            }],
            default: vec![PreHirStmt::Goto("block_header".to_string())].into(),
        },
    ];

    let mut stats = LoopControlRewriteStats::default();
    rewrite_loop_control_gotos_in_stmts(
        &mut body,
        Some("block_header"),
        Some("block_exit"),
        &mut stats,
    );

    let PreHirStmt::While {
        body: nested_while_body,
        ..
    } = &body[0]
    else {
        panic!("expected nested while");
    };
    assert!(
        matches!(nested_while_body.as_slice(), [PreHirStmt::Goto(label)] if label == "block_header")
    );

    let PreHirStmt::Switch { cases, default, .. } = &body[1] else {
        panic!("expected switch statement");
    };
    // Inside switch, outer loop break target is shielded (Goto)
    assert!(matches!(cases[0].body.as_slice(), [PreHirStmt::Goto(label)] if label == "block_exit"));
    // Inside switch, outer loop continue target is propagated (Continue)
    assert!(matches!(default.as_slice(), [PreHirStmt::Continue]));
    assert_eq!(stats.break_rewrites, 0);
    assert_eq!(stats.continue_rewrites, 1); // 1 continue propagated through switch
    assert_eq!(stats.skipped_nested_scope_count, 2);
}

#[test]
fn rewrite_loop_control_gotos_with_nested_switch_converts_continue_but_preserves_break() {
    let mut body = vec![PreHirStmt::Switch {
        origin: Default::default(),
        expr: PreHirExpr::Const(1, NirType::Bool),
        cases: vec![PreHirSwitchCase {
            values: vec![1],
            body: vec![
                PreHirStmt::Goto("outer_continue".to_string()),
                PreHirStmt::Goto("outer_break".to_string()),
            ]
            .into(),
        }],
        default: Vec::new().into(),
    }];

    let mut stats = LoopControlRewriteStats::default();
    rewrite_loop_control_gotos_in_stmts(
        &mut body,
        Some("outer_continue"),
        Some("outer_break"),
        &mut stats,
    );

    let PreHirStmt::Switch { cases, .. } = &body[0] else {
        panic!("expected switch");
    };
    let case_body = &cases[0].body;
    assert!(matches!(case_body[0], PreHirStmt::Continue)); // Outer continue is permitted in switch
    assert!(matches!(case_body[1], PreHirStmt::Goto(ref l) if l == "outer_break")); // Outer break is shielded by switch
}

#[test]
fn rewrite_loop_control_gotos_with_nested_loop_preserves_both() {
    let mut body = vec![PreHirStmt::While {
        origin: Default::default(),
        cond: PreHirExpr::Const(1, NirType::Bool),
        body: vec![
            PreHirStmt::Goto("outer_continue".to_string()),
            PreHirStmt::Goto("outer_break".to_string()),
        ]
        .into(),
    }];

    let mut stats = LoopControlRewriteStats::default();
    rewrite_loop_control_gotos_in_stmts(
        &mut body,
        Some("outer_continue"),
        Some("outer_break"),
        &mut stats,
    );

    let PreHirStmt::While {
        body: inner_body, ..
    } = &body[0]
    else {
        panic!("expected while");
    };
    // Both are shielded by the inner loop frame
    assert!(matches!(inner_body[0], PreHirStmt::Goto(ref l) if l == "outer_continue"));
    assert!(matches!(inner_body[1], PreHirStmt::Goto(ref l) if l == "outer_break"));
}

#[test]
fn undefined_goto_guard_rejects_missing_label_in_structured_loop_body() {
    let body = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Const(1, NirType::Bool),
        then_body: vec![PreHirStmt::Goto("block_missing".to_string())].into(),
        else_body: Vec::new().into(),
    }];

    assert!(has_goto_to_undefined_label(&body));
}

#[test]
fn undefined_goto_guard_allows_labels_defined_in_loop_body() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            then_body: vec![PreHirStmt::Goto("block_join".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Break,
    ];

    assert!(!has_goto_to_undefined_label(&body));
}

// ── try_fold_cond_prefix ────────────────────────────────────────────────

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn u32_const(v: i64) -> PreHirExpr {
    PreHirExpr::Const(
        v,
        NirType::Int {
            bits: 32,
            signed: false,
        },
    )
}

fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
    }
}

fn eq_expr(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

#[test]
fn try_fold_cond_prefix_substitutes_used_var_and_drops_dead_byproduct() {
    // Mirrors a raw x86 CMP: one dead flag byproduct ("of") plus the one
    // flag ("zf") the branch actually reads.
    let cond_prefix = vec![
        assign("of", u32_const(0)),
        assign("zf", eq_expr(var("x"), u32_const(0))),
    ];
    let cond = var("zf");
    let body: Vec<PreHirStmt> = Vec::new();

    let folded = try_fold_cond_prefix(&cond_prefix, &cond, &body)
        .expect("fold should succeed: single-use zf + unused of");
    assert_eq!(folded, eq_expr(var("x"), u32_const(0)));
}

#[test]
fn try_fold_cond_prefix_bails_on_multi_use() {
    let cond_prefix = vec![assign("t", u32_const(5))];
    let cond = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(var("t")),
        rhs: Box::new(var("t")),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    let body: Vec<PreHirStmt> = Vec::new();

    assert!(try_fold_cond_prefix(&cond_prefix, &cond, &body).is_none());
}

#[test]
fn try_fold_cond_prefix_bails_when_body_reads_dropped_var_before_any_write() {
    // "t" is unused by cond (drop candidate), but body reads it first --
    // dropping the prefix def would leave that read stale.
    let cond_prefix = vec![assign("t", u32_const(5))];
    let cond = PreHirExpr::Const(1, NirType::Bool);
    let body = vec![PreHirStmt::Expr(var("t"), Default::default())];

    assert!(try_fold_cond_prefix(&cond_prefix, &cond, &body).is_none());
}

#[test]
fn try_fold_cond_prefix_drops_var_when_body_overwrites_before_any_read() {
    // "t" is unused by cond, and body's first touch of "t" is a clean
    // overwrite before any read -- safe to drop the prefix def.
    let cond_prefix = vec![assign("t", u32_const(5))];
    let cond = PreHirExpr::Const(1, NirType::Bool);
    let body = vec![
        assign("t", u32_const(9)),
        PreHirStmt::Expr(var("t"), Default::default()),
    ];

    let folded = try_fold_cond_prefix(&cond_prefix, &cond, &body)
        .expect("fold should succeed: body clobbers t before any read");
    assert_eq!(folded, PreHirExpr::Const(1, NirType::Bool));
}

#[test]
fn try_fold_cond_prefix_empty_prefix_returns_none() {
    let cond = var("zf");
    let body: Vec<PreHirStmt> = Vec::new();
    assert!(try_fold_cond_prefix(&[], &cond, &body).is_none());
}

#[test]
fn terminal_total_latch_is_recovered_as_do_while_condition() {
    let cond = PreHirExpr::Var("done".to_string());
    let body = vec![
        PreHirStmt::Expr(PreHirExpr::Var("work".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: cond.clone(),
            then_body: vec![PreHirStmt::Break].into(),
            else_body: vec![PreHirStmt::Continue].into(),
        },
    ];

    let recovered_cond = terminal_do_while_condition(&body).unwrap();
    assert_eq!(
        recovered_cond,
        negate_expr(cond),
        "break arm means the do-while condition is the continue polarity"
    );
}

#[test]
fn terminal_latch_recovery_preserves_continue_polarity_and_rejects_partial_control() {
    let cond = PreHirExpr::Var("keep_going".to_string());
    let inverse = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: cond.clone(),
        then_body: vec![PreHirStmt::Continue].into(),
        else_body: vec![PreHirStmt::Break].into(),
    }];
    assert_eq!(terminal_do_while_condition(&inverse), Some(cond));

    let partial = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Var("done".to_string()),
        then_body: vec![PreHirStmt::Break].into(),
        else_body: Vec::new().into(),
    }];
    assert!(terminal_do_while_condition(&partial).is_none());
}

/// A [`StructuringHost`] over fixed per-block statements and terminators.
/// Shared with other drivers' tests (`sailr_driver`).
pub(crate) struct MockRotatedLoopHost {
    options: fission_midend_core::ir::MlilPreviewOptions,
    work_counter: std::rc::Rc<std::cell::Cell<u64>>,
    resource_usage: std::rc::Rc<fission_midend_core::ir::ResourceUsage>,
    successors: Vec<Vec<usize>>,
    predecessors: Vec<Vec<usize>>,
    cfg_facts: crate::cfg_analysis::CfgFactCache,
    dom_tree: crate::cfg_analysis::DomTree,
    fas_virtual_edges: Vec<(usize, usize)>,
    irreducible_edges: HashSet<(usize, usize)>,
    virtual_block_map: Vec<usize>,
    loop_bodies: Vec<crate::loop_analysis::LoopBody>,
    follow_blocks: Vec<Option<usize>>,
    active_switch_targets: HashSet<usize>,
    active_loops: HashSet<usize>,
    extra_absorbed: Vec<usize>,
    block_addrs: Vec<u64>,
    stmts: Vec<Vec<PreHirStmt>>,
    terminators: Vec<LoweredTerminator>,
    pub(crate) head_pure: Vec<bool>,
    /// Every `(block, what)` lowering the host kept: `what` is `"stmts"`
    /// or `"term"`. [`StructuringHost::lower_observed`] drops what its
    /// closure lowered, as the production host discards its fork.
    pub(crate) kept_lowerings: Vec<(usize, &'static str)>,
    /// `(predecessor, join) -> value`: what
    /// [`StructuringHost::lower_return_join_expr_for_predecessor`]
    /// answers. Empty unless a test sets it.
    pub(crate) return_join_exprs: Vec<((usize, usize), PreHirExpr)>,
    /// `(block, what)` lowerings that fail, as a production lowering
    /// can; `what` as in `kept_lowerings`.
    pub(crate) failing_lowerings: Vec<(usize, &'static str)>,
}

impl MockRotatedLoopHost {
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
        let cfg_facts = crate::cfg_analysis::CfgFactCache::analyze(&successors, &predecessors);
        let dom_tree = cfg_facts.dominators().clone();
        Self {
            options: fission_midend_core::ir::MlilPreviewOptions::default(),
            work_counter: std::rc::Rc::new(std::cell::Cell::new(0)),
            resource_usage: std::rc::Rc::new(fission_midend_core::ir::ResourceUsage::default()),
            successors,
            predecessors,
            cfg_facts,
            dom_tree,
            fas_virtual_edges: Vec::new(),
            irreducible_edges: HashSet::default(),
            virtual_block_map: (0..n).collect(),
            loop_bodies: Vec::new(),
            follow_blocks: vec![None; n],
            active_switch_targets: HashSet::default(),
            active_loops: HashSet::default(),
            extra_absorbed: Vec::new(),
            block_addrs,
            stmts,
            terminators,
            head_pure: vec![false; n],
            kept_lowerings: Vec::new(),
            return_join_exprs: Vec::new(),
            failing_lowerings: Vec::new(),
        }
    }
}

impl StructuringHost for MockRotatedLoopHost {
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
    fn cfg_facts(&self) -> &crate::cfg_analysis::CfgFactCache {
        &self.cfg_facts
    }
    fn cfg_facts_mut(&mut self) -> &mut crate::cfg_analysis::CfgFactCache {
        &mut self.cfg_facts
    }
    fn refresh_cfg_fact_cache(&mut self) {
        self.cfg_facts =
            crate::cfg_analysis::CfgFactCache::analyze(&self.successors, &self.predecessors);
    }
    fn dom_tree(&self) -> &crate::cfg_analysis::DomTree {
        &self.dom_tree
    }
    fn set_dom_tree(&mut self, tree: crate::cfg_analysis::DomTree) {
        self.dom_tree = tree;
    }
    fn fas_virtual_edges(&self) -> &[(usize, usize)] {
        &self.fas_virtual_edges
    }
    fn fas_virtual_edges_mut(&mut self) -> &mut Vec<(usize, usize)> {
        &mut self.fas_virtual_edges
    }
    fn irreducible_edges(&self) -> &HashSet<(usize, usize)> {
        &self.irreducible_edges
    }
    fn irreducible_edges_mut(&mut self) -> &mut HashSet<(usize, usize)> {
        &mut self.irreducible_edges
    }
    fn virtual_block_map(&self) -> &[usize] {
        &self.virtual_block_map
    }
    fn loop_bodies(&self) -> &[crate::loop_analysis::LoopBody] {
        &self.loop_bodies
    }
    fn set_loop_bodies(&mut self, bodies: Vec<crate::loop_analysis::LoopBody>) {
        self.loop_bodies = bodies;
    }
    fn follow_blocks(&self) -> &[Option<usize>] {
        &self.follow_blocks
    }
    fn set_follow_blocks(&mut self, blocks: Vec<Option<usize>>) {
        self.follow_blocks = blocks;
    }
    fn active_switch_targets(&self) -> &HashSet<usize> {
        &self.active_switch_targets
    }
    fn active_switch_targets_mut(&mut self) -> &mut HashSet<usize> {
        &mut self.active_switch_targets
    }
    fn options(&self) -> &fission_midend_core::ir::MlilPreviewOptions {
        &self.options
    }
    fn function_entry_address(&self) -> u64 {
        self.block_addrs[0]
    }
    fn current_function_name(&self) -> Option<&str> {
        Some("rotated_test")
    }
    fn structuring_start(&self) -> Option<std::time::Instant> {
        None
    }
    fn set_structuring_start(&mut self, _t: Option<std::time::Instant>) {}
    fn reset_sese_region_proof_budget(&mut self) {}
    fn structuring_total_work_counter(&self) -> std::rc::Rc<std::cell::Cell<u64>> {
        self.work_counter.clone()
    }
    fn resource_usage(&self) -> std::rc::Rc<fission_midend_core::ir::ResourceUsage> {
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
        if self.failing_lowerings.contains(&(block_idx, "stmts")) {
            return Err(MlilPreviewError::UnsupportedControlFlow);
        }
        self.kept_lowerings.push((block_idx, "stmts"));
        Ok(self.stmts[block_idx].clone())
    }
    fn lower_block_terminator(
        &mut self,
        block_idx: usize,
    ) -> Result<LoweredTerminator, MlilPreviewError> {
        if self.failing_lowerings.contains(&(block_idx, "term")) {
            return Err(MlilPreviewError::UnsupportedControlFlow);
        }
        self.kept_lowerings.push((block_idx, "term"));
        Ok(self.terminators[block_idx].clone())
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
        let kept = self.kept_lowerings.len();
        let result = lower(self);
        self.kept_lowerings.truncate(kept);
        result
    }
    fn lower_virtual_exit_if_else_isolated(
        &mut self,
        _idx: usize,
        _plan: crate::conditionals::VirtualExitIfElsePlan,
        _first: crate::host::StructuredChildMap,
        _second: crate::host::StructuredChildMap,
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
        Ok(self
            .return_join_exprs
            .iter()
            .find(|(edge, _)| *edge == (pred_idx, join_idx))
            .map(|(_, expr)| expr.clone()))
    }
    fn lower_linear_body(
        &mut self,
        start_idx: usize,
        exit: LinearExit,
    ) -> Result<Option<(std::rc::Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
        self.lower_linear_body_with_budget(start_idx, exit, None)
    }
    fn lower_linear_body_with_budget(
        &mut self,
        start_idx: usize,
        exit: LinearExit,
        _budget: Option<&mut IfLoweringBudget>,
    ) -> Result<Option<(std::rc::Rc<Vec<PreHirStmt>>, usize)>, MlilPreviewError> {
        if let LinearExit::Join(join_idx) = exit {
            Ok(Some((
                std::rc::Rc::new(self.stmts[start_idx].clone()),
                join_idx,
            )))
        } else {
            Ok(None)
        }
    }
    fn linear_exit(&mut self, idx: usize) -> Result<Option<LinearExit>, MlilPreviewError> {
        self.linear_exit_with_budget(idx, None)
    }
    fn linear_exit_with_budget(
        &mut self,
        idx: usize,
        _budget: Option<&mut IfLoweringBudget>,
    ) -> Result<Option<LinearExit>, MlilPreviewError> {
        match &self.terminators[idx] {
            LoweredTerminator::Goto(target) | LoweredTerminator::Fallthrough(Some(target)) => {
                Ok(self
                    .find_block_index_by_address(*target)
                    .map(LinearExit::Join))
            }
            _ => Ok(None),
        }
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
    fn linear_body_cache_get(
        &self,
        _key: &crate::linear_types::LinearBodyCacheKey,
    ) -> Option<crate::linear_types::LinearBodyCachedOutcome> {
        None
    }
    fn linear_body_cache_insert(
        &mut self,
        _key: crate::linear_types::LinearBodyCacheKey,
        _value: crate::linear_types::LinearBodyCachedOutcome,
    ) {
    }
    fn linear_body_active_insert(&mut self, _key: crate::linear_types::LinearBodyCacheKey) -> bool {
        true
    }
    fn linear_body_active_remove(&mut self, _key: &crate::linear_types::LinearBodyCacheKey) {}
    fn conditional_tail_active_insert(
        &mut self,
        _key: crate::linear_types::ConditionalTailKey,
    ) -> bool {
        true
    }
    fn conditional_tail_active_remove(&mut self, _key: &crate::linear_types::ConditionalTailKey) {}
    fn linear_exit_cache_get(&self, _idx: usize) -> Option<Option<LinearExit>> {
        None
    }
    fn linear_exit_cache_insert(&mut self, _idx: usize, _exit: Option<LinearExit>) {}
    fn can_inline_linear_successor(
        &self,
        _from_idx: usize,
        _next_idx: usize,
        _visited: &HashSet<usize>,
    ) -> bool {
        false
    }
    fn can_inline_linear_successor_for_region(
        &self,
        _from_idx: usize,
        _next_idx: usize,
        _visited: &HashSet<usize>,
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
        _subtype: crate::linear_types::ConditionalTailMismatchSubtype,
    ) {
    }
    fn record_conditional_tail_mismatch_sample(
        &self,
        _origin_idx: usize,
        _true_idx: Option<usize>,
        _false_idx: Option<usize>,
        _exit: LinearExit,
        _subtype: crate::linear_types::ConditionalTailMismatchSubtype,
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
    fn collect_jump_targets(&mut self) -> Result<HashSet<u64>, MlilPreviewError> {
        Ok(HashSet::default())
    }
    fn lsda_landing_pad_labels(&self) -> HashSet<String> {
        HashSet::default()
    }
    fn accept_structured_region(
        &mut self,
        _start_idx: usize,
        _skip_to: usize,
        _targeted: &HashSet<u64>,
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
    fn region_has_external_entry(&self, _region: &HashSet<usize>, _header_idx: usize) -> bool {
        false
    }
    fn block_writes_nothing(&self, _block_idx: usize) -> bool {
        false
    }
    fn block_only_computes(&self, _block_idx: usize) -> bool {
        false
    }
    fn head_has_only_discardable_pure_ops(&self, block_idx: usize) -> bool {
        *self.head_pure.get(block_idx).unwrap_or(&false)
    }
    fn cached_terminator_branch_targets(&self, _block_idx: usize) -> Option<Vec<u64>> {
        None
    }
    fn lower_linear_body_for_region_recovery_detailed(
        &mut self,
        _start_idx: usize,
        _exit: LinearExit,
        _budget: Option<&mut IfLoweringBudget>,
    ) -> Result<crate::linear_types::LinearBodyLoweringOutcome, MlilPreviewError> {
        unimplemented!()
    }
    fn record_region_body_lowering_reject_reason(
        &mut self,
        _reason: crate::linear_types::LinearBodyRejectReason,
    ) {
    }
    fn bump_region_linearize_rejected_irreducible_cfg(&mut self) {}
    fn bump_region_linearize_rejected_non_structuring_failure(&mut self) {}
    fn bump_region_linearize_rejected_no_exit(&mut self) {}
    fn bump_region_linearize_rejected_body_lowering_failed(&mut self) {}
    fn bump_region_linearize_rejected_non_advancing(&mut self) {}
    fn bump_region_linearize_structuring(&mut self) {}
    fn bump_region_proof_candidate(&mut self) {}
    fn bump_region_proof_completed(&mut self) {}
    fn record_region_candidate(&mut self, _proof: &crate::regions::RegionProof) {}
    fn record_selected_region(&mut self, _node: &crate::graph::StructureNode) {}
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
        _referenced: &crate::HashMap<String, usize>,
        _index: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
    ) -> Option<
        Result<
            crate::guarded_tail::types::GuardedTailTrial,
            crate::guarded_tail::types::GuardedTailWitnessRejection,
        >,
    > {
        None
    }
    fn verify_guarded_tail_trial(
        &mut self,
        _body: &[PreHirStmt],
        _idx: usize,
        _trial: &crate::guarded_tail::types::GuardedTailTrial,
    ) -> crate::guarded_tail::types::GuardedTailVerification {
        unimplemented!()
    }
    fn build_guarded_tail_execution_plan(
        &mut self,
        _body: &[PreHirStmt],
        _idx: usize,
        _trial: &crate::guarded_tail::types::GuardedTailTrial,
        _verification: &crate::guarded_tail::types::GuardedTailVerification,
    ) -> Result<
        crate::guarded_tail::types::GuardedTailExecutionPlan,
        crate::guarded_tail::types::GuardedTailExecutionRejection,
    > {
        unimplemented!()
    }
    fn execute_guarded_tail_plan(
        &mut self,
        _body: &mut Vec<PreHirStmt>,
        _idx: usize,
        _trial: crate::guarded_tail::types::GuardedTailTrial,
        _plan: crate::guarded_tail::types::GuardedTailExecutionPlan,
        _cond: PreHirExpr,
    ) {
    }
    fn discover_guarded_tail_candidates_in_body(&mut self, _body: &[PreHirStmt]) {}
    fn mark_promotion_shape_rejection(
        &mut self,
        _reason: crate::guarded_tail::types::PromotionShapeRejection,
    ) {
    }
    fn mark_promotion_gate_rejection(
        &mut self,
        _reason: crate::guarded_tail::types::PromotionGateRejection,
    ) {
    }
    fn mark_guarded_tail_execution_rejection(
        &mut self,
        _reason: crate::guarded_tail::types::GuardedTailExecutionRejection,
    ) {
    }
    fn mark_guarded_tail_canonicalization_failure(
        &mut self,
        _failure: crate::guarded_tail::types::GuardedTailCanonicalizationFailure,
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
        _referenced: &crate::HashMap<String, usize>,
    ) -> Option<(String, usize)> {
        None
    }
    fn mark_noncanonical_layout_rejection(&mut self) {}
    fn record_guarded_tail_blockgraph_proof(
        &mut self,
        _candidate_idx: usize,
        _witness: &crate::guarded_tail::types::RegionShapeWitness,
        _legality_reason: crate::regions::BlockGraphLegalityReason,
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
    fn bump_structuring_counter(
        &mut self,
        _counter: crate::guarded_tail::bodies::StructuringCounter,
        _amount: usize,
    ) {
    }
    fn alloc_temp_binding(
        &mut self,
        _ty: NirType,
        _origin: Option<fission_midend_core::ir::NirBindingOrigin>,
    ) -> String {
        "tmp".to_string()
    }
    fn find_earliest_owned_join_label_with_diag(
        &mut self,
        _body: &[PreHirStmt],
        _anchor_idx: usize,
        _terminal_label_idx: usize,
        _referenced: &crate::HashMap<String, usize>,
        _index: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
        _trace_enabled: bool,
    ) -> Option<(String, usize)> {
        None
    }
    fn suffix_call_uses_preview_unsafe_callee(&self, _stmt: &PreHirStmt) -> Option<String> {
        None
    }
    fn trace_suffix_unknown_call_provenance(&self, _stmt_idx: usize, _stmt: &PreHirStmt) {}
    fn call_effect_summary_for_target(
        &self,
        _target: &str,
    ) -> Option<fission_midend_core::ir::NirCallEffectSummary> {
        None
    }
    fn suffix_call_provenance_facts(
        &self,
        _target: &str,
        _target_addr: Option<u64>,
    ) -> crate::guarded_tail::suffix_window::SuffixCallProvenanceFacts {
        crate::guarded_tail::suffix_window::SuffixCallProvenanceFacts::default()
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
        _evidence: fission_midend_core::ir::UnsupportedControlEvidence,
        _target_expr: Option<PreHirExpr>,
    ) -> PreHirStmt {
        PreHirStmt::Break
    }
}

#[test]
fn rotated_loop_skip_validates_and_tombstones_by_position() {
    // Unrotated sorted order: [1, 2, 5, 6]. Rotated around head 5 -> [5, 6, 1, 2].
    let sorted_body = [5usize, 6, 1, 2];
    let body_pos: crate::HashMap<usize, usize> = sorted_body
        .iter()
        .enumerate()
        .map(|(p, &b)| (b, p))
        .collect();
    let break_indices: HashSet<usize> = [7usize].into_iter().collect();

    // 1. Forward skip across wrap boundary: from block 5 (pos 0) to block 2 (pos 3)
    // must tombstone [5, 6, 1] and advance to pos 3 (`2`). Previously raw `5 <= bi < 2`
    // was empty and missed tombstoning 6 and 1.
    assert!(validate_rotated_loop_skip(0, 2, &body_pos, &break_indices));
    let mut consumed = HashSet::default();
    assert_eq!(
        apply_rotated_loop_skip(&sorted_body, &body_pos, &break_indices, 0, 2, &mut consumed),
        Some(RotatedLoopSkip::AdvanceTo(3))
    );
    assert!(consumed.contains(&5));
    assert!(consumed.contains(&6));
    assert!(consumed.contains(&1));
    assert!(!consumed.contains(&2));

    // 2. Backward skip in rotated order (raw `1 < 5`, rotated `pos 2 > pos 0`)
    // must be rejected so the scanner cannot loop backwards or swallow `2`.
    assert!(!validate_rotated_loop_skip(2, 5, &body_pos, &break_indices));
    let mut consumed_back = HashSet::default();
    assert_eq!(
        apply_rotated_loop_skip(
            &sorted_body,
            &body_pos,
            &break_indices,
            2,
            5,
            &mut consumed_back
        ),
        None
    );
    assert!(consumed_back.is_empty());

    // 3. Break from block 1 (pos 2) must tombstone only the remaining rotated suffix
    // [1, 2], NOT already-visited blocks [5, 6].
    assert!(validate_rotated_loop_skip(2, 7, &body_pos, &break_indices));
    let mut consumed_brk = HashSet::default();
    assert_eq!(
        apply_rotated_loop_skip(
            &sorted_body,
            &body_pos,
            &break_indices,
            2,
            7,
            &mut consumed_brk
        ),
        Some(RotatedLoopSkip::BreakExit)
    );
    assert!(!consumed_brk.contains(&5));
    assert!(!consumed_brk.contains(&6));
    assert!(consumed_brk.contains(&1));
    assert!(consumed_brk.contains(&2));
}

#[test]
fn lower_loop_body_subgraph_rejects_rotated_backward_skip_and_keeps_all_blocks() {
    // Blocks 0..=6 where loop body is {1, 2, 5, 6} starting at head 5, continue=5:
    // rotated order is [5, 6, 1, 2].
    // Block 1 (`pos=2`) jumps to 2 (`pos=3`) or 5 (`pos=0`, raw 5 > 1!).
    // Block 2 (`pos=3`) jumps to 5 (`continue_idx`).
    // Previously `try_lower_if` at block 1 returned skip_to=5, raw `tombstone_range(1, 5)`
    // tombstoned block 2 (`pos=3`), and `pos` rewound to 0. Now backward skip 1->5 is
    // rejected and both block 1 and block 2 lower cleanly in rotated order.
    let succs = vec![
        vec![5],    // 0: preheader -> 5
        vec![2, 5], // 1: cond jump to 5 (back-edge/continue) or fallthrough 2
        vec![5],    // 2: tail -> continue 5
        vec![],     // 3: unused
        vec![],     // 4: unused
        vec![6],    // 5: rotated head -> 6
        vec![1],    // 6: body -> 1
    ];
    let addrs: Vec<u64> = (0..7).map(|i| 0x1000 + (i as u64) * 0x10).collect();
    let stmts: Vec<Vec<PreHirStmt>> = (0..7)
        .map(|i| vec![assign(&format!("b{i}"), u32_const(i as i64))])
        .collect();
    let terms = vec![
        LoweredTerminator::Goto(addrs[5]),
        LoweredTerminator::Cond {
            origin: Default::default(),
            cond: var("cond1"),
            true_target: addrs[2],
            false_target: Some(addrs[5]),
        },
        LoweredTerminator::Goto(addrs[5]),
        LoweredTerminator::Fallthrough(None),
        LoweredTerminator::Fallthrough(None),
        LoweredTerminator::Goto(addrs[6]),
        LoweredTerminator::Goto(addrs[1]),
    ];

    let mut host = MockRotatedLoopHost::new(succs, addrs, stmts, terms);
    let body_set: HashSet<usize> = [1, 2, 5, 6].into_iter().collect();
    let out = lower_loop_body_subgraph(&mut host, &body_set, 5, None, 5, 5)
        .expect("lowering succeeds")
        .expect("body lowered");

    let rendered = format!("{out:?}");
    for b in ["b5", "b6", "b1", "b2"] {
        assert!(
            rendered.contains(b),
            "expected block {b} to be preserved in lowered rotated loop body: {rendered}"
        );
    }
}
#[test]
fn rotated_raw_forward_join_does_not_drop_a_block_outside_the_region() {
    // Body {1, 2, 3, 5, 6} rotated around head 5 -> [5, 6, 1, 2, 3].
    // Block 1 is `if (c1) { b2 }` joining at 5: raw-forward (5 > 1), but
    // backward in rotated order. Block 3 is reached only from 6 and is not
    // part of that region; a raw `[1, 5)` tombstone would swallow it.
    let succs = vec![
        vec![5],    // 0: preheader -> 5
        vec![2, 5], // 1: if (c1) fall into 2, else join at head 5
        vec![5],    // 2: then-arm -> 5
        vec![5],    // 3: other path -> 5
        vec![],     // 4: unused
        vec![6],    // 5: head -> 6
        vec![1, 3], // 6: cond -> 1 or 3
    ];
    let addrs: Vec<u64> = (0..7).map(|i| 0x1000 + (i as u64) * 0x10).collect();
    let stmts: Vec<Vec<PreHirStmt>> = (0..7)
        .map(|i| vec![assign(&format!("b{i}"), u32_const(i as i64))])
        .collect();
    let terms = vec![
        LoweredTerminator::Goto(addrs[5]),
        LoweredTerminator::Cond {
            origin: Default::default(),
            cond: var("c1"),
            true_target: addrs[2],
            false_target: Some(addrs[5]),
        },
        LoweredTerminator::Goto(addrs[5]),
        LoweredTerminator::Goto(addrs[5]),
        LoweredTerminator::Fallthrough(None),
        LoweredTerminator::Goto(addrs[6]),
        LoweredTerminator::Cond {
            origin: Default::default(),
            cond: var("c6"),
            true_target: addrs[1],
            false_target: Some(addrs[3]),
        },
    ];

    let mut host = MockRotatedLoopHost::new(succs, addrs, stmts, terms);
    let body_set: HashSet<usize> = [1, 2, 3, 5, 6].into_iter().collect();
    let out = lower_loop_body_subgraph(&mut host, &body_set, 5, None, 5, 5)
        .expect("lowering succeeds")
        .expect("body lowered");

    let rendered = format!("{out:?}");
    for b in ["b5", "b6", "b1", "b2", "b3"] {
        assert!(
            rendered.contains(&format!("\"{b}\"")),
            "block {b} missing from lowered rotated loop body: {rendered}"
        );
    }
}

fn call_expr(target: &str) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args: Vec::new(),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    }
}

#[test]
fn try_fold_cond_prefix_does_not_drop_call_on_zero_ref() {
    let cond_prefix = vec![assign("t", call_expr("side_effect"))];
    let cond = var("zf");
    let body: Vec<PreHirStmt> = Vec::new();
    assert!(try_fold_cond_prefix(&cond_prefix, &cond, &body).is_none());
}

#[test]
fn try_fold_cond_prefix_does_not_reorder_call_into_short_circuit_or_multi_stmt() {
    let cond_prefix = vec![assign("a", call_expr("f")), assign("b", call_expr("g"))];
    let cond = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(var("b")),
        rhs: Box::new(var("a")),
        ty: NirType::Bool,
    };
    let body: Vec<PreHirStmt> = Vec::new();
    assert!(try_fold_cond_prefix(&cond_prefix, &cond, &body).is_none());

    // Single call pushed into an existing short-circuit cond is also unsafe.
    let single = vec![assign("a", call_expr("f"))];
    let short_cond = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(var("guard")),
        rhs: Box::new(var("a")),
        ty: NirType::Bool,
    };
    assert!(try_fold_cond_prefix(&single, &short_cond, &body).is_none());
}

#[test]
fn try_fold_cond_prefix_preserves_call_load_order_and_local_identity() {
    let load = |ptr| PreHirExpr::Load {
        ptr: Box::new(ptr),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    let compare_with_value = |lhs| PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs: Box::new(lhs),
        rhs: Box::new(var("value")),
        ty: NirType::Bool,
    };
    assert!(
        try_fold_cond_prefix(
            &[assign("value", call_expr("write_through_pointer"))],
            &compare_with_value(load(var("pointer"))),
            &[],
        )
        .is_none()
    );
    assert!(
        try_fold_cond_prefix(
            &[assign("value", load(var("pointer")))],
            &compare_with_value(call_expr("write_through_pointer")),
            &[],
        )
        .is_none()
    );
    assert!(
        try_fold_cond_prefix(
            &[assign("local", u32_const(1))],
            &load(PreHirExpr::AddressOfLocal("local".into())),
            &[],
        )
        .is_none()
    );
}

#[test]
fn try_lower_while_does_not_fold_cond_prefix_when_var_is_live_after_exit() {
    // CFG:
    //   0 (head): eax = *p; if (eax == 0) goto 2 (exit) else goto 1 (body)
    //   1 (body): work = 1; goto 0 (head)
    //   2 (exit): return eax
    let addrs = vec![0x4000, 0x4010, 0x4020];
    let succs = vec![vec![1, 2], vec![0], vec![]];
    let load_p = PreHirExpr::Load {
        ptr: Box::new(var("p")),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    let stmts = vec![
        vec![assign("eax", load_p)],
        vec![assign("work", u32_const(1))],
        vec![],
    ];
    let terms = vec![
        LoweredTerminator::Cond {
            cond: eq_expr(var("eax"), u32_const(0)),
            true_target: addrs[2],
            false_target: Some(addrs[1]),
            origin: Default::default(),
        },
        LoweredTerminator::Goto(addrs[0]),
        LoweredTerminator::Return(Some(var("eax")), Default::default()),
    ];
    let mut host = MockRotatedLoopHost::new(succs, addrs, stmts, terms);
    host.set_loop_bodies(vec![crate::loop_analysis::LoopBody {
        head: 0,
        tails: vec![1],
        body: vec![0, 1],
        exit_idx: Some(2),
        all_exits: vec![2],
    }]);

    let (stmt, exit_idx) = try_lower_while(&mut host, 0)
        .expect("lowering succeeds")
        .expect("while lowered conservatively");
    assert_eq!(exit_idx, 2);
    // Must emit `while (true) { eax = *p; if (...) break; work = 1; }` rather
    // than folding `eax = *p` into the loop condition and dropping `eax` at exit.
    let PreHirStmt::While { cond, body, .. } = stmt else {
        panic!("expected While, got {stmt:?}");
    };
    assert_eq!(cond, PreHirExpr::Const(1, NirType::Bool));
    assert!(matches!(
        body.first(),
        Some(PreHirStmt::Assign { lhs: PreHirLValue::Var(n), .. }) if n == "eax"
    ));
}

fn clean_for_host() -> MockRotatedLoopHost {
    // 0: i = 0; goto 1
    // 1: head (pure) if (i < 10) goto 2 else goto 4
    // 2: body = 1; goto 3
    // 3: i = i + 1; goto 1
    // 4: return 0
    let addrs = vec![0x5000, 0x5010, 0x5020, 0x5030, 0x5040];
    let succs = vec![vec![1], vec![2, 4], vec![3], vec![1], vec![]];
    let stmts = vec![
        vec![assign("i", u32_const(0))],
        vec![],
        vec![assign("body_hit", u32_const(1))],
        vec![assign(
            "i",
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(var("i")),
                rhs: Box::new(u32_const(1)),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
        )],
        vec![],
    ];
    let cond = PreHirExpr::Binary {
        op: PreHirBinaryOp::Lt,
        lhs: Box::new(var("i")),
        rhs: Box::new(u32_const(10)),
        ty: NirType::Bool,
    };
    let terms = vec![
        LoweredTerminator::Goto(addrs[1]),
        LoweredTerminator::Cond {
            cond,
            true_target: addrs[2],
            false_target: Some(addrs[4]),
            origin: Default::default(),
        },
        LoweredTerminator::Goto(addrs[3]),
        LoweredTerminator::Goto(addrs[1]),
        LoweredTerminator::Return(Some(u32_const(0)), Default::default()),
    ];
    let mut host = MockRotatedLoopHost::new(succs, addrs, stmts, terms);
    host.head_pure[1] = true;
    host.set_loop_bodies(vec![crate::loop_analysis::LoopBody {
        head: 1,
        tails: vec![3],
        body: vec![1, 2, 3],
        exit_idx: Some(4),
        all_exits: vec![4],
    }]);
    host
}

#[test]
fn try_lower_for_rejects_conditional_latch_branching_or_targeted_init_and_live_head_def() {
    // Positive control: clean for loop succeeds.
    let mut clean = clean_for_host();
    let lowered = try_lower_for(&mut clean, 1).expect("clean for succeeds");
    assert!(matches!(lowered, Some((PreHirStmt::For { .. }, 4))));

    // 1. Conditional latch (latch has 2 successors [1, 4] and Cond terminator) is rejected.
    let mut cond_latch = clean_for_host();
    let latch_cond = PreHirExpr::Var("cont".to_string());
    cond_latch.successors = vec![vec![1], vec![2, 4], vec![3], vec![1, 4], vec![]];
    cond_latch.terminators[3] = LoweredTerminator::Cond {
        cond: latch_cond,
        true_target: cond_latch.block_addrs[1],
        false_target: Some(cond_latch.block_addrs[4]),
        origin: Default::default(),
    };
    cond_latch.predecessors[4].push(3);
    cond_latch.refresh_cfg_fact_cache();
    cond_latch.dom_tree = cond_latch.cfg_facts.dominators().clone();
    assert!(try_lower_for(&mut cond_latch, 1).unwrap().is_none());

    // 2. Branching init (init has Cond out to head & exit) is rejected.
    let mut branch_init = clean_for_host();
    branch_init.successors[0] = vec![1, 4];
    branch_init.predecessors[4].push(0);
    branch_init.terminators[0] = LoweredTerminator::Cond {
        cond: var("init_ok"),
        true_target: branch_init.block_addrs[1],
        false_target: Some(branch_init.block_addrs[4]),
        origin: Default::default(),
    };
    branch_init.refresh_cfg_fact_cache();
    branch_init.dom_tree = branch_init.cfg_facts.dominators().clone();
    assert!(try_lower_for(&mut branch_init, 1).unwrap().is_none());

    // 3. Targeted init (block before init branches into init, or external jump into init) is rejected.
    let addrs6 = vec![0x5000, 0x5010, 0x5020, 0x5030, 0x5040, 0x5050];
    let succs6 = vec![vec![1, 5], vec![2], vec![3, 5], vec![4], vec![2], vec![]];
    let stmts6 = vec![
        vec![],
        vec![assign("i", u32_const(0))],
        vec![],
        vec![assign("b", u32_const(1))],
        vec![assign("i", var("i"))],
        vec![],
    ];
    let terms6 = vec![
        LoweredTerminator::Cond {
            cond: var("c0"),
            true_target: addrs6[1],
            false_target: Some(addrs6[5]),
            origin: Default::default(),
        },
        LoweredTerminator::Goto(addrs6[2]),
        LoweredTerminator::Cond {
            cond: var("c2"),
            true_target: addrs6[3],
            false_target: Some(addrs6[5]),
            origin: Default::default(),
        },
        LoweredTerminator::Goto(addrs6[4]),
        LoweredTerminator::Goto(addrs6[2]),
        LoweredTerminator::Return(Some(u32_const(0)), Default::default()),
    ];
    let mut targeted_init = MockRotatedLoopHost::new(succs6, addrs6, stmts6, terms6);
    targeted_init.head_pure[2] = true;
    targeted_init.set_loop_bodies(vec![crate::loop_analysis::LoopBody {
        head: 2,
        tails: vec![4],
        body: vec![2, 3, 4],
        exit_idx: Some(5),
        all_exits: vec![5],
    }]);
    assert!(try_lower_for(&mut targeted_init, 2).unwrap().is_none());

    // 4. Head defines a variable live in exit -> rejected.
    let mut live_head_exit = clean_for_host();
    live_head_exit.stmts[1] = vec![assign("h_val", u32_const(7))];
    live_head_exit.terminators[4] =
        LoweredTerminator::Return(Some(var("h_val")), Default::default());
    assert!(try_lower_for(&mut live_head_exit, 1).unwrap().is_none());

    // 5. Head defines a variable live in body -> rejected.
    let mut live_head_body = clean_for_host();
    live_head_body.stmts[1] = vec![assign("h_val", u32_const(7))];
    live_head_body.stmts[2] = vec![assign("body_hit", var("h_val"))];
    assert!(try_lower_for(&mut live_head_body, 1).unwrap().is_none());

    // 6. Head defines a variable referenced directly by `while_cond` -> rejected.
    let mut live_head_cond = clean_for_host();
    live_head_cond.stmts[1] = vec![assign("h_val", u32_const(7))];
    live_head_cond.terminators[1] = LoweredTerminator::Cond {
        cond: eq_expr(var("i"), var("h_val")),
        true_target: live_head_cond.block_addrs[2],
        false_target: Some(live_head_cond.block_addrs[4]),
        origin: Default::default(),
    };
    assert!(try_lower_for(&mut live_head_cond, 1).unwrap().is_none());
}

/// `0: eax = *p; if (eax == 0) goto 3; 1: if (c) goto 2; goto 0;
/// 2: return eax; 3: return 0`. Block 2 is a side exit of the body that
/// reads the prefix variable; block 3, the head's exit, does not.
fn side_exit_reads_prefix_host() -> MockRotatedLoopHost {
    let addrs = vec![0x4000, 0x4010, 0x4020, 0x4030];
    let succs = vec![vec![1, 3], vec![2, 0], vec![], vec![]];
    let load_p = PreHirExpr::Load {
        ptr: Box::new(var("p")),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    let stmts = vec![vec![assign("eax", load_p)], vec![], vec![], vec![]];
    let terms = vec![
        LoweredTerminator::Cond {
            cond: eq_expr(var("eax"), u32_const(0)),
            true_target: addrs[3],
            false_target: Some(addrs[1]),
            origin: Default::default(),
        },
        LoweredTerminator::Cond {
            cond: var("c"),
            true_target: addrs[2],
            false_target: Some(addrs[0]),
            origin: Default::default(),
        },
        LoweredTerminator::Return(Some(var("eax")), Default::default()),
        LoweredTerminator::Return(Some(u32_const(0)), Default::default()),
    ];
    let mut host = MockRotatedLoopHost::new(succs, addrs, stmts, terms);
    host.set_loop_bodies(vec![crate::loop_analysis::LoopBody {
        head: 0,
        tails: vec![1],
        body: vec![0, 1],
        exit_idx: Some(3),
        all_exits: vec![2, 3],
    }]);
    host
}

#[test]
fn try_lower_while_keeps_cond_prefix_read_by_a_side_exit() {
    let mut host = side_exit_reads_prefix_host();
    let (stmt, exit_idx) = try_lower_while(&mut host, 0)
        .expect("lowering succeeds")
        .expect("while lowered");
    assert_eq!(exit_idx, 3);
    let PreHirStmt::While { cond, body, .. } = stmt else {
        panic!("expected While, got {stmt:?}");
    };
    // Folding would drop `eax = *p`, and the side exit returns `eax`.
    assert_eq!(cond, PreHirExpr::Const(1, NirType::Bool));
    assert!(matches!(
        body.first(),
        Some(PreHirStmt::Assign { lhs: PreHirLValue::Var(n), .. }) if n == "eax"
    ));
}

#[test]
fn try_lower_while_folds_cond_prefix_dead_on_every_exit() {
    // Positive control for the side-exit test: once block 2 no longer
    // reads `eax`, the prefix folds into the condition.
    let mut host = side_exit_reads_prefix_host();
    host.terminators[2] = LoweredTerminator::Return(Some(u32_const(1)), Default::default());
    let (stmt, _) = try_lower_while(&mut host, 0)
        .expect("lowering succeeds")
        .expect("while lowered");
    let PreHirStmt::While { cond, .. } = stmt else {
        panic!("expected While, got {stmt:?}");
    };
    assert_ne!(cond, PreHirExpr::Const(1, NirType::Bool));
}

#[test]
fn loop_liveness_walk_keeps_no_lowering() {
    // The walk lowers the exit blocks it inspects. Lowering mints names
    // and bindings, so none of it may survive the query: the while
    // lowering itself never lowers blocks 2 and 3.
    let mut host = side_exit_reads_prefix_host();
    host.terminators[2] = LoweredTerminator::Return(Some(u32_const(1)), Default::default());
    try_lower_while(&mut host, 0)
        .expect("lowering succeeds")
        .expect("while lowered");
    let leaked: Vec<_> = host
        .kept_lowerings
        .iter()
        .filter(|(block, _)| *block >= 2)
        .collect();
    assert!(leaked.is_empty(), "walk kept lowerings: {leaked:?}");

    // The for-loop checks lower the head's dropped statements and the
    // init and latch terminators only to inspect them.
    let mut for_host = clean_for_host();
    for_host.stmts[1] = vec![assign("h_val", u32_const(7))];
    assert!(matches!(
        try_lower_for(&mut for_host, 1).expect("lowering succeeds"),
        Some((PreHirStmt::For { .. }, 4))
    ));
    for unexpected in [
        (1, "stmts"),
        (0, "term"),
        (3, "term"),
        (4, "stmts"),
        (4, "term"),
    ] {
        assert!(
            !for_host.kept_lowerings.contains(&unexpected),
            "for checks kept {unexpected:?}: {:?}",
            for_host.kept_lowerings
        );
    }
}

#[test]
fn try_lower_for_rejects_virtual_edges_at_init_or_latch() {
    // Positive control.
    assert!(try_lower_for(&mut clean_for_host(), 1).unwrap().is_some());

    // A FAS virtual edge out of the init block: init does not simply
    // fall into the head, so it cannot become the `for` initializer.
    let mut init_out = clean_for_host();
    init_out.fas_virtual_edges = vec![(0, 4)];
    assert!(try_lower_for(&mut init_out, 1).unwrap().is_none());

    // A FAS virtual edge into the init block: absorbing init into the
    // header would orphan that edge.
    let mut init_in = clean_for_host();
    init_in.fas_virtual_edges = vec![(2, 0)];
    assert!(try_lower_for(&mut init_in, 1).unwrap().is_none());

    // A FAS virtual edge out of the latch: the update is not followed
    // only by the back edge.
    let mut latch_out = clean_for_host();
    latch_out.fas_virtual_edges = vec![(3, 4)];
    assert!(try_lower_for(&mut latch_out, 1).unwrap().is_none());
}

/// `[0: pred] -> [init] -> [head] <-> body/latch, head -> exit`, laid out
/// in the order `order` gives (a list of the six roles' positions).
fn for_host_with_init_pred(layout: [usize; 6]) -> MockRotatedLoopHost {
    // Roles: 0 entry, 1 pred, 2 init, 3 head, 4 body, 5 latch; the exit
    // is wherever `layout` leaves the remaining index (always 6).
    let [entry, pred, init, head, body, latch] = layout;
    let exit = 6;
    let n = 7;
    let addrs: Vec<u64> = (0..n as u64).map(|i| 0x6000 + 0x10 * i).collect();
    let mut succs = vec![Vec::new(); n];
    let mut stmts = vec![Vec::new(); n];
    let mut terms = vec![LoweredTerminator::Return(None, Default::default()); n];
    succs[entry] = vec![pred, exit];
    terms[entry] = LoweredTerminator::Cond {
        cond: var("c0"),
        true_target: addrs[pred],
        false_target: Some(addrs[exit]),
        origin: Default::default(),
    };
    succs[pred] = vec![init];
    terms[pred] = LoweredTerminator::Goto(addrs[init]);
    succs[init] = vec![head];
    stmts[init] = vec![assign("i", u32_const(0))];
    terms[init] = LoweredTerminator::Goto(addrs[head]);
    succs[head] = vec![body, exit];
    terms[head] = LoweredTerminator::Cond {
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(var("i")),
            rhs: Box::new(u32_const(10)),
            ty: NirType::Bool,
        },
        true_target: addrs[body],
        false_target: Some(addrs[exit]),
        origin: Default::default(),
    };
    succs[body] = vec![latch];
    stmts[body] = vec![assign("body_hit", u32_const(1))];
    terms[body] = LoweredTerminator::Goto(addrs[latch]);
    succs[latch] = vec![head];
    stmts[latch] = vec![assign("i", var("i"))];
    terms[latch] = LoweredTerminator::Goto(addrs[head]);
    let mut host = MockRotatedLoopHost::new(succs, addrs, stmts, terms);
    host.head_pure[head] = true;
    host.set_loop_bodies(vec![crate::loop_analysis::LoopBody {
        head,
        tails: vec![latch],
        body: vec![head, body, latch],
        exit_idx: Some(exit),
        all_exits: vec![exit],
    }]);
    host
}

#[test]
fn try_lower_for_absorbs_init_only_between_its_fallthrough_pred_and_head() {
    // Positive control: pred, init and head are adjacent.
    let mut adjacent = for_host_with_init_pred([0, 1, 2, 3, 4, 5]);
    assert!(matches!(
        try_lower_for(&mut adjacent, 3).unwrap(),
        Some((PreHirStmt::For { .. }, 6))
    ));

    // The pred jumps to init from elsewhere (block 2 sits between them):
    // the `for` that absorbs init would leave the pred's jump without a
    // target.
    let mut pred_jumps = for_host_with_init_pred([0, 1, 3, 4, 5, 2]);
    assert!(try_lower_for(&mut pred_jumps, 4).unwrap().is_none());

    // Init is not laid out right before the head.
    let mut init_apart = for_host_with_init_pred([0, 1, 2, 4, 5, 3]);
    assert!(try_lower_for(&mut init_apart, 4).unwrap().is_none());
}

fn unsupported_exit(
    surface: fission_midend_core::ir::IndirectControlSurface,
    target_expr: Option<PreHirExpr>,
) -> LoweredTerminator {
    LoweredTerminator::Unsupported {
        evidence: fission_midend_core::ir::UnsupportedControlEvidence {
            opcode: "BranchInd".to_string(),
            source_block: Some(0x4030),
            target_expr: None,
            successor_targets: Vec::new(),
            failure_family: fission_midend_core::ir::UnsupportedControlFamily::ExternalTarget,
            surface,
            confidence: 0,
        },
        target_expr,
    }
}

#[test]
fn cond_prefix_fold_reads_only_tail_call_arguments_past_an_unsupported_exit() {
    use fission_midend_core::ir::IndirectControlSurface;
    // The side exit (block 2) no longer reads `eax`; the head's exit
    // (block 3) ends in an unsupported transfer.
    let folds = |exit: LoweredTerminator| {
        let mut host = side_exit_reads_prefix_host();
        host.terminators[2] = LoweredTerminator::Return(Some(u32_const(1)), Default::default());
        host.terminators[3] = exit;
        let (stmt, _) = try_lower_while(&mut host, 0)
            .expect("lowering succeeds")
            .expect("while lowered");
        let PreHirStmt::While { cond, .. } = stmt else {
            panic!("expected While, got {stmt:?}");
        };
        cond != PreHirExpr::Const(1, NirType::Bool)
    };
    let tail_call = |args| PreHirExpr::Call {
        origin: None,
        target: "callee".to_string(),
        args,
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    // A recovered tail call leaves the function; its arguments are all
    // it carries, and they do not read `eax`.
    assert!(folds(unsupported_exit(
        IndirectControlSurface::BranchInd,
        Some(tail_call(vec![var("edi")])),
    )));
    // ... unless an argument is `eax`.
    assert!(!folds(unsupported_exit(
        IndirectControlSurface::BranchInd,
        Some(tail_call(vec![var("eax")])),
    )));
    // An indirect jump with unknown targets may land anywhere.
    assert!(!folds(unsupported_exit(
        IndirectControlSurface::BranchInd,
        Some(var("rcx")),
    )));
    assert!(!folds(unsupported_exit(
        IndirectControlSurface::DispatcherLike,
        Some(tail_call(Vec::new())),
    )));
}

#[test]
fn try_fold_cond_prefix_skips_identity_but_keeps_self_updates() {
    let load_p = PreHirExpr::Load {
        ptr: Box::new(var("p")),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    // `x = x` is a no-op: it never blocks the fold.
    let folded = try_fold_cond_prefix(
        &[assign("t", load_p.clone()), assign("x", var("x"))],
        &eq_expr(var("t"), var("x")),
        &[],
    )
    .expect("identity assignment folds");
    assert_eq!(folded, eq_expr(load_p, var("x")));

    // `x = x + 1` feeds the next iteration's head: dropping it would
    // re-test the same `x` forever.
    let incremented = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(var("x")),
        rhs: Box::new(u32_const(1)),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    };
    assert!(
        try_fold_cond_prefix(
            &[assign("x", incremented)],
            &eq_expr(var("x"), u32_const(10)),
            &[],
        )
        .is_none()
    );
}

#[test]
fn try_fold_cond_prefix_treats_flag_intrinsics_as_pure() {
    // `cmp a, b` leaves a dead overflow flag computed by a pure
    // intrinsic; it neither writes nor reads memory, so it folds away
    // like any other dead byproduct.
    let mut sborrow = call_expr("__sborrow");
    if let PreHirExpr::Call { args, .. } = &mut sborrow {
        *args = vec![var("a"), var("b")];
    }
    let folded = try_fold_cond_prefix(
        &[
            assign("zf", eq_expr(var("a"), var("b"))),
            assign("of", sborrow.clone()),
        ],
        &var("zf"),
        &[],
    )
    .expect("pure intrinsic prefix folds");
    assert_eq!(folded, eq_expr(var("a"), var("b")));
    // Used by the condition, it is substituted in.
    assert_eq!(
        try_fold_cond_prefix(&[assign("of", sborrow.clone())], &var("of"), &[]),
        Some(sborrow)
    );
    // Any other call still blocks the fold.
    assert!(try_fold_cond_prefix(&[assign("of", call_expr("helper"))], &var("zf"), &[]).is_none());
}

fn add_one(name: &str) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(var(name)),
        rhs: Box::new(u32_const(1)),
        ty: NirType::Int {
            bits: 32,
            signed: false,
        },
    }
}

#[test]
fn try_fold_cond_prefix_keeps_updates_through_a_temporary() {
    // `ecx = eax + 1; eax = ecx; if (ecx == 10)`: folding gives
    // `eax + 1 == 10` and drops `eax = ecx`, so the next iteration
    // re-tests the same `eax`.
    assert_eq!(
        try_fold_cond_prefix(
            &[assign("ecx", add_one("eax")), assign("eax", var("ecx"))],
            &eq_expr(var("ecx"), u32_const(10)),
            &[],
        ),
        None
    );
    // The same chain with the condition on the updated variable.
    assert_eq!(
        try_fold_cond_prefix(
            &[assign("t", add_one("x")), assign("x", var("t"))],
            &eq_expr(var("x"), u32_const(10)),
            &[],
        ),
        None
    );
    // `t = y; y = x; if (t)`: folding gives `y` and drops `y = x`.
    assert_eq!(
        try_fold_cond_prefix(
            &[assign("t", var("y")), assign("y", var("x"))],
            &var("t"),
            &[],
        ),
        None
    );
    // Positive control: a temporary that is not written back folds.
    assert_eq!(
        try_fold_cond_prefix(
            &[assign("ecx", add_one("eax")), assign("edx", var("ecx"))],
            &eq_expr(var("edx"), u32_const(10)),
            &[],
        ),
        Some(eq_expr(add_one("eax"), u32_const(10)))
    );
}

#[test]
fn try_lower_while_keeps_an_increment_through_a_temporary() {
    // 0: ecx = eax + 1; eax = ecx; if (ecx == 10) goto 2
    // 1: work = 1; goto 0
    // 2: return 0
    let addrs = vec![0x7000, 0x7010, 0x7020];
    let succs = vec![vec![2, 1], vec![0], vec![]];
    let stmts = vec![
        vec![assign("ecx", add_one("eax")), assign("eax", var("ecx"))],
        vec![assign("work", u32_const(1))],
        vec![],
    ];
    let terms = vec![
        LoweredTerminator::Cond {
            cond: eq_expr(var("ecx"), u32_const(10)),
            true_target: addrs[2],
            false_target: Some(addrs[1]),
            origin: Default::default(),
        },
        LoweredTerminator::Goto(addrs[0]),
        LoweredTerminator::Return(Some(u32_const(0)), Default::default()),
    ];
    let mut host = MockRotatedLoopHost::new(succs, addrs, stmts, terms);
    host.set_loop_bodies(vec![crate::loop_analysis::LoopBody {
        head: 0,
        tails: vec![1],
        body: vec![0, 1],
        exit_idx: Some(2),
        all_exits: vec![2],
    }]);
    let (stmt, exit_idx) = try_lower_while(&mut host, 0)
        .expect("lowering succeeds")
        .expect("while lowered");
    assert_eq!(exit_idx, 2);
    let PreHirStmt::While { cond, body, .. } = stmt else {
        panic!("expected While, got {stmt:?}");
    };
    // The increment stays in the loop: `while (1) { ecx = eax + 1;
    // eax = ecx; if (ecx == 10) break; work = 1; }`.
    assert_eq!(cond, PreHirExpr::Const(1, NirType::Bool));
    assert!(
        body.iter().any(|stmt| matches!(
            stmt,
            PreHirStmt::Assign { lhs: PreHirLValue::Var(n), .. } if n == "eax"
        )),
        "increment dropped: {body:?}"
    );
}

#[test]
fn try_lower_for_requires_init_and_latch_to_jump_only_to_the_head() {
    // `clean_for_host`: 0 init, 1 head, 2 body, 3 latch, 4 exit.
    let both_arms_to_head = |host: &MockRotatedLoopHost| LoweredTerminator::Cond {
        cond: var("c"),
        true_target: host.block_addrs[1],
        false_target: Some(host.block_addrs[1]),
        origin: Default::default(),
    };
    assert!(try_lower_for(&mut clean_for_host(), 1).unwrap().is_some());

    // Init has a second CFG successor although its lowered terminator
    // is a plain jump to the head (a lowering that simplified a branch
    // away): the other edge would be orphaned.
    let mut init_succ = clean_for_host();
    init_succ.successors[0] = vec![1, 4];
    assert!(try_lower_for(&mut init_succ, 1).unwrap().is_none());

    // Init's only CFG successor is the head, but its terminator is not a
    // plain jump there: the `for` header cannot carry that branch.
    let mut init_term = clean_for_host();
    init_term.terminators[0] = both_arms_to_head(&init_term);
    assert!(try_lower_for(&mut init_term, 1).unwrap().is_none());

    // The same two halves for the latch.
    let mut latch_succ = clean_for_host();
    latch_succ.successors[3] = vec![1, 4];
    assert!(try_lower_for(&mut latch_succ, 1).unwrap().is_none());

    let mut latch_term = clean_for_host();
    latch_term.terminators[3] = both_arms_to_head(&latch_term);
    assert!(try_lower_for(&mut latch_term, 1).unwrap().is_none());
}

#[test]
fn loop_liveness_walk_declines_on_a_failed_lowering() {
    // Block 3 (the head's exit) cannot be lowered: its reads are
    // unknown, so the walk answers "live" instead of an error. (A
    // fast-path error in `try_lower_while` only falls back to the
    // subgraph lowering; in `try_lower_for` it fails the region.)
    let mut host = side_exit_reads_prefix_host();
    host.failing_lowerings = vec![(3, "term")];
    assert!(
        any_var_read_before_write_from(&mut host, &[3], &["eax"])
            .expect("a failed lowering must not fail the walk")
    );
    host.failing_lowerings = vec![(3, "stmts")];
    assert!(
        any_var_read_before_write_from(&mut host, &[3], &["eax"])
            .expect("a failed lowering must not fail the walk")
    );
    // Positive control: block 3 lowers and does not read `eax`.
    host.failing_lowerings.clear();
    assert!(!any_var_read_before_write_from(&mut host, &[3], &["eax"]).unwrap());

    // The for-loop probes: a failed init or latch terminator, or a
    // failed head statement lowering, rejects the candidate.
    for failing in [(0, "term"), (3, "term"), (1, "stmts")] {
        let mut for_host = clean_for_host();
        for_host.failing_lowerings = vec![failing];
        assert!(
            try_lower_for(&mut for_host, 1)
                .unwrap_or_else(|err| panic!("{failing:?} failed the lowering: {err:?}"))
                .is_none(),
            "{failing:?}"
        );
    }
}
