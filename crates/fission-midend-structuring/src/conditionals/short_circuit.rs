//! Short-circuit and/or conditional-chain free functions.

use super::{
    fold_prefix_into_cond, is_trivial_structuring_stmt, log_short_circuit_cache,
    shared_forward_linear_exit,
};
use crate::host::StructuringHost;
use crate::linear_types::{LinearExit, LoweredTerminator, structuring_diag_enabled};
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_prehir::util::{fold_logical_chain, negate_expr, simplify_logical_expr};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirStmt};

/// Fold `prefix` into `cond` only when every assigned variable is read solely
/// inside `cond` and never read along any successor path out of `block_idx`.
fn fold_checked_condition_prefix(
    host: &mut impl StructuringHost,
    block_idx: usize,
    prefix: &[PreHirStmt],
    cond: PreHirExpr,
) -> Result<Option<PreHirExpr>, MlilPreviewError> {
    if prefix.is_empty() {
        return Ok(Some(cond));
    }
    let Some(folded) = fold_prefix_into_cond(prefix, &cond) else {
        host.bump_condition_fold_rejected_side_effect();
        return Ok(None);
    };
    let prefix_unread = host.lower_observed(|observed| {
        crate::switch::assignments_go_unread(observed, block_idx, prefix)
    })?;
    if !prefix_unread {
        host.bump_condition_fold_rejected_side_effect();
        return Ok(None);
    }
    Ok(Some(folded))
}

struct FirstShortCircuitBlock {
    prefix: Vec<PreHirStmt>,
    cond: PreHirExpr,
    origin: fission_midend_core::ir::StmtOrigin,
    next_idx: usize,
    target_idx: usize,
}

fn prepare_first_short_circuit_block(
    host: &mut impl StructuringHost,
    idx: usize,
    _reject_bumps: usize,
) -> Result<Option<FirstShortCircuitBlock>, MlilPreviewError> {
    // The entry block's own statements always run unconditionally before
    // `cond` and are emitted verbatim in front of the folded `if` by
    // `wrap_first_prefix`. Only subsequent chain blocks run conditionally and
    // must be restricted to pure prefix expressions.
    let prefix = host.lower_block_stmts(idx)?;
    let LoweredTerminator::Cond {
        cond,
        true_target,
        false_target,
        origin,
    } = host.lower_block_terminator(idx)?
    else {
        return Ok(None);
    };
    let Some(next_idx) = host.fallthrough_index(idx) else {
        return Ok(None);
    };
    if false_target != Some(host.block_target_key(next_idx)) {
        return Ok(None);
    }
    let Some(target_idx) = host
        .find_block_index_by_address(true_target)
        .filter(|target_idx| *target_idx > idx)
    else {
        return Ok(None);
    };
    Ok(Some(FirstShortCircuitBlock {
        prefix,
        cond,
        origin,
        next_idx,
        target_idx,
    }))
}

fn wrap_first_prefix(
    first_prefix: Vec<PreHirStmt>,
    stmt: PreHirStmt,
    skip_to: usize,
) -> (PreHirStmt, usize) {
    if first_prefix.is_empty() {
        (stmt, skip_to)
    } else {
        let mut wrapped = first_prefix;
        wrapped.push(stmt);
        (PreHirStmt::Block(std::rc::Rc::new(wrapped)), skip_to)
    }
}

/// Dispatch short-circuit or / and-else / and patterns at `idx`.
pub fn try_lower_short_circuit_if(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    // Speculative short-circuit probes call `lower_block_stmts` /
    // `lower_block_terminator` on successor blocks; isolate them so a declined
    // chain cannot perturb the host's materialization or merge state.
    host.lower_isolated(|isolated| {
        let Some(first) = prepare_first_short_circuit_block(isolated, idx, 3)? else {
            return Ok(None);
        };
        if let Some(lowered) = try_lower_short_circuit_or_with_first(isolated, idx, first)? {
            return Ok(Some(lowered));
        }
        if let Some(lowered) = try_lower_short_circuit_and_else(isolated, idx)? {
            return Ok(Some(lowered));
        }
        if let Some(lowered) = try_lower_short_circuit_and(isolated, idx)? {
            return Ok(Some(lowered));
        }
        Ok(None)
    })
}

/// Chain of `if (!c0) goto join; if (!c1) goto join; ... body` → `if (c0 && c1 && ...) body`.
pub fn try_lower_short_circuit_and(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let diag = structuring_diag_enabled();
    let mut conds = Vec::new();
    let mut chain_origin = fission_midend_core::ir::StmtOrigin::NONE;
    let mut current_idx = idx;
    let mut join_idx: Option<usize> = None;
    let mut first_prefix: Vec<PreHirStmt> = Vec::new();

    loop {
        let cond_prefix = host.lower_block_stmts(current_idx)?;
        let mut chain_prefix: Vec<PreHirStmt> = Vec::new();
        if current_idx == idx {
            first_prefix = cond_prefix;
        } else if !cond_prefix.is_empty() {
            // Not automatically fatal: statements that only define this
            // block's own condition fold back into it (see
            // `fold_prefix_into_cond`). Anything else really does have to run
            // between the tests, and cannot be hoisted above them.
            if !cond_prefix.iter().all(is_trivial_structuring_stmt) {
                host.bump_condition_fold_rejected_side_effect();
                return Ok(None);
            }
            chain_prefix = cond_prefix;
        }

        let Some(next_idx) = host.fallthrough_index(current_idx) else {
            return Ok(None);
        };
        let LoweredTerminator::Cond {
            cond,
            true_target,
            false_target,
            origin,
        } = host.lower_block_terminator(current_idx)?
        else {
            return Ok(None);
        };
        chain_origin = chain_origin.or(origin);
        let Some(cond) = fold_checked_condition_prefix(host, current_idx, &chain_prefix, cond)?
        else {
            return Ok(None);
        };
        if false_target != Some(host.block_target_key(next_idx)) {
            return Ok(None);
        }
        let Some(current_join_idx) = host
            .find_block_index_by_address(true_target)
            .filter(|join_idx| *join_idx > current_idx)
        else {
            return Ok(None);
        };
        if let Some(join_idx) = join_idx {
            if join_idx != current_join_idx {
                return Ok(None);
            }
        } else {
            join_idx = Some(current_join_idx);
        }
        conds.push(negate_expr(cond));

        let next_is_conditional = matches!(
            host.lower_block_terminator(next_idx)?,
            LoweredTerminator::Cond { .. }
        );
        if next_is_conditional {
            current_idx = next_idx;
            continue;
        }

        if conds.len() < 2 {
            return Ok(None);
        }
        let Some(join_idx) = join_idx else {
            return Ok(None);
        };
        log_short_circuit_cache(host, diag, "and", next_idx, LinearExit::Join(join_idx));
        let Some((then_body, skip_to)) =
            host.lower_linear_body(next_idx, LinearExit::Join(join_idx))?
        else {
            return Ok(None);
        };

        host.bump_condition_fold_and(conds.len() - 1);

        let stmt = PreHirStmt::If {
            origin: chain_origin,
            cond: simplify_logical_expr(fold_logical_chain(conds, PreHirBinaryOp::LogicalAnd)),
            then_body,
            else_body: std::rc::Rc::new(Vec::new()),
        };

        return Ok(Some(wrap_first_prefix(first_prefix, stmt, skip_to)));
    }
}

/// Short-circuit and with a non-empty else arm.
pub fn try_lower_short_circuit_and_else(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let diag = structuring_diag_enabled();
    let mut conds = Vec::new();
    let mut chain_origin = fission_midend_core::ir::StmtOrigin::NONE;
    let mut current_idx = idx;
    let mut else_idx: Option<usize> = None;
    let mut first_prefix: Vec<PreHirStmt> = Vec::new();

    loop {
        let cond_prefix = host.lower_block_stmts(current_idx)?;
        let mut chain_prefix: Vec<PreHirStmt> = Vec::new();
        if current_idx == idx {
            first_prefix = cond_prefix;
        } else if !cond_prefix.is_empty() {
            if !cond_prefix.iter().all(is_trivial_structuring_stmt) {
                host.bump_condition_fold_rejected_side_effect();
                return Ok(None);
            }
            chain_prefix = cond_prefix;
        }

        let Some(next_idx) = host.fallthrough_index(current_idx) else {
            return Ok(None);
        };
        let LoweredTerminator::Cond {
            cond,
            true_target,
            false_target,
            origin,
        } = host.lower_block_terminator(current_idx)?
        else {
            return Ok(None);
        };
        chain_origin = chain_origin.or(origin);
        let Some(cond) = fold_checked_condition_prefix(host, current_idx, &chain_prefix, cond)?
        else {
            return Ok(None);
        };
        if false_target != Some(host.block_target_key(next_idx)) {
            return Ok(None);
        }
        let Some(current_else_idx) = host.find_block_index_by_address(true_target) else {
            return Ok(None);
        };
        if current_else_idx <= current_idx {
            return Ok(None);
        }
        if let Some(else_idx) = else_idx {
            if else_idx != current_else_idx {
                return Ok(None);
            }
        } else {
            else_idx = Some(current_else_idx);
        }
        conds.push(negate_expr(cond));

        let next_is_conditional = matches!(
            host.lower_block_terminator(next_idx)?,
            LoweredTerminator::Cond { .. }
        );
        if next_is_conditional {
            current_idx = next_idx;
            continue;
        }

        if conds.len() < 2 {
            return Ok(None);
        }
        let Some(else_idx) = else_idx else {
            return Ok(None);
        };
        let then_idx = next_idx;
        let Some(exit) = shared_forward_linear_exit(host, idx, then_idx, else_idx)? else {
            return Ok(None);
        };
        log_short_circuit_cache(host, diag, "and_else", then_idx, exit);
        let Some((then_body, then_skip)) = host.lower_linear_body(then_idx, exit)? else {
            return Ok(None);
        };
        log_short_circuit_cache(host, diag, "and_else", else_idx, exit);
        let Some((else_body, else_skip)) = host.lower_linear_body(else_idx, exit)? else {
            return Ok(None);
        };
        let skip_to = match exit {
            LinearExit::Join(join_idx) => join_idx,
            LinearExit::Return | LinearExit::End => then_skip.max(else_skip),
        };
        host.bump_condition_fold_and(conds.len() - 1);

        let stmt = PreHirStmt::If {
            origin: chain_origin,
            cond: simplify_logical_expr(fold_logical_chain(conds, PreHirBinaryOp::LogicalAnd)),
            then_body,
            else_body,
        };

        return Ok(Some(wrap_first_prefix(first_prefix, stmt, skip_to)));
    }
}

/// Chain of `if (c0) goto body; if (c1) goto body; ...` → `if (c0 || c1 || ...) body`.
pub fn try_lower_short_circuit_or(
    host: &mut impl StructuringHost,
    idx: usize,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let Some(first) = prepare_first_short_circuit_block(host, idx, 1)? else {
        return Ok(None);
    };
    try_lower_short_circuit_or_with_first(host, idx, first)
}

fn try_lower_short_circuit_or_with_first(
    host: &mut impl StructuringHost,
    idx: usize,
    first: FirstShortCircuitBlock,
) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
    let diag = structuring_diag_enabled();
    let origin = first.origin;
    let body_idx = first.target_idx;
    let mut next_idx = first.next_idx;
    let mut conds = vec![first.cond];
    loop {
        let next_term = host.lower_block_terminator(next_idx)?;
        // Never speculatively run `lower_linear_body` over an unresolved
        // indirect branch or switch block: re-lowering it can perturb cached
        // switch recovery state in the host, and it is not a short-circuit arm.
        if matches!(
            next_term,
            LoweredTerminator::Unsupported { .. } | LoweredTerminator::Switch { .. }
        ) {
            return Ok(None);
        }
        let is_conditional_chain = matches!(
            &next_term,
            LoweredTerminator::Cond { true_target, .. }
                if host.find_block_index_by_address(*true_target) == Some(body_idx)
        );
        if !is_conditional_chain {
            let Some(false_entry_idx) =
                finish_or_test(host, next_term, body_idx, next_idx, &mut conds)?
            else {
                return Ok(None);
            };
            if conds.len() == 1
                && let Some(LinearExit::Join(join_idx)) = host.linear_exit(body_idx)?
                && join_idx > idx
                && (false_entry_idx == join_idx
                    || (host.is_trivial_forwarding_block(false_entry_idx, join_idx)
                        && !host.forwarding_block_defines_return_tail_live_in(
                            false_entry_idx,
                            join_idx,
                        )))
            {
                log_short_circuit_cache(
                    host,
                    diag,
                    "or_single_guarded_body",
                    body_idx,
                    LinearExit::Join(join_idx),
                );
                let Some((then_body, skip_to)) =
                    host.lower_linear_body(body_idx, LinearExit::Join(join_idx))?
                else {
                    return Ok(None);
                };

                let stmt = PreHirStmt::If {
                    origin,
                    cond: conds.into_iter().next().unwrap(),
                    then_body,
                    else_body: std::rc::Rc::new(Vec::new()),
                };

                return Ok(Some(wrap_first_prefix(first.prefix, stmt, skip_to)));
            }
            // Only the `or_single_guarded_body` shape above handles a single
            // condition (`conds.len() == 1`); otherwise there is no short-circuit
            // chain here, so defer directly to `try_lower_if_else` / `try_lower_if`
            // without speculatively re-lowering the non-conditional arm.
            if conds.len() < 2 {
                return Ok(None);
            }
            let exit = if let Some(LinearExit::Join(join_idx)) = host.linear_exit(body_idx)?
                && join_idx == false_entry_idx
            {
                LinearExit::Join(join_idx)
            } else if let Some(exit) =
                shared_forward_linear_exit(host, idx, body_idx, false_entry_idx)?
            {
                exit
            } else {
                return Ok(None);
            };
            log_short_circuit_cache(host, diag, "or", false_entry_idx, exit);
            let Some((false_body, false_skip)) = host.lower_linear_body(false_entry_idx, exit)?
            else {
                return Ok(None);
            };
            log_short_circuit_cache(host, diag, "or", body_idx, exit);
            let Some((then_body, then_skip)) = host.lower_linear_body(body_idx, exit)? else {
                return Ok(None);
            };
            let skip_to = match exit {
                LinearExit::Join(join_idx) => join_idx,
                LinearExit::Return | LinearExit::End => then_skip.max(false_skip),
            };

            host.bump_condition_fold_or(conds.len() - 1);
            let stmt = PreHirStmt::If {
                origin,
                cond: simplify_logical_expr(fold_logical_chain(conds, PreHirBinaryOp::LogicalOr)),
                then_body,
                else_body: false_body,
            };

            return Ok(Some(wrap_first_prefix(first.prefix, stmt, skip_to)));
        }

        let next_prefix = host.lower_block_stmts(next_idx)?;
        if !next_prefix.is_empty() && !next_prefix.iter().all(is_trivial_structuring_stmt) {
            host.bump_condition_fold_rejected_side_effect();
            return Ok(None);
        }

        let LoweredTerminator::Cond {
            cond, false_target, ..
        } = next_term
        else {
            return Ok(None);
        };
        let Some(cond) = fold_checked_condition_prefix(host, next_idx, &next_prefix, cond)? else {
            return Ok(None);
        };
        conds.push(cond);
        let Some(chain_next_idx) = host.fallthrough_index(next_idx) else {
            return Ok(None);
        };
        if false_target != Some(host.block_target_key(chain_next_idx)) {
            return Ok(None);
        }
        next_idx = chain_next_idx;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        try_lower_short_circuit_and, try_lower_short_circuit_and_else, try_lower_short_circuit_or,
    };
    use crate::HashSet;
    use crate::cfg_analysis::{CfgFactCache, DomTree};
    use crate::host::StructuringHost;
    use crate::linear_types::{LinearExit, LoweredTerminator};
    use crate::loop_analysis::LoopBody;
    use fission_midend_core::ir::{MlilPreviewError, MlilPreviewOptions, NirType, ResourceUsage};
    use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt};

    struct MockShortCircuitHost {
        successors: Vec<Vec<usize>>,
        predecessors: Vec<Vec<usize>>,
        cfg_facts: CfgFactCache,
        dom_tree: DomTree,
        fas_virtual_edges: Vec<(usize, usize)>,
        irreducible_edges: HashSet<(usize, usize)>,
        virtual_block_map: Vec<usize>,
        loop_bodies: Vec<LoopBody>,
        follow_blocks: Vec<Option<usize>>,
        active_switch_targets: HashSet<usize>,
        options: MlilPreviewOptions,
        work_counter: std::rc::Rc<std::cell::Cell<u64>>,
        resource_usage: std::rc::Rc<ResourceUsage>,
        block_addrs: Vec<u64>,
        stmts: Vec<Vec<PreHirStmt>>,
        terminators: Vec<LoweredTerminator>,
        shared_exits: std::collections::BTreeMap<(usize, usize), LinearExit>,
        rejected_side_effect_bumps: usize,
    }

    impl MockShortCircuitHost {
        fn new(
            block_addrs: Vec<u64>,
            successors: Vec<Vec<usize>>,
            stmts: Vec<Vec<PreHirStmt>>,
            terminators: Vec<LoweredTerminator>,
            shared_exits: std::collections::BTreeMap<(usize, usize), LinearExit>,
        ) -> Self {
            let mut predecessors = vec![Vec::new(); successors.len()];
            for (u, succs) in successors.iter().enumerate() {
                for &v in succs {
                    predecessors[v].push(u);
                }
            }
            let cfg_facts = CfgFactCache::analyze(&successors, &predecessors);
            let dom_tree = cfg_facts.dominators().clone();
            let n = successors.len();
            Self {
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
                options: MlilPreviewOptions::default(),
                work_counter: std::rc::Rc::new(std::cell::Cell::new(0)),
                resource_usage: std::rc::Rc::new(ResourceUsage::default()),
                block_addrs,
                stmts,
                terminators,
                shared_exits,
                rejected_side_effect_bumps: 0,
            }
        }
    }

    impl StructuringHost for MockShortCircuitHost {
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
        fn irreducible_edges(&self) -> &HashSet<(usize, usize)> {
            &self.irreducible_edges
        }
        fn irreducible_edges_mut(&mut self) -> &mut HashSet<(usize, usize)> {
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
        fn active_switch_targets(&self) -> &HashSet<usize> {
            &self.active_switch_targets
        }
        fn active_switch_targets_mut(&mut self) -> &mut HashSet<usize> {
            &mut self.active_switch_targets
        }
        fn options(&self) -> &MlilPreviewOptions {
            &self.options
        }
        fn function_entry_address(&self) -> u64 {
            self.block_addrs[0]
        }
        fn current_function_name(&self) -> Option<&str> {
            Some("sc_test")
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
        fn lower_block_stmts(
            &mut self,
            block_idx: usize,
        ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
            Ok(self.stmts[block_idx].clone())
        }
        fn lower_block_terminator(
            &mut self,
            block_idx: usize,
        ) -> Result<LoweredTerminator, MlilPreviewError> {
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
            lower(self)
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
            _pred_idx: usize,
            _join_idx: usize,
        ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
            Ok(None)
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
            _budget: Option<&mut crate::linear_types::IfLoweringBudget>,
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
            _budget: Option<&mut crate::linear_types::IfLoweringBudget>,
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
            lhs_idx: usize,
            rhs_idx: usize,
        ) -> Result<Option<LinearExit>, MlilPreviewError> {
            Ok(self.shared_exits.get(&(lhs_idx, rhs_idx)).copied())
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
        fn linear_body_active_insert(
            &mut self,
            _key: crate::linear_types::LinearBodyCacheKey,
        ) -> bool {
            true
        }
        fn linear_body_active_remove(&mut self, _key: &crate::linear_types::LinearBodyCacheKey) {}
        fn conditional_tail_active_insert(
            &mut self,
            _key: crate::linear_types::ConditionalTailKey,
        ) -> bool {
            true
        }
        fn conditional_tail_active_remove(
            &mut self,
            _key: &crate::linear_types::ConditionalTailKey,
        ) {
        }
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
        fn forwarding_block_defines_return_tail_live_in(
            &self,
            _idx: usize,
            _join_idx: usize,
        ) -> bool {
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
        fn record_extra_absorbed_member(&mut self, _block_idx: usize) {}
        fn take_extra_absorbed_members(&mut self) -> Vec<usize> {
            Vec::new()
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
            true
        }
        fn head_has_only_discardable_pure_ops(&self, _block_idx: usize) -> bool {
            true
        }
        fn cached_terminator_branch_targets(&self, _block_idx: usize) -> Option<Vec<u64>> {
            None
        }
        fn lower_linear_body_for_region_recovery_detailed(
            &mut self,
            _start_idx: usize,
            _exit: LinearExit,
            _budget: Option<&mut crate::linear_types::IfLoweringBudget>,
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
        fn bump_condition_fold_rejected_side_effect(&mut self) {
            self.rejected_side_effect_bumps += 1;
        }
        fn track_loop_control_rewrite_stats(&mut self, _: usize, _: usize, _: usize) {}
        fn bump_loop_control_explicit_reducer(&mut self) {}
        fn bump_loop_while_subgraph_lowered(&mut self) {}
        fn enter_loop_lowering(&mut self, _head: usize) -> bool {
            true
        }
        fn leave_loop_lowering(&mut self, _head: usize) {}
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
            _: &[PreHirStmt],
            _: usize,
            _: &crate::HashMap<String, usize>,
            _: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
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
            _: &[PreHirStmt],
            _: usize,
            _: &crate::guarded_tail::types::GuardedTailTrial,
        ) -> crate::guarded_tail::types::GuardedTailVerification {
            unimplemented!()
        }
        fn build_guarded_tail_execution_plan(
            &mut self,
            _: &[PreHirStmt],
            _: usize,
            _: &crate::guarded_tail::types::GuardedTailTrial,
            _: &crate::guarded_tail::types::GuardedTailVerification,
        ) -> Result<
            crate::guarded_tail::types::GuardedTailExecutionPlan,
            crate::guarded_tail::types::GuardedTailExecutionRejection,
        > {
            unimplemented!()
        }
        fn execute_guarded_tail_plan(
            &mut self,
            _: &mut Vec<PreHirStmt>,
            _: usize,
            _: crate::guarded_tail::types::GuardedTailTrial,
            _: crate::guarded_tail::types::GuardedTailExecutionPlan,
            _: PreHirExpr,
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
        fn mark_alias_nonlocal_from_external_sites(&mut self, _: usize, _: usize, _: usize) {}
        fn resolve_terminal_join_target(
            &mut self,
            _: &[PreHirStmt],
            _: usize,
            _: &str,
            _: &crate::HashMap<String, usize>,
        ) -> Option<(String, usize)> {
            None
        }
        fn mark_noncanonical_layout_rejection(&mut self) {}
        fn record_guarded_tail_blockgraph_proof(
            &mut self,
            _: usize,
            _: &crate::guarded_tail::types::RegionShapeWitness,
            _: crate::regions::BlockGraphLegalityReason,
        ) {
        }
        fn guarded_tail_function_address(&self) -> u64 {
            self.block_addrs[0]
        }
        fn guarded_tail_trace_emit_snapshot(&self, _: &str, _: &[PreHirStmt], _: usize) {}
        fn bump_structuring_counter(
            &mut self,
            _: crate::guarded_tail::bodies::StructuringCounter,
            _: usize,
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
            _: &[PreHirStmt],
            _: usize,
            _: usize,
            _: &crate::HashMap<String, usize>,
            _: &crate::guarded_tail::GuardedTailBodyIndex<'_>,
            _: bool,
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
            _: &str,
            _: Option<u64>,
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
            PreHirStmt::Return(None, Default::default())
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn nz(expr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(expr),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
            ty: NirType::Bool,
        }
    }

    fn eqz(expr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(expr),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
            ty: NirType::Bool,
        }
    }

    fn assign_var(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    #[test]
    fn short_circuit_and_rejects_fold_when_prefix_var_is_live_in_then_or_join() {
        let prefix = vec![assign_var(
            "eax",
            PreHirExpr::Load {
                ptr: Box::new(var("p")),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
        )];
        let terminators = vec![
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: eqz(var("p")),
                true_target: 0x1030,
                false_target: Some(0x1010),
            },
            LoweredTerminator::Cond {
                origin: Default::default(),
                cond: eqz(var("eax")),
                true_target: 0x1030,
                false_target: Some(0x1020),
            },
            LoweredTerminator::Fallthrough(Some(0x1030)),
            LoweredTerminator::Return(Some(var("eax")), Default::default()),
        ];
        // Live in then_body (block 2)
        let mut live_in_then = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030],
            vec![vec![1, 3], vec![2, 3], vec![3], vec![]],
            vec![
                Vec::new(),
                prefix.clone(),
                vec![PreHirStmt::Return(Some(var("eax")), Default::default())],
                vec![PreHirStmt::Return(None, Default::default())],
            ],
            terminators.clone(),
            std::collections::BTreeMap::new(),
        );
        assert!(
            try_lower_short_circuit_and(&mut live_in_then, 0)
                .unwrap()
                .is_none(),
            "must reject folding eax = *p when then_body reads eax"
        );
        assert!(live_in_then.rejected_side_effect_bumps > 0);

        // Live in post-join block (block 3)
        let mut live_in_join = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030],
            vec![vec![1, 3], vec![2, 3], vec![3], vec![]],
            vec![Vec::new(), prefix.clone(), Vec::new(), Vec::new()],
            terminators.clone(),
            std::collections::BTreeMap::new(),
        );
        assert!(
            try_lower_short_circuit_and(&mut live_in_join, 0)
                .unwrap()
                .is_none(),
            "must reject folding eax = *p when join block reads eax"
        );

        // Dead in all successors (then_body and join both ignore eax) -> folds cleanly
        let mut dead_after = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030],
            vec![vec![1, 3], vec![2, 3], vec![3], vec![]],
            vec![
                Vec::new(),
                prefix,
                vec![assign_var("out", PreHirExpr::Const(1, NirType::Bool))],
                vec![PreHirStmt::Return(None, Default::default())],
            ],
            vec![
                terminators[0].clone(),
                terminators[1].clone(),
                terminators[2].clone(),
                LoweredTerminator::Return(None, Default::default()),
            ],
            std::collections::BTreeMap::new(),
        );
        assert!(
            try_lower_short_circuit_and(&mut dead_after, 0)
                .unwrap()
                .is_some(),
            "short_circuit_and should fold when prefix var is dead in all successors"
        );
    }

    #[test]
    fn short_circuit_and_else_and_or_reject_fold_when_prefix_var_is_live_after() {
        let prefix = vec![assign_var(
            "t",
            PreHirExpr::Load {
                ptr: Box::new(var("p")),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
        )];
        // and_else: block 0 -> 1 / else(3), block 1 -> then(2) / else(3), block 3 reads `t`
        let shared = std::collections::BTreeMap::from([((2, 3), LinearExit::Join(4))]);
        let mut and_else_live = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030, 0x1040],
            vec![vec![1, 3], vec![2, 3], vec![4], vec![4], vec![]],
            vec![
                Vec::new(),
                prefix.clone(),
                vec![assign_var("ok", PreHirExpr::Const(1, NirType::Bool))],
                vec![assign_var("fallback", var("t"))],
                Vec::new(),
            ],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: eqz(var("p")),
                    true_target: 0x1030,
                    false_target: Some(0x1010),
                },
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: eqz(var("t")),
                    true_target: 0x1030,
                    false_target: Some(0x1020),
                },
                LoweredTerminator::Fallthrough(Some(0x1040)),
                LoweredTerminator::Goto(0x1040),
                LoweredTerminator::Return(None, Default::default()),
            ],
            shared,
        );
        assert!(
            try_lower_short_circuit_and_else(&mut and_else_live, 0)
                .unwrap()
                .is_none(),
            "must reject and-else fold when else_body reads t"
        );

        // or: block 0 -> body(3) / 1, block 1 -> body(3) / false_entry(2), body(3) reads `t`
        let shared_or = std::collections::BTreeMap::from([((2, 3), LinearExit::Join(4))]);
        let mut or_live = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030, 0x1040],
            vec![vec![3, 1], vec![3, 2], vec![4], vec![4], vec![]],
            vec![
                Vec::new(),
                prefix,
                Vec::new(),
                vec![assign_var("out", var("t"))],
                Vec::new(),
            ],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: nz(var("a")),
                    true_target: 0x1030,
                    false_target: Some(0x1010),
                },
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: nz(var("t")),
                    true_target: 0x1030,
                    false_target: Some(0x1020),
                },
                LoweredTerminator::Fallthrough(Some(0x1040)),
                LoweredTerminator::Goto(0x1040),
                LoweredTerminator::Return(None, Default::default()),
            ],
            shared_or,
        );
        assert!(
            try_lower_short_circuit_or(&mut or_live, 0)
                .unwrap()
                .is_none(),
            "must reject or fold when body reads t"
        );
    }

    #[test]
    fn short_circuit_or_preserves_entry_store_folds_inverted_tail_and_skips_unsupported() {
        // Entry block has a Deref store (always runs before cond0), then:
        // block 0: if (a) goto body(2); else fallthrough block 1
        // block 1: if (b) goto join(3); else fallthrough body(2)
        // block 2: out = 1; fallthrough join(3)
        // block 3: return;
        let entry_store = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(var("dst")),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
            rhs: PreHirExpr::Const(
                9,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        };
        let mut inverted = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030],
            vec![vec![2, 1], vec![3, 2], vec![3], vec![]],
            vec![
                vec![entry_store.clone()],
                Vec::new(),
                vec![assign_var("out", PreHirExpr::Const(1, NirType::Bool))],
                Vec::new(),
            ],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: nz(var("a")),
                    true_target: 0x1020,
                    false_target: Some(0x1010),
                },
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: nz(var("b")),
                    true_target: 0x1030,
                    false_target: Some(0x1020),
                },
                LoweredTerminator::Fallthrough(Some(0x1030)),
                LoweredTerminator::Return(None, Default::default()),
            ],
            std::collections::BTreeMap::from([((2, 3), LinearExit::Join(3))]),
        );
        let (stmt, skip_to) = try_lower_short_circuit_or(&mut inverted, 0)
            .unwrap()
            .expect("should fold inverted-tail OR with entry store");
        assert_eq!(skip_to, 3);
        let PreHirStmt::Block(stmts) = stmt else {
            panic!("expected entry store wrapped ahead of if, got {stmt:?}");
        };
        assert_eq!(stmts[0], entry_store);
        assert!(matches!(
            &stmts[1],
            PreHirStmt::If {
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalOr,
                    ..
                },
                else_body,
                ..
            } if else_body.is_empty()
        ));

        // Non-empty else arm on a 2-condition OR chain is kept intact.
        let mut with_else = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020, 0x1030, 0x1040],
            vec![vec![3, 1], vec![3, 2], vec![4], vec![4], vec![]],
            vec![
                Vec::new(),
                Vec::new(),
                vec![assign_var("fallback", PreHirExpr::Const(0, NirType::Bool))],
                vec![assign_var("ok", PreHirExpr::Const(1, NirType::Bool))],
                Vec::new(),
            ],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: nz(var("a")),
                    true_target: 0x1030,
                    false_target: Some(0x1010),
                },
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: nz(var("b")),
                    true_target: 0x1030,
                    false_target: Some(0x1020),
                },
                LoweredTerminator::Fallthrough(Some(0x1040)),
                LoweredTerminator::Goto(0x1040),
                LoweredTerminator::Return(None, Default::default()),
            ],
            std::collections::BTreeMap::from([((3, 2), LinearExit::Join(4))]),
        );
        let (else_stmt, _) = try_lower_short_circuit_or(&mut with_else, 0)
            .unwrap()
            .expect("should fold 2-condition OR with else body");
        assert!(matches!(
            else_stmt,
            PreHirStmt::If {
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalOr,
                    ..
                },
                else_body,
                ..
            } if !else_body.is_empty()
        ));

        // Must never speculatively lower an Unsupported (unresolved BranchInd) successor.
        let mut unsupported = MockShortCircuitHost::new(
            vec![0x1000, 0x1010, 0x1020],
            vec![vec![2, 1], vec![], vec![]],
            vec![Vec::new(), Vec::new(), Vec::new()],
            vec![
                LoweredTerminator::Cond {
                    origin: Default::default(),
                    cond: nz(var("a")),
                    true_target: 0x1020,
                    false_target: Some(0x1010),
                },
                LoweredTerminator::Unsupported {
                    evidence: fission_midend_core::ir::UnsupportedControlEvidence {
                        opcode: "BranchInd".to_string(),
                        source_block: Some(0x1010),
                        target_expr: None,
                        successor_targets: Vec::new(),
                        failure_family:
                            fission_midend_core::ir::UnsupportedControlFamily::ExternalTarget,
                        surface: fission_midend_core::ir::IndirectControlSurface::BranchInd,
                        confidence: 0,
                    },
                    target_expr: None,
                },
                LoweredTerminator::Return(
                    Some(PreHirExpr::Const(
                        0,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    )),
                    Default::default(),
                ),
            ],
            std::collections::BTreeMap::from([((2, 1), LinearExit::Return)]),
        );
        assert!(
            try_lower_short_circuit_or(&mut unsupported, 0)
                .unwrap()
                .is_none(),
            "must bail out before lowering an unsupported indirect-branch block"
        );
    }
}

fn finish_or_test(
    host: &mut impl StructuringHost,
    next_term: LoweredTerminator,
    body_idx: usize,
    next_idx: usize,
    conds: &mut Vec<PreHirExpr>,
) -> Result<Option<usize>, MlilPreviewError> {
    let mut false_entry_idx = next_idx;
    // The final test of an `if (c0 || c1) { body }` chain often jumps
    // *over* `body` on its taken edge and falls through into `body`
    // (`cmp a, k1; beq body; cmp a, k2; bne join; body:`).
    if let LoweredTerminator::Cond {
        cond,
        true_target,
        false_target,
        ..
    } = next_term
        && false_target == Some(host.block_target_key(body_idx))
        && let Some(alt_idx) = host
            .find_block_index_by_address(true_target)
            .filter(|&alt_idx| alt_idx > next_idx)
    {
        let next_prefix = host.lower_block_stmts(next_idx)?;
        if !next_prefix.is_empty() && !next_prefix.iter().all(is_trivial_structuring_stmt) {
            host.bump_condition_fold_rejected_side_effect();
            return Ok(None);
        }
        let Some(cond) = fold_checked_condition_prefix(host, next_idx, &next_prefix, cond)? else {
            return Ok(None);
        };
        conds.push(negate_expr(cond));
        false_entry_idx = alt_idx;
    }
    Ok(Some(false_entry_idx))
}
