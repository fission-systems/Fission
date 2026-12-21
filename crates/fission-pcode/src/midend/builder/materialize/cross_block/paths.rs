//! Forward-path, distance and join-block queries over the preview CFG.

use super::*;
use crate::midend::builder::materialize::reaching_use::Predecessors;
use std::cell::{OnceCell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

/// The distance of a block that does not reach the target.
pub(super) const UNREACHED: u32 = u32::MAX;

/// How many distances one version of the successor lists keeps over all its
/// targets (4 MiB): every target of a function of a thousand blocks, and the
/// last two hundred of one of five thousand.
pub(super) const KEPT_DISTANCES: usize = 1 << 20;

/// Shortest forward distances to a block from every block that reaches it,
/// per target, over one version of a builder's successor lists.
///
/// A predecessor of a merge that does not write a value is asked for the
/// distances to itself once per value, and again by every fork of the
/// builder, and each search reads every edge of the function. Forks share
/// what was found for as long as they share the lists:
/// [`PreviewBuilder::successors_changed`] gives a builder that edits them an
/// empty one, and leaves the others theirs.
#[derive(Debug, Default)]
pub(in crate::midend::builder) struct ForwardDistances {
    reversed: OnceCell<Predecessors>,
    kept: RefCell<KeptDistances>,
    /// Searches run.
    #[cfg(test)]
    pub(super) searches: std::cell::Cell<usize>,
}

#[derive(Debug, Default)]
struct KeptDistances {
    by_target: rustc_hash::FxHashMap<usize, Rc<[u32]>>,
    /// The targets held, oldest first.
    order: VecDeque<usize>,
}

impl ForwardDistances {
    /// The distance to `target` from each of the `block_count` blocks the
    /// lists belong to or name, [`UNREACHED`] from one that does not reach
    /// it. `target` is one of them.
    pub(super) fn to(
        &self,
        successors: &[Vec<usize>],
        block_count: usize,
        target: usize,
    ) -> Rc<[u32]> {
        if let Some(found) = self.kept.borrow().by_target.get(&target) {
            return Rc::clone(found);
        }
        #[cfg(test)]
        self.searches.set(self.searches.get() + 1);
        debug_assert!(block_count < UNREACHED as usize);
        let reversed = self
            .reversed
            .get_or_init(|| Predecessors::within(successors, block_count));
        let mut distances = vec![UNREACHED; block_count];
        distances[target] = 0;
        let mut queue = VecDeque::from([target]);
        while let Some(block) = queue.pop_front() {
            let next = distances[block] + 1;
            for &source in reversed.of(block) {
                if distances[source] == UNREACHED {
                    distances[source] = next;
                    queue.push_back(source);
                }
            }
        }
        let distances: Rc<[u32]> = distances.into();
        let mut kept = self.kept.borrow_mut();
        // A search again is cheaper than holding every target of a wide
        // function.
        let room = (KEPT_DISTANCES / block_count).max(1);
        while kept.order.len() >= room {
            let Some(oldest) = kept.order.pop_front() else {
                break;
            };
            kept.by_target.remove(&oldest);
        }
        kept.order.push_back(target);
        kept.by_target.insert(target, Rc::clone(&distances));
        distances
    }

    /// How many targets are held, and how many are in line to be dropped.
    #[cfg(test)]
    pub(super) fn held(&self) -> (usize, usize) {
        let kept = self.kept.borrow();
        (kept.by_target.len(), kept.order.len())
    }
}

impl<'a> PreviewBuilder<'a> {
    pub(super) fn best_prior_definition_for_missing_pred(
        &self,
        pred_idx: usize,
        output: &Varnode,
    ) -> Option<(usize, u64, usize, u32, bool, usize, String)> {
        let mut best_prior_def: Option<(usize, u64, usize, u32, bool, usize)> = None;
        // Every candidate asks for reachability + shortest distance to the same
        // block, so one backward BFS from `pred_idx` answers all candidates
        // instead of re-running a forward BFS per candidate block.
        let mut distances_to_pred: Option<Rc<[u32]>> = None;
        let redefinitions = self.first_redefinition_per_block(output);
        for candidate_idx in 0..self.pcode.blocks.len() {
            if candidate_idx == pred_idx {
                continue;
            }
            let Some(candidate_block) = self.pcode.blocks.get(candidate_idx) else {
                continue;
            };
            let Some(candidate_op_idx) = redefinitions.get(candidate_idx).copied().flatten() else {
                continue;
            };
            let candidate_op = &candidate_block.ops[candidate_op_idx];
            let distances =
                distances_to_pred.get_or_insert_with(|| self.forward_distances_to(pred_idx));
            let Some(distance) = distances
                .get(candidate_idx)
                .filter(|distance| **distance != UNREACHED)
                .map(|distance| *distance as usize)
            else {
                continue;
            };
            debug_assert!(self.block_can_reach(candidate_idx, pred_idx, pred_idx));
            debug_assert_eq!(
                distance,
                self.shortest_forward_distance(candidate_idx, pred_idx)
                    .unwrap_or(usize::MAX),
                "backward search disagrees with the forward one"
            );
            let dominates = self.dom_tree.dominates(candidate_idx, pred_idx);
            let candidate = (
                candidate_idx,
                candidate_block.start_address,
                candidate_op_idx,
                candidate_op.seq_num,
                dominates,
                distance,
            );
            let replace = match &best_prior_def {
                None => true,
                Some(current) => {
                    (candidate.4 && !current.4)
                        || (candidate.4 == current.4 && candidate.5 < current.5)
                        || (candidate.4 == current.4
                            && candidate.5 == current.5
                            && candidate.1 < current.1)
                }
            };
            if replace {
                best_prior_def = Some(candidate);
            }
        }
        best_prior_def.map(
            |(candidate_idx, start_addr, op_idx, seq_num, dominates, distance)| {
                let formatted =
                    Self::format_incoming_value(&self.pcode.blocks[candidate_idx].ops[op_idx]);
                (
                    candidate_idx,
                    start_addr,
                    op_idx,
                    seq_num,
                    dominates,
                    distance,
                    formatted,
                )
            },
        )
    }

    fn block_lies_on_path_slice(
        &self,
        start_idx: usize,
        block_idx: usize,
        target_idx: usize,
    ) -> bool {
        self.block_can_reach(start_idx, block_idx, target_idx)
            && self.block_can_reach(block_idx, target_idx, target_idx)
    }

    fn op_is_call_or_store(op: &PcodeOp) -> bool {
        matches!(
            op.opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther | PcodeOpcode::Store
        )
    }

    pub(super) fn path_slice_has_output_redefinition(
        &self,
        start_idx: usize,
        start_op_idx: Option<usize>,
        target_idx: usize,
        output: &Varnode,
    ) -> bool {
        let Some(start_block) = self.pcode.blocks.get(start_idx) else {
            return false;
        };
        let start_search_idx = start_op_idx.map_or(0, |idx| idx + 1);
        if Self::first_output_redefinition_in_block_from(start_block, start_search_idx, output)
            .is_some()
        {
            return true;
        }
        for idx in 0..self.pcode.blocks.len() {
            if idx == start_idx || idx == target_idx {
                continue;
            }
            let Some(block) = self.pcode.blocks.get(idx) else {
                continue;
            };
            // Check local redefinition before paying two CFG reachability queries.
            if Self::first_output_redefinition_in_block_from(block, 0, output).is_some()
                && self.block_lies_on_path_slice(start_idx, idx, target_idx)
            {
                return true;
            }
        }
        false
    }

    pub(super) fn path_slice_crosses_call_or_store(
        &self,
        start_idx: usize,
        start_op_idx: Option<usize>,
        target_idx: usize,
    ) -> bool {
        let Some(start_block) = self.pcode.blocks.get(start_idx) else {
            return false;
        };
        let start_search_idx = start_op_idx.map_or(0, |idx| idx + 1);
        if start_block
            .ops
            .iter()
            .skip(start_search_idx)
            .any(Self::op_is_call_or_store)
        {
            return true;
        }
        for idx in 0..self.pcode.blocks.len() {
            if idx == start_idx || idx == target_idx {
                continue;
            }
            let Some(block) = self.pcode.blocks.get(idx) else {
                continue;
            };
            // Check local call/store op before paying two CFG reachability queries.
            if block.ops.iter().any(Self::op_is_call_or_store)
                && self.block_lies_on_path_slice(start_idx, idx, target_idx)
            {
                return true;
            }
        }
        false
    }

    /// [`Self::shortest_forward_distance`] to `target_idx` from every block
    /// that reaches it, [`UNREACHED`] from the others, by one search over the
    /// reversed successor edges per target and version of the lists
    /// ([`ForwardDistances`]).
    pub(super) fn forward_distances_to(&self, target_idx: usize) -> Rc<[u32]> {
        let block_count = self.pcode.blocks.len().max(self.successors.len());
        if target_idx >= block_count {
            return Rc::from([]);
        }
        self.forward_distances
            .to(&self.successors, block_count, target_idx)
    }

    pub(super) fn shortest_forward_distance(
        &self,
        start_idx: usize,
        target_idx: usize,
    ) -> Option<usize> {
        if start_idx == target_idx {
            return Some(0);
        }
        let mut queue = std::collections::VecDeque::from([(start_idx, 0usize)]);
        let mut visited = [start_idx].into_iter().collect::<HashSet<_>>();
        while let Some((idx, distance)) = queue.pop_front() {
            if let Some(succs) = self.successors.get(idx) {
                for succ in succs {
                    if !visited.insert(*succ) {
                        continue;
                    }
                    if *succ == target_idx {
                        return Some(distance + 1);
                    }
                    queue.push_back((*succ, distance + 1));
                }
            }
        }
        None
    }

    pub(super) fn nearest_forward_join_block(&self, start_idx: usize) -> Option<(usize, usize)> {
        let mut queue = std::collections::VecDeque::from([(start_idx, 0usize)]);
        let mut visited = [start_idx].into_iter().collect::<HashSet<_>>();
        while let Some((idx, distance)) = queue.pop_front() {
            if distance > 0 && self.predecessors.get(idx).map_or(0, Vec::len) > 1 {
                return Some((idx, distance));
            }
            if let Some(succs) = self.successors.get(idx) {
                for succ in succs {
                    if visited.insert(*succ) {
                        queue.push_back((*succ, distance + 1));
                    }
                }
            }
        }
        None
    }

    pub(super) fn nearest_postdom_join_block(&self, start_idx: usize) -> Option<(usize, usize)> {
        let succs = self.successors.get(start_idx)?;
        if succs.len() < 2 {
            return None;
        }
        let candidate = self
            .cfg_facts
            .immediate_postdominators()
            .nearest_common_postdominator(succs)?;
        let distance = self.shortest_forward_distance(start_idx, candidate)?;
        Some((candidate, distance))
    }

    fn shortest_forward_path(&self, start_idx: usize, target_idx: usize) -> Option<Vec<usize>> {
        if start_idx == target_idx {
            return Some(vec![start_idx]);
        }
        let mut queue = std::collections::VecDeque::from([start_idx]);
        let mut parents: HashMap<usize, usize> = HashMap::default();
        let mut visited = [start_idx].into_iter().collect::<HashSet<_>>();
        while let Some(idx) = queue.pop_front() {
            if let Some(succs) = self.successors.get(idx) {
                for succ in succs {
                    if !visited.insert(*succ) {
                        continue;
                    }
                    parents.insert(*succ, idx);
                    if *succ == target_idx {
                        let mut path = vec![target_idx];
                        let mut cursor = target_idx;
                        while let Some(parent) = parents.get(&cursor).copied() {
                            path.push(parent);
                            if parent == start_idx {
                                break;
                            }
                            cursor = parent;
                        }
                        path.reverse();
                        return Some(path);
                    }
                    queue.push_back(*succ);
                }
            }
        }
        None
    }

    pub(super) fn format_incoming_value(op: &PcodeOp) -> String {
        format!(
            "seq={} op={:?} rhs={}",
            op.seq_num,
            op.opcode,
            Self::format_copy_overwrite_inputs(&op.inputs)
        )
    }

    pub(super) fn path_crosses_switch_boundary(
        &self,
        start_idx: usize,
        target_idx: usize,
    ) -> Option<bool> {
        let path = self.shortest_forward_path(start_idx, target_idx)?;
        Some(path.into_iter().any(|idx| {
            self.pcode
                .blocks
                .get(idx)
                .and_then(|block| self.block_terminator_index(block))
                .and_then(|term_idx| self.pcode.blocks.get(idx)?.ops.get(term_idx))
                .is_some_and(|term_op| term_op.opcode == PcodeOpcode::BranchInd)
        }))
    }
}
