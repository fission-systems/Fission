use super::contracts::*;
use super::*;
use fission_midend_core::ir::{NirPhiNode, SsaUseSite, SsaValueDefinition, SsaValueId};
use std::collections::BTreeSet;

mod restart_proof;

impl<'a> PreviewBuilder<'a> {
    fn best_prior_definition_for_missing_pred(
        &self,
        pred_idx: usize,
        output: &Varnode,
    ) -> Option<(usize, u64, usize, u32, bool, usize, String)> {
        let mut best_prior_def: Option<(usize, u64, usize, u32, bool, usize)> = None;
        // Every candidate asks for reachability + shortest distance to the same
        // block, so one backward BFS from `pred_idx` answers all candidates
        // instead of re-running a forward BFS per candidate block.
        let mut distances_to_pred: Option<Vec<usize>> = None;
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
            let distance = distances.get(candidate_idx).copied().unwrap_or(usize::MAX);
            if distance == usize::MAX {
                continue;
            }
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

    fn path_slice_has_output_redefinition(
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

    fn path_slice_crosses_call_or_store(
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
    /// that reaches it, by one search over the reversed successor edges.
    fn forward_distances_to(&self, target_idx: usize) -> Vec<usize> {
        let n = self.pcode.blocks.len().max(self.successors.len());
        if target_idx >= n {
            return Vec::new();
        }
        let mut distances = vec![usize::MAX; n];
        distances[target_idx] = 0;
        let mut queue = std::collections::VecDeque::from([target_idx]);
        if self.predecessors.len() >= n {
            while let Some(idx) = queue.pop_front() {
                let next = distances[idx] + 1;
                for &pred in &self.predecessors[idx] {
                    if pred < n && distances[pred] == usize::MAX {
                        distances[pred] = next;
                        queue.push_back(pred);
                    }
                }
            }
            return distances;
        }
        let mut reversed = vec![Vec::new(); n];
        for (from, succs) in self.successors.iter().enumerate() {
            for &to in succs {
                if to < n {
                    reversed[to].push(from);
                }
            }
        }
        while let Some(idx) = queue.pop_front() {
            let next = distances[idx] + 1;
            for &pred in &reversed[idx] {
                if distances[pred] == usize::MAX {
                    distances[pred] = next;
                    queue.push_back(pred);
                }
            }
        }
        distances
    }

    fn shortest_forward_distance(&self, start_idx: usize, target_idx: usize) -> Option<usize> {
        if start_idx == target_idx {
            return Some(0);
        }
        let n = self.pcode.blocks.len().max(self.successors.len());
        if start_idx >= n || target_idx >= n {
            return None;
        }
        let mut queue = std::collections::VecDeque::from([(start_idx, 0usize)]);
        let mut visited = vec![false; n];
        visited[start_idx] = true;
        while let Some((idx, distance)) = queue.pop_front() {
            if let Some(succs) = self.successors.get(idx) {
                for &succ in succs {
                    if succ >= n || visited[succ] {
                        continue;
                    }
                    visited[succ] = true;
                    if succ == target_idx {
                        return Some(distance + 1);
                    }
                    queue.push_back((succ, distance + 1));
                }
            }
        }
        None
    }

    fn nearest_forward_join_block(&self, start_idx: usize) -> Option<(usize, usize)> {
        let n = self.pcode.blocks.len().max(self.successors.len());
        if start_idx >= n {
            return None;
        }
        let mut queue = std::collections::VecDeque::from([(start_idx, 0usize)]);
        let mut visited = vec![false; n];
        visited[start_idx] = true;
        while let Some((idx, distance)) = queue.pop_front() {
            if distance > 0 && self.predecessors.get(idx).map_or(0, Vec::len) > 1 {
                return Some((idx, distance));
            }
            if let Some(succs) = self.successors.get(idx) {
                for &succ in succs {
                    if succ < n && !visited[succ] {
                        visited[succ] = true;
                        queue.push_back((succ, distance + 1));
                    }
                }
            }
        }
        None
    }

    fn nearest_postdom_join_block(&self, start_idx: usize) -> Option<(usize, usize)> {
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
        let n = self.pcode.blocks.len().max(self.successors.len());
        if start_idx >= n || target_idx >= n {
            return None;
        }
        let mut queue = std::collections::VecDeque::from([start_idx]);
        let mut parents = vec![usize::MAX; n];
        let mut visited = vec![false; n];
        visited[start_idx] = true;
        while let Some(idx) = queue.pop_front() {
            if let Some(succs) = self.successors.get(idx) {
                for &succ in succs {
                    if succ >= n || visited[succ] {
                        continue;
                    }
                    visited[succ] = true;
                    parents[succ] = idx;
                    if succ == target_idx {
                        let mut path = vec![target_idx];
                        let mut cursor = target_idx;
                        while parents[cursor] != usize::MAX {
                            let parent = parents[cursor];
                            path.push(parent);
                            if parent == start_idx {
                                break;
                            }
                            cursor = parent;
                        }
                        path.reverse();
                        return Some(path);
                    }
                    queue.push_back(succ);
                }
            }
        }
        None
    }

    fn format_incoming_value(op: &PcodeOp) -> String {
        format!(
            "seq={} op={:?} rhs={}",
            op.seq_num,
            op.opcode,
            Self::format_copy_overwrite_inputs(&op.inputs)
        )
    }

    fn path_crosses_switch_boundary(&self, start_idx: usize, target_idx: usize) -> Option<bool> {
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

    pub(super) fn explicit_merge_binding_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            matches!(
                std::env::var("FISSION_ENABLE_EXPLICIT_MERGE_BINDING"),
                Ok(value) if matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES")
            )
        })
    }

    pub(super) fn first_output_use_site_outside_block(
        &self,
        current_block_addr: u64,
        def_op_idx: usize,
        output: &Varnode,
    ) -> Option<(u64, usize, u32)> {
        let current_block_idx = self.address_to_index.get(&current_block_addr).copied()?;
        self.first_output_use_site_outside_block_by_index(current_block_idx, def_op_idx, output)
            .map(|(_, block_addr, op_idx, seq_num)| (block_addr, op_idx, seq_num))
    }

    pub(super) fn first_output_use_site_outside_block_by_index(
        &self,
        current_block_idx: usize,
        def_op_idx: usize,
        output: &Varnode,
    ) -> Option<(usize, u64, usize, u32)> {
        self.first_reaching_output_use_after_block_exit(current_block_idx, def_op_idx, output)
    }

    fn classify_missing_merge_binding_relation(
        &self,
        def_block_idx: usize,
        merge_block_idx: usize,
        consumer_op: &PcodeOp,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        predecessor_count: usize,
        has_existing_binding: bool,
    ) -> MissingMergeBindingRelation {
        if has_existing_binding {
            return MissingMergeBindingRelation::RepresentativeOnlyMissing;
        }
        if consumer_op.opcode == PcodeOpcode::MultiEqual {
            return MissingMergeBindingRelation::PhiLikeMergeMissing;
        }
        if matches!(
            consumer_kind,
            DisallowedSingleConsumerConsumerKind::Predicate
                | DisallowedSingleConsumerConsumerKind::BranchCondition
        ) {
            return MissingMergeBindingRelation::PredicateMergeMissing;
        }
        if predecessor_count > 1 {
            if self.block_can_reach(merge_block_idx, def_block_idx, merge_block_idx) {
                return MissingMergeBindingRelation::LoopHeaderMergeMissing;
            }
            return MissingMergeBindingRelation::JoinMergeMissing;
        }
        if self.block_can_reach(merge_block_idx, def_block_idx, merge_block_idx) {
            return MissingMergeBindingRelation::BackedgeMergeMissing;
        }
        MissingMergeBindingRelation::UnknownMissingMerge
    }

    fn classify_unknown_missing_merge_attribution_reason(
        &self,
        block_addr: u64,
        merge_block: u64,
        function_entry_block: u64,
        merge_block_is_entry: bool,
        predecessor_count: usize,
        successor_count: usize,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> UnknownMissingMergeAttributionReason {
        if merge_block_is_entry && merge_block == block_addr {
            return UnknownMissingMergeAttributionReason::SelfMergeAtFunctionEntry;
        }
        if merge_block_is_entry && predecessor_count == 0 && successor_count > 1 {
            return UnknownMissingMergeAttributionReason::SyntheticRootBlock;
        }
        if merge_block_is_entry && merge_block == function_entry_block {
            return UnknownMissingMergeAttributionReason::EntryBlockAttribution;
        }
        if predecessor_count == 0 {
            return UnknownMissingMergeAttributionReason::MissingCfgPredecessors;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::StoreValue {
            return UnknownMissingMergeAttributionReason::StoreValueRepresentative;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::OtherData {
            return UnknownMissingMergeAttributionReason::OtherDataRepresentative;
        }
        UnknownMissingMergeAttributionReason::UnknownAttribution
    }

    pub(super) fn describe_missing_merge_binding_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<MissingMergeBindingProof> {
        self.describe_missing_merge_binding_proof_with_rhs_kind(
            block,
            op_idx,
            output,
            Self::classify_disallowed_single_consumer_rhs_kind(rhs),
        )
    }

    pub(super) fn describe_missing_merge_binding_proof_with_rhs_kind(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<MissingMergeBindingProof> {
        let def_block_idx = self.lowering_block_index(block);
        let first_use =
            self.first_output_use_site_outside_block_by_index(def_block_idx, op_idx, output);
        if first_use.is_none() && is_register_space_id(output.space_id) {}
        let (merge_block_idx, merge_block_addr, consumer_op_idx, _) = first_use?;
        let merge_block = self.pcode.blocks.get(merge_block_idx)?;
        let consumer_op = merge_block.ops.get(consumer_op_idx)?;
        let key = VarnodeKey::from(output);
        let matched_inputs = consumer_op
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(idx, input)| Self::varnode_matches_key(input, &key).then_some(idx))
            .collect::<Vec<_>>();
        let consumer_kind =
            Self::classify_disallowed_single_consumer_kind(consumer_op, &matched_inputs);
        let predecessor_count = self.predecessors.get(merge_block_idx).map_or(0, Vec::len);
        let incoming_value_count = if consumer_op.opcode == PcodeOpcode::MultiEqual {
            consumer_op.inputs.len()
        } else {
            predecessor_count.max(1)
        };
        let has_existing_binding = merge_block.ops[..consumer_op_idx].iter().any(|candidate| {
            candidate
                .output
                .as_ref()
                .is_some_and(|output| Self::varnode_matches_key(output, &key))
        });
        let relation = self.classify_missing_merge_binding_relation(
            def_block_idx,
            merge_block_idx,
            consumer_op,
            consumer_kind,
            predecessor_count,
            has_existing_binding,
        );
        Some(MissingMergeBindingProof {
            merge_block: merge_block_addr,
            predecessor_count,
            incoming_value_count,
            has_existing_binding,
            consumer_kind,
            rhs_kind,
            relation,
        })
    }

    fn classify_merge_binding_candidate_incoming_kind(
        op: &PcodeOp,
    ) -> MergeBindingCandidateIncomingKind {
        match op.opcode {
            PcodeOpcode::Copy
            | PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt => MergeBindingCandidateIncomingKind::VarOrConst,
            PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolXor
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow => MergeBindingCandidateIncomingKind::Predicate,
            PcodeOpcode::Load => MergeBindingCandidateIncomingKind::LoadLike,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                MergeBindingCandidateIncomingKind::CallLike
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntNegate
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::PopCount
            | PcodeOpcode::LzCount
            | PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatInt2Float => MergeBindingCandidateIncomingKind::Arithmetic,
            _ => MergeBindingCandidateIncomingKind::Unknown,
        }
    }

    fn collect_join_incoming_values(
        &self,
        merge_block_idx: usize,
        output: &Varnode,
    ) -> Option<(
        Vec<u64>,
        Vec<String>,
        usize,
        bool,
        bool,
        usize,
        BTreeSet<MergeBindingCandidateIncomingKind>,
    )> {
        let predecessor_idxs = self.predecessors.get(merge_block_idx)?.clone();
        let predecessor_blocks = predecessor_idxs
            .iter()
            .filter_map(|idx| self.pcode.blocks.get(*idx).map(|block| block.start_address))
            .collect::<Vec<_>>();
        let mut incoming_values = Vec::new();
        let mut defined_values = Vec::new();
        let mut incoming_value_kinds = BTreeSet::new();

        for pred_idx in predecessor_idxs {
            let pred_block = self.pcode.blocks.get(pred_idx)?;
            let mut pred_value = Self::first_output_redefinition_in_block_from(
                pred_block, 0, output,
            )
            .map(|(_, op)| {
                incoming_value_kinds
                    .insert(Self::classify_merge_binding_candidate_incoming_kind(op));
                Self::format_incoming_value(op)
            });
            if pred_value.is_none() {
                if let Some((best_idx, _, best_op_idx, _, _, _, value)) =
                    self.best_prior_definition_for_missing_pred(pred_idx, output)
                {
                    if let Some(best_block) = self.pcode.blocks.get(best_idx) {
                        if let Some(best_op) = best_block.ops.get(best_op_idx) {
                            incoming_value_kinds.insert(
                                Self::classify_merge_binding_candidate_incoming_kind(best_op),
                            );
                            pred_value = Some(value);
                        }
                    }
                }
            }
            if let Some(value) = pred_value.clone() {
                defined_values.push(value);
            }
            incoming_values.push(format!(
                "pred=0x{:x}:{}",
                pred_block.start_address,
                pred_value.unwrap_or_else(|| "none".to_string())
            ));
        }

        let incoming_value_count = defined_values.len();
        let distinct_values = defined_values.iter().cloned().collect::<HashSet<_>>();
        let values_same_across_preds = !defined_values.is_empty() && distinct_values.len() == 1;
        let has_conflicting_incoming = distinct_values.len() > 1;
        Some((
            predecessor_blocks,
            incoming_values,
            incoming_value_count,
            values_same_across_preds,
            has_conflicting_incoming,
            distinct_values.len(),
            incoming_value_kinds,
        ))
    }

    fn classify_join_merge_missing_reason(
        values_same_across_preds: bool,
        has_missing_incoming: bool,
        has_conflicting_incoming: bool,
        incoming_value_count: usize,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> JoinMergeMissingReason {
        if values_same_across_preds && !has_missing_incoming {
            return JoinMergeMissingReason::AllIncomingSame;
        }
        if has_missing_incoming {
            return JoinMergeMissingReason::MissingIncomingForSomePred;
        }
        if has_conflicting_incoming {
            return JoinMergeMissingReason::ConflictingIncomingValues;
        }
        if incoming_value_count == 1 {
            return JoinMergeMissingReason::SinglePredValueOnly;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                JoinMergeMissingReason::StoreValueMerge
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                JoinMergeMissingReason::OtherDataMerge
            }
            DisallowedSingleConsumerConsumerKind::Predicate
            | DisallowedSingleConsumerConsumerKind::BranchCondition => {
                JoinMergeMissingReason::PredicateMerge
            }
            _ => JoinMergeMissingReason::UnknownJoinMerge,
        }
    }

    pub(super) fn describe_join_merge_missing_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<JoinMergeMissingProof> {
        self.describe_join_merge_missing_proof_with_rhs_kind(
            block,
            op_idx,
            output,
            Self::classify_disallowed_single_consumer_rhs_kind(rhs),
        )
    }

    pub(super) fn describe_join_merge_missing_proof_with_rhs_kind(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<JoinMergeMissingProof> {
        let proof = self
            .describe_missing_merge_binding_proof_with_rhs_kind(block, op_idx, output, rhs_kind)?;
        if !matches!(
            proof.relation,
            MissingMergeBindingRelation::JoinMergeMissing
                | MissingMergeBindingRelation::LoopHeaderMergeMissing
                | MissingMergeBindingRelation::PredicateMergeMissing
        ) {
            return None;
        }
        let def_block_idx = self.lowering_block_index(block);
        let (merge_block_idx, merge_block_addr, _, _) =
            self.first_output_use_site_outside_block_by_index(def_block_idx, op_idx, output)?;
        if merge_block_addr != proof.merge_block {
            return None;
        }
        let (
            predecessor_blocks,
            incoming_values,
            incoming_value_count,
            values_same_across_preds,
            has_conflicting_incoming,
            _distinct_incoming_value_count,
            _incoming_value_kinds,
        ) = self.collect_join_incoming_values(merge_block_idx, output)?;
        let has_missing_incoming = incoming_value_count < predecessor_blocks.len();
        let reason = Self::classify_join_merge_missing_reason(
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            incoming_value_count,
            proof.consumer_kind,
        );
        Some(JoinMergeMissingProof {
            event_block: block.start_address,
            merge_block: proof.merge_block,
            predecessor_blocks,
            incoming_value_count,
            incoming_values,
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            consumer_kind: proof.consumer_kind,
            rhs_kind,
            reason,
        })
    }

    fn classify_merge_binding_candidate_result(
        missing_incoming_count: usize,
        conflicting_incoming_count: usize,
        incoming_value_kinds: &BTreeSet<MergeBindingCandidateIncomingKind>,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> MergeBindingCandidateResult {
        if missing_incoming_count > 0 {
            return MergeBindingCandidateResult::MissingIncomingSemanticsRequired;
        }
        if conflicting_incoming_count == 0 {
            return MergeBindingCandidateResult::InsufficientConflictingIncoming;
        }
        let incoming_kinds_safe = incoming_value_kinds.iter().all(|kind| {
            matches!(
                kind,
                MergeBindingCandidateIncomingKind::VarOrConst
                    | MergeBindingCandidateIncomingKind::Predicate
                    | MergeBindingCandidateIncomingKind::Arithmetic
            )
        });
        let consumer_safe = matches!(
            consumer_kind,
            DisallowedSingleConsumerConsumerKind::OtherData
                | DisallowedSingleConsumerConsumerKind::Predicate
                | DisallowedSingleConsumerConsumerKind::StoreValue
        );
        if incoming_kinds_safe && consumer_safe {
            return MergeBindingCandidateResult::PhiLikeBindingCandidate;
        }
        MergeBindingCandidateResult::IncomingKindsUnsafe
    }

    fn classify_missing_incoming_semantics_result(
        all_missing_dead_only: bool,
        all_missing_entry_default: bool,
        any_unsafe_prior_def_reuse: bool,
        any_temp_only_leakage: bool,
        any_path_sensitive_missing: bool,
    ) -> MissingIncomingSemanticsResult {
        if all_missing_dead_only && !any_unsafe_prior_def_reuse {
            return MissingIncomingSemanticsResult::DeadOnlyMissing;
        }
        if all_missing_entry_default {
            return MissingIncomingSemanticsResult::EntryDefaultRequired;
        }
        if any_unsafe_prior_def_reuse {
            return MissingIncomingSemanticsResult::UnsafePriorDefReuse;
        }
        if any_temp_only_leakage {
            return MissingIncomingSemanticsResult::TempOnlyLeakage;
        }
        if any_path_sensitive_missing {
            return MissingIncomingSemanticsResult::PathSensitiveMissing;
        }
        MissingIncomingSemanticsResult::NoSafeSemantics
    }

    pub(super) fn describe_merge_binding_candidate_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<MergeBindingCandidateProof> {
        self.describe_merge_binding_candidate_proof_with_rhs_kind(
            block,
            op_idx,
            output,
            Self::classify_disallowed_single_consumer_rhs_kind(rhs),
        )
    }

    pub(super) fn describe_merge_binding_candidate_proof_with_rhs_kind(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<MergeBindingCandidateProof> {
        let proof =
            self.describe_join_merge_missing_proof_with_rhs_kind(block, op_idx, output, rhs_kind)?;
        let def_block_idx = self.lowering_block_index(block);
        let (merge_block_idx, merge_block_addr, _, _) =
            self.first_output_use_site_outside_block_by_index(def_block_idx, op_idx, output)?;
        if merge_block_addr != proof.merge_block {
            return None;
        }
        let (
            predecessor_blocks,
            _incoming_values,
            incoming_value_count,
            _values_same_across_preds,
            _has_conflicting_incoming,
            distinct_incoming_value_count,
            incoming_value_kinds,
        ) = self.collect_join_incoming_values(merge_block_idx, output)?;
        let missing_incoming_count = predecessor_blocks
            .len()
            .saturating_sub(incoming_value_count);
        let conflicting_incoming_count = distinct_incoming_value_count.saturating_sub(1);
        let result = Self::classify_merge_binding_candidate_result(
            missing_incoming_count,
            conflicting_incoming_count,
            &incoming_value_kinds,
            proof.consumer_kind,
        );
        Some(MergeBindingCandidateProof {
            merge_block: proof.merge_block,
            predecessor_count: predecessor_blocks.len(),
            missing_incoming_count,
            conflicting_incoming_count,
            incoming_value_kinds: incoming_value_kinds.into_iter().collect(),
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            can_synthesize_phi_like_binding: matches!(
                result,
                MergeBindingCandidateResult::PhiLikeBindingCandidate
            ),
            result,
        })
    }

    pub(super) fn describe_missing_incoming_semantics_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<MissingIncomingSemanticsProof> {
        let missing = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        if missing.relation != MissingMergeBindingRelation::JoinMergeMissing {
            return None;
        }
        let join = self.describe_join_merge_missing_proof(block, op_idx, output, rhs)?;
        let candidate = self.describe_merge_binding_candidate_proof(block, op_idx, output, rhs)?;
        if candidate.result != MergeBindingCandidateResult::MissingIncomingSemanticsRequired {
            return None;
        }

        let missing_preds = self.describe_missing_incoming_pred_proofs(
            block.start_address,
            join.merge_block,
            output,
        );
        if missing_preds.is_empty() {
            return None;
        }

        let mut missing_pred_kinds = Vec::new();
        let mut prior_def_statuses = Vec::new();
        let mut any_unsafe_prior_def_reuse = false;
        let mut any_path_sensitive_missing = false;
        let mut all_missing_dead_only = true;
        let mut all_missing_entry_default = true;

        for pred in &missing_preds {
            missing_pred_kinds.push(format!("{:?}", pred.incoming_kind));
            match pred.incoming_kind {
                MissingIncomingPredKind::MissingBecauseDeadPred => {
                    all_missing_entry_default = false;
                }
                MissingIncomingPredKind::MissingBecauseEntryDefault => {
                    all_missing_dead_only = false;
                }
                MissingIncomingPredKind::MissingBecausePriorDefDominates => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    any_unsafe_prior_def_reuse = true;
                    let status = self
                        .describe_dominating_prior_def_incoming_proof(
                            pred.merge_block,
                            pred.pred_block,
                            output,
                            missing.consumer_kind,
                            missing.rhs_kind,
                        )
                        .map(|proof| format!("{:?}", proof.proof_result))
                        .unwrap_or_else(|| "PriorDefProofMissing".to_string());
                    prior_def_statuses.push(status);
                }
                MissingIncomingPredKind::MissingBecausePathSensitive => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    any_path_sensitive_missing = true;
                    if pred.pred_has_prior_definition {
                        any_unsafe_prior_def_reuse = true;
                        prior_def_statuses.push("PathSensitivePriorDef".to_string());
                    } else {
                        prior_def_statuses.push("PathSensitiveMissing".to_string());
                    }
                }
                MissingIncomingPredKind::MissingBecauseNoPriorDef => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    let status = self
                        .describe_missing_no_prior_def_proof(
                            pred.merge_block,
                            pred.pred_block,
                            output,
                            missing.consumer_kind,
                            missing.rhs_kind,
                        )
                        .map(|proof| format!("{:?}", proof.reason))
                        .unwrap_or_else(|| "NoPriorDef".to_string());
                    prior_def_statuses.push(status);
                }
                MissingIncomingPredKind::MissingBecauseLoopBackedge
                | MissingIncomingPredKind::UnknownMissingIncoming => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    prior_def_statuses.push(format!("{:?}", pred.incoming_kind));
                }
            }
        }

        let temp_only_leakage = self
            .describe_temp_only_representative_site_proof(block, op_idx, output, rhs)
            .is_some()
            || prior_def_statuses.iter().any(|status| {
                matches!(
                    status.as_str(),
                    "TempOnlyNoDef"
                        | "TempRepresentativeResidue"
                        | "RootAttributedTemp"
                        | "OtherDataTemp"
                        | "DeadPredNoDef"
                        | "DeadTempRepresentative"
                )
            });

        let result = Self::classify_missing_incoming_semantics_result(
            all_missing_dead_only,
            all_missing_entry_default,
            any_unsafe_prior_def_reuse,
            temp_only_leakage,
            any_path_sensitive_missing,
        );
        let candidate_semantics = match result {
            MissingIncomingSemanticsResult::DeadOnlyMissing => "dead-only-missing",
            MissingIncomingSemanticsResult::EntryDefaultRequired => "entry-default-required",
            MissingIncomingSemanticsResult::PathSensitiveMissing => "path-sensitive-missing",
            MissingIncomingSemanticsResult::TempOnlyLeakage => "temp-only-leakage",
            MissingIncomingSemanticsResult::UnsafePriorDefReuse => "unsafe-prior-def-reuse",
            MissingIncomingSemanticsResult::NoSafeSemantics => "no-safe-semantics",
        }
        .to_string();
        let missing_pred_has_prior_def = missing_preds
            .iter()
            .any(|pred| pred.pred_has_prior_definition);
        let missing_pred_prior_def_status = if prior_def_statuses.is_empty() {
            "none".to_string()
        } else {
            let mut counts = BTreeMap::<String, usize>::new();
            for status in prior_def_statuses {
                *counts.entry(status).or_insert(0) += 1;
            }
            counts
                .into_iter()
                .map(|(status, count)| format!("{status}={count}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        Some(MissingIncomingSemanticsProof {
            merge_block: join.merge_block,
            predecessor_count: candidate.predecessor_count,
            missing_pred_count: candidate.missing_incoming_count,
            defined_pred_count: candidate
                .predecessor_count
                .saturating_sub(candidate.missing_incoming_count),
            defined_incoming_values: join.incoming_values,
            missing_pred_kinds,
            missing_pred_has_prior_def,
            missing_pred_prior_def_status,
            consumer_kind: missing.consumer_kind,
            rhs_kind: missing.rhs_kind,
            candidate_semantics,
            result,
        })
    }

    pub(super) fn describe_explicit_merge_binding_trial(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Result<MergeBindingCandidateProof, ExplicitMergeBindingTrialReason> {
        let Some(missing_proof) =
            self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)
        else {
            return Err(ExplicitMergeBindingTrialReason::RejectedNotJoinMerge);
        };
        if !matches!(
            missing_proof.relation,
            MissingMergeBindingRelation::JoinMergeMissing
                | MissingMergeBindingRelation::LoopHeaderMergeMissing
                | MissingMergeBindingRelation::PredicateMergeMissing
        ) {
            return Err(ExplicitMergeBindingTrialReason::RejectedNotJoinMerge);
        }
        let Some(proof) = self.describe_merge_binding_candidate_proof(block, op_idx, output, rhs)
        else {
            return Err(ExplicitMergeBindingTrialReason::RejectedNotJoinMerge);
        };
        if proof.predecessor_count != 2 {
            return Err(ExplicitMergeBindingTrialReason::RejectedNonBinaryPreds);
        }
        if proof.missing_incoming_count > 0 {
            return Err(ExplicitMergeBindingTrialReason::RejectedMissingIncoming);
        }
        if proof.conflicting_incoming_count != 1 {
            return Err(ExplicitMergeBindingTrialReason::RejectedMultipleConflicts);
        }
        if !matches!(
            proof.consumer_kind,
            DisallowedSingleConsumerConsumerKind::OtherData
                | DisallowedSingleConsumerConsumerKind::StoreValue
        ) {
            return Err(ExplicitMergeBindingTrialReason::RejectedConsumerKind);
        }
        if !proof.incoming_value_kinds.iter().all(|kind| {
            matches!(
                kind,
                MergeBindingCandidateIncomingKind::VarOrConst
                    | MergeBindingCandidateIncomingKind::Arithmetic
            )
        }) {
            return Err(ExplicitMergeBindingTrialReason::RejectedUnsafeIncomingKind);
        }
        if !proof.can_synthesize_phi_like_binding {
            return Err(ExplicitMergeBindingTrialReason::RejectedUnsafeIncomingKind);
        }
        Ok(proof)
    }

    /// The bindings (and the conditional-loop-exit accumulator bindings under
    /// them) are emitted at the head of the merge block, while their incoming
    /// values and select conditions are lowered at the predecessors' sites:
    /// the join-web check places them at the merge (op 0).
    pub(super) fn synthesize_explicit_merge_bindings_for_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        let site = LoweringSite {
            block_idx: self.lowering_block_index(block),
            op_idx: 0,
        };
        self.with_join_web_pin(site, |this| {
            this.synthesize_explicit_merge_bindings_unpinned(block)
        })
    }

    fn synthesize_explicit_merge_bindings_unpinned(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        let block_idx = self.lowering_block_index(block);
        let Some(predecessor_idxs) = self.predecessors.get(block_idx).cloned() else {
            return Ok(Vec::new());
        };
        let diag = preview_builder_diag_enabled();
        let stage_started = diag.then(std::time::Instant::now);
        self.ensure_conditional_loop_exit_accumulator_bindings_for_block(&predecessor_idxs)?;
        if let Some(started) = stage_started {
            eprintln!(
                "[DIAG] merge synthesis accumulator proof: block={} predecessors={} elapsed_ms={:.3}",
                block_idx,
                predecessor_idxs.len(),
                started.elapsed().as_secs_f64() * 1000.0
            );
        }
        let allow_fallback_intrinsic = Self::explicit_merge_binding_enabled();

        struct PendingMergeBinding {
            output: Varnode,
            predecessor_blocks: Vec<u64>,
            incoming_value_kinds: Vec<MergeBindingCandidateIncomingKind>,
            incoming_values: Vec<String>,
            rhs_kind: DisallowedSingleConsumerRhsKind,
            incoming_by_pred: HashMap<u64, PreHirExpr>,
        }

        let scan_started = diag.then(std::time::Instant::now);
        let mut lowered_candidate_count = 0usize;
        let mut pending: HashMap<VarnodeKey, PendingMergeBinding> = HashMap::default();
        // Avoid recomputing `collect_join_incoming_values(block_idx, output)`
        // multiple times per candidate op across the predecessors.
        let mut join_cache: HashMap<
            VarnodeKey,
            Option<(
                Vec<u64>,
                Vec<String>,
                usize,
                bool,
                bool,
                usize,
                BTreeSet<MergeBindingCandidateIncomingKind>,
            )>,
        > = HashMap::default();
        let has_binary_preds = predecessor_idxs.len() == 2;
        for pred_idx in predecessor_idxs {
            let Some(pred_block) = self.pcode.blocks.get(pred_idx) else {
                continue;
            };
            for (op_idx, op) in pred_block.ops.iter().enumerate() {
                let Some(output) = &op.output else {
                    continue;
                };
                // The plan already carries every write reaching this merge
                // under one name; a select rebuilt from two of them would be
                // a second, unsynchronized copy of the same value.
                if self.ssa_emission_owns(output) {
                    continue;
                }
                if !matches!(
                    Self::classify_merge_binding_candidate_incoming_kind(op),
                    MergeBindingCandidateIncomingKind::VarOrConst
                        | MergeBindingCandidateIncomingKind::Arithmetic
                ) {
                    continue;
                }
                let Some((consumer_block_idx, consumer_block_addr, consumer_op_idx, _)) =
                    self.first_output_use_site_outside_block_by_index(pred_idx, op_idx, output)
                else {
                    continue;
                };
                if consumer_block_idx != block_idx {
                    continue;
                }
                lowered_candidate_count += 1;
                // Preserve exact lowering order/side effects (`lower_varnode` can
                // seed passthrough register bindings) even when the candidate
                // fails the structural join filters below.
                let Some(rhs) = self.with_lowering_site(
                    LoweringSite {
                        block_idx: pred_idx,
                        op_idx,
                    },
                    |this| this.try_lower_materialized_output_rhs(pred_block.start_address, op),
                )?
                else {
                    continue;
                };
                if !has_binary_preds || consumer_block_addr != block.start_address {
                    continue;
                }
                let Some(consumer_op) = block.ops.get(consumer_op_idx) else {
                    continue;
                };
                if consumer_op.opcode == PcodeOpcode::MultiEqual {
                    continue;
                }
                let key = VarnodeKey::from(output);
                if block.ops[..consumer_op_idx].iter().any(|candidate| {
                    candidate
                        .output
                        .as_ref()
                        .is_some_and(|out| Self::varnode_matches_key(out, &key))
                }) {
                    continue;
                }
                let matched_inputs = consumer_op
                    .inputs
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, input)| {
                        Self::varnode_matches_key(input, &key).then_some(idx)
                    })
                    .collect::<Vec<_>>();
                let consumer_kind =
                    Self::classify_disallowed_single_consumer_kind(consumer_op, &matched_inputs);
                if !matches!(
                    consumer_kind,
                    DisallowedSingleConsumerConsumerKind::OtherData
                        | DisallowedSingleConsumerConsumerKind::StoreValue
                ) {
                    continue;
                }

                let join_info = join_cache
                    .entry(key.clone())
                    .or_insert_with(|| self.collect_join_incoming_values(block_idx, output));
                let Some((
                    predecessor_blocks,
                    incoming_values,
                    incoming_value_count,
                    _values_same_across_preds,
                    _has_conflicting_incoming,
                    distinct_incoming_value_count,
                    incoming_value_kinds,
                )) = join_info.as_ref()
                else {
                    continue;
                };
                if predecessor_blocks.len() != 2 {
                    continue;
                }
                let missing_incoming_count = predecessor_blocks
                    .len()
                    .saturating_sub(*incoming_value_count);
                if missing_incoming_count > 0 {
                    continue;
                }
                let conflicting_incoming_count = distinct_incoming_value_count.saturating_sub(1);
                if conflicting_incoming_count != 1 {
                    continue;
                }
                if !incoming_value_kinds.iter().all(|kind| {
                    matches!(
                        kind,
                        MergeBindingCandidateIncomingKind::VarOrConst
                            | MergeBindingCandidateIncomingKind::Arithmetic
                    )
                }) {
                    continue;
                }
                let result = Self::classify_merge_binding_candidate_result(
                    missing_incoming_count,
                    conflicting_incoming_count,
                    incoming_value_kinds,
                    consumer_kind,
                );
                if !matches!(result, MergeBindingCandidateResult::PhiLikeBindingCandidate) {
                    continue;
                }
                let rhs_kind = Self::classify_disallowed_single_consumer_rhs_kind(&rhs);
                let entry = pending.entry(key).or_insert_with(|| PendingMergeBinding {
                    output: output.clone(),
                    predecessor_blocks: predecessor_blocks.clone(),
                    incoming_value_kinds: incoming_value_kinds.iter().copied().collect(),
                    incoming_values: incoming_values.clone(),
                    rhs_kind,
                    incoming_by_pred: HashMap::default(),
                });
                entry.incoming_by_pred.insert(pred_block.start_address, rhs);
            }
        }
        if let Some(started) = scan_started {
            eprintln!(
                "[DIAG] merge synthesis explicit scan: block={} candidates={} pending={} elapsed_ms={:.3}",
                block_idx,
                lowered_candidate_count,
                pending.len(),
                started.elapsed().as_secs_f64() * 1000.0
            );
        }

        // The scan above only ever finds a candidate when a predecessor
        // happens to contain a directly-scannable producer op whose first
        // cross-block use lands exactly here -- it can't see a value
        // flowing in through a longer chain, and it silently produces
        // nothing at all when even one of the (assumed exactly two)
        // predecessors doesn't have one. `scalar_ssa` already placed a
        // real, dominance-frontier-correct phi for every storage that's
        // live across this merge, independent of how deep any
        // predecessor's own definition chain runs. But "live across this
        // merge" is a much weaker condition than the scan's own
        // `consumer_block_idx == block_idx` gate -- a phi exists here for
        // any storage merely passing *through* this block on its way to a
        // later use (e.g. feeding a further phi downstream), and eagerly
        // materializing a binding for one of those duplicates whatever the
        // real control-flow branches already compute, rather than filling
        // a genuine gap (confirmed the hard way: an earlier version of this
        // fix without `phi_output_is_consumed_in_block` synthesized a
        // redundant `uVarN = cond ? a : b` alongside branches that already
        // computed the same value, on real corpus functions). Require a
        // *real* use of the phi's own output within this exact block --
        // the same "first use lands here" bar the scan itself already
        // clears -- before ever treating it as a synthesis candidate.
        //
        // `resolve_ssa_value_to_expr` additionally excludes any operand
        // whose defining op sits inside a loop body -- see its own doc
        // comment for why: a value redefined every iteration means "the
        // op that defines this SSA value" is only a *one-iteration* delta,
        // not the value actually reaching the merge block, wherever that
        // merge sits relative to the loop (confirmed on `___chkstk_ms` in
        // the dev corpus, where the merge block itself was NOT the loop
        // header -- it was the join *after* the whole if-guarded loop --
        // so gating on "is this merge block a loop head" alone missed it;
        // the real invariant has to live at the operand, not the merge
        // site).
        if let Some(phis) = self.scalar_ssa.phis.get(&(block_idx as u32)).cloned() {
            for phi in &phis {
                if self.ssa_emission.storages.contains(&phi.storage) {
                    continue;
                }
                if !self.phi_output_is_consumed_in_block(block_idx, phi.output) {
                    continue;
                }
                let varnode = Varnode {
                    space_id: phi.storage.space_id,
                    offset: phi.storage.offset,
                    size: phi.storage.size,
                    is_constant: false,
                    constant_val: 0,
                };
                let key = VarnodeKey::from(&varnode);
                let scan_result_is_usable = pending.get(&key).is_some_and(|entry| {
                    entry.predecessor_blocks.len() == 2
                        && entry
                            .predecessor_blocks
                            .iter()
                            .all(|pred| entry.incoming_by_pred.contains_key(pred))
                });
                if scan_result_is_usable {
                    continue;
                }
                let Some((predecessor_blocks, incoming_by_pred)) =
                    self.resolve_ssa_phi_incoming_by_pred(phi, block_idx)
                else {
                    continue;
                };
                pending.insert(
                    key,
                    PendingMergeBinding {
                        output: varnode,
                        predecessor_blocks,
                        incoming_value_kinds: Vec::new(),
                        incoming_values: vec!["<scalar_ssa phi>".to_string()],
                        rhs_kind: DisallowedSingleConsumerRhsKind::Other,
                        incoming_by_pred,
                    },
                );
            }
        }

        let mut entries = pending.into_iter().collect::<Vec<_>>();
        entries.sort_by_key(|(key, _)| (key.space_id, key.offset, key.size));

        let mut stmts = Vec::new();
        for (_key, pending) in entries {
            if pending.predecessor_blocks.len() != 2
                || !pending
                    .predecessor_blocks
                    .iter()
                    .all(|pred| pending.incoming_by_pred.contains_key(pred))
            {
                continue;
            }
            let args = pending
                .predecessor_blocks
                .iter()
                .filter_map(|pred| pending.incoming_by_pred.get(pred).cloned())
                .collect::<Vec<_>>();
            if args.len() != 2 {
                continue;
            }
            let select_rhs = self.synthesize_explicit_merge_select(
                block_idx,
                &pending.predecessor_blocks,
                &pending.incoming_by_pred,
                &pending.output,
            );
            if select_rhs.is_none() && !allow_fallback_intrinsic {
                continue;
            }
            let binding = self.ensure_explicit_merge_binding_for_block(block_idx, &pending.output);
            self.trace_explicit_merge_binding_trial(
                block.start_address,
                &pending.output,
                &pending.predecessor_blocks,
                &pending.incoming_values,
                &pending.incoming_value_kinds,
                pending.rhs_kind,
                &binding.name,
                true,
                ExplicitMergeBindingTrialReason::PhiLikeBindingMaterialized,
            );
            self.telemetry
                .materialization
                .replacement_plan_merge_binding_count += 1;
            stmts.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(binding.name),
                rhs: select_rhs.unwrap_or_else(|| PreHirExpr::Call {
                    origin: None,
                    target: "__fission_merge2".to_string(),
                    args,
                    ty: type_from_size(pending.output.size, false),
                }),
            });
        }

        Ok(stmts)
    }

    fn ensure_conditional_loop_exit_accumulator_bindings_for_block(
        &mut self,
        predecessor_idxs: &[usize],
    ) -> Result<(), MlilPreviewError> {
        let predecessor_blocks = predecessor_idxs
            .iter()
            .filter_map(|pred_idx| self.pcode.blocks.get(*pred_idx).cloned())
            .collect::<Vec<_>>();
        for pred_block in predecessor_blocks {
            for (op_idx, op) in pred_block.ops.iter().enumerate() {
                let Some(output) = op.output.as_ref() else {
                    continue;
                };
                if output.size != self.options.pointer_size
                    || !self.is_conditional_loop_exit_accumulator_site_candidate(
                        &pred_block,
                        op_idx,
                        output,
                    )
                {
                    continue;
                }
                let Some(rhs) = self.with_lowering_site(
                    LoweringSite {
                        block_idx: self.lowering_block_index(&pred_block),
                        op_idx,
                    },
                    |this| this.try_lower_materialized_output_rhs(pred_block.start_address, op),
                )?
                else {
                    continue;
                };
                let _ = self.merge_binding_name_for_conditional_loop_exit_accumulator(
                    &pred_block,
                    op_idx,
                    output,
                    &rhs,
                );
            }
        }
        Ok(())
    }

    /// `true` if `value_id` is read by any op within `block_idx` itself --
    /// the same "first use lands here" bar the ad hoc predecessor-op scan
    /// in `synthesize_explicit_merge_bindings_for_block` already requires
    /// of its own candidates (`consumer_block_idx == block_idx`). A phi
    /// existing at `block_idx` only proves the storage is live *across*
    /// this merge, not that anything in this specific block reads it --
    /// synthesizing a binding for the former is unsound: see the doc
    /// comment at the phi loop's call site for the corpus regression this
    /// gate exists to prevent.
    fn phi_output_is_consumed_in_block(&self, block_idx: usize, value_id: SsaValueId) -> bool {
        let Ok(block_idx) = u32::try_from(block_idx) else {
            return false;
        };
        let start = SsaUseSite {
            block: block_idx,
            op: 0,
            input: 0,
        };
        let Some(end_block) = block_idx.checked_add(1) else {
            return false;
        };
        let end = SsaUseSite {
            block: end_block,
            op: 0,
            input: 0,
        };
        self.scalar_ssa
            .operation_inputs
            .range(start..end)
            .any(|(_, pieces)| pieces.iter().any(|piece| piece.value == value_id))
    }

    /// Resolve every operand of a scalar-SSA phi into the same
    /// `(predecessor start address -> PreHirExpr)` shape the ad hoc scan in
    /// `synthesize_explicit_merge_bindings_for_block` builds for its own
    /// candidates, using the SSA congruence facts as ground truth instead of
    /// "did I happen to find a producer op with a directly visible
    /// cross-block use." `None` if any single operand can't be resolved
    /// (see `resolve_ssa_value_to_expr`) -- a partial phi is not a safe
    /// substitute for the scan's own best-effort result, so this only ever
    /// adds a binding the scan didn't already provide, never removes one.
    fn resolve_ssa_phi_incoming_by_pred(
        &mut self,
        phi: &NirPhiNode,
        merge_block_idx: usize,
    ) -> Option<(Vec<u64>, HashMap<u64, PreHirExpr>)> {
        let mut predecessor_blocks = Vec::with_capacity(phi.operands.len());
        let mut incoming_by_pred = HashMap::default();
        for operand in &phi.operands {
            if operand.predecessor == fission_midend_core::ir::SSA_ENTRY_PREDECESSOR {
                return None;
            }
            let pred_addr = self
                .pcode
                .blocks
                .get(operand.predecessor as usize)?
                .start_address;
            let expr = self.resolve_ssa_value_to_expr(operand.value, merge_block_idx)?;
            predecessor_blocks.push(pred_addr);
            incoming_by_pred.insert(pred_addr, expr);
        }
        Some((predecessor_blocks, incoming_by_pred))
    }

    /// Resolve an SSA value to a `PreHirExpr` by walking to its defining
    /// p-code operation and lowering it the same way the ad hoc
    /// predecessor-op scan already does for its own candidates. Declines
    /// (`None`) rather than guessing for three cases:
    ///
    /// - The defining op sits inside a natural loop body that does *not*
    ///   also contain `merge_block_idx`. "The op that defines this SSA
    ///   value" is only a *one-iteration* delta relative to whatever the
    ///   value was on entry to that iteration -- resolving it as a flat
    ///   expression and evaluating it once at a merge point outside the
    ///   loop silently drops every iteration but the last (confirmed on
    ///   `___chkstk_ms` in the dev corpus: a synthesized
    ///   `eax < 4096 ? iVar4 : ptr - 1024` applied the loop latch's
    ///   one-iteration decrement as if the loop could only ever run once,
    ///   producing a wrong pointer for any stack probe spanning more than
    ///   one 4KiB page). When the merge block is *inside* the same loop
    ///   (an if/else joining back within one iteration), the defining op
    ///   still only runs once per pass through the merge, so that case
    ///   stays allowed. Loop-carried values crossing an iteration boundary
    ///   are already handled correctly elsewhere, by the
    ///   `loop_carried_lhs_name`-style heuristics in `materialize/mod.rs`
    ///   that reuse a name across iterations instead of trying to
    ///   precompute a closed-form merged value.
    /// - A value whose definition is itself another phi (would need a
    ///   correctly-ordered recursive materialization this pass doesn't
    ///   attempt -- the defining block may not have had its own merge
    ///   bindings synthesized yet, depending on lowering order).
    /// - A function-entry value (`Input`, ambiguous between "a genuine
    ///   calling-convention parameter" and "just the first read of a
    ///   caller-saved scratch register" without deeper integration than
    ///   this fix adds).
    ///
    /// All three fall back to whatever the existing ad hoc scan already
    /// produces (or doesn't) for that storage, unchanged.
    pub(in crate::midend::builder) fn resolve_ssa_value_to_expr(
        &mut self,
        value_id: SsaValueId,
        merge_block_idx: usize,
    ) -> Option<PreHirExpr> {
        let value = self.scalar_ssa.values.get(value_id.0 as usize)?.clone();
        let SsaValueDefinition::Operation(site) = value.definition else {
            return None;
        };
        let defining_block = site.block as usize;
        let crosses_loop_iteration_boundary = self.loop_bodies.iter().any(|loop_body| {
            loop_body.body.contains(&defining_block) && !loop_body.body.contains(&merge_block_idx)
        });
        if crosses_loop_iteration_boundary {
            return None;
        }
        let block = self.pcode.blocks.get(site.block as usize)?;
        let block_addr = block.start_address;
        let op = block.ops.get(site.op as usize)?.clone();
        if let Some(output) = op.output.as_ref()
            && (((site.op as usize + 1)..block.ops.len())
                .any(|idx| self.op_clobbers_return_register_definition(block, idx, output))
                || self
                    .prove_definition_reaches_block_entry(
                        site.block as usize,
                        site.op as usize,
                        output,
                        merge_block_idx,
                    )
                    .is_none())
        {
            return None;
        }
        self.with_lowering_site(
            LoweringSite {
                block_idx: site.block as usize,
                op_idx: site.op as usize,
            },
            |this| this.try_lower_materialized_output_rhs(block_addr, &op),
        )
        .ok()
        .flatten()
    }

    fn synthesize_explicit_merge_select(
        &mut self,
        merge_block_idx: usize,
        predecessor_blocks: &[u64],
        incoming_by_pred: &HashMap<u64, PreHirExpr>,
        output: &Varnode,
    ) -> Option<PreHirExpr> {
        if predecessor_blocks.len() != 2 {
            return None;
        }
        let merge_target = self.block_target_key(merge_block_idx);
        let ty = type_from_size(output.size, false);

        // Case 1: One of the direct predecessors has the CBranch
        for pred_addr in predecessor_blocks {
            let pred_idx = *self.address_to_index.get(pred_addr)?;
            let other_addr = predecessor_blocks
                .iter()
                .copied()
                .find(|candidate| candidate != pred_addr)?;
            let other_idx = *self.address_to_index.get(&other_addr)?;
            let other_target = self.block_target_key(other_idx);
            let false_target = self.pcode_fallthrough_address(pred_idx)?;
            if let Some((true_target, cond)) = self.lower_cbranch_condition_for_block(pred_idx) {
                let true_expr = if true_target == merge_target {
                    incoming_by_pred.get(pred_addr)?.clone()
                } else if true_target == other_target {
                    incoming_by_pred.get(&other_addr)?.clone()
                } else {
                    continue;
                };
                let else_expr = if false_target == merge_target {
                    incoming_by_pred.get(pred_addr)?.clone()
                } else if false_target == other_target {
                    incoming_by_pred.get(&other_addr)?.clone()
                } else {
                    continue;
                };
                return Some(PreHirExpr::Select {
                    cond: Box::new(cond),
                    then_expr: Box::new(true_expr),
                    else_expr: Box::new(else_expr),
                    ty,
                });
            }
        }

        // Case 2: Diamond branch (the branch is a predecessor of the two direct predecessors)
        let pred_addr_a = predecessor_blocks[0];
        let pred_addr_b = predecessor_blocks[1];
        let pred_idx_a = *self.address_to_index.get(&pred_addr_a)?;
        let pred_idx_b = *self.address_to_index.get(&pred_addr_b)?;

        if let Some((branch_idx, _)) =
            self.find_diamond_branch_for_predecessors(pred_idx_a, pred_idx_b)
        {
            if let Some((true_target_key, cond)) =
                self.lower_cbranch_condition_for_block(branch_idx)
            {
                let target_key_a = self.block_target_key(pred_idx_a);
                let target_key_b = self.block_target_key(pred_idx_b);
                let (true_addr, false_addr) = if true_target_key == target_key_a {
                    (pred_addr_a, pred_addr_b)
                } else if true_target_key == target_key_b {
                    (pred_addr_b, pred_addr_a)
                } else {
                    return None;
                };

                let true_expr = incoming_by_pred.get(&true_addr)?.clone();
                let false_expr = incoming_by_pred.get(&false_addr)?.clone();

                return Some(PreHirExpr::Select {
                    cond: Box::new(cond),
                    then_expr: Box::new(true_expr),
                    else_expr: Box::new(false_expr),
                    ty,
                });
            }
        }

        None
    }

    fn classify_missing_incoming_pred_kind(
        pred_is_entry: bool,
        pred_reachable_from_entry: bool,
        merge_reaches_pred: bool,
        pred_has_prior_definition: bool,
        prior_def_dominates_pred: bool,
    ) -> MissingIncomingPredKind {
        if pred_is_entry {
            return MissingIncomingPredKind::MissingBecauseEntryDefault;
        }
        if !pred_reachable_from_entry {
            return MissingIncomingPredKind::MissingBecauseDeadPred;
        }
        if merge_reaches_pred {
            return MissingIncomingPredKind::MissingBecauseLoopBackedge;
        }
        if pred_has_prior_definition && prior_def_dominates_pred {
            return MissingIncomingPredKind::MissingBecausePriorDefDominates;
        }
        if pred_has_prior_definition {
            return MissingIncomingPredKind::MissingBecausePathSensitive;
        }
        MissingIncomingPredKind::MissingBecauseNoPriorDef
    }

    fn classify_dominating_prior_def_proof_result(
        prior_def_dominates_merge: bool,
        redefined_between_prior_and_merge: bool,
        redefined_on_pred_path: bool,
        crosses_call_or_store: bool,
    ) -> DominatingPriorDefProofResult {
        if !prior_def_dominates_merge {
            if redefined_on_pred_path || redefined_between_prior_and_merge {
                return DominatingPriorDefProofResult::PriorDefPathSensitive;
            }
            return DominatingPriorDefProofResult::PriorDefDoesNotDominateMerge;
        }
        if redefined_on_pred_path || redefined_between_prior_and_merge {
            return DominatingPriorDefProofResult::PriorDefRedefinedBeforeMerge;
        }
        if crosses_call_or_store {
            return DominatingPriorDefProofResult::PriorDefCrossesCallOrStore;
        }
        DominatingPriorDefProofResult::PriorDefStableToMerge
    }

    fn classify_missing_no_prior_def_reason(
        pred_is_entry: bool,
        pred_is_dead: bool,
        output: &Varnode,
    ) -> (MissingNoPriorDefReason, String) {
        if pred_is_dead {
            return (
                MissingNoPriorDefReason::DeadPredNoDef,
                "dead-pred".to_string(),
            );
        }
        if pred_is_entry {
            return (
                MissingNoPriorDefReason::EntryDefaultCandidate,
                "entry-default".to_string(),
            );
        }
        if output.space_id == REGISTER_SPACE_ID {
            return (
                MissingNoPriorDefReason::RegisterDefault,
                "register-default".to_string(),
            );
        }
        if output.space_id == UNIQUE_SPACE_ID && !output.is_constant {
            return (
                MissingNoPriorDefReason::TempOnlyNoDef,
                "temp-only".to_string(),
            );
        }
        if output.is_constant {
            return (
                MissingNoPriorDefReason::UndefinedIncoming,
                "const-undef".to_string(),
            );
        }
        (MissingNoPriorDefReason::TrueNoPriorDef, "none".to_string())
    }

    fn classify_temp_only_representative_reason(
        root_attributed: bool,
        dead_pred: bool,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        source_event: &str,
    ) -> TempOnlyRepresentativeReason {
        if dead_pred {
            return TempOnlyRepresentativeReason::DeadTempRepresentative;
        }
        if root_attributed {
            return TempOnlyRepresentativeReason::RootAttributedTemp;
        }
        if source_event == "TempOnlyNoDef" {
            return TempOnlyRepresentativeReason::TempRepresentativeResidue;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                TempOnlyRepresentativeReason::StoreValueTemp
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                TempOnlyRepresentativeReason::OtherDataTemp
            }
            _ => TempOnlyRepresentativeReason::MergeCrossingTemp,
        }
    }

    pub(super) fn describe_missing_incoming_pred_proofs(
        &self,
        event_block: u64,
        merge_block: u64,
        output: &Varnode,
    ) -> Vec<MissingIncomingPredProof> {
        let Some(merge_block_idx) = self.address_to_index.get(&merge_block).copied() else {
            return Vec::new();
        };
        let Some(entry_block_addr) = self.pcode.blocks.first().map(|block| block.start_address)
        else {
            return Vec::new();
        };
        let Some(entry_block_idx) = self.address_to_index.get(&entry_block_addr).copied() else {
            return Vec::new();
        };
        let Some(predecessor_idxs) = self.predecessors.get(merge_block_idx) else {
            return Vec::new();
        };

        predecessor_idxs
            .iter()
            .filter_map(|pred_idx| {
                let pred_block = self.pcode.blocks.get(*pred_idx)?;
                let pred_has_definition =
                    Self::first_output_redefinition_in_block_from(pred_block, 0, output).is_some();
                if pred_has_definition {
                    return None;
                }

                let best_prior_def = self.best_prior_definition_for_missing_pred(*pred_idx, output);

                let pred_reaches_merge =
                    self.block_can_reach(*pred_idx, merge_block_idx, merge_block_idx);
                let pred_reachable_from_entry = self
                    .shortest_forward_distance(entry_block_idx, *pred_idx)
                    .is_some();
                let pred_has_prior_definition = best_prior_def.is_some();
                let prior_def_dominates_pred = best_prior_def
                    .as_ref()
                    .map(|candidate| candidate.4)
                    .unwrap_or(false);
                let incoming_kind = Self::classify_missing_incoming_pred_kind(
                    pred_block.start_address == entry_block_addr,
                    pred_reachable_from_entry,
                    self.block_can_reach(merge_block_idx, *pred_idx, merge_block_idx),
                    pred_has_prior_definition,
                    prior_def_dominates_pred,
                );

                Some(MissingIncomingPredProof {
                    event_block,
                    merge_block,
                    pred_block: pred_block.start_address,
                    pred_reaches_merge,
                    pred_has_definition,
                    pred_has_prior_definition,
                    prior_def_block: best_prior_def.as_ref().map(|candidate| candidate.1),
                    prior_def_op_seq: best_prior_def.as_ref().map(|candidate| candidate.3),
                    incoming_kind,
                })
            })
            .collect()
    }

    pub(super) fn describe_dominating_prior_def_incoming_proof(
        &self,
        merge_block: u64,
        pred_block: u64,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<DominatingPriorDefIncomingProof> {
        let merge_block_idx = self.address_to_index.get(&merge_block).copied()?;
        let pred_block_idx = self.address_to_index.get(&pred_block).copied()?;
        let best_prior_def = self.best_prior_definition_for_missing_pred(pred_block_idx, output)?;
        if !best_prior_def.4 {
            return None;
        }
        let prior_def_dominates_merge = self.dom_tree.dominates(best_prior_def.0, merge_block_idx);
        let redefined_between_prior_and_merge = self.path_slice_has_output_redefinition(
            best_prior_def.0,
            Some(best_prior_def.2),
            merge_block_idx,
            output,
        );
        let redefined_on_pred_path =
            self.path_slice_has_output_redefinition(pred_block_idx, None, merge_block_idx, output);
        let crosses_call_or_store = self.path_slice_crosses_call_or_store(
            best_prior_def.0,
            Some(best_prior_def.2),
            merge_block_idx,
        );
        let proof_result = Self::classify_dominating_prior_def_proof_result(
            prior_def_dominates_merge,
            redefined_between_prior_and_merge,
            redefined_on_pred_path,
            crosses_call_or_store,
        );
        Some(DominatingPriorDefIncomingProof {
            merge_block,
            pred_block,
            prior_def_block: best_prior_def.1,
            prior_def_op_seq: best_prior_def.3,
            prior_def_rhs: best_prior_def.6,
            prior_def_dominates_pred: best_prior_def.4,
            prior_def_dominates_merge,
            redefined_between_prior_and_merge,
            redefined_on_pred_path,
            consumer_kind,
            rhs_kind,
            proof_result,
        })
    }

    pub(super) fn describe_missing_no_prior_def_proof(
        &self,
        merge_block: u64,
        pred_block: u64,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<MissingNoPriorDefProof> {
        let merge_block_idx = self.address_to_index.get(&merge_block).copied()?;
        let pred_block_idx = self.address_to_index.get(&pred_block).copied()?;
        let entry_block_addr = self.pcode.blocks.first()?.start_address;
        let entry_block_idx = self.address_to_index.get(&entry_block_addr).copied()?;
        let pred_block_ref = self.pcode.blocks.get(pred_block_idx)?;
        if Self::first_output_redefinition_in_block_from(pred_block_ref, 0, output).is_some() {
            return None;
        }
        if self
            .best_prior_definition_for_missing_pred(pred_block_idx, output)
            .is_some()
        {
            return None;
        }
        let pred_reaches_merge =
            self.block_can_reach(pred_block_idx, merge_block_idx, merge_block_idx);
        let pred_is_entry = pred_block == entry_block_addr;
        let pred_is_dead = self
            .shortest_forward_distance(entry_block_idx, pred_block_idx)
            .is_none();
        let (reason, default_candidate) =
            Self::classify_missing_no_prior_def_reason(pred_is_entry, pred_is_dead, output);
        Some(MissingNoPriorDefProof {
            merge_block,
            pred_block,
            pred_reaches_merge,
            pred_is_entry,
            pred_is_dead,
            output_space: output.space_id,
            output_size: output.size,
            consumer_kind,
            rhs_kind,
            default_candidate,
            reason,
        })
    }

    pub(super) fn describe_temp_only_representative_proof(
        &self,
        merge_block: u64,
        pred_block: Option<u64>,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
        source_event: &str,
        root_attributed: bool,
        dead_pred: bool,
    ) -> Option<TempOnlyRepresentativeProof> {
        if output.space_id != UNIQUE_SPACE_ID || output.is_constant {
            return None;
        }
        let reason = Self::classify_temp_only_representative_reason(
            root_attributed,
            dead_pred,
            consumer_kind,
            source_event,
        );
        Some(TempOnlyRepresentativeProof {
            merge_block,
            pred_block,
            consumer_kind,
            rhs_kind,
            defining_event: format!(
                "space:{} off:0x{:x} size:{}",
                output.space_id, output.offset, output.size
            ),
            materialization_event: source_event.to_string(),
            has_real_storage: false,
            has_later_use: true,
            crosses_merge: true,
            root_attributed,
            reason,
        })
    }

    pub(super) fn describe_temp_only_representative_site_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<TempOnlyRepresentativeProof> {
        let missing = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        if missing.relation == MissingMergeBindingRelation::RepresentativeOnlyMissing {
            return self.describe_temp_only_representative_proof(
                missing.merge_block,
                None,
                output,
                missing.consumer_kind,
                missing.rhs_kind,
                "RepresentativeOnlyMissing",
                false,
                false,
            );
        }
        if let Some(unknown) =
            self.describe_unknown_missing_merge_attribution(block, op_idx, output, rhs)
        {
            let source_event = match unknown.reason {
                UnknownMissingMergeAttributionReason::SyntheticRootBlock => {
                    Some(("SyntheticRootBlock", true))
                }
                UnknownMissingMergeAttributionReason::OtherDataRepresentative => {
                    Some(("OtherDataRepresentative", false))
                }
                _ => None,
            };
            if let Some((source_event, root_attributed)) = source_event {
                return self.describe_temp_only_representative_proof(
                    unknown.merge_block,
                    None,
                    output,
                    unknown.consumer_kind,
                    unknown.rhs_kind,
                    source_event,
                    root_attributed,
                    false,
                );
            }
        }
        for incoming in self.describe_missing_incoming_pred_proofs(
            block.start_address,
            missing.merge_block,
            output,
        ) {
            if matches!(
                incoming.incoming_kind,
                MissingIncomingPredKind::MissingBecauseNoPriorDef
                    | MissingIncomingPredKind::MissingBecauseDeadPred
                    | MissingIncomingPredKind::MissingBecauseEntryDefault
            ) {
                if let Some(no_prior) = self.describe_missing_no_prior_def_proof(
                    incoming.merge_block,
                    incoming.pred_block,
                    output,
                    missing.consumer_kind,
                    missing.rhs_kind,
                ) {
                    let source_event = match no_prior.reason {
                        MissingNoPriorDefReason::TempOnlyNoDef => Some(("TempOnlyNoDef", false)),
                        MissingNoPriorDefReason::DeadPredNoDef => Some(("DeadPredNoDef", false)),
                        _ => None,
                    };
                    if let Some((source_event, root_attributed)) = source_event {
                        return self.describe_temp_only_representative_proof(
                            no_prior.merge_block,
                            Some(no_prior.pred_block),
                            output,
                            no_prior.consumer_kind,
                            no_prior.rhs_kind,
                            source_event,
                            root_attributed,
                            no_prior.reason == MissingNoPriorDefReason::DeadPredNoDef,
                        );
                    }
                }
            }
        }
        None
    }

    pub(super) fn describe_unknown_missing_merge_attribution(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<UnknownMissingMergeAttributionProof> {
        let proof = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        if proof.relation != MissingMergeBindingRelation::UnknownMissingMerge {
            return None;
        }
        let function_entry_block = self.pcode.blocks.first()?.start_address;
        let merge_block_idx = self.address_to_index.get(&proof.merge_block).copied();
        let merge_block_is_entry = proof.merge_block == function_entry_block;
        let successor_count = merge_block_idx
            .and_then(|idx| self.successors.get(idx))
            .map_or(0, Vec::len);
        let reason = self.classify_unknown_missing_merge_attribution_reason(
            block.start_address,
            proof.merge_block,
            function_entry_block,
            merge_block_is_entry,
            proof.predecessor_count,
            successor_count,
            proof.consumer_kind,
        );
        Some(UnknownMissingMergeAttributionProof {
            merge_block: proof.merge_block,
            function_entry_block,
            merge_block_is_entry,
            predecessor_count: proof.predecessor_count,
            successor_count,
            incoming_value_count: proof.incoming_value_count,
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            reason,
        })
    }

    fn classify_synthetic_root_merge_reason(
        selected_is_entry: bool,
        nearest_join_block: Option<usize>,
        nearest_postdom_join: Option<usize>,
        has_existing_binding: bool,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> SyntheticRootMergeAttributionReason {
        if has_existing_binding {
            return SyntheticRootMergeAttributionReason::RootRepresentativeOnly;
        }
        if nearest_join_block.is_none() && nearest_postdom_join.is_none() {
            return SyntheticRootMergeAttributionReason::NoNearestJoinFound;
        }
        if nearest_join_block.is_some() || nearest_postdom_join.is_some() {
            return SyntheticRootMergeAttributionReason::ForwardJoinExistsButNotSelected;
        }
        if selected_is_entry {
            return SyntheticRootMergeAttributionReason::EntryBlockAsMergeFallback;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                SyntheticRootMergeAttributionReason::StoreValueAtRoot
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                SyntheticRootMergeAttributionReason::OtherDataAtRoot
            }
            _ => SyntheticRootMergeAttributionReason::UnknownRootAttribution,
        }
    }

    pub(super) fn describe_synthetic_root_merge_attribution(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<SyntheticRootMergeAttributionProof> {
        let unknown =
            self.describe_unknown_missing_merge_attribution(block, op_idx, output, rhs)?;
        if unknown.reason != UnknownMissingMergeAttributionReason::SyntheticRootBlock {
            return None;
        }
        let event_block_idx = self.block_position(block)?;
        let entry_block_idx = self
            .address_to_index
            .get(&unknown.function_entry_block)
            .copied()?;
        let selected_merge_idx = self.address_to_index.get(&unknown.merge_block).copied()?;
        let nearest_join = self.nearest_forward_join_block(event_block_idx);
        let nearest_postdom_join = self.nearest_postdom_join_block(event_block_idx);
        let missing = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        let reason = Self::classify_synthetic_root_merge_reason(
            unknown.merge_block_is_entry,
            nearest_join.map(|(idx, _)| idx),
            nearest_postdom_join.map(|(idx, _)| idx),
            missing.has_existing_binding,
            unknown.consumer_kind,
        );
        Some(SyntheticRootMergeAttributionProof {
            event_block: block.start_address,
            entry_block: unknown.function_entry_block,
            selected_merge_block: unknown.merge_block,
            selected_is_entry: unknown.merge_block_is_entry,
            event_block_is_entry: block.start_address == unknown.function_entry_block,
            event_block_dominates: self.dom_tree.dominates(event_block_idx, selected_merge_idx),
            nearest_join_block: nearest_join
                .map(|(idx, _)| self.pcode.blocks.get(idx).map(|b| b.start_address))
                .flatten(),
            nearest_join_distance: nearest_join.map(|(_, distance)| distance),
            nearest_postdom_join: nearest_postdom_join
                .map(|(idx, _)| self.pcode.blocks.get(idx).map(|b| b.start_address))
                .flatten(),
            postdom_distance: nearest_postdom_join.map(|(_, distance)| distance),
            block_successor_count: self.successors.get(event_block_idx).map_or(0, Vec::len),
            entry_successor_count: self.successors.get(entry_block_idx).map_or(0, Vec::len),
            consumer_kind: unknown.consumer_kind,
            rhs_kind: unknown.rhs_kind,
            reason,
        })
    }

    fn classify_forward_join_not_selected_rejected_reason(
        &self,
        event_block_idx: usize,
        forward_join_idx: usize,
        event_reaches_forward_join: bool,
        forward_join_postdominates_event: Option<bool>,
        forward_join_predecessor_count: usize,
        crosses_switch_boundary: bool,
    ) -> ForwardJoinNotSelectedRejectedReason {
        if !event_reaches_forward_join {
            return ForwardJoinNotSelectedRejectedReason::JoinNotReachableFromEvent;
        }
        if crosses_switch_boundary {
            return ForwardJoinNotSelectedRejectedReason::JoinCrossesSwitchBoundary;
        }
        if self.block_can_reach(forward_join_idx, event_block_idx, forward_join_idx) {
            return ForwardJoinNotSelectedRejectedReason::JoinCrossesLoopBoundary;
        }
        let Some(forward_join_postdominates_event) = forward_join_postdominates_event else {
            return ForwardJoinNotSelectedRejectedReason::JoinDominanceUnknown;
        };
        if !forward_join_postdominates_event {
            return ForwardJoinNotSelectedRejectedReason::JoinDoesNotPostdominate;
        }
        if forward_join_predecessor_count > 2 {
            return ForwardJoinNotSelectedRejectedReason::JoinHasMultipleAmbiguousPreds;
        }
        ForwardJoinNotSelectedRejectedReason::JoinRejectedByCurrentSelectionPolicy
    }

    pub(super) fn describe_forward_join_not_selected_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<ForwardJoinNotSelectedProof> {
        let synthetic =
            self.describe_synthetic_root_merge_attribution(block, op_idx, output, rhs)?;
        if synthetic.reason != SyntheticRootMergeAttributionReason::ForwardJoinExistsButNotSelected
        {
            return None;
        }
        let event_block_idx = self.address_to_index.get(&synthetic.event_block).copied()?;
        let forward_join = self
            .nearest_postdom_join_block(event_block_idx)
            .or_else(|| self.nearest_forward_join_block(event_block_idx))?;
        let forward_join_idx = forward_join.0;
        let forward_join_block = self.pcode.blocks.get(forward_join_idx)?;
        let event_reaches_forward_join = self
            .shortest_forward_distance(event_block_idx, forward_join_idx)
            .is_some();
        let forward_join_postdominates_event = self
            .cfg_facts
            .postdominators()
            .postdominators()
            .get(&event_block_idx)
            .map(|set| set.contains(&forward_join_idx));
        let forward_join_predecessor_count =
            self.predecessors.get(forward_join_idx).map_or(0, Vec::len);
        let forward_join_successor_count =
            self.successors.get(forward_join_idx).map_or(0, Vec::len);
        let crosses_switch_boundary = self
            .path_crosses_switch_boundary(event_block_idx, forward_join_idx)
            .unwrap_or(false);
        let rejected_reason = self.classify_forward_join_not_selected_rejected_reason(
            event_block_idx,
            forward_join_idx,
            event_reaches_forward_join,
            forward_join_postdominates_event,
            forward_join_predecessor_count,
            crosses_switch_boundary,
        );
        Some(ForwardJoinNotSelectedProof {
            event_block: synthetic.event_block,
            selected_merge_block: synthetic.selected_merge_block,
            forward_join_block: forward_join_block.start_address,
            forward_join_distance: Some(forward_join.1),
            forward_join_predecessor_count,
            forward_join_successor_count,
            event_reaches_forward_join,
            forward_join_postdominates_event: forward_join_postdominates_event.unwrap_or(false),
            consumer_kind: synthetic.consumer_kind,
            rhs_kind: synthetic.rhs_kind,
            rejected_reason,
        })
    }

    pub(super) fn describe_ambiguous_join_pred_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<AmbiguousJoinPredProof> {
        let proof = self.describe_forward_join_not_selected_proof(block, op_idx, output, rhs)?;
        if proof.rejected_reason
            != ForwardJoinNotSelectedRejectedReason::JoinHasMultipleAmbiguousPreds
        {
            return None;
        }
        let event_block_idx = self.address_to_index.get(&proof.event_block).copied()?;
        let forward_join_idx = self
            .address_to_index
            .get(&proof.forward_join_block)
            .copied()?;
        let predecessor_idxs = self.predecessors.get(forward_join_idx)?.clone();
        let predecessor_blocks = predecessor_idxs
            .iter()
            .filter_map(|idx| self.pcode.blocks.get(*idx).map(|block| block.start_address))
            .collect::<Vec<_>>();
        let mut incoming_values = Vec::new();
        let mut event_pred_index = None;
        let mut event_pred_value = None;

        for (pred_list_idx, pred_idx) in predecessor_idxs.iter().enumerate() {
            let pred_block = self.pcode.blocks.get(*pred_idx)?;
            let pred_value = Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                .map(|(_, op)| Self::format_incoming_value(op));
            if event_pred_index.is_none()
                && self.block_can_reach(event_block_idx, *pred_idx, forward_join_idx)
            {
                event_pred_index = Some(pred_list_idx);
                event_pred_value = pred_value.clone();
            }
            incoming_values.push(format!(
                "pred=0x{:x}:{}",
                pred_block.start_address,
                pred_value.clone().unwrap_or_else(|| "none".to_string())
            ));
        }

        let defined_values = predecessor_idxs
            .iter()
            .filter_map(|pred_idx| {
                self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                    Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                        .map(|(_, op)| Self::format_incoming_value(op))
                })
            })
            .collect::<Vec<_>>();
        let incoming_value_count = defined_values.len();
        let distinct_values = defined_values.iter().cloned().collect::<HashSet<_>>();
        let values_same_across_preds = !defined_values.is_empty() && distinct_values.len() == 1;
        let has_missing_incoming = incoming_value_count < predecessor_idxs.len();
        let has_conflicting_incoming = distinct_values.len() > 1;
        let reason = Self::classify_ambiguous_join_pred_reason(
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            event_pred_index.is_some() && event_pred_value.is_some(),
            incoming_value_count,
            proof.consumer_kind,
        );

        Some(AmbiguousJoinPredProof {
            event_block: proof.event_block,
            forward_join_block: proof.forward_join_block,
            predecessor_blocks,
            incoming_value_count,
            incoming_values,
            event_pred_index,
            event_pred_value,
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            reason,
        })
    }

    fn classify_ambiguous_join_pred_reason(
        values_same_across_preds: bool,
        has_missing_incoming: bool,
        has_conflicting_incoming: bool,
        event_pred_has_value: bool,
        incoming_value_count: usize,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> AmbiguousJoinPredReason {
        if values_same_across_preds && !has_missing_incoming {
            return AmbiguousJoinPredReason::AllIncomingSame;
        }
        if has_missing_incoming {
            return AmbiguousJoinPredReason::MissingIncomingForSomePred;
        }
        if has_conflicting_incoming {
            return AmbiguousJoinPredReason::ConflictingIncomingValues;
        }
        if event_pred_has_value && incoming_value_count == 1 {
            return AmbiguousJoinPredReason::EventPredOnlyValue;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                AmbiguousJoinPredReason::StoreValueAmbiguous
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                AmbiguousJoinPredReason::OtherDataAmbiguous
            }
            _ => AmbiguousJoinPredReason::UnknownAmbiguousJoin,
        }
    }

    pub(super) fn classify_malformed_def_use_window_relation(
        def_op_idx: usize,
        terminator_idx: Option<usize>,
        first_same_block_consumer_idx: Option<usize>,
        first_cross_block_consumer: Option<(u64, usize, u32)>,
        block_index_present: bool,
        has_redefinition: bool,
    ) -> MalformedDefUseWindowRelation {
        if !block_index_present {
            return MalformedDefUseWindowRelation::BlockMismatch;
        }
        let Some(terminator_idx) = terminator_idx else {
            return MalformedDefUseWindowRelation::TerminatorMissing;
        };
        if def_op_idx > terminator_idx {
            return MalformedDefUseWindowRelation::DefAfterTerminator;
        }
        if let Some(consumer_idx) = first_same_block_consumer_idx {
            if consumer_idx < def_op_idx {
                return MalformedDefUseWindowRelation::ConsumerBeforeDef;
            }
            if consumer_idx > terminator_idx {
                return MalformedDefUseWindowRelation::ConsumerAfterTerminator;
            }
        }
        if first_cross_block_consumer.is_some() {
            return MalformedDefUseWindowRelation::ConsumerInDifferentBlock;
        }
        if has_redefinition {
            return MalformedDefUseWindowRelation::RedefinitionBeforeConsumer;
        }
        MalformedDefUseWindowRelation::UnknownWindow
    }

    pub(super) fn describe_malformed_def_use_window(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> MalformedDefUseWindowDetail {
        let rhs_kind = Self::classify_no_consumer_suppression_rhs_kind(rhs);
        let terminator_idx = self.block_terminator_index(block);
        let block_index_present = self.address_to_index.contains_key(&block.start_address);
        if op_idx >= block.ops.len() {
            return MalformedDefUseWindowDetail {
                relation: MalformedDefUseWindowRelation::OpIndexMissing,
                def_op_idx: op_idx,
                terminator_idx,
                consumer_count: 0,
                first_consumer_block: None,
                first_consumer_idx: None,
                first_consumer_op_seq: None,
                rhs_kind,
            };
        }
        let same_block_consumers =
            Self::collect_output_use_sites_in_block_unbounded(block, op_idx, output);
        let first_same_block_consumer = same_block_consumers.first().copied();
        let first_cross_block_consumer =
            self.first_output_use_site_outside_block(block.start_address, op_idx, output);
        let relation = Self::classify_malformed_def_use_window_relation(
            op_idx,
            terminator_idx,
            first_same_block_consumer.map(|(idx, _)| idx),
            first_cross_block_consumer,
            block_index_present,
            Self::first_output_redefinition_in_block(block, op_idx, output).is_some(),
        );
        let consumer_count =
            same_block_consumers.len() + usize::from(first_cross_block_consumer.is_some());
        let (first_consumer_block, first_consumer_idx, first_consumer_op_seq) =
            if let Some((idx, op)) = first_same_block_consumer {
                (Some(block.start_address), Some(idx), Some(op.seq_num))
            } else if let Some((consumer_block, consumer_idx, consumer_op_seq)) =
                first_cross_block_consumer
            {
                (
                    Some(consumer_block),
                    Some(consumer_idx),
                    Some(consumer_op_seq),
                )
            } else {
                (None, None, None)
            };
        MalformedDefUseWindowDetail {
            relation,
            def_op_idx: op_idx,
            terminator_idx,
            consumer_count,
            first_consumer_block,
            first_consumer_idx,
            first_consumer_op_seq,
            rhs_kind,
        }
    }

    pub(super) fn describe_cross_block_consumer_provenance(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<(Option<u64>, Option<u32>, CrossBlockConsumerProvenance)> {
        let (consumer_block_addr, consumer_idx, consumer_op_seq) =
            self.first_output_use_site_outside_block(block.start_address, op_idx, output)?;
        let def_block_idx = self.block_position(block)?;
        let consumer_block_idx = self.address_to_index.get(&consumer_block_addr).copied()?;
        let consumer_block = self.pcode.blocks.get(consumer_block_idx)?;
        let consumer_op = consumer_block.ops.get(consumer_idx)?;
        let consumer_is_multiequal = consumer_op.opcode == PcodeOpcode::MultiEqual;
        let immediate_successor = self
            .successors
            .get(def_block_idx)
            .is_some_and(|succs| succs.contains(&consumer_block_idx));
        let consumer_predecessor_count = self
            .predecessors
            .get(consumer_block_idx)
            .map_or(0, Vec::len);
        let consumer_is_join = consumer_predecessor_count > 1;
        let redefined_before_consumer =
            Self::first_output_redefinition_in_block(block, op_idx, output).is_some();
        let consumer_dominates_def = self.dom_tree.dominates(consumer_block_idx, def_block_idx);
        let consumer_postdominates_def = self
            .cfg_facts
            .postdominators()
            .postdominators()
            .get(&def_block_idx)
            .is_some_and(|set| set.contains(&consumer_block_idx));
        let relation = if consumer_is_multiequal {
            CrossBlockConsumerRelation::MergePhiConsumer
        } else if consumer_dominates_def && !consumer_postdominates_def {
            CrossBlockConsumerRelation::LoopBackedge
        } else if immediate_successor && !consumer_is_join {
            CrossBlockConsumerRelation::SuccessorBlock
        } else if consumer_is_join {
            CrossBlockConsumerRelation::JoinBlock
        } else if consumer_postdominates_def {
            CrossBlockConsumerRelation::PostDominatorBlock
        } else if immediate_successor {
            CrossBlockConsumerRelation::SuccessorBlock
        } else if self.address_to_index.contains_key(&consumer_block_addr) {
            CrossBlockConsumerRelation::OrdinaryDataConsumer
        } else {
            CrossBlockConsumerRelation::UnreachableOrUnclassified
        };
        Some((
            Some(consumer_block_addr),
            Some(consumer_op_seq),
            CrossBlockConsumerProvenance {
                relation,
                consumer_opcode: Some(consumer_op.opcode),
                consumer_is_multiequal,
                immediate_successor,
                consumer_is_join,
                redefined_before_consumer,
                def_successor_count: self.successors.get(def_block_idx).map_or(0, Vec::len),
                consumer_predecessor_count,
            },
        ))
    }

    pub(super) fn describe_cross_block_replacement_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<CrossBlockReplacementProof> {
        let (_, _, provenance) =
            self.describe_cross_block_consumer_provenance(block, op_idx, output)?;
        let def_block_idx = self.block_position(block)?;
        let (consumer_block_addr, _, _) =
            self.first_output_use_site_outside_block(block.start_address, op_idx, output)?;
        let consumer_block_idx = self.address_to_index.get(&consumer_block_addr).copied()?;
        let dominates_consumer = self.dom_tree.dominates(def_block_idx, consumer_block_idx);
        let rhs_low_cost = Self::expr_is_low_cost_builder_inline_candidate(rhs);
        let preserve_materialization = Self::should_preserve_materialized_expr(rhs);
        let no_redefinition_before_consumer =
            Self::first_output_redefinition_in_block(block, op_idx, output).is_none();
        let narrow_candidate = matches!(
            provenance.relation,
            CrossBlockConsumerRelation::SuccessorBlock
                | CrossBlockConsumerRelation::PostDominatorBlock
                | CrossBlockConsumerRelation::OrdinaryDataConsumer
        ) && provenance.def_successor_count == 1
            && !provenance.consumer_is_multiequal
            && rhs_low_cost
            && !preserve_materialization
            && no_redefinition_before_consumer
            && dominates_consumer;
        Some(CrossBlockReplacementProof {
            relation: provenance.relation,
            dominates_consumer,
            rhs_low_cost,
            preserve_materialization,
            no_redefinition_before_consumer,
            merge_phi: provenance.consumer_is_multiequal,
            def_successor_count: provenance.def_successor_count,
            consumer_predecessor_count: provenance.consumer_predecessor_count,
            narrow_candidate,
            consumer_opcode: provenance.consumer_opcode,
        })
    }

    pub(super) fn describe_cross_block_redefinition_detail(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        consumer_block_addr: Option<u64>,
    ) -> Option<CrossBlockRedefinitionDetail> {
        let def_block_idx = self.block_position(block)?;
        let consumer_block_addr = consumer_block_addr?;
        let consumer_block_idx = self.address_to_index.get(&consumer_block_addr).copied()?;
        let consumer_block = self.pcode.blocks.get(consumer_block_idx)?;
        let (consumer_idx, consumer_op) =
            consumer_block
                .ops
                .iter()
                .enumerate()
                .find(|(_, candidate)| {
                    candidate
                        .inputs
                        .iter()
                        .any(|input| VarnodeKey::from(input) == VarnodeKey::from(output))
                })?;
        let consumer_relation = self
            .describe_cross_block_consumer_provenance(block, op_idx, output)
            .map(|(_, _, provenance)| provenance.relation)
            .unwrap_or(CrossBlockConsumerRelation::UnreachableOrUnclassified);

        let terminator_idx = self.block_terminator_index(block);

        if let Some((redef_idx, redef_op)) =
            Self::first_output_redefinition_in_block(block, op_idx, output)
        {
            return Some(CrossBlockRedefinitionDetail {
                relation: CrossBlockRedefinitionRelation::RedefinedInDefBlockAfterDef,
                redef_block_addr: block.start_address,
                redef_op_idx: redef_idx,
                redef_op_seq: redef_op.seq_num,
                redef_opcode: redef_op.opcode,
                redef_rhs_kind: Self::classify_same_block_overwrite_rhs_kind(redef_op.opcode),
                overwrite_shape: Self::classify_same_block_overwrite_shape(
                    consumer_relation,
                    redef_idx,
                    redef_op.opcode,
                    terminator_idx,
                ),
                def_to_redef_gap: redef_idx.saturating_sub(op_idx),
                redef_to_terminator_gap: terminator_idx.map(|term| term.saturating_sub(redef_idx)),
            });
        }

        if let Some((redef_idx, redef_op)) =
            Self::first_output_redefinition_in_block_from(consumer_block, 0, output)
        {
            if redef_idx < consumer_idx {
                return Some(CrossBlockRedefinitionDetail {
                    relation: CrossBlockRedefinitionRelation::RedefinedInConsumerBlockBeforeUse,
                    redef_block_addr: consumer_block.start_address,
                    redef_op_idx: redef_idx,
                    redef_op_seq: redef_op.seq_num,
                    redef_opcode: redef_op.opcode,
                    redef_rhs_kind: Self::classify_same_block_overwrite_rhs_kind(redef_op.opcode),
                    overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                    def_to_redef_gap: redef_idx,
                    redef_to_terminator_gap: self
                        .block_terminator_index(consumer_block)
                        .map(|term| term.saturating_sub(redef_idx)),
                });
            }
        }

        if consumer_op.opcode == PcodeOpcode::MultiEqual {
            if let Some((pred_block_addr, redef_op_seq)) = self
                .predecessors
                .get(consumer_block_idx)
                .into_iter()
                .flat_map(|preds| preds.iter())
                .filter(|pred_idx| **pred_idx != def_block_idx)
                .find_map(|pred_idx| {
                    self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                        Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                            .map(|(_, op)| (pred_block.start_address, op.seq_num))
                    })
                })
            {
                return Some(CrossBlockRedefinitionDetail {
                    relation: CrossBlockRedefinitionRelation::PhiRedefinition,
                    redef_block_addr: pred_block_addr,
                    redef_op_idx: 0,
                    redef_op_seq,
                    redef_opcode: PcodeOpcode::MultiEqual,
                    redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                    overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                    def_to_redef_gap: 0,
                    redef_to_terminator_gap: None,
                });
            }
        }

        if self.dom_tree.dominates(consumer_block_idx, def_block_idx) {
            if let Some((redef_block_addr, redef_op_seq)) = self
                .predecessors
                .get(consumer_block_idx)
                .into_iter()
                .flat_map(|preds| preds.iter())
                .find_map(|pred_idx| {
                    self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                        Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                            .map(|(_, op)| (pred_block.start_address, op.seq_num))
                    })
                })
            {
                return Some(CrossBlockRedefinitionDetail {
                    relation: CrossBlockRedefinitionRelation::LoopCarriedRedefinition,
                    redef_block_addr,
                    redef_op_idx: 0,
                    redef_op_seq,
                    redef_opcode: PcodeOpcode::MultiEqual,
                    redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                    overwrite_shape: SameBlockOverwriteShapeKind::OverwriteAtLoopUpdate,
                    def_to_redef_gap: 0,
                    redef_to_terminator_gap: None,
                });
            }
        }

        if let Some((edge_block_addr, redef_op_seq)) = self
            .successors
            .get(def_block_idx)
            .into_iter()
            .flat_map(|succs| succs.iter())
            .filter(|succ_idx| **succ_idx != consumer_block_idx)
            .find_map(|succ_idx| {
                self.pcode.blocks.get(*succ_idx).and_then(|succ_block| {
                    Self::first_output_redefinition_in_block_from(succ_block, 0, output)
                        .map(|(_, op)| (succ_block.start_address, op.seq_num))
                })
            })
        {
            return Some(CrossBlockRedefinitionDetail {
                relation: CrossBlockRedefinitionRelation::RedefinedOnEdge,
                redef_block_addr: edge_block_addr,
                redef_op_idx: 0,
                redef_op_seq,
                redef_opcode: PcodeOpcode::Copy,
                redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                def_to_redef_gap: 0,
                redef_to_terminator_gap: None,
            });
        }

        if let Some((pred_block_addr, redef_op_seq)) = self
            .predecessors
            .get(consumer_block_idx)
            .into_iter()
            .flat_map(|preds| preds.iter())
            .filter(|pred_idx| **pred_idx != def_block_idx)
            .find_map(|pred_idx| {
                self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                    Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                        .map(|(_, op)| (pred_block.start_address, op.seq_num))
                })
            })
        {
            return Some(CrossBlockRedefinitionDetail {
                relation: CrossBlockRedefinitionRelation::RedefinedInSiblingPredecessor,
                redef_block_addr: pred_block_addr,
                redef_op_idx: 0,
                redef_op_seq,
                redef_opcode: PcodeOpcode::Copy,
                redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                def_to_redef_gap: 0,
                redef_to_terminator_gap: None,
            });
        }

        self.pcode
            .blocks
            .iter()
            .filter(|candidate| {
                candidate.start_address != block.start_address
                    && candidate.start_address != consumer_block_addr
            })
            .find_map(|candidate| {
                Self::first_output_redefinition_in_block_from(candidate, 0, output).map(
                    |(_, op)| CrossBlockRedefinitionDetail {
                        relation: CrossBlockRedefinitionRelation::UnknownRedefinition,
                        redef_block_addr: candidate.start_address,
                        redef_op_idx: 0,
                        redef_op_seq: op.seq_num,
                        redef_opcode: op.opcode,
                        redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                        overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                        def_to_redef_gap: 0,
                        redef_to_terminator_gap: None,
                    },
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use std::collections::BTreeSet;

    /// `best_prior_definition_for_missing_pred` as it was before the
    /// per-varnode redefinition index: every op of every block, per call.
    fn reference_best_prior_definition(
        builder: &PreviewBuilder,
        pred_idx: usize,
        output: &Varnode,
    ) -> Option<(usize, u64, usize, u32, bool, usize, String)> {
        let mut best: Option<(usize, u64, usize, u32, bool, usize, String)> = None;
        let distances = builder.forward_distances_to(pred_idx);
        for (candidate_idx, candidate_block) in builder.pcode.blocks.iter().enumerate() {
            if candidate_idx == pred_idx {
                continue;
            }
            let Some((candidate_op_idx, candidate_op)) =
                PreviewBuilder::first_output_redefinition_in_block_from(candidate_block, 0, output)
            else {
                continue;
            };
            let distance = distances.get(candidate_idx).copied().unwrap_or(usize::MAX);
            if distance == usize::MAX {
                continue;
            }
            let candidate = (
                candidate_idx,
                candidate_block.start_address,
                candidate_op_idx,
                candidate_op.seq_num,
                builder.dom_tree.dominates(candidate_idx, pred_idx),
                distance,
                PreviewBuilder::format_incoming_value(candidate_op),
            );
            let replace = match &best {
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
                best = Some(candidate);
            }
        }
        best
    }

    fn register(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    /// The index answers exactly what the per-block scan answered, for every
    /// predecessor and every varnode, on random CFGs whose blocks write
    /// overlapping register widths (which kill each other) and same-register
    /// zero extensions (which do not). Asked twice and from a fork, so cached
    /// and shared entries are checked too.
    #[test]
    fn best_prior_definition_index_matches_the_full_scan_on_random_cfgs() {
        let queries = [
            register(0x0, 8),
            register(0x0, 4),
            register(0x4, 4),
            register(0x8, 8),
            varnode(0x10),
        ];
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut found = 0usize;
        for _ in 0..200 {
            let count = 2 + (next() % 10) as usize;
            let mut seq = 0u32;
            let mut blocks = Vec::new();
            for index in 0..count {
                let mut ops = Vec::new();
                for _ in 0..(next() % 4) {
                    let target = queries[(next() % queries.len() as u64) as usize].clone();
                    let op_kind = next() % 3;
                    ops.push(match op_kind {
                        0 => op(
                            seq,
                            PcodeOpcode::IntZExt,
                            Some(target.clone()),
                            vec![target],
                        ),
                        1 => op(
                            seq,
                            PcodeOpcode::Copy,
                            Some(target),
                            vec![constant(seq.into())],
                        ),
                        _ => op(
                            seq,
                            PcodeOpcode::IntAdd,
                            Some(target),
                            vec![register(0x8, 8), constant(1)],
                        ),
                    });
                    seq += 1;
                }
                let mut block = block_at(0x1000 + 0x10 * index as u64, index as u32, ops);
                for _ in 0..(1 + next() % 2) {
                    let succ = (next() % count as u64) as u32;
                    if succ != index as u32 && !block.successors.contains(&succ) {
                        block.successors.push(succ);
                    }
                }
                blocks.push(block);
            }
            let pcode = pcode_function(blocks);
            let options = test_options();
            let builder = PreviewBuilder::new(&pcode, &options, None);
            let fork = builder.clone();
            for pass in 0..2 {
                let asker = if pass == 0 { &builder } else { &fork };
                for pred_idx in 0..count {
                    for output in &queries {
                        let got = asker.best_prior_definition_for_missing_pred(pred_idx, output);
                        assert_eq!(
                            got,
                            reference_best_prior_definition(&builder, pred_idx, output),
                            "pred {pred_idx} output {output:?}"
                        );
                        found += usize::from(got.is_some() && pass == 0);
                    }
                }
            }
        }
        assert!(found > 1_000, "only {found} prior definitions found");
    }

    #[test]
    fn malformed_def_use_window_relation_marks_terminator_missing() {
        let relation = PreviewBuilder::classify_malformed_def_use_window_relation(
            0, None, None, None, true, true,
        );

        assert_eq!(relation, MalformedDefUseWindowRelation::TerminatorMissing);
    }

    #[test]
    fn malformed_def_use_window_relation_marks_cross_block_consumer() {
        let relation = PreviewBuilder::classify_malformed_def_use_window_relation(
            0,
            Some(3),
            None,
            Some((0x2000, 1, 7)),
            true,
            true,
        );

        assert_eq!(
            relation,
            MalformedDefUseWindowRelation::ConsumerInDifferentBlock
        );
    }

    #[test]
    fn malformed_def_use_window_relation_marks_redefinition_before_consumer() {
        let relation = PreviewBuilder::classify_malformed_def_use_window_relation(
            0,
            Some(3),
            None,
            None,
            true,
            true,
        );

        assert_eq!(
            relation,
            MalformedDefUseWindowRelation::RedefinitionBeforeConsumer
        );
    }

    #[test]
    fn cross_block_consumer_provenance_prefers_merge_phi_consumer() {
        let output = varnode(0x10);
        let rhs = PreHirExpr::Const(1, int(32));
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                )],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    1,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![constant(2)],
                )],
            ),
            block_at(
                0x1020,
                2,
                vec![op(
                    2,
                    PcodeOpcode::MultiEqual,
                    Some(varnode(0x30)),
                    vec![output.clone(), varnode(0x20)],
                )],
            ),
        ];
        blocks[0].successors = vec![2];
        blocks[1].successors = vec![2];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let provenance = builder
            .describe_cross_block_consumer_provenance(&blocks[0], 0, &output)
            .expect("cross-block provenance");

        assert_eq!(
            provenance.2.relation,
            CrossBlockConsumerRelation::MergePhiConsumer
        );
        assert!(provenance.2.consumer_is_multiequal);
        let proof = builder
            .describe_cross_block_replacement_proof(&blocks[0], 0, &output, &rhs)
            .expect("cross-block proof");
        assert!(!proof.narrow_candidate);
        assert!(proof.merge_phi);
    }

    #[test]
    fn cross_block_consumer_provenance_marks_single_successor_data_consumer() {
        let output = varnode(0x10);
        let rhs = PreHirExpr::Const(1, int(32));
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                )],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    1,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let provenance = builder
            .describe_cross_block_consumer_provenance(&blocks[0], 0, &output)
            .expect("cross-block provenance");

        assert_eq!(
            provenance.2.relation,
            CrossBlockConsumerRelation::SuccessorBlock
        );
        assert!(!provenance.2.consumer_is_multiequal);
        assert!(provenance.2.immediate_successor);
        assert!(!provenance.2.consumer_is_join);
        let proof = builder
            .describe_cross_block_replacement_proof(&blocks[0], 0, &output, &rhs)
            .expect("cross-block proof");
        assert!(proof.narrow_candidate);
        assert!(proof.dominates_consumer);
        assert!(proof.rhs_low_cost);
        assert!(proof.no_redefinition_before_consumer);
    }

    #[test]
    fn cross_block_redefinition_marks_def_block_after_def() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(2)],
                    ),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    2,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let redef = builder
            .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
            .expect("cross-block redefinition");

        assert_eq!(
            redef.relation,
            CrossBlockRedefinitionRelation::RedefinedInDefBlockAfterDef
        );
        assert_eq!(redef.redef_block_addr, 0x1000);
        assert_eq!(redef.redef_op_seq, 1);
    }

    #[test]
    fn cross_block_redefinition_marks_consumer_block_before_use() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                )],
            ),
            block_at(
                0x1010,
                1,
                vec![
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(2)],
                    ),
                    op(
                        2,
                        PcodeOpcode::Copy,
                        Some(varnode(0x20)),
                        vec![output.clone()],
                    ),
                ],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let redef = builder
            .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
            .expect("cross-block redefinition");

        assert_eq!(
            redef.relation,
            CrossBlockRedefinitionRelation::RedefinedInConsumerBlockBeforeUse
        );
        assert_eq!(redef.redef_block_addr, 0x1010);
        assert_eq!(redef.redef_op_seq, 1);
    }

    #[test]
    fn copy_overwrite_restart_proof_marks_same_value_and_no_pre_redef_use() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    3,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let redef = builder
            .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
            .expect("cross-block redefinition");
        assert_eq!(
            redef.overwrite_shape,
            SameBlockOverwriteShapeKind::OverwriteAtCopy
        );

        let proof = builder
            .describe_copy_overwrite_restart_proof(&blocks[0], 0, &output, &redef)
            .expect("copy overwrite proof");

        assert!(proof.same_value);
        assert!(proof.redef_dominates_consumer);
        assert!(!proof.old_def_has_pre_redef_use);
        assert_eq!(proof.consumer_block_addr, 0x1010);
        assert_eq!(proof.consumer_op_seq, 3);
        assert_eq!(proof.redef_rhs, "[const(0x1:s8)]");
    }

    #[test]
    fn def_window_restart_proves_copy_overwrite_successor_consumer() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    3,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let proof = builder
            .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(2), &output)
            .expect("restart proof");

        assert_eq!(
            proof.consumer_relation,
            CrossBlockConsumerRelation::SuccessorBlock
        );
        assert!(proof.same_value);
        assert!(proof.redef_dominates_consumer);
        assert!(!proof.old_def_has_pre_redef_use);
    }

    #[test]
    fn def_window_restart_applies_for_copy_overwrite_postdominator_consumer() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1008)]),
                ],
            ),
            block_at(
                0x1008,
                1,
                vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
            ),
            block_at(
                0x1010,
                2,
                vec![op(
                    4,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        blocks[1].successors = vec![2];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let proof = builder
            .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(2), &output)
            .expect("restart proof");

        assert_eq!(
            proof.consumer_relation,
            CrossBlockConsumerRelation::PostDominatorBlock
        );
        assert!(proof.same_value);
        assert!(proof.redef_dominates_consumer);
        assert!(!proof.old_def_has_pre_redef_use);
    }

    #[test]
    fn def_window_restart_rejects_pre_redef_use() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(varnode(0x20)),
                        vec![output.clone()],
                    ),
                    op(
                        2,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    4,
                    PcodeOpcode::Copy,
                    Some(varnode(0x30)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert!(
            builder
                .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(3), &output)
                .is_none()
        );
    }

    #[test]
    fn def_window_restart_rejects_impure_copy_overwrite_rhs() {
        let output = varnode(0x10);
        let ptr = varnode(0x11);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Load,
                        Some(output.clone()),
                        vec![constant(0), ptr.clone()],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    3,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert!(
            builder
                .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(2), &output)
                .is_none()
        );
    }

    #[test]
    fn def_window_restart_rejects_alias_hazard_after_redef() {
        let output = varnode(0x10);
        let ptr = varnode(0x11);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(output.clone()),
                        vec![constant(1)],
                    ),
                    op(
                        2,
                        PcodeOpcode::Load,
                        Some(varnode(0x20)),
                        vec![constant(0), ptr.clone()],
                    ),
                    op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    4,
                    PcodeOpcode::Copy,
                    Some(varnode(0x30)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert!(
            builder
                .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(3), &output)
                .is_none()
        );
    }

    #[test]
    fn predicate_overwrite_refresh_proof_marks_same_guard_family_for_bool_negate_consumer() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntEqual,
                        Some(output.clone()),
                        vec![varnode(0x11), constant(0)],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntEqual,
                        Some(output.clone()),
                        vec![varnode(0x12), constant(0)],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    3,
                    PcodeOpcode::BoolNegate,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let redef = builder
            .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
            .expect("redef");

        let proof = builder
            .describe_predicate_overwrite_refresh_proof(
                &blocks[0],
                0,
                &output,
                &redef,
                CrossBlockConsumerRelation::PostDominatorBlock,
            )
            .expect("predicate proof");

        assert!(proof.same_guard_family);
        assert!(proof.redef_dominates_predicate);
        assert!(!proof.old_def_has_pre_redef_use);
    }

    #[test]
    fn predicate_overwrite_refresh_proof_marks_non_guard_family_for_plain_copy_consumer() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntEqual,
                        Some(output.clone()),
                        vec![varnode(0x11), constant(0)],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntEqual,
                        Some(output.clone()),
                        vec![varnode(0x12), constant(0)],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    3,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let redef = builder
            .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
            .expect("redef");

        let proof = builder
            .describe_predicate_overwrite_refresh_proof(
                &blocks[0],
                0,
                &output,
                &redef,
                CrossBlockConsumerRelation::SuccessorBlock,
            )
            .expect("predicate proof");

        assert!(!proof.same_guard_family);
        assert!(proof.redef_dominates_predicate);
    }

    #[test]
    fn predicate_refresh_restart_proves_same_guard_postdom_boolnegate() {
        let output = varnode(0x10);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntEqual,
                        Some(output.clone()),
                        vec![varnode(0x11), constant(0)],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntEqual,
                        Some(output.clone()),
                        vec![varnode(0x12), constant(0)],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1008)]),
                ],
            ),
            block_at(
                0x1008,
                1,
                vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
            ),
            block_at(
                0x1010,
                2,
                vec![op(
                    4,
                    PcodeOpcode::BoolNegate,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        blocks[1].successors = vec![2];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let proof = builder
            .can_restart_def_window_at_predicate_refresh(&blocks[0], 0, Some(2), &output)
            .expect("predicate refresh restart proof");

        assert_eq!(
            proof.consumer_relation,
            CrossBlockConsumerRelation::PostDominatorBlock
        );
        assert!(proof.same_guard_family);
        assert!(!proof.old_def_has_pre_redef_use);
        assert!(proof.redef_dominates_predicate);
    }

    #[test]
    fn predicate_refresh_restart_rejects_successor_int_notequal_composition() {
        let output = varnode(0x10);
        let other = varnode(0x12);
        let mut blocks = vec![
            block_at(
                0x1000,
                0,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntEqual,
                        Some(output.clone()),
                        vec![varnode(0x11), constant(0)],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntSLess,
                        Some(output.clone()),
                        vec![varnode(0x13), constant(0)],
                    ),
                    op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
                ],
            ),
            block_at(
                0x1010,
                1,
                vec![op(
                    3,
                    PcodeOpcode::IntNotEqual,
                    Some(varnode(0x20)),
                    vec![output.clone(), other],
                )],
            ),
        ];
        blocks[0].successors = vec![1];
        let pcode = pcode_function(blocks.clone());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert!(
            builder
                .can_restart_def_window_at_predicate_refresh(&blocks[0], 0, Some(2), &output)
                .is_none()
        );
    }

    #[test]
    fn forward_join_not_selected_classifier_marks_current_selection_policy_rejection() {
        let pcode = pcode_function(vec![]);
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert_eq!(
            builder.classify_forward_join_not_selected_rejected_reason(
                0,
                1,
                true,
                Some(true),
                2,
                false,
            ),
            ForwardJoinNotSelectedRejectedReason::JoinRejectedByCurrentSelectionPolicy
        );
    }

    #[test]
    fn forward_join_not_selected_classifier_marks_non_postdominating_join() {
        let pcode = pcode_function(vec![]);
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert_eq!(
            builder.classify_forward_join_not_selected_rejected_reason(
                0,
                1,
                true,
                Some(false),
                2,
                false,
            ),
            ForwardJoinNotSelectedRejectedReason::JoinDoesNotPostdominate
        );
    }

    #[test]
    fn ambiguous_join_pred_reason_prefers_all_incoming_same() {
        let reason = PreviewBuilder::classify_ambiguous_join_pred_reason(
            true,
            false,
            false,
            true,
            3,
            DisallowedSingleConsumerConsumerKind::StoreValue,
        );
        assert_eq!(reason, AmbiguousJoinPredReason::AllIncomingSame);
    }

    #[test]
    fn ambiguous_join_pred_reason_prefers_missing_incoming() {
        let reason = PreviewBuilder::classify_ambiguous_join_pred_reason(
            false,
            true,
            false,
            true,
            1,
            DisallowedSingleConsumerConsumerKind::StoreValue,
        );
        assert_eq!(reason, AmbiguousJoinPredReason::MissingIncomingForSomePred);
    }

    #[test]
    fn ambiguous_join_pred_reason_prefers_conflicting_incoming() {
        let reason = PreviewBuilder::classify_ambiguous_join_pred_reason(
            false,
            false,
            true,
            true,
            3,
            DisallowedSingleConsumerConsumerKind::OtherData,
        );
        assert_eq!(reason, AmbiguousJoinPredReason::ConflictingIncomingValues);
    }

    #[test]
    fn join_merge_missing_reason_prefers_all_incoming_same() {
        let reason = PreviewBuilder::classify_join_merge_missing_reason(
            true,
            false,
            false,
            2,
            DisallowedSingleConsumerConsumerKind::OtherData,
        );
        assert_eq!(reason, JoinMergeMissingReason::AllIncomingSame);
    }

    #[test]
    fn join_merge_missing_reason_prefers_missing_incoming() {
        let reason = PreviewBuilder::classify_join_merge_missing_reason(
            false,
            true,
            true,
            1,
            DisallowedSingleConsumerConsumerKind::OtherData,
        );
        assert_eq!(reason, JoinMergeMissingReason::MissingIncomingForSomePred);
    }

    #[test]
    fn join_merge_missing_reason_prefers_conflicting_incoming() {
        let reason = PreviewBuilder::classify_join_merge_missing_reason(
            false,
            false,
            true,
            2,
            DisallowedSingleConsumerConsumerKind::StoreValue,
        );
        assert_eq!(reason, JoinMergeMissingReason::ConflictingIncomingValues);
    }

    #[test]
    fn merge_binding_candidate_result_prefers_missing_incoming_semantics() {
        let kinds = BTreeSet::from([MergeBindingCandidateIncomingKind::VarOrConst]);
        let result = PreviewBuilder::classify_merge_binding_candidate_result(
            1,
            1,
            &kinds,
            DisallowedSingleConsumerConsumerKind::OtherData,
        );
        assert_eq!(
            result,
            MergeBindingCandidateResult::MissingIncomingSemanticsRequired
        );
    }

    #[test]
    fn merge_binding_candidate_result_marks_phi_like_candidate_for_safe_conflicts() {
        let kinds = BTreeSet::from([
            MergeBindingCandidateIncomingKind::VarOrConst,
            MergeBindingCandidateIncomingKind::Arithmetic,
        ]);
        let result = PreviewBuilder::classify_merge_binding_candidate_result(
            0,
            1,
            &kinds,
            DisallowedSingleConsumerConsumerKind::OtherData,
        );
        assert_eq!(result, MergeBindingCandidateResult::PhiLikeBindingCandidate);
    }

    #[test]
    fn merge_binding_candidate_result_accepts_predicate_consumers() {
        let kinds = BTreeSet::from([MergeBindingCandidateIncomingKind::VarOrConst]);
        let result = PreviewBuilder::classify_merge_binding_candidate_result(
            0,
            1,
            &kinds,
            DisallowedSingleConsumerConsumerKind::Predicate,
        );
        assert_eq!(result, MergeBindingCandidateResult::PhiLikeBindingCandidate);
    }

    #[test]
    fn missing_incoming_pred_kind_prefers_entry_default() {
        let kind =
            PreviewBuilder::classify_missing_incoming_pred_kind(true, true, false, false, false);
        assert_eq!(kind, MissingIncomingPredKind::MissingBecauseEntryDefault);
    }

    #[test]
    fn missing_incoming_pred_kind_prefers_prior_def_dominates() {
        let kind =
            PreviewBuilder::classify_missing_incoming_pred_kind(false, true, false, true, true);
        assert_eq!(
            kind,
            MissingIncomingPredKind::MissingBecausePriorDefDominates
        );
    }

    #[test]
    fn missing_incoming_pred_kind_prefers_path_sensitive_prior_def() {
        let kind =
            PreviewBuilder::classify_missing_incoming_pred_kind(false, true, false, true, false);
        assert_eq!(kind, MissingIncomingPredKind::MissingBecausePathSensitive);
    }

    #[test]
    fn dominating_prior_def_proof_result_prefers_stable_to_merge() {
        let result =
            PreviewBuilder::classify_dominating_prior_def_proof_result(true, false, false, false);
        assert_eq!(result, DominatingPriorDefProofResult::PriorDefStableToMerge);
    }

    #[test]
    fn dominating_prior_def_proof_result_marks_redefinition_before_merge() {
        let result =
            PreviewBuilder::classify_dominating_prior_def_proof_result(true, true, false, false);
        assert_eq!(
            result,
            DominatingPriorDefProofResult::PriorDefRedefinedBeforeMerge
        );
    }

    #[test]
    fn dominating_prior_def_proof_result_marks_non_dominating_merge() {
        let result =
            PreviewBuilder::classify_dominating_prior_def_proof_result(false, false, false, false);
        assert_eq!(
            result,
            DominatingPriorDefProofResult::PriorDefDoesNotDominateMerge
        );
    }

    #[test]
    fn missing_no_prior_def_reason_marks_entry_default() {
        let (reason, default_candidate) = PreviewBuilder::classify_missing_no_prior_def_reason(
            true,
            false,
            &Varnode {
                space_id: UNIQUE_SPACE_ID,
                offset: 0x10,
                size: 4,
                is_constant: false,
                constant_val: 0,
            },
        );
        assert_eq!(reason, MissingNoPriorDefReason::EntryDefaultCandidate);
        assert_eq!(default_candidate, "entry-default");
    }

    #[test]
    fn missing_no_prior_def_reason_marks_register_default() {
        let (reason, default_candidate) = PreviewBuilder::classify_missing_no_prior_def_reason(
            false,
            false,
            &Varnode {
                space_id: REGISTER_SPACE_ID,
                offset: 0x20,
                size: 8,
                is_constant: false,
                constant_val: 0,
            },
        );
        assert_eq!(reason, MissingNoPriorDefReason::RegisterDefault);
        assert_eq!(default_candidate, "register-default");
    }

    #[test]
    fn missing_no_prior_def_reason_marks_temp_only() {
        let (reason, default_candidate) = PreviewBuilder::classify_missing_no_prior_def_reason(
            false,
            false,
            &Varnode {
                space_id: UNIQUE_SPACE_ID,
                offset: 0x44,
                size: 4,
                is_constant: false,
                constant_val: 0,
            },
        );
        assert_eq!(reason, MissingNoPriorDefReason::TempOnlyNoDef);
        assert_eq!(default_candidate, "temp-only");
    }

    #[test]
    fn temp_only_representative_reason_marks_root_attributed() {
        let reason = PreviewBuilder::classify_temp_only_representative_reason(
            true,
            false,
            DisallowedSingleConsumerConsumerKind::OtherData,
            "SyntheticRootBlock",
        );
        assert_eq!(reason, TempOnlyRepresentativeReason::RootAttributedTemp);
    }

    #[test]
    fn temp_only_representative_reason_marks_dead_pred() {
        let reason = PreviewBuilder::classify_temp_only_representative_reason(
            false,
            true,
            DisallowedSingleConsumerConsumerKind::StoreValue,
            "DeadPredNoDef",
        );
        assert_eq!(reason, TempOnlyRepresentativeReason::DeadTempRepresentative);
    }

    #[test]
    fn temp_only_representative_reason_marks_temp_residue() {
        let reason = PreviewBuilder::classify_temp_only_representative_reason(
            false,
            false,
            DisallowedSingleConsumerConsumerKind::OtherData,
            "TempOnlyNoDef",
        );
        assert_eq!(
            reason,
            TempOnlyRepresentativeReason::TempRepresentativeResidue
        );
    }

    #[test]
    fn missing_incoming_semantics_result_dead_only_missing() {
        let result = PreviewBuilder::classify_missing_incoming_semantics_result(
            true, false, false, false, false,
        );
        assert_eq!(result, MissingIncomingSemanticsResult::DeadOnlyMissing);
    }

    #[test]
    fn missing_incoming_semantics_result_entry_default_required() {
        let result = PreviewBuilder::classify_missing_incoming_semantics_result(
            false, true, false, false, false,
        );
        assert_eq!(result, MissingIncomingSemanticsResult::EntryDefaultRequired);
    }

    #[test]
    fn missing_incoming_semantics_result_unsafe_prior_def_reuse() {
        let result = PreviewBuilder::classify_missing_incoming_semantics_result(
            false, false, true, true, true,
        );
        assert_eq!(result, MissingIncomingSemanticsResult::UnsafePriorDefReuse);
    }

    #[test]
    fn missing_incoming_semantics_result_temp_only_leakage() {
        let result = PreviewBuilder::classify_missing_incoming_semantics_result(
            false, false, false, true, true,
        );
        assert_eq!(result, MissingIncomingSemanticsResult::TempOnlyLeakage);
    }

    #[test]
    fn missing_incoming_semantics_result_path_sensitive_missing() {
        let result = PreviewBuilder::classify_missing_incoming_semantics_result(
            false, false, false, false, true,
        );
        assert_eq!(result, MissingIncomingSemanticsResult::PathSensitiveMissing);
    }

    #[test]
    fn missing_incoming_semantics_result_no_safe_semantics_fallback() {
        let result = PreviewBuilder::classify_missing_incoming_semantics_result(
            false, false, false, false, false,
        );
        assert_eq!(result, MissingIncomingSemanticsResult::NoSafeSemantics);
    }

    #[test]
    fn path_slice_queries_check_only_intermediate_blocks_on_slice() {
        let target = register(0x0, 8);
        let mut b0 = block_at(
            0x1000,
            0,
            vec![op(
                0,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1030), register(0x8, 1)],
            )],
        );
        b0.successors = vec![1, 3];
        let mut b1 = block_at(
            0x1010,
            1,
            vec![op(
                1,
                PcodeOpcode::Copy,
                Some(target.clone()),
                vec![constant(7)],
            )],
        );
        b1.successors = vec![2];
        let b2 = block_at(0x1020, 2, vec![op(3, PcodeOpcode::Return, None, vec![])]);
        let mut b3 = block_at(
            0x1030,
            3,
            vec![op(2, PcodeOpcode::Call, None, vec![constant(0x2000)])],
        );
        b3.successors = vec![4];
        let b4 = block_at(0x1040, 4, vec![op(4, PcodeOpcode::Return, None, vec![])]);
        let pcode = pcode_function(vec![b0, b1, b2, b3, b4]);
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert!(builder.path_slice_has_output_redefinition(0, None, 2, &target));
        assert!(!builder.path_slice_has_output_redefinition(0, None, 4, &target));
        assert!(!builder.path_slice_crosses_call_or_store(0, None, 2));
        assert!(builder.path_slice_crosses_call_or_store(0, None, 4));
    }

    #[test]
    fn dense_forward_distance_and_path_match_expected_cfg_topology() {
        let mut b0 = block_at(0x1000, 0, vec![op(0, PcodeOpcode::Copy, None, vec![])]);
        b0.successors = vec![1, 3];
        let mut b1 = block_at(0x1010, 1, vec![op(1, PcodeOpcode::Copy, None, vec![])]);
        b1.successors = vec![2];
        let mut b2 = block_at(0x1020, 2, vec![op(2, PcodeOpcode::Copy, None, vec![])]);
        b2.successors = vec![4];
        let mut b3 = block_at(0x1030, 3, vec![op(3, PcodeOpcode::Copy, None, vec![])]);
        b3.successors = vec![4];
        let b4 = block_at(0x1040, 4, vec![op(4, PcodeOpcode::Return, None, vec![])]);
        let pcode = pcode_function(vec![b0, b1, b2, b3, b4]);
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert_eq!(builder.forward_distances_to(4), vec![2, 2, 1, 1, 0]);
        assert_eq!(builder.shortest_forward_distance(0, 4), Some(2));
        assert_eq!(builder.shortest_forward_path(0, 4), Some(vec![0, 3, 4]));
        assert_eq!(builder.nearest_forward_join_block(0), Some((4, 2)));
    }
}
