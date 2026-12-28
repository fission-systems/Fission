use super::*;

impl<'a> PreviewBuilder<'a> {
    /// A join's storage is initialized on every incoming edge independently
    /// of the ABI entry carrier. Missing, partial, call-clobbered or guarded
    /// definitions cannot establish this fact: the skipped path may still
    /// require the old value. Keep the existing entry carrier in those cases.
    pub(in crate::midend::builder) fn merge_has_independent_incoming_definitions(
        &self,
        block_idx: usize,
        output: &Varnode,
    ) -> bool {
        // Structuring may prune irreducible edges; initialization is a fact
        // about the original lifted CFG, including those incoming paths.
        let Some(predecessors) = self.analysis.heritage_predecessors.get(block_idx) else {
            return false;
        };
        if predecessors.len() < 2 {
            return false;
        }
        let Some(output_end) = output.offset.checked_add(u64::from(output.size)) else {
            return false;
        };
        let mut pending = predecessors.clone();
        let mut visited = vec![false; self.pcode.blocks.len()];
        let mut found_definition = false;
        while let Some(pred_idx) = pending.pop() {
            let Some(block) = self.pcode.blocks.get(pred_idx) else {
                return false;
            };
            if std::mem::replace(&mut visited[pred_idx], true) {
                continue;
            }
            if let Some(def_idx) = self.last_redefinition_index_before_terminator(block, output) {
                let Some(definition) = block.ops[def_idx].output.as_ref() else {
                    return false;
                };
                if definition.space_id != output.space_id
                    || definition.offset > output.offset
                    || !definition
                        .offset
                        .checked_add(u64::from(definition.size))
                        .is_some_and(|end| end >= output_end)
                    || self.op_is_inside_same_block_forward_cmov_body(block, def_idx)
                    || self.has_call_between_ops(block, def_idx + 1, block.ops.len())
                {
                    return false;
                }
                found_definition = true;
                continue;
            }
            // A value can reach an edge through arbitrarily many blocks that
            // merely forward it. Walk every such original predecessor path;
            // seeing one definition is insufficient for a must-initialize fact.
            if self.has_call_between_ops(block, 0, block.ops.len()) {
                return false;
            }
            let Some(incoming) = self.analysis.heritage_predecessors.get(pred_idx) else {
                return false;
            };
            if incoming.is_empty() {
                return false;
            }
            pending.extend(incoming);
        }
        found_definition
    }

    /// Reuse the binding at the first proven merge reached by a loop-carried
    /// definition.  A loop update is not a one-iteration value that can be
    /// folded into a flat `Select`; it is the state variable that must keep
    /// the merge's name across every iteration.  The ordinary merge policy
    /// intentionally declines non-direct successors for that reason.  This
    /// path is narrower: the caller has already proved the definition is
    /// loop-carried, and the merge proof must still establish complete,
    /// conflicting, scalar incoming values.
    pub(super) fn merge_binding_name_for_loop_carried_output(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
    ) -> Option<String> {
        let rhs_kind = Self::loop_carried_merge_rhs_kind(op.opcode)?;
        let proof = self.describe_merge_binding_candidate_proof_with_rhs_kind(
            block, op_idx, output, rhs_kind,
        )?;
        let duplicate_start = self.duplicate_start_merge_block(proof.merge_block);
        if !self.merge_binding_proof_allows_predecessor_assignment(&proof, duplicate_start) {
            return None;
        }
        let block_idx = self.lowering_block_index(block);
        let (merge_idx, merge_addr, _, _) =
            self.first_output_use_site_outside_block_by_index(block_idx, op_idx, output)?;
        if merge_addr != proof.merge_block
            || !self
                .prove_definition_reaches_block_entry(block_idx, op_idx, output, merge_idx)
                .is_some()
        {
            return None;
        }
        let binding = self.ensure_explicit_merge_binding_for_block(merge_idx, output);
        self.trace_explicit_merge_binding_trial(
            proof.merge_block,
            output,
            &[],
            &[],
            &proof.incoming_value_kinds,
            proof.rhs_kind,
            &binding.name,
            true,
            ExplicitMergeBindingTrialReason::PhiLikeBindingMaterialized,
        );
        Some(binding.name)
    }

    fn loop_carried_merge_rhs_kind(opcode: PcodeOpcode) -> Option<DisallowedSingleConsumerRhsKind> {
        match opcode {
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt => Some(DisallowedSingleConsumerRhsKind::VarOrConst),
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
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntNegate
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub
            | PcodeOpcode::PopCount
            | PcodeOpcode::LzCount => Some(DisallowedSingleConsumerRhsKind::Arithmetic),
            _ => None,
        }
    }

    pub(super) fn merge_binding_name_for_materialized_output(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<String> {
        let block_idx = self.lowering_block_index(block);
        if let Some(name) = self.call_argument_merge_name(block_idx, op_idx, output) {
            return Some(name);
        }
        let key = VarnodeKey::from(output);
        for succ_idx in self.successors.get(block_idx)? {
            let Some(name) = self
                .explicit_merge_bindings
                .get(&(*succ_idx, key.clone()))
                .cloned()
            else {
                continue;
            };
            let Some(reach_proof) =
                self.prove_definition_reaches_block_entry(block_idx, op_idx, output, *succ_idx)
            else {
                continue;
            };
            debug_assert_eq!(reach_proof.definition_site(), (block_idx, op_idx));
            debug_assert_eq!(reach_proof.target_block(), *succ_idx);
            return Some(name);
        }
        if let Some(name) =
            self.merge_binding_name_for_direct_successor_accumulator(block, op_idx, output, rhs)
        {
            return Some(name);
        }
        // When a downstream merged read chooses the name of the dominating
        // write reaching a 2-predecessor phi (`lower_expr.rs` merged-read
        // naming contract), the non-dominating sibling write must reuse that
        // same name; otherwise the sibling write gets a fresh temp that the
        // merged read never references and DCE deletes the entire branch.
        if let Some(name) =
            self.merge_binding_name_from_dominating_phi_operand(block_idx, op_idx, output)
        {
            return Some(name);
        }

        let (merge_idx, merge_addr, _, _) =
            self.first_output_use_site_outside_block_by_index(block_idx, op_idx, output)?;
        let pred_count = self.predecessors.get(merge_idx).map_or(0, Vec::len);
        let duplicate_start = self.duplicate_start_merge_block(merge_addr);
        if !(pred_count > 2 || (duplicate_start && pred_count == 2)) {
            return None;
        }

        let proof = self.describe_merge_binding_candidate_proof(block, op_idx, output, rhs)?;
        if !self.merge_binding_proof_allows_predecessor_assignment(&proof, duplicate_start) {
            return None;
        }
        let reach_proof =
            self.prove_definition_reaches_block_entry(block_idx, op_idx, output, merge_idx)?;
        debug_assert_eq!(reach_proof.definition_site(), (block_idx, op_idx));
        debug_assert_eq!(reach_proof.target_block(), merge_idx);
        if merge_addr == proof.merge_block
            && let Some(name) = self.explicit_merge_bindings.get(&(merge_idx, key.clone()))
        {
            return Some(name.clone());
        }
        if merge_addr != proof.merge_block
            || !self
                .successors
                .get(block_idx)
                .is_some_and(|succs| succs.contains(&merge_idx))
        {
            return None;
        }
        let binding = self.ensure_explicit_merge_binding_for_block(merge_idx, output);
        self.trace_explicit_merge_binding_trial(
            proof.merge_block,
            output,
            &[],
            &[],
            &proof.incoming_value_kinds,
            proof.rhs_kind,
            &binding.name,
            true,
            ExplicitMergeBindingTrialReason::PhiLikeBindingMaterialized,
        );
        Some(binding.name)
    }

    /// Whether some operation input holds `value`.
    ///
    /// Asked of every register definition that reaches a two-way join, so it
    /// is answered from the reverse def-use index: walking the function's
    /// inputs each time was about a twentieth of all decompile CPU.
    pub(super) fn ssa_value_has_operation_reader(&self, value: SsaValueId) -> bool {
        let read = !self.ssa_use_index().readers(value).is_empty();
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            read,
            self.scalar_ssa
                .operation_inputs
                .values()
                .any(|pieces| pieces.iter().any(|piece| piece.value == value)),
            "the use index must list what a walk over every input finds"
        );
        read
    }

    pub(super) fn merge_binding_name_from_dominating_phi_operand(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        if self.ssa_emission_owns(output)
            || output.is_constant
            || !is_register_space_id(output.space_id)
        {
            return None;
        }
        let op_site = SsaOpSite {
            block: u32::try_from(block_idx).ok()?,
            op: u32::try_from(op_idx).ok()?,
        };
        let storage = SsaStorageKey {
            space_id: output.space_id,
            offset: output.offset,
            size: output.size,
        };
        let this_pieces = self.scalar_ssa.operation_outputs.get(&op_site)?;
        let this_value = this_pieces
            .iter()
            .find(|piece| {
                self.scalar_ssa
                    .values
                    .get(piece.value.0 as usize)
                    .is_some_and(|v| v.storage == storage)
            })?
            .value;
        let pred_id = u32::try_from(block_idx).ok()?;
        for &succ_idx in self.successors.get(block_idx)? {
            if self.predecessors.get(succ_idx).map_or(0, Vec::len) != 2 {
                continue;
            }
            let Some(phis) = u32::try_from(succ_idx)
                .ok()
                .and_then(|s| self.scalar_ssa.phis.get(&s))
            else {
                continue;
            };
            let Some(phi) = phis
                .iter()
                .find(|phi| phi.storage == storage && phi.operands.len() == 2)
            else {
                continue;
            };
            // Only needed when an explicit operation reads the merged phi
            // output; implicit ABI call-arg reads recover their own select
            // expression directly.
            if !self.ssa_value_has_operation_reader(phi.output) {
                continue;
            }
            if !phi
                .operands
                .iter()
                .any(|operand| operand.predecessor == pred_id && operand.value == this_value)
            {
                continue;
            }
            let Some(other_operand) = phi
                .operands
                .iter()
                .find(|operand| operand.predecessor != pred_id)
            else {
                continue;
            };
            let Some(other_val) = self.scalar_ssa.values.get(other_operand.value.0 as usize) else {
                continue;
            };
            let SsaValueDefinition::Operation(dom_site) = other_val.definition else {
                continue;
            };
            let dom_block_idx = dom_site.block as usize;
            let dom_op_idx = dom_site.op as usize;
            if dom_block_idx == block_idx || !self.dom_tree.dominates(dom_block_idx, block_idx) {
                continue;
            }
            let Some(dom_block) = self.pcode.blocks.get(dom_block_idx) else {
                continue;
            };
            let Some(dom_op) = dom_block.ops.get(dom_op_idx) else {
                continue;
            };
            if self.op_is_inside_same_block_forward_cmov_body(dom_block, dom_op_idx) {
                continue;
            }
            let Some(dom_out) = dom_op.output.as_ref() else {
                continue;
            };
            if dom_out.space_id != output.space_id
                || dom_out.offset != output.offset
                || dom_out.size != output.size
            {
                continue;
            }
            let Some(name) = self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(dom_out, dom_op))
            else {
                continue;
            };
            if self
                .prove_definition_reaches_block_entry(block_idx, op_idx, output, succ_idx)
                .is_none()
            {
                continue;
            }
            return Some(name.clone());
        }
        None
    }

    pub(super) fn merge_binding_proof_allows_predecessor_assignment(
        &self,
        proof: &MergeBindingCandidateProof,
        duplicate_start: bool,
    ) -> bool {
        proof.can_synthesize_phi_like_binding
            && (proof.predecessor_count > 2 || (duplicate_start && proof.predecessor_count == 2))
            && proof.missing_incoming_count == 0
            && proof.conflicting_incoming_count >= 1
            && matches!(
                proof.consumer_kind,
                DisallowedSingleConsumerConsumerKind::OtherData
                    | DisallowedSingleConsumerConsumerKind::Predicate
            )
            && proof.incoming_value_kinds.iter().all(|kind| {
                matches!(
                    kind,
                    MergeBindingCandidateIncomingKind::VarOrConst
                        | MergeBindingCandidateIncomingKind::Arithmetic
                        | MergeBindingCandidateIncomingKind::UserOpValue
                )
            })
    }

    pub(super) fn duplicate_start_merge_block(&self, merge_block: u64) -> bool {
        self.pcode
            .blocks
            .iter()
            .filter(|block| block.start_address == merge_block)
            .take(2)
            .count()
            >= 2
    }
}
