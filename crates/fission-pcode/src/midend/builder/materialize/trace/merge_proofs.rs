use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn trace_missing_merge_binding_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.missing_merge_binding_relation,
                format!("{:?}", proof.relation),
            );
        }
        self.emit_ready_trace(format!(
            "missing-merge-binding-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} merge_block=0x{:x} predecessor_count={} incoming_value_count={} has_existing_binding={} consumer_kind={:?} rhs_kind={:?} relation={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.merge_block,
            proof.predecessor_count,
            proof.incoming_value_count,
            proof.has_existing_binding,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.relation,
        ));
        if proof.relation == MissingMergeBindingRelation::RepresentativeOnlyMissing {
            self.trace_temp_only_representative_proof(
                proof.merge_block,
                None,
                output,
                proof.consumer_kind,
                proof.rhs_kind,
                "RepresentativeOnlyMissing",
                false,
                false,
            );
        }
        if proof.relation == MissingMergeBindingRelation::JoinMergeMissing {
            self.trace_join_merge_missing_proof(block, op_idx, output, rhs);
            self.trace_merge_binding_candidate_proof(block, op_idx, output, rhs);
        }
        if proof.relation == MissingMergeBindingRelation::UnknownMissingMerge {
            self.trace_unknown_missing_merge_attribution(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_join_merge_missing_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_join_merge_missing_proof(block, op_idx, output, rhs) else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.join_merge_missing_reason,
                format!("{:?}", proof.reason),
            );
        }
        let predecessor_blocks = proof
            .predecessor_blocks
            .iter()
            .map(|addr| format!("0x{addr:x}"))
            .collect::<Vec<_>>()
            .join(",");
        let incoming_values = proof.incoming_values.join(" | ");
        self.emit_ready_trace(format!(
            "join-merge-missing-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} event_block=0x{:x} merge_block=0x{:x} predecessor_count={} predecessor_blocks=[{}] incoming_value_count={} incoming_values=[{}] values_same_across_preds={} has_missing_incoming={} has_conflicting_incoming={} consumer_kind={:?} rhs_kind={:?} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.event_block,
            proof.merge_block,
            proof.predecessor_blocks.len(),
            predecessor_blocks,
            proof.incoming_value_count,
            incoming_values,
            proof.values_same_across_preds,
            proof.has_missing_incoming,
            proof.has_conflicting_incoming,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.reason,
        ));
        if proof.reason == JoinMergeMissingReason::MissingIncomingForSomePred {
            self.trace_missing_incoming_pred_proof(
                proof.event_block,
                proof.merge_block,
                output,
                proof.consumer_kind,
                proof.rhs_kind,
            );
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_merge_binding_candidate_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_merge_binding_candidate_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.merge_binding_candidate_result,
                format!("{:?}", proof.result),
            );
            for kind in &proof.incoming_value_kinds {
                Self::bump_materialize_owner_histogram(
                    &mut summary.merge_binding_candidate_incoming_kind,
                    format!("{:?}", kind),
                );
            }
        }
        let incoming_value_kinds = proof
            .incoming_value_kinds
            .iter()
            .map(|kind| format!("{kind:?}"))
            .collect::<Vec<_>>()
            .join(",");
        self.emit_ready_trace(format!(
            "merge-binding-candidate-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} merge_block=0x{:x} predecessor_count={} missing_incoming_count={} conflicting_incoming_count={} incoming_value_kinds=[{}] consumer_kind={:?} rhs_kind={:?} can_synthesize_phi_like_binding={} result={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.merge_block,
            proof.predecessor_count,
            proof.missing_incoming_count,
            proof.conflicting_incoming_count,
            incoming_value_kinds,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.can_synthesize_phi_like_binding,
            proof.result,
        ));
        if proof.result == MergeBindingCandidateResult::MissingIncomingSemanticsRequired {
            self.trace_missing_incoming_semantics_proof(block, op_idx, output, rhs);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::midend::builder::materialize) fn trace_explicit_merge_binding_trial(
        &self,
        merge_block: u64,
        output: &Varnode,
        predecessor_blocks: &[u64],
        incoming_values: &[String],
        incoming_value_kinds: &[MergeBindingCandidateIncomingKind],
        rhs_kind: DisallowedSingleConsumerRhsKind,
        selected_binding: &str,
        materialized: bool,
        reason: ExplicitMergeBindingTrialReason,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.explicit_merge_binding_trial_reason,
                format!("{:?}", reason),
            );
        }
        let predecessor_blocks = predecessor_blocks
            .iter()
            .map(|addr| format!("0x{addr:x}"))
            .collect::<Vec<_>>()
            .join(",");
        let incoming_values = incoming_values.join(" | ");
        let incoming_value_kinds = incoming_value_kinds
            .iter()
            .map(|kind| format!("{kind:?}"))
            .collect::<Vec<_>>()
            .join(",");
        self.emit_ready_trace(format!(
            "explicit-merge-binding-trial output=space:{} off:0x{:x} size:{} merge_block=0x{:x} predecessor_count={} predecessor_blocks=[{}] incoming_values=[{}] incoming_value_kinds=[{}] rhs_kind={:?} selected_binding={} materialized={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            merge_block,
            predecessor_blocks.split(',').filter(|s| !s.is_empty()).count(),
            predecessor_blocks,
            incoming_values,
            incoming_value_kinds,
            rhs_kind,
            selected_binding,
            materialized,
            reason,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_unknown_missing_merge_attribution(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) =
            self.describe_unknown_missing_merge_attribution(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.unknown_missing_merge_attribution_reason,
                format!("{:?}", proof.reason),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.unknown_missing_merge_consumer_kind,
                format!("{:?}", proof.consumer_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.unknown_missing_merge_rhs_kind,
                format!("{:?}", proof.rhs_kind),
            );
        }
        self.emit_ready_trace(format!(
            "unknown-missing-merge-attribution output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} merge_block=0x{:x} function_entry_block=0x{:x} merge_block_is_entry={} predecessor_count={} successor_count={} incoming_value_count={} consumer_kind={:?} rhs_kind={:?} output_space={} output_size={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.merge_block,
            proof.function_entry_block,
            proof.merge_block_is_entry,
            proof.predecessor_count,
            proof.successor_count,
            proof.incoming_value_count,
            proof.consumer_kind,
            proof.rhs_kind,
            output.space_id,
            output.size,
            proof.reason,
        ));
        if matches!(
            proof.reason,
            UnknownMissingMergeAttributionReason::SyntheticRootBlock
                | UnknownMissingMergeAttributionReason::OtherDataRepresentative
        ) {
            self.trace_temp_only_representative_proof(
                proof.merge_block,
                None,
                output,
                proof.consumer_kind,
                proof.rhs_kind,
                match proof.reason {
                    UnknownMissingMergeAttributionReason::SyntheticRootBlock => {
                        "SyntheticRootBlock"
                    }
                    UnknownMissingMergeAttributionReason::OtherDataRepresentative => {
                        "OtherDataRepresentative"
                    }
                    _ => "UnknownRepresentative",
                },
                proof.reason == UnknownMissingMergeAttributionReason::SyntheticRootBlock,
                false,
            );
        }
        if proof.reason == UnknownMissingMergeAttributionReason::SyntheticRootBlock {
            self.trace_synthetic_root_merge_attribution(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_synthetic_root_merge_attribution(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) =
            self.describe_synthetic_root_merge_attribution(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.synthetic_root_merge_attribution_reason,
                format!("{:?}", proof.reason),
            );
        }
        let nearest_join_block = proof
            .nearest_join_block
            .map(|addr| format!("0x{addr:x}"))
            .unwrap_or_else(|| "none".to_string());
        let nearest_join_distance = proof
            .nearest_join_distance
            .map(|distance| distance.to_string())
            .unwrap_or_else(|| "none".to_string());
        let nearest_postdom_join = proof
            .nearest_postdom_join
            .map(|addr| format!("0x{addr:x}"))
            .unwrap_or_else(|| "none".to_string());
        let postdom_distance = proof
            .postdom_distance
            .map(|distance| distance.to_string())
            .unwrap_or_else(|| "none".to_string());
        self.emit_ready_trace(format!(
            "synthetic-root-merge-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} event_block=0x{:x} entry_block=0x{:x} selected_merge_block=0x{:x} selected_is_entry={} block_is_entry={} event_block_is_entry={} event_block_dominates={} nearest_join_block={} nearest_join_distance={} nearest_postdom_join={} postdom_distance={} block_successor_count={} entry_successor_count={} consumer_kind={:?} rhs_kind={:?} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.event_block,
            proof.entry_block,
            proof.selected_merge_block,
            proof.selected_is_entry,
            block.start_address == proof.entry_block,
            proof.event_block_is_entry,
            proof.event_block_dominates,
            nearest_join_block,
            nearest_join_distance,
            nearest_postdom_join,
            postdom_distance,
            proof.block_successor_count,
            proof.entry_successor_count,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.reason,
        ));
        if proof.reason == SyntheticRootMergeAttributionReason::ForwardJoinExistsButNotSelected {
            self.trace_forward_join_not_selected_proof(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_forward_join_not_selected_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_forward_join_not_selected_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.forward_join_not_selected_rejected_reason,
                format!("{:?}", proof.rejected_reason),
            );
        }
        let forward_join_distance = proof
            .forward_join_distance
            .map(|distance| distance.to_string())
            .unwrap_or_else(|| "none".to_string());
        self.emit_ready_trace(format!(
            "forward-join-not-selected-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} event_block=0x{:x} selected_merge_block=0x{:x} forward_join_block=0x{:x} forward_join_distance={} forward_join_predecessor_count={} forward_join_successor_count={} event_reaches_forward_join={} forward_join_postdominates_event={} consumer_kind={:?} rhs_kind={:?} rejected_reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.event_block,
            proof.selected_merge_block,
            proof.forward_join_block,
            forward_join_distance,
            proof.forward_join_predecessor_count,
            proof.forward_join_successor_count,
            proof.event_reaches_forward_join,
            proof.forward_join_postdominates_event,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.rejected_reason,
        ));
        if proof.rejected_reason
            == ForwardJoinNotSelectedRejectedReason::JoinHasMultipleAmbiguousPreds
        {
            self.trace_ambiguous_join_pred_proof(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_ambiguous_join_pred_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_ambiguous_join_pred_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.ambiguous_join_pred_reason,
                format!("{:?}", proof.reason),
            );
        }
        let predecessor_blocks = proof
            .predecessor_blocks
            .iter()
            .map(|addr| format!("0x{addr:x}"))
            .collect::<Vec<_>>()
            .join(",");
        let incoming_values = proof.incoming_values.join(" | ");
        let event_pred_index = proof
            .event_pred_index
            .map(|idx| idx.to_string())
            .unwrap_or_else(|| "none".to_string());
        let event_pred_value = proof
            .event_pred_value
            .clone()
            .unwrap_or_else(|| "none".to_string());
        self.emit_ready_trace(format!(
            "ambiguous-join-pred-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} event_block=0x{:x} forward_join_block=0x{:x} predecessor_count={} predecessor_blocks=[{}] incoming_value_count={} incoming_values=[{}] event_pred_index={} event_pred_value={} values_same_across_preds={} has_missing_incoming={} has_conflicting_incoming={} consumer_kind={:?} rhs_kind={:?} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.event_block,
            proof.forward_join_block,
            proof.predecessor_blocks.len(),
            predecessor_blocks,
            proof.incoming_value_count,
            incoming_values,
            event_pred_index,
            event_pred_value,
            proof.values_same_across_preds,
            proof.has_missing_incoming,
            proof.has_conflicting_incoming,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.reason,
        ));
        if proof.reason == AmbiguousJoinPredReason::MissingIncomingForSomePred {
            self.trace_missing_incoming_pred_proof(
                proof.event_block,
                proof.forward_join_block,
                output,
                proof.consumer_kind,
                proof.rhs_kind,
            );
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_missing_incoming_pred_proof(
        &self,
        event_block: u64,
        merge_block: u64,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let proofs = self.describe_missing_incoming_pred_proofs(event_block, merge_block, output);
        for proof in proofs {
            {
                let mut summary = self.materialize_owner_repartition.borrow_mut();
                Self::bump_materialize_owner_histogram(
                    &mut summary.missing_incoming_pred_kind,
                    format!("{:?}", proof.incoming_kind),
                );
            }
            let prior_def_block = proof
                .prior_def_block
                .map(|addr| format!("0x{addr:x}"))
                .unwrap_or_else(|| "none".to_string());
            let prior_def_op_seq = proof
                .prior_def_op_seq
                .map(|seq| seq.to_string())
                .unwrap_or_else(|| "none".to_string());
            self.emit_ready_trace(format!(
                "missing-incoming-pred-proof output=space:{} off:0x{:x} size:{} event_block=0x{:x} merge_block=0x{:x} pred_block=0x{:x} pred_reaches_merge={} pred_has_definition={} pred_has_prior_definition={} prior_def_block={} prior_def_op_seq={} incoming_kind={:?}",
                output.space_id,
                output.offset,
                output.size,
                proof.event_block,
                proof.merge_block,
                proof.pred_block,
                proof.pred_reaches_merge,
                proof.pred_has_definition,
                proof.pred_has_prior_definition,
                prior_def_block,
                prior_def_op_seq,
                proof.incoming_kind,
            ));
            if proof.incoming_kind == MissingIncomingPredKind::MissingBecausePriorDefDominates {
                self.trace_dominating_prior_def_incoming_proof(
                    merge_block,
                    proof.pred_block,
                    output,
                    consumer_kind,
                    rhs_kind,
                );
            } else if matches!(
                proof.incoming_kind,
                MissingIncomingPredKind::MissingBecauseNoPriorDef
                    | MissingIncomingPredKind::MissingBecauseEntryDefault
                    | MissingIncomingPredKind::MissingBecauseDeadPred
            ) {
                self.trace_missing_no_prior_def_proof(
                    merge_block,
                    proof.pred_block,
                    output,
                    consumer_kind,
                    rhs_kind,
                );
            }
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_missing_incoming_semantics_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) =
            self.describe_missing_incoming_semantics_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.missing_incoming_semantics_result,
                format!("{:?}", proof.result),
            );
            for kind in &proof.missing_pred_kinds {
                Self::bump_materialize_owner_histogram(
                    &mut summary.missing_incoming_missing_pred_kind,
                    kind.clone(),
                );
            }
        }
        let defined_incoming_values = proof.defined_incoming_values.join(" | ");
        let missing_pred_kinds = proof.missing_pred_kinds.join(",");
        self.emit_ready_trace(format!(
            "missing-incoming-semantics-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} merge_block=0x{:x} predecessor_count={} missing_pred_count={} defined_pred_count={} defined_incoming_values=[{}] missing_pred_kinds=[{}] missing_pred_has_prior_def={} missing_pred_prior_def_status={} consumer_kind={:?} rhs_kind={:?} candidate_semantics={} result={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.merge_block,
            proof.predecessor_count,
            proof.missing_pred_count,
            proof.defined_pred_count,
            defined_incoming_values,
            missing_pred_kinds,
            proof.missing_pred_has_prior_def,
            proof.missing_pred_prior_def_status,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.candidate_semantics,
            proof.result,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_missing_no_prior_def_proof(
        &self,
        merge_block: u64,
        pred_block: u64,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_missing_no_prior_def_proof(
            merge_block,
            pred_block,
            output,
            consumer_kind,
            rhs_kind,
        ) else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.missing_no_prior_def_reason,
                format!("{:?}", proof.reason),
            );
        }
        self.emit_ready_trace(format!(
            "missing-no-prior-def-proof output=space:{} off:0x{:x} size:{} merge_block=0x{:x} pred_block=0x{:x} pred_reaches_merge={} pred_is_entry={} pred_is_dead={} output_space={} output_size={} consumer_kind={:?} rhs_kind={:?} default_candidate={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            proof.merge_block,
            proof.pred_block,
            proof.pred_reaches_merge,
            proof.pred_is_entry,
            proof.pred_is_dead,
            proof.output_space,
            proof.output_size,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.default_candidate,
            proof.reason,
        ));
        if matches!(
            proof.reason,
            MissingNoPriorDefReason::TempOnlyNoDef | MissingNoPriorDefReason::DeadPredNoDef
        ) {
            self.trace_temp_only_representative_proof(
                merge_block,
                Some(pred_block),
                output,
                consumer_kind,
                rhs_kind,
                match proof.reason {
                    MissingNoPriorDefReason::TempOnlyNoDef => "TempOnlyNoDef",
                    MissingNoPriorDefReason::DeadPredNoDef => "DeadPredNoDef",
                    _ => "UnknownNoPriorDef",
                },
                false,
                proof.reason == MissingNoPriorDefReason::DeadPredNoDef,
            );
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_temp_only_representative_proof(
        &self,
        merge_block: u64,
        pred_block: Option<u64>,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
        source_event: &str,
        root_attributed: bool,
        dead_pred: bool,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_temp_only_representative_proof(
            merge_block,
            pred_block,
            output,
            consumer_kind,
            rhs_kind,
            source_event,
            root_attributed,
            dead_pred,
        ) else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.temp_only_representative_reason,
                format!("{:?}", proof.reason),
            );
        }
        let pred_block = proof
            .pred_block
            .map(|addr| format!("0x{addr:x}"))
            .unwrap_or_else(|| "none".to_string());
        self.emit_ready_trace(format!(
            "temp-only-representative-proof output=space:{} off:0x{:x} size:{} merge_block=0x{:x} pred_block={} consumer_kind={:?} rhs_kind={:?} defining_event={} materialization_event={} has_real_storage={} has_later_use={} crosses_merge={} root_attributed={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            proof.merge_block,
            pred_block,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.defining_event,
            proof.materialization_event,
            proof.has_real_storage,
            proof.has_later_use,
            proof.crosses_merge,
            proof.root_attributed,
            proof.reason,
        ));
    }
}
