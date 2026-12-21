use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn classify_nonlocal_materialization_rejection_reason(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> MaterializationRejectionReason {
        let Some(proof) =
            self.describe_temp_only_representative_site_proof(block, op_idx, output, rhs)
        else {
            return MaterializationRejectionReason::MissingMergeBinding;
        };
        match proof.reason {
            TempOnlyRepresentativeReason::RootAttributedTemp => {
                MaterializationRejectionReason::RepresentativeRootAttribution
            }
            TempOnlyRepresentativeReason::DeadTempRepresentative => {
                MaterializationRejectionReason::DeadTempRepresentative
            }
            TempOnlyRepresentativeReason::TempRepresentativeResidue
            | TempOnlyRepresentativeReason::MergeCrossingTemp
            | TempOnlyRepresentativeReason::StoreValueTemp
            | TempOnlyRepresentativeReason::OtherDataTemp
            | TempOnlyRepresentativeReason::UnknownTempRepresentative => {
                MaterializationRejectionReason::TempOnlyRepresentativeLifecycle
            }
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_stable_representative_owner_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_stable_representative_owner_proof(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
        ) else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.stable_representative_owner_reason,
                format!("{:?}", proof.reason),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.stable_representative_consumer_kind,
                format!("{:?}", proof.consumer_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.stable_representative_downstream_opcode,
                proof
                    .downstream_opcode
                    .map(|opcode| format!("{:?}", opcode))
                    .unwrap_or_else(|| "none".to_string()),
            );
        }
        self.emit_ready_trace(format!(
            "stable-representative-owner-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} consumer_kind={:?} rhs_kind={:?} overlaps_representative_root_attribution={} overlaps_temp_only_lifecycle={} overlaps_real_missing_merge={} downstream_opcode={:?} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_kind,
            proof.rhs_kind,
            proof.overlaps_representative_root_attribution,
            proof.overlaps_temp_only_lifecycle,
            proof.overlaps_real_missing_merge,
            proof.downstream_opcode,
            proof.reason,
        ));
        if proof.reason == StableRepresentativeOwnerReason::AliasStableRequired {
            self.trace_alias_stable_required_proof(block, op_idx, terminator_index, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_alias_stable_required_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) =
            self.describe_alias_stable_required_proof(block, op_idx, terminator_index, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.alias_stable_required_family,
                format!("{:?}", proof.reason),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.alias_stable_required_consumer_kind,
                format!("{:?}", proof.consumer_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.alias_stable_required_downstream_opcode,
                proof
                    .downstream_opcode
                    .map(|opcode| format!("{:?}", opcode))
                    .unwrap_or_else(|| "none".to_string()),
            );
        }
        self.emit_ready_trace(format!(
            "alias-stable-required-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} consumer_kind={:?} rhs_kind={:?} downstream_opcode={:?} same_block_use_count={} rhs_has_load={} rhs_has_call={} requires_preserved_expr={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_kind,
            proof.rhs_kind,
            proof.downstream_opcode,
            proof.same_block_use_count,
            proof.rhs_has_load,
            proof.rhs_has_call,
            proof.requires_preserved_expr,
            proof.reason,
        ));
        if matches!(
            proof.reason,
            AliasStableRequiredFamily::LoadAddrStableRequired
                | AliasStableRequiredFamily::StoreAddrStableRequired
        ) {
            self.trace_address_stable_required_proof(block, op_idx, terminator_index, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_address_stable_required_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_address_stable_required_proof(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
        ) else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.address_stable_required_family,
                format!("{:?}", proof.reason),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.address_stable_required_base_kind,
                format!("{:?}", proof.address_base_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.address_stable_required_expr_kind,
                format!("{:?}", proof.address_expr_kind),
            );
        }
        self.emit_ready_trace(format!(
            "address-stable-required-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} consumer_kind={:?} rhs_kind={:?} downstream_opcode={:?} rhs={} address_base_kind={:?} address_expr_kind={:?} same_block_use_count={} has_intervening_store={} has_intervening_call={} rhs_has_load={} rhs_has_call={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_kind,
            proof.rhs_kind,
            proof.downstream_opcode,
            crate::midend::print_prehir_expr(rhs),
            proof.address_base_kind,
            proof.address_expr_kind,
            proof.same_block_use_count,
            proof.has_intervening_store,
            proof.has_intervening_call,
            proof.rhs_has_load,
            proof.rhs_has_call,
            proof.reason,
        ));
        if proof.reason == AddressStableRequiredFamily::AddressExprStackRelative {
            self.trace_stack_address_stability_proof(block, op_idx, terminator_index, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_stack_address_stability_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_stack_address_stability_proof(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
        ) else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.stack_address_stability_reason,
                format!("{:?}", proof.reason),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.stack_address_base_reg,
                format!("{:?}", proof.base_reg),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.stack_address_frame_relative_candidate,
                proof.frame_relative_candidate.to_string(),
            );
        }
        self.emit_ready_trace(format!(
            "stack-address-stability-proof output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} consumer_kind={:?} downstream_opcode={:?} rhs={} base_reg={:?} offset={:?} same_block_use_count={} crosses_call={} crosses_store={} rsp_redefined_before_use={} frame_relative_candidate={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_kind,
            proof.downstream_opcode,
            crate::midend::print_prehir_expr(rhs),
            proof.base_reg,
            proof.offset,
            proof.same_block_use_count,
            proof.crosses_call,
            proof.crosses_store,
            proof.rsp_redefined_before_use,
            proof.frame_relative_candidate,
            proof.reason,
        ));
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::midend::builder::materialize) fn trace_stack_address_frame_stable_trial(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
        proof: Option<&StackAddressStabilityProof>,
        replaced: bool,
        materialized: bool,
        reason: StackAddrFrameStableTrialReason,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let owned_stable;
        let (consumer_kind, downstream_opcode, base_reg, offset) = if let Some(proof) = proof {
            (
                proof.consumer_kind,
                proof.downstream_opcode,
                proof.base_reg,
                proof.offset,
            )
        } else {
            owned_stable = self.describe_stable_representative_owner_proof(
                block,
                op_idx,
                terminator_index,
                output,
                rhs,
            );
            (
                owned_stable
                    .as_ref()
                    .map(|proof| proof.consumer_kind)
                    .unwrap_or(DisallowedSingleConsumerConsumerKind::OtherData),
                owned_stable
                    .as_ref()
                    .and_then(|proof| proof.downstream_opcode),
                Self::classify_stack_address_base_reg(rhs),
                Self::extract_stack_address_offset(rhs),
            )
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.stack_address_frame_stable_trial_reason,
                format!("{:?}", reason),
            );
        }
        self.emit_ready_trace(format!(
            "stack-address-frame-stable-trial output=space:{} off:0x{:x} size:{} block=0x{:x} op_seq={} consumer_kind={:?} downstream_opcode={:?} rhs={} base_reg={:?} offset={:?} replaced={} materialized={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            consumer_kind,
            downstream_opcode,
            crate::midend::print_prehir_expr(rhs),
            base_reg,
            offset,
            replaced,
            materialized,
            reason,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_dominating_prior_def_incoming_proof(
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
        let Some(proof) = self.describe_dominating_prior_def_incoming_proof(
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
                &mut summary.dominating_prior_def_proof_result,
                format!("{:?}", proof.proof_result),
            );
        }
        self.emit_ready_trace(format!(
            "dominating-prior-def-incoming-proof output=space:{} off:0x{:x} size:{} merge_block=0x{:x} pred_block=0x{:x} prior_def_block=0x{:x} prior_def_op_seq={} prior_def_rhs={} prior_def_dominates_pred={} prior_def_dominates_merge={} redefined_between_prior_and_merge={} redefined_on_pred_path={} consumer_kind={:?} rhs_kind={:?} proof_result={:?}",
            output.space_id,
            output.offset,
            output.size,
            proof.merge_block,
            proof.pred_block,
            proof.prior_def_block,
            proof.prior_def_op_seq,
            proof.prior_def_rhs,
            proof.prior_def_dominates_pred,
            proof.prior_def_dominates_merge,
            proof.redefined_between_prior_and_merge,
            proof.redefined_on_pred_path,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.proof_result,
        ));
    }
}
