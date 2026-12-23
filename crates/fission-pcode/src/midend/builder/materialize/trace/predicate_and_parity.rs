use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn trace_unknown_consumer_kind(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = Self::describe_unknown_consumer_kind_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.unknown_consumer_kind_reason,
                format!("{:?}", proof.reason),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.unknown_consumer_kind_opcode,
                format!("{:?}", proof.consumer_opcode),
            );
        }
        self.emit_ready_trace(format!(
            "unknown-consumer-kind output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} consumer_block=0x{:x} consumer_op_seq={} consumer_opcode={:?} matched_input_indices={:?} rhs_kind={:?} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_block_addr,
            proof.consumer_op_seq,
            proof.consumer_opcode,
            proof.matched_input_indices,
            proof.rhs_kind,
            proof.reason,
        ));
        if proof.consumer_opcode == PcodeOpcode::PopCount {
            self.trace_popcount_consumer_proof(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_popcount_consumer_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_popcount_consumer_proof(block, op_idx, output, rhs) else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.popcount_consumer_result_use,
                format!("{:?}", proof.popcount_result_used_by),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.popcount_consumer_downstream_opcode,
                proof
                    .downstream_consumer_opcode
                    .map(|opcode| format!("{opcode:?}"))
                    .unwrap_or_else(|| "None".to_string()),
            );
        }
        let output_width = proof
            .output_width
            .map(|width| width.to_string())
            .unwrap_or_else(|| "none".to_string());
        let downstream_consumer_opcode = proof
            .downstream_consumer_opcode
            .map(|opcode| format!("{opcode:?}"))
            .unwrap_or_else(|| "None".to_string());
        self.emit_ready_trace(format!(
            "popcount-consumer-proof output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} consumer_op_seq={} input_width={} output_width={} rhs_kind={:?} rhs={:?} rhs_has_call={} rhs_has_load={} rhs_low_cost={} popcount_result_used_by={:?} downstream_consumer_opcode={}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_op_seq,
            proof.input_width,
            output_width,
            proof.rhs_kind,
            rhs,
            proof.rhs_has_call,
            proof.rhs_has_load,
            proof.rhs_low_cost,
            proof.popcount_result_used_by,
            downstream_consumer_opcode,
        ));
        if proof.downstream_consumer_opcode == Some(PcodeOpcode::IntAnd) {
            self.trace_popcount_intand_chain_proof(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_popcount_intand_chain_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_popcount_intand_chain_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.popcount_intand_mask_kind,
                format!("{:?}", proof.intand_mask_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.popcount_intand_downstream_use,
                format!("{:?}", proof.intand_result_consumer),
            );
        }
        let intand_mask = proof
            .intand_mask
            .map(|value| format!("0x{value:x}"))
            .unwrap_or_else(|| "none".to_string());
        let downstream_consumer_opcode = proof
            .downstream_consumer_opcode
            .map(|opcode| format!("{opcode:?}"))
            .unwrap_or_else(|| "None".to_string());
        self.emit_ready_trace(format!(
            "popcount-intand-chain-proof output=space:{} off:0x{:x} size:{} popcount_input_rhs={:?} popcount_result={} def_block=0x{:x} def_op_seq={} consumer_op_seq={} intand_op_seq={} intand_mask={} intand_mask_kind={:?} intand_result_consumer={:?} downstream_consumer_opcode={} chain_low_cost={} chain_side_effect_free={}",
            output.space_id,
            output.offset,
            output.size,
            rhs,
            proof.popcount_result,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.popcount_consumer_op_seq,
            proof.intand_op_seq,
            intand_mask,
            proof.intand_mask_kind,
            proof.intand_result_consumer,
            downstream_consumer_opcode,
            proof.chain_low_cost,
            proof.chain_side_effect_free,
        ));
    }

    fn classify_parity_chain_consumer_context(
        proof: &ParityChainProof,
    ) -> ParityChainConsumerContext {
        match (proof.compare_opcode, proof.compare_const) {
            (PcodeOpcode::IntEqual, 0) => ParityChainConsumerContext::CompareZero,
            (PcodeOpcode::IntNotEqual, 0) => ParityChainConsumerContext::CompareNonZero,
            (PcodeOpcode::IntEqual, 1) => ParityChainConsumerContext::CompareOne,
            (PcodeOpcode::IntNotEqual, 1) => ParityChainConsumerContext::CompareNotOne,
            _ => ParityChainConsumerContext::CompareZero,
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_parity_chain_regression_attribution(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
        proof: &ParityChainProof,
        legacy_inline_candidate: bool,
        fallback_plan: ReplacementValuePlan,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let (before_materialized, before_event) = if fallback_plan.is_complete() {
            (false, "representative_downgrade")
        } else if legacy_inline_candidate {
            (true, "inline_suppressed")
        } else {
            (true, "materialized_binding")
        };
        let consumer_context = Self::classify_parity_chain_consumer_context(proof);
        let final_hir_expr = Self::describe_parity_chain_final_hir_expr(rhs, proof)
            .unwrap_or_else(|| format!("{rhs:?}"));
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.parity_chain_regression_role,
                format!("{:?}", proof.role),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.parity_chain_regression_before_event,
                before_event,
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.parity_chain_regression_consumer_context,
                format!("{:?}", consumer_context),
            );
        }
        self.emit_ready_trace(format!(
            "parity-chain-regression-attribution output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} role={:?} popcount_op_seq={} intand_op_seq={} compare_op_seq={} before_materialized={} after_materialized=false before_event={} after_event=parity_chain_materialized final_hir_expr={} consumer_context={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.role,
            proof.popcount_op_seq,
            proof.intand_op_seq,
            proof.compare_op_seq,
            before_materialized,
            before_event,
            final_hir_expr,
            consumer_context,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_parity_chain_materialized(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        proof: &ParityChainProof,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        self.emit_ready_trace(format!(
            "parity-chain-materialized output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} role={:?} popcount_op_seq={} intand_op_seq={} compare_op_seq={} compare_opcode={:?} compare_const={} chain_low_cost={} chain_side_effect_free={}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.role,
            proof.popcount_op_seq,
            proof.intand_op_seq,
            proof.compare_op_seq,
            proof.compare_opcode,
            proof.compare_const,
            proof.chain_low_cost,
            proof.chain_side_effect_free,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_parity_chain_kept(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        reason: ParityChainKeepReason,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        self.emit_ready_trace(format!(
            "parity-chain-kept output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            reason,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_single_consumer_predicate_proof(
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
            Self::describe_single_consumer_predicate_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_predicate_family,
                format!("{:?}", proof.predicate_family),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_predicate_guard_family,
                format!("{:?}", proof.guard_family),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_predicate_same_guard,
                proof.same_guard_as_consumer.to_string(),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_predicate_requires_stable,
                proof.requires_stable_representative.to_string(),
            );
        }
        self.emit_ready_trace(format!(
            "single-consumer-predicate-proof output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} consumer_block=0x{:x} consumer_op_seq={} consumer_opcode={:?} rhs_kind={:?} rhs={:?} predicate_family={:?} guard_family={:?} same_guard_as_consumer={} requires_stable_representative={} low_cost_if_predicate={} has_call={} has_load={}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_block_addr,
            proof.consumer_op_seq,
            proof.consumer_opcode,
            proof.rhs_kind,
            rhs,
            proof.predicate_family,
            proof.guard_family,
            proof.same_guard_as_consumer,
            proof.requires_stable_representative,
            proof.low_cost_if_predicate,
            proof.has_call,
            proof.has_load,
        ));
        if proof.predicate_family == SingleConsumerPredicateFamily::UnknownPredicate {
            self.trace_arithmetic_predicate_proof(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_arithmetic_predicate_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = Self::describe_arithmetic_predicate_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.arithmetic_predicate_shape,
                format!("{:?}", proof.mask_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.arithmetic_predicate_consumer_guard,
                format!("{:?}", proof.consumer_guard),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.arithmetic_predicate_boolean_width,
                proof.boolean_width.to_string(),
            );
            if let Some(reason) = proof.stable_required_reason {
                Self::bump_materialize_owner_histogram(
                    &mut summary.arithmetic_predicate_stable_reason,
                    format!("{reason:?}"),
                );
            }
        }
        let mask_value = proof
            .mask_value
            .map(|value| format!("0x{value:x}"))
            .unwrap_or_else(|| "none".to_string());
        let stable_reason = proof
            .stable_required_reason
            .map(|reason| format!("{reason:?}"))
            .unwrap_or_else(|| "None".to_string());
        self.emit_ready_trace(format!(
            "arithmetic-predicate-proof output=space:{} off:0x{:x} size:{} rhs={:?} mask_kind={:?} mask_value={} consumer_guard={:?} boolean_width={} low_cost={} stable_required={} stable_required_reason={}",
            output.space_id,
            output.offset,
            output.size,
            rhs,
            proof.mask_kind,
            mask_value,
            proof.consumer_guard,
            proof.boolean_width,
            proof.low_cost,
            proof.stable_required,
            stable_reason,
        ));
        if proof.mask_kind == ArithmeticPredicateShape::LowBitAndOne {
            self.trace_low_bit_mask_predicate_proof(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_low_bit_mask_predicate_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = Self::describe_low_bit_mask_predicate_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.low_bit_mask_predicate_family,
                format!("{:?}", proof.family),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.low_bit_mask_input_origin_kind,
                format!("{:?}", proof.input_origin_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.low_bit_mask_feeds_only_predicate,
                proof.feeds_only_predicate.to_string(),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.low_bit_mask_input_is_boolean_like,
                proof.input_is_boolean_like.to_string(),
            );
        }
        let stable_reason = proof
            .stable_required_reason
            .map(|reason| format!("{reason:?}"))
            .unwrap_or_else(|| "None".to_string());
        self.emit_ready_trace(format!(
            "low-bit-mask-proof output=space:{} off:0x{:x} size:{} rhs={:?} mask_input={} consumer_guard={:?} feeds_only_predicate={} input_is_boolean_like={} input_origin_kind={:?} stable_required_reason={}",
            output.space_id,
            output.offset,
            output.size,
            rhs,
            proof.mask_input,
            proof.consumer_guard,
            proof.feeds_only_predicate,
            proof.input_is_boolean_like,
            proof.input_origin_kind,
            stable_reason,
        ));
    }
}
