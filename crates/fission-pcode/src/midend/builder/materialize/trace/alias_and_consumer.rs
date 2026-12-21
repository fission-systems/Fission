use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn trace_alias_unsafe_hazard(
        &self,
        block_addr: u64,
        op_seq: u32,
        output: &Varnode,
        rhs: &PreHirExpr,
        hazard: AliasUnsafeHazard,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.alias_unsafe_hazard_kind,
                format!("{:?}", hazard.kind),
            );
        }
        let use_stmt_idx = hazard
            .use_stmt_idx
            .map(|idx| idx.to_string())
            .unwrap_or_else(|| "none".to_string());
        let hazard_stmt_idx = hazard
            .hazard_stmt_idx
            .map(|idx| idx.to_string())
            .unwrap_or_else(|| "none".to_string());
        let hazard_op = hazard
            .hazard_opcode
            .map(|opcode| format!("{opcode:?}"))
            .unwrap_or_else(|| "None".to_string());
        self.emit_ready_trace(format!(
            "alias-unsafe-shape output=space:{} off:0x{:x} size:{} def_block=0x{:x} op_seq={} use_block=0x{:x} first_alias_hazard={:?} use_stmt_idx={} hazard_stmt={} hazard_op={}",
            output.space_id,
            output.offset,
            output.size,
            block_addr,
            op_seq,
            block_addr,
            hazard.kind,
            use_stmt_idx,
            hazard_stmt_idx,
            hazard_op,
        ));
        if hazard.kind == AliasUnsafeHazardKind::DisallowedSingleConsumer {
            self.trace_disallowed_single_consumer(block_addr, op_seq, output, rhs);
        }
        if matches!(
            hazard.kind,
            AliasUnsafeHazardKind::UnknownNoConsumerFound
                | AliasUnsafeHazardKind::UnknownConsumerAfterTerminator
                | AliasUnsafeHazardKind::UnknownUnhandledConsumerKind
                | AliasUnsafeHazardKind::UnknownMalformedDefUseWindow
        ) {
            self.trace_alias_unsafe_unknown_shape(block_addr, op_seq, output, rhs, hazard);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_alias_unsafe_unknown_shape(
        &self,
        block_addr: u64,
        op_seq: u32,
        output: &Varnode,
        rhs: &PreHirExpr,
        hazard: AliasUnsafeHazard,
    ) {
        let Some(block) = self
            .pcode
            .blocks
            .iter()
            .find(|block| block.start_address == block_addr)
        else {
            return;
        };
        let Some(op_idx) = block.ops.iter().position(|op| op.seq_num == op_seq) else {
            return;
        };
        let terminator_index = self.block_terminator_index(block);
        let same_block_consumers =
            self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        let consumer_count = same_block_consumers.len();
        let first_consumer = same_block_consumers.first().copied();
        let first_consumer_stmt = first_consumer
            .map(|(idx, _)| idx.to_string())
            .unwrap_or_else(|| "none".to_string());
        let first_consumer_op = first_consumer
            .map(|(_, op)| format!("{:?}", op.opcode))
            .unwrap_or_else(|| "None".to_string());
        let first_consumer_relation = match (first_consumer, terminator_index) {
            (Some((idx, _)), Some(term_idx)) if idx > term_idx => "AfterTerminator",
            (Some(_), _) => "BetweenDefAndTerminator",
            (None, Some(term_idx)) if op_idx > term_idx => "BeforeDef",
            (None, _) => "None",
        };
        let terminator_idx = terminator_index
            .map(|idx| idx.to_string())
            .unwrap_or_else(|| "none".to_string());
        self.emit_ready_trace(format!(
            "alias-unsafe-unknown-shape output=space:{} off:0x{:x} size:{} def_block=0x{:x} op_seq={} terminator_idx={} consumer_count={} same_block_consumers={} first_consumer_stmt={} first_consumer_op={} first_consumer_relation={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block_addr,
            op_seq,
            terminator_idx,
            consumer_count,
            consumer_count,
            first_consumer_stmt,
            first_consumer_op,
            first_consumer_relation,
            hazard.kind,
        ));
        if hazard.kind == AliasUnsafeHazardKind::UnknownMalformedDefUseWindow {
            self.trace_malformed_def_use_window(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_disallowed_single_consumer(
        &self,
        block_addr: u64,
        op_seq: u32,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(block) = self
            .pcode
            .blocks
            .iter()
            .find(|block| block.start_address == block_addr)
        else {
            return;
        };
        let Some(op_idx) = block.ops.iter().position(|op| op.seq_num == op_seq) else {
            return;
        };
        let Some(proof) =
            Self::describe_disallowed_single_consumer_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.disallowed_single_consumer_reason,
                format!("{:?}", proof.reason),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.disallowed_single_consumer_consumer_kind,
                format!("{:?}", proof.consumer_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.disallowed_single_consumer_rhs_kind,
                format!("{:?}", proof.rhs_kind),
            );
        }
        self.emit_ready_trace(format!(
            "disallowed-single-consumer output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} consumer_block=0x{:x} consumer_op_seq={} consumer_opcode={:?} consumer_kind={:?} rhs_kind={:?} rhs_low_cost={} rhs_has_load={} rhs_has_call={} reason={:?}",
            output.space_id,
            output.offset,
            output.size,
            block_addr,
            op_seq,
            proof.consumer_block_addr,
            proof.consumer_op_seq,
            proof.consumer_opcode,
            proof.consumer_kind,
            proof.rhs_kind,
            proof.rhs_low_cost,
            proof.rhs_has_load,
            proof.rhs_has_call,
            proof.reason,
        ));
        if proof.reason == DisallowedSingleConsumerReason::RhsHasCall {
            self.trace_single_consumer_call_rhs_proof(block, op_idx, output, rhs);
        } else if proof.reason == DisallowedSingleConsumerReason::RhsHasLoad {
            self.trace_single_consumer_load_rhs_proof(block, op_idx, output, rhs);
        } else if proof.reason == DisallowedSingleConsumerReason::ConsumerIsPredicate {
            self.trace_single_consumer_predicate_proof(block, op_idx, output, rhs);
        } else if proof.reason == DisallowedSingleConsumerReason::UnknownConsumerKind {
            self.trace_unknown_consumer_kind(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_single_consumer_call_rhs_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_single_consumer_call_rhs_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_call_rhs_family,
                format!("{:?}", proof.family),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_call_rhs_effect_source,
                proof
                    .call_effect_source
                    .map(|source| format!("{source:?}"))
                    .unwrap_or_else(|| "None".to_string()),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_call_rhs_consumer_kind,
                format!("{:?}", proof.consumer_kind),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_call_rhs_downstream_opcode,
                proof
                    .downstream_opcode
                    .map(|opcode| format!("{opcode:?}"))
                    .unwrap_or_else(|| "None".to_string()),
            );
        }
        let call_effect_source = proof
            .call_effect_source
            .map(|source| format!("{source:?}"))
            .unwrap_or_else(|| "None".to_string());
        let writes_memory = proof
            .writes_memory
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let may_call_unknown = proof
            .may_call_unknown
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let may_exit = proof
            .may_exit
            .map(|value| value.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let downstream_opcode = proof
            .downstream_opcode
            .map(|opcode| format!("{opcode:?}"))
            .unwrap_or_else(|| "None".to_string());
        self.emit_ready_trace(format!(
            "single-consumer-call-rhs-proof output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} consumer_op_seq={} call_target={} family={:?} call_effect_source={} writes_memory={} may_call_unknown={} may_exit={} return_used={} consumer_kind={:?} downstream_opcode={}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_op_seq,
            proof.call_target,
            proof.family,
            call_effect_source,
            writes_memory,
            may_call_unknown,
            may_exit,
            proof.return_used,
            proof.consumer_kind,
            downstream_opcode,
        ));
        if matches!(proof.call_target.as_str(), "__carry" | "__scarry")
            && proof.consumer_kind == DisallowedSingleConsumerConsumerKind::Predicate
        {
            self.trace_carry_intrinsic_predicate_proof(block, op_idx, output, rhs);
        }
        if proof.family == SingleConsumerCallRhsFamily::KnownPureIntrinsic
            && matches!(
                proof.consumer_opcode,
                PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual
            )
        {
            self.trace_intrinsic_compare_only_proof(block, op_idx, output, rhs);
        }
    }

    pub(in crate::midend::builder::materialize) fn trace_carry_intrinsic_predicate_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_carry_intrinsic_predicate_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.carry_intrinsic_predicate_family,
                format!("{:?}", proof.bool_chain_role),
            );
            if let Some(boolor_use) = proof.boolor_downstream_use {
                Self::bump_materialize_owner_histogram(
                    &mut summary.carry_intrinsic_boolor_downstream_use,
                    format!("{:?}", boolor_use),
                );
            }
            Self::bump_materialize_owner_histogram(
                &mut summary.carry_intrinsic_final_predicate_context,
                format!("{:?}", proof.final_predicate_context),
            );
        }
        self.emit_ready_trace(format!(
            "carry-intrinsic-predicate-proof output=space:{} off:0x{:x} size:{} call_target={} args={:?} consumer_kind={:?} downstream_opcode={:?} bool_chain_role={:?} rhs_low_cost={} args_side_effect_free={} final_predicate_context={:?}",
            output.space_id,
            output.offset,
            output.size,
            proof.call_target,
            proof.args,
            proof.consumer_kind,
            proof.downstream_opcode,
            proof.bool_chain_role,
            proof.rhs_low_cost,
            proof.args_side_effect_free,
            proof.final_predicate_context,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_intrinsic_compare_only_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = self.describe_intrinsic_compare_only_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.intrinsic_compare_only_family,
                format!("{:?}", proof.family),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.intrinsic_compare_only_final_predicate_context,
                format!("{:?}", proof.final_predicate_context),
            );
        }
        self.emit_ready_trace(format!(
            "intrinsic-compare-only-proof output=space:{} off:0x{:x} size:{} call_target={} args={:?} downstream_opcode={:?} compare_const={:?} rhs_low_cost={} args_side_effect_free={} final_predicate_context={:?}",
            output.space_id,
            output.offset,
            output.size,
            proof.call_target,
            proof.args,
            proof.downstream_opcode,
            proof.compare_const,
            proof.rhs_low_cost,
            proof.args_side_effect_free,
            proof.final_predicate_context,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_single_consumer_load_rhs_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let Some(proof) = Self::describe_single_consumer_load_rhs_proof(block, op_idx, output, rhs)
        else {
            return;
        };
        {
            let mut summary = self.materialize_owner_repartition.borrow_mut();
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_load_rhs_family,
                format!("{:?}", proof.family),
            );
            Self::bump_materialize_owner_histogram(
                &mut summary.single_consumer_load_rhs_alias_class,
                format!("{:?}", proof.alias_class),
            );
        }
        self.emit_ready_trace(format!(
            "single-consumer-load-rhs-proof output=space:{} off:0x{:x} size:{} def_block=0x{:x} def_op_seq={} consumer_op_seq={} load_ptr={} consumer_kind={:?} downstream_opcode={:?} alias_class={:?} same_block_store_before={} same_block_store_after={}",
            output.space_id,
            output.offset,
            output.size,
            block.start_address,
            block.ops.get(op_idx).map(|op| op.seq_num).unwrap_or_default(),
            proof.consumer_op_seq,
            proof.load_ptr,
            proof.consumer_kind,
            proof.consumer_opcode,
            proof.alias_class,
            proof.same_block_store_before,
            proof.same_block_store_after,
        ));
    }
}
