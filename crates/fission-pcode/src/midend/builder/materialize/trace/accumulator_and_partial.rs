use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn trace_path_sensitive_register_merge(
        &self,
        block_addr: u64,
        op_seq: u32,
        output: &Varnode,
        relation: MissingMergeBindingRelation,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        binding_name: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        self.emit_ready_trace(format!(
            "path-sensitive-register-merge block=0x{:x} op_seq={} output=space:{} off:0x{:x} size:{} relation={:?} consumer_kind={:?} binding={}",
            block_addr,
            op_seq,
            output.space_id,
            output.offset,
            output.size,
            relation,
            consumer_kind,
            binding_name,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_direct_successor_accumulator_merge_accepted(
        &self,
        block_addr: u64,
        successor_addr: u64,
        output: &Varnode,
        predecessor_addrs: &[u64],
        binding_name: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let predecessors = predecessor_addrs
            .iter()
            .map(|addr| format!("0x{addr:x}"))
            .collect::<Vec<_>>()
            .join(",");
        self.emit_ready_trace(format!(
            "direct-successor-accumulator-merge accepted=true block=0x{:x} successor=0x{:x} output=space:{} off:0x{:x} size:{} predecessors=[{}] binding={}",
            block_addr,
            successor_addr,
            output.space_id,
            output.offset,
            output.size,
            predecessors,
            binding_name,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_direct_successor_accumulator_merge_rejected(
        &self,
        block_addr: u64,
        output: &Varnode,
        reason: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        self.emit_ready_trace(format!(
            "direct-successor-accumulator-merge accepted=false block=0x{:x} output=space:{} off:0x{:x} size:{} reason={}",
            block_addr,
            output.space_id,
            output.offset,
            output.size,
            reason,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_stack_home_accumulator_store_merge_accepted(
        &self,
        block_addr: u64,
        op_seq: u32,
        slot_name: &str,
        value: &Varnode,
        binding_name: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        self.emit_ready_trace(format!(
            "stack-home-accumulator-store-merge accepted=true block=0x{:x} op_seq={} slot={} value=space:{} off:0x{:x} size:{} binding={}",
            block_addr,
            op_seq,
            slot_name,
            value.space_id,
            value.offset,
            value.size,
            binding_name,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_stack_home_accumulator_store_merge_rejected(
        &self,
        block_addr: u64,
        op_seq: u32,
        slot_name: &str,
        value: &Varnode,
        reason: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        self.emit_ready_trace(format!(
            "stack-home-accumulator-store-merge accepted=false block=0x{:x} op_seq={} slot={} value=space:{} off:0x{:x} size:{} reason={}",
            block_addr,
            op_seq,
            slot_name,
            value.space_id,
            value.offset,
            value.size,
            reason,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_block_entry_accumulator_read_merge_accepted(
        &self,
        block_idx: usize,
        op_seq: u32,
        input: &Varnode,
        binding_name: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let block_addr = self
            .pcode
            .blocks
            .get(block_idx)
            .map(|block| block.start_address)
            .unwrap_or_default();
        self.emit_ready_trace(format!(
            "block-entry-accumulator-read-merge accepted=true block=0x{:x} op_seq={} input=space:{} off:0x{:x} size:{} binding={}",
            block_addr,
            op_seq,
            input.space_id,
            input.offset,
            input.size,
            binding_name,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_block_entry_accumulator_read_merge_rejected(
        &self,
        block_idx: usize,
        op_seq: u32,
        input: &Varnode,
        reason: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let block_addr = self
            .pcode
            .blocks
            .get(block_idx)
            .map(|block| block.start_address)
            .unwrap_or_default();
        self.emit_ready_trace(format!(
            "block-entry-accumulator-read-merge accepted=false block=0x{:x} op_seq={} input=space:{} off:0x{:x} size:{} reason={}",
            block_addr,
            op_seq,
            input.space_id,
            input.offset,
            input.size,
            reason,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_block_entry_partial_gpr_merge_accepted(
        &self,
        block_idx: usize,
        op_seq: u32,
        input: &Varnode,
        family_idx: usize,
        predecessor_addrs: &[u64],
        expr: &PreHirExpr,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let block_addr = self
            .pcode
            .blocks
            .get(block_idx)
            .map(|block| block.start_address)
            .unwrap_or_default();
        let predecessors = predecessor_addrs
            .iter()
            .map(|addr| format!("0x{addr:x}"))
            .collect::<Vec<_>>()
            .join(",");
        self.emit_ready_trace(format!(
            "block-entry-partial-gpr-merge accepted=true block=0x{:x} op_seq={} input=space:{} off:0x{:x} size:{} family={} predecessors=[{}] expr={:?}",
            block_addr,
            op_seq,
            input.space_id,
            input.offset,
            input.size,
            family_idx,
            predecessors,
            expr,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_block_entry_partial_gpr_merge_rejected(
        &self,
        block_idx: usize,
        op_seq: u32,
        input: &Varnode,
        family_idx: usize,
        predecessor_addrs: &[u64],
        reason: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let block_addr = self
            .pcode
            .blocks
            .get(block_idx)
            .map(|block| block.start_address)
            .unwrap_or_default();
        let predecessors = predecessor_addrs
            .iter()
            .map(|addr| format!("0x{addr:x}"))
            .collect::<Vec<_>>()
            .join(",");
        self.emit_ready_trace(format!(
            "block-entry-partial-gpr-merge accepted=false block=0x{:x} op_seq={} input=space:{} off:0x{:x} size:{} family={} predecessors=[{}] reason={}",
            block_addr,
            op_seq,
            input.space_id,
            input.offset,
            input.size,
            family_idx,
            predecessors,
            reason,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_block_entry_partial_gpr_merge_incoming_values(
        &self,
        block_idx: usize,
        op_seq: u32,
        input: &Varnode,
        family_idx: usize,
        predecessor_addrs: &[u64],
        incoming: &[PreHirExpr],
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let block_addr = self
            .pcode
            .blocks
            .get(block_idx)
            .map(|block| block.start_address)
            .unwrap_or_default();
        let predecessors = predecessor_addrs
            .iter()
            .map(|addr| format!("0x{addr:x}"))
            .collect::<Vec<_>>()
            .join(",");
        let values = incoming
            .iter()
            .map(|expr| format!("{expr:?}"))
            .collect::<Vec<_>>()
            .join(" | ");
        self.emit_ready_trace(format!(
            "block-entry-partial-gpr-merge incoming-values block=0x{:x} op_seq={} input=space:{} off:0x{:x} size:{} family={} predecessors=[{}] values=[{}]",
            block_addr,
            op_seq,
            input.space_id,
            input.offset,
            input.size,
            family_idx,
            predecessors,
            values,
        ));
    }

    pub(in crate::midend::builder::materialize) fn trace_materialization_plan(
        &self,
        block_addr: u64,
        op: &PcodeOp,
        output: &Varnode,
        rhs: &PreHirExpr,
        plan: ReplacementValuePlan,
        event: &str,
    ) {
        if !self.emit_ready_trace_enabled_for_current_fn() {
            return;
        }
        let reason = match plan.completeness {
            ReplacementCompleteness::Complete => "Complete".to_string(),
            ReplacementCompleteness::Incomplete(reason) => format!("{reason:?}"),
        };
        self.emit_ready_trace(format!(
            "materialization_drift event={} block=0x{:x} op_seq={} output=space:{} off:0x{:x} size:{} dominant_read={:?} reason={} rhs={:?}",
            event,
            block_addr,
            op.seq_num,
            output.space_id,
            output.offset,
            output.size,
            plan.dominant_read,
            reason,
            rhs,
        ));
    }
}
