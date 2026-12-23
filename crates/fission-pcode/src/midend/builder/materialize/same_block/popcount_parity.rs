use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn describe_popcount_consumer_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<PopCountConsumerProof> {
        let base = Self::describe_unknown_consumer_kind_proof(block, op_idx, output, rhs)?;
        if base.consumer_opcode != PcodeOpcode::PopCount {
            return None;
        }
        let uses = Self::collect_output_use_sites_in_block(block, op_idx, output);
        let (consumer_idx, consumer_op) = *uses.first()?;
        if uses.len() != 1 {
            return None;
        }
        let matched_input = *base.matched_input_indices.first()?;
        let input_width = consumer_op
            .inputs
            .get(matched_input)
            .map(|input| input.size)
            .unwrap_or(output.size);
        let output_width = consumer_op.output.as_ref().map(|vn| vn.size);
        let (popcount_result_used_by, downstream_consumer_opcode) =
            if let Some(popcount_output) = consumer_op.output.as_ref() {
                let downstream_uses =
                    Self::collect_output_use_sites_in_block(block, consumer_idx, popcount_output);
                let (cross_block_consumers, _) = self
                    .collect_output_use_sites_outside_block(block.start_address, popcount_output);
                if downstream_uses.is_empty() && cross_block_consumers == 0 {
                    (PopCountResultUseFamily::PopCountResultUnused, None)
                } else if downstream_uses.len() == 1 && cross_block_consumers == 0 {
                    let (_, downstream_op) = downstream_uses[0];
                    let output_key = VarnodeKey::from(popcount_output);
                    let matched_inputs = downstream_op
                        .inputs
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, input)| {
                            (VarnodeKey::from(input) == output_key).then_some(idx)
                        })
                        .collect::<Vec<_>>();
                    (
                        Self::classify_popcount_result_use_family(downstream_op, &matched_inputs),
                        Some(downstream_op.opcode),
                    )
                } else {
                    (
                        PopCountResultUseFamily::UnknownPopCountUse,
                        downstream_uses.first().map(|(_, op)| op.opcode),
                    )
                }
            } else {
                (PopCountResultUseFamily::PopCountResultUnused, None)
            };
        Some(PopCountConsumerProof {
            consumer_op_seq: consumer_op.seq_num,
            input_width,
            output_width,
            rhs_kind: base.rhs_kind,
            rhs_low_cost: Self::expr_is_low_cost_builder_inline_candidate(rhs),
            rhs_has_call: Self::materialize_expr_contains_call(rhs),
            rhs_has_load: Self::materialize_expr_contains_load(rhs),
            popcount_result_used_by,
            downstream_consumer_opcode,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_popcount_intand_chain_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<PopCountIntAndChainProof> {
        let popcount = self.describe_popcount_consumer_proof(block, op_idx, output, rhs)?;
        if popcount.downstream_consumer_opcode != Some(PcodeOpcode::IntAnd) {
            return None;
        }
        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        let (consumer_idx, consumer_op) = *uses.first()?;
        let popcount_output = consumer_op.output.as_ref()?;
        let downstream_uses =
            self.collect_output_use_sites_in_block_indexed(block, consumer_idx, popcount_output);
        let (intand_idx, intand_op) = *downstream_uses.first()?;
        if intand_op.opcode != PcodeOpcode::IntAnd {
            return None;
        }
        let popcount_output_key = VarnodeKey::from(popcount_output);
        let matched_inputs = intand_op
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(idx, input)| {
                (VarnodeKey::from(input) == popcount_output_key).then_some(idx)
            })
            .collect::<Vec<_>>();
        let intand_mask = if matched_inputs == [0] {
            intand_op
                .inputs
                .get(1)
                .and_then(|input| input.is_constant.then_some(input.constant_val as u64))
        } else if matched_inputs == [1] {
            intand_op
                .inputs
                .first()
                .and_then(|input| input.is_constant.then_some(input.constant_val as u64))
        } else {
            None
        };
        let intand_mask_kind = Self::classify_popcount_intand_mask_kind(intand_mask);
        let (intand_result_consumer, downstream_consumer_opcode) = if let Some(intand_output) =
            intand_op.output.as_ref()
        {
            let intand_output_uses =
                self.collect_output_use_sites_in_block_indexed(block, intand_idx, intand_output);
            let (cross_block_consumers, _) =
                self.collect_output_use_sites_outside_block(block.start_address, intand_output);
            if intand_output_uses.len() == 1 && cross_block_consumers == 0 {
                let (_, use_op) = intand_output_uses[0];
                let intand_output_key = VarnodeKey::from(intand_output);
                let matched_inputs = use_op
                    .inputs
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, input)| {
                        (VarnodeKey::from(input) == intand_output_key).then_some(idx)
                    })
                    .collect::<Vec<_>>();
                (
                    Self::classify_popcount_intand_downstream_use_family(use_op, &matched_inputs),
                    Some(use_op.opcode),
                )
            } else {
                (
                    PopCountIntAndDownstreamUseFamily::FeedsUnknown,
                    intand_output_uses.first().map(|(_, op)| op.opcode),
                )
            }
        } else {
            (PopCountIntAndDownstreamUseFamily::FeedsUnknown, None)
        };
        Some(PopCountIntAndChainProof {
            popcount_consumer_op_seq: popcount.consumer_op_seq,
            intand_op_seq: intand_op.seq_num,
            popcount_result: format!(
                "space:{} off:0x{:x} size:{}",
                popcount_output.space_id, popcount_output.offset, popcount_output.size
            ),
            intand_mask,
            intand_mask_kind,
            intand_result_consumer,
            downstream_consumer_opcode,
            chain_low_cost: popcount.rhs_low_cost,
            chain_side_effect_free: !popcount.rhs_has_call && !popcount.rhs_has_load,
        })
    }

    pub(super) fn extract_popcount_input_expr<'b>(rhs: &'b PreHirExpr) -> Option<&'b PreHirExpr> {
        let PreHirExpr::Call { target, args, .. } = rhs else {
            return None;
        };
        // `then_some` would evaluate `&args[0]` first and panic on a call with no
        // arguments before the length check.
        (target == "__popcount" && args.len() == 1).then(|| &args[0])
    }

    fn extract_intand_popcount_operand<'b>(
        rhs: &'b PreHirExpr,
    ) -> Option<(&'b PreHirExpr, Option<u64>)> {
        match rhs {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs,
                rhs,
                ..
            } => {
                let lhs_popcount = Self::extract_popcount_input_expr(lhs);
                let rhs_popcount = Self::extract_popcount_input_expr(rhs);
                let lhs_const = match rhs.as_ref() {
                    PreHirExpr::Const(value, _) => Some(*value as u64),
                    _ => None,
                };
                let rhs_const = match lhs.as_ref() {
                    PreHirExpr::Const(value, _) => Some(*value as u64),
                    _ => None,
                };
                if let Some(popcount_input) = lhs_popcount {
                    Some((popcount_input, lhs_const))
                } else if let Some(popcount_input) = rhs_popcount {
                    Some((popcount_input, rhs_const))
                } else {
                    None
                }
            }
            _ => Self::extract_popcount_input_expr(rhs).map(|expr| (expr, None)),
        }
    }

    fn range_has_parity_chain_side_effect(
        block: &crate::pcode::PcodeBasicBlock,
        start_idx: usize,
        end_idx: usize,
    ) -> bool {
        if end_idx <= start_idx + 1 {
            return false;
        }
        block.ops[start_idx + 1..end_idx].iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::CallOther
                    | PcodeOpcode::Store
                    | PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Return
            )
        })
    }

    fn classify_parity_chain_compare<'b>(
        &self,
        block: &'b crate::pcode::PcodeBasicBlock,
        producer_idx: usize,
        output: &Varnode,
    ) -> Result<(usize, &'b PcodeOp, u64), ParityChainKeepReason> {
        let uses = self.collect_output_use_sites_in_block_indexed(block, producer_idx, output);
        let (cross_block_consumers, _) =
            self.collect_output_use_sites_outside_block(block.start_address, output);
        if uses.len() != 1 || cross_block_consumers != 0 {
            return Err(ParityChainKeepReason::IntAndHasMultipleConsumers);
        }
        let (compare_idx, compare_op) = uses[0];
        if !matches!(
            compare_op.opcode,
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual
        ) {
            return Err(ParityChainKeepReason::FinalConsumerNotCompare);
        }
        let output_key = VarnodeKey::from(output);
        let matched_inputs = compare_op
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(idx, input)| (VarnodeKey::from(input) == output_key).then_some(idx))
            .collect::<Vec<_>>();
        if matched_inputs.len() != 1 {
            return Err(ParityChainKeepReason::FinalConsumerNotCompare);
        }
        let compare_const = if matched_inputs[0] == 0 {
            compare_op
                .inputs
                .get(1)
                .and_then(|input| input.is_constant.then_some(input.constant_val as u64))
        } else {
            compare_op
                .inputs
                .first()
                .and_then(|input| input.is_constant.then_some(input.constant_val as u64))
        };
        let Some(compare_const) = compare_const else {
            return Err(ParityChainKeepReason::CompareConstUnsupported);
        };
        if !matches!(compare_const, 0 | 1) {
            return Err(ParityChainKeepReason::CompareConstUnsupported);
        }
        Ok((compare_idx, compare_op, compare_const))
    }

    pub(in crate::midend::builder::materialize) fn describe_parity_chain_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<Result<ParityChainProof, ParityChainKeepReason>> {
        let current_op = block.ops.get(op_idx)?;
        match current_op.opcode {
            PcodeOpcode::PopCount => {
                let input_expr = Self::extract_popcount_input_expr(rhs)?;
                if !Self::expr_is_low_cost_builder_inline_candidate(input_expr) {
                    return Some(Err(ParityChainKeepReason::RhsNotLowCost));
                }
                if Self::materialize_expr_contains_load(input_expr) {
                    return Some(Err(ParityChainKeepReason::RhsHasLoad));
                }
                if Self::materialize_expr_contains_call(input_expr) {
                    return Some(Err(ParityChainKeepReason::RhsHasCall));
                }
                let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
                let (cross_block_consumers, _) =
                    self.collect_output_use_sites_outside_block(block.start_address, output);
                if uses.len() != 1 || cross_block_consumers != 0 {
                    return Some(Err(ParityChainKeepReason::PopCountHasMultipleConsumers));
                }
                let (intand_idx, intand_op) = uses[0];
                let output_key = VarnodeKey::from(output);
                let matched_inputs = intand_op
                    .inputs
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, input)| {
                        (VarnodeKey::from(input) == output_key).then_some(idx)
                    })
                    .collect::<Vec<_>>();
                let intand_mask =
                    if matched_inputs == [0] {
                        intand_op.inputs.get(1).and_then(|input| {
                            input.is_constant.then_some(input.constant_val as u64)
                        })
                    } else if matched_inputs == [1] {
                        intand_op.inputs.first().and_then(|input| {
                            input.is_constant.then_some(input.constant_val as u64)
                        })
                    } else {
                        None
                    };
                if intand_mask != Some(1) {
                    return Some(Err(ParityChainKeepReason::IntAndMaskNotOne));
                }
                if Self::range_has_parity_chain_side_effect(block, op_idx, intand_idx) {
                    return Some(Err(ParityChainKeepReason::InterveningSideEffect));
                }
                let intand_output = intand_op.output.as_ref()?;
                let (compare_idx, compare_op, compare_const) =
                    match self.classify_parity_chain_compare(block, intand_idx, intand_output) {
                        Ok(proof) => proof,
                        Err(reason) => return Some(Err(reason)),
                    };
                if Self::range_has_parity_chain_side_effect(block, intand_idx, compare_idx) {
                    return Some(Err(ParityChainKeepReason::InterveningSideEffect));
                }
                return Some(Ok(ParityChainProof {
                    role: ParityChainRole::PopCountResult,
                    popcount_op_seq: current_op.seq_num,
                    intand_op_seq: block.ops.get(intand_idx)?.seq_num,
                    compare_op_seq: compare_op.seq_num,
                    compare_opcode: compare_op.opcode,
                    compare_const,
                    chain_low_cost: true,
                    chain_side_effect_free: true,
                }));
            }
            PcodeOpcode::IntAnd => {
                let Some((input_expr, mask_value)) = Self::extract_intand_popcount_operand(rhs)
                else {
                    return None;
                };
                if mask_value != Some(1) {
                    return Some(Err(ParityChainKeepReason::IntAndMaskNotOne));
                }
                if !Self::expr_is_low_cost_builder_inline_candidate(input_expr) {
                    return Some(Err(ParityChainKeepReason::RhsNotLowCost));
                }
                if Self::materialize_expr_contains_load(input_expr) {
                    return Some(Err(ParityChainKeepReason::RhsHasLoad));
                }
                if Self::materialize_expr_contains_call(input_expr) {
                    return Some(Err(ParityChainKeepReason::RhsHasCall));
                }
                let (compare_idx, compare_op, compare_const) =
                    match self.classify_parity_chain_compare(block, op_idx, output) {
                        Ok(proof) => proof,
                        Err(reason) => return Some(Err(reason)),
                    };
                if Self::range_has_parity_chain_side_effect(block, op_idx, compare_idx) {
                    return Some(Err(ParityChainKeepReason::InterveningSideEffect));
                }
                let intand_op = block.ops.get(op_idx)?;
                let popcount_input = if intand_op
                    .inputs
                    .first()
                    .is_some_and(|input| input.is_constant)
                {
                    intand_op.inputs.get(1)?
                } else {
                    intand_op.inputs.first()?
                };
                let popcount_output_key = VarnodeKey::from(popcount_input);
                let popcount_idx = block
                    .ops
                    .iter()
                    .enumerate()
                    .take(op_idx)
                    .rev()
                    .find(|(_, candidate)| {
                        candidate.output.as_ref().map(VarnodeKey::from)
                            == Some(popcount_output_key.clone())
                    })
                    .map(|(idx, _)| idx)?;
                return Some(Ok(ParityChainProof {
                    role: ParityChainRole::IntAndResult,
                    popcount_op_seq: block.ops.get(popcount_idx)?.seq_num,
                    intand_op_seq: current_op.seq_num,
                    compare_op_seq: compare_op.seq_num,
                    compare_opcode: compare_op.opcode,
                    compare_const,
                    chain_low_cost: true,
                    chain_side_effect_free: true,
                }));
            }
            _ => {}
        }

        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        let (cross_block_consumers, _) =
            self.collect_output_use_sites_outside_block(block.start_address, output);
        let Some((popcount_idx, popcount_op)) = uses.first().copied() else {
            return None;
        };
        if popcount_op.opcode != PcodeOpcode::PopCount {
            return None;
        }
        if uses.len() != 1 || cross_block_consumers != 0 {
            return Some(Err(ParityChainKeepReason::PopCountHasMultipleConsumers));
        }
        if !Self::expr_is_low_cost_builder_inline_candidate(rhs) {
            return Some(Err(ParityChainKeepReason::RhsNotLowCost));
        }
        if Self::materialize_expr_contains_load(rhs) {
            return Some(Err(ParityChainKeepReason::RhsHasLoad));
        }
        if Self::materialize_expr_contains_call(rhs) {
            return Some(Err(ParityChainKeepReason::RhsHasCall));
        }
        if Self::range_has_parity_chain_side_effect(block, op_idx, popcount_idx) {
            return Some(Err(ParityChainKeepReason::InterveningSideEffect));
        }
        let chain = self.describe_popcount_intand_chain_proof(block, op_idx, output, rhs)?;
        if chain.intand_mask_kind != PopCountIntAndMaskKind::AndOne {
            return Some(Err(ParityChainKeepReason::IntAndMaskNotOne));
        }
        let popcount_output = popcount_op.output.as_ref()?;
        let uses =
            self.collect_output_use_sites_in_block_indexed(block, popcount_idx, popcount_output);
        let (cross_block_consumers, _) =
            self.collect_output_use_sites_outside_block(block.start_address, popcount_output);
        if uses.len() != 1 || cross_block_consumers != 0 {
            return Some(Err(ParityChainKeepReason::PopCountHasMultipleConsumers));
        }
        let (intand_idx, _) = uses[0];
        if Self::range_has_parity_chain_side_effect(block, popcount_idx, intand_idx) {
            return Some(Err(ParityChainKeepReason::InterveningSideEffect));
        }
        let intand_output = block.ops.get(intand_idx)?.output.as_ref()?;
        let (compare_idx, compare_op, compare_const) =
            match self.classify_parity_chain_compare(block, intand_idx, intand_output) {
                Ok(proof) => proof,
                Err(reason) => return Some(Err(reason)),
            };
        if Self::range_has_parity_chain_side_effect(block, intand_idx, compare_idx) {
            return Some(Err(ParityChainKeepReason::InterveningSideEffect));
        }
        Some(Ok(ParityChainProof {
            role: ParityChainRole::PopCountInput,
            popcount_op_seq: popcount_op.seq_num,
            intand_op_seq: block.ops.get(intand_idx)?.seq_num,
            compare_op_seq: compare_op.seq_num,
            compare_opcode: compare_op.opcode,
            compare_const,
            chain_low_cost: true,
            chain_side_effect_free: true,
        }))
    }

    pub(in crate::midend::builder::materialize) fn describe_parity_chain_final_hir_expr(
        rhs: &PreHirExpr,
        proof: &ParityChainProof,
    ) -> Option<String> {
        let input_expr = match proof.role {
            ParityChainRole::PopCountInput => rhs,
            ParityChainRole::PopCountResult => Self::extract_popcount_input_expr(rhs)?,
            ParityChainRole::IntAndResult => Self::extract_intand_popcount_operand(rhs)?.0,
        };
        let compare_op = match proof.compare_opcode {
            PcodeOpcode::IntEqual => "==",
            PcodeOpcode::IntNotEqual => "!=",
            _ => return None,
        };
        Some(format!(
            "((__popcount({input_expr:?}) & 1) {compare_op} {})",
            proof.compare_const
        ))
    }
}
