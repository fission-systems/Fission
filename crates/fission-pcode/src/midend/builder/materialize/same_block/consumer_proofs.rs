use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn describe_disallowed_single_consumer_proof(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<DisallowedSingleConsumerProof> {
        let uses = Self::collect_output_use_sites_in_block(block, op_idx, output);
        let (_, use_op) = *uses.first()?;
        if uses.len() != 1 {
            return None;
        }
        let output_key = VarnodeKey::from(output);
        let matched_inputs = use_op
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(idx, input)| (VarnodeKey::from(input) == output_key).then_some(idx))
            .collect::<Vec<_>>();
        let consumer_kind = Self::classify_disallowed_single_consumer_kind(use_op, &matched_inputs);
        let rhs_kind = Self::classify_disallowed_single_consumer_rhs_kind(rhs);
        let rhs_has_call = Self::materialize_expr_contains_call(rhs);
        let rhs_has_load = Self::materialize_expr_contains_load(rhs);
        let rhs_low_cost = Self::expr_is_low_cost_builder_inline_candidate(rhs);
        let reason = if rhs_has_call {
            DisallowedSingleConsumerReason::RhsHasCall
        } else if rhs_has_load {
            DisallowedSingleConsumerReason::RhsHasLoad
        } else if !rhs_low_cost {
            DisallowedSingleConsumerReason::RhsNotLowCost
        } else {
            match consumer_kind {
                DisallowedSingleConsumerConsumerKind::BranchCondition => {
                    DisallowedSingleConsumerReason::ConsumerIsBranchCondition
                }
                DisallowedSingleConsumerConsumerKind::Predicate => {
                    DisallowedSingleConsumerReason::ConsumerIsPredicate
                }
                DisallowedSingleConsumerConsumerKind::CallArg => {
                    DisallowedSingleConsumerReason::ConsumerIsCallArg
                }
                DisallowedSingleConsumerConsumerKind::StoreAddr => {
                    DisallowedSingleConsumerReason::ConsumerIsStoreAddr
                }
                DisallowedSingleConsumerConsumerKind::StoreValue => {
                    DisallowedSingleConsumerReason::ConsumerIsStoreValue
                }
                DisallowedSingleConsumerConsumerKind::LoadAddr => {
                    DisallowedSingleConsumerReason::ConsumerIsLoadAddr
                }
                DisallowedSingleConsumerConsumerKind::PhiMerge => {
                    DisallowedSingleConsumerReason::ConsumerIsPhiMerge
                }
                DisallowedSingleConsumerConsumerKind::OtherData
                | DisallowedSingleConsumerConsumerKind::UnknownConsumerKind => {
                    DisallowedSingleConsumerReason::UnknownConsumerKind
                }
            }
        };
        Some(DisallowedSingleConsumerProof {
            consumer_block_addr: block.start_address,
            consumer_op_seq: use_op.seq_num,
            consumer_opcode: use_op.opcode,
            matched_input_indices: matched_inputs,
            consumer_kind,
            rhs_kind,
            rhs_low_cost,
            rhs_has_load,
            rhs_has_call,
            reason,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_unknown_consumer_kind_proof(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<UnknownConsumerKindProof> {
        let base = Self::describe_disallowed_single_consumer_proof(block, op_idx, output, rhs)?;
        if base.reason != DisallowedSingleConsumerReason::UnknownConsumerKind {
            return None;
        }
        Some(UnknownConsumerKindProof {
            consumer_block_addr: base.consumer_block_addr,
            consumer_op_seq: base.consumer_op_seq,
            consumer_opcode: base.consumer_opcode,
            matched_input_indices: base.matched_input_indices.clone(),
            rhs_kind: base.rhs_kind,
            reason: Self::classify_unknown_consumer_kind_reason(
                base.consumer_opcode,
                &base.matched_input_indices,
            ),
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_single_consumer_call_rhs_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<SingleConsumerCallRhsProof> {
        let base = Self::describe_disallowed_single_consumer_proof(block, op_idx, output, rhs)?;
        if base.reason != DisallowedSingleConsumerReason::RhsHasCall {
            return None;
        }
        let (call_target, _args) = Self::first_call_expr_in_materialize_expr(rhs)?;
        let effect_summary = self
            .type_context
            .and_then(|ctx| ctx.call_effect_summaries.get(call_target));
        let effect_source = effect_summary.and_then(|summary| summary.source);
        let writes_memory = effect_summary.and_then(|summary| summary.writes_memory);
        let may_call_unknown = effect_summary.and_then(|summary| summary.may_call_unknown);
        let may_exit = effect_summary.and_then(|summary| summary.may_exit);
        let import_call = crate::midend::is_known_api_signature(call_target);
        let internal_target = crate::midend::ir::parse_call_target_address(call_target).is_some();
        let defining_opcode = block.ops.get(op_idx).map(|op| op.opcode);
        let preview_unsafe = effect_source == Some(CallEffectSummarySource::PreviewCalleeAnalysis)
            && (writes_memory == Some(true)
                || may_call_unknown == Some(true)
                || may_exit == Some(true));
        let family = if Self::materialize_call_target_is_known_pure_intrinsic(call_target) {
            SingleConsumerCallRhsFamily::KnownPureIntrinsic
        } else if preview_unsafe {
            SingleConsumerCallRhsFamily::PreviewCalleeAnalysisUnsafe
        } else if import_call {
            SingleConsumerCallRhsFamily::ImportCall
        } else if defining_opcode == Some(PcodeOpcode::CallOther) {
            SingleConsumerCallRhsFamily::CallOther
        } else if defining_opcode == Some(PcodeOpcode::CallInd) {
            SingleConsumerCallRhsFamily::IndirectCall
        } else if internal_target {
            SingleConsumerCallRhsFamily::UnknownInternalCall
        } else {
            SingleConsumerCallRhsFamily::UnknownCall
        };

        Some(SingleConsumerCallRhsProof {
            consumer_block_addr: base.consumer_block_addr,
            consumer_op_seq: base.consumer_op_seq,
            consumer_opcode: base.consumer_opcode,
            consumer_kind: base.consumer_kind,
            call_target: call_target.to_string(),
            family,
            rhs_low_cost: base.rhs_low_cost,
            call_effect_source: effect_source,
            writes_memory,
            may_call_unknown,
            may_exit,
            return_used: true,
            downstream_opcode: Some(base.consumer_opcode),
        })
    }

    fn classify_carry_intrinsic_predicate_use_family(
        consumer_op: &PcodeOp,
    ) -> CarryIntrinsicPredicateUseFamily {
        match consumer_op.opcode {
            PcodeOpcode::BoolOr => CarryIntrinsicPredicateUseFamily::CarryFeedsBoolOr,
            PcodeOpcode::IntEqual => {
                let compare_const_zero = consumer_op
                    .inputs
                    .iter()
                    .any(|input| input.is_constant && input.constant_val == 0);
                if compare_const_zero {
                    CarryIntrinsicPredicateUseFamily::CarryFeedsCompareZero
                } else {
                    CarryIntrinsicPredicateUseFamily::CarryFeedsUnknown
                }
            }
            PcodeOpcode::IntNotEqual => {
                let compare_const_zero = consumer_op
                    .inputs
                    .iter()
                    .any(|input| input.is_constant && input.constant_val == 0);
                if compare_const_zero {
                    CarryIntrinsicPredicateUseFamily::CarryFeedsCompareNonZero
                } else {
                    CarryIntrinsicPredicateUseFamily::CarryFeedsUnknown
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor => CarryIntrinsicPredicateUseFamily::CarryFeedsArithmetic,
            _ => CarryIntrinsicPredicateUseFamily::CarryFeedsUnknown,
        }
    }

    fn classify_boolor_downstream_use_family(use_op: &PcodeOp) -> BoolOrDownstreamUseFamily {
        match use_op.opcode {
            PcodeOpcode::CBranch | PcodeOpcode::BranchInd => {
                BoolOrDownstreamUseFamily::BoolOrFeedsBranch
            }
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual => {
                BoolOrDownstreamUseFamily::BoolOrFeedsCompare
            }
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => {
                BoolOrDownstreamUseFamily::BoolOrFeedsPredicate
            }
            PcodeOpcode::Store
            | PcodeOpcode::Call
            | PcodeOpcode::CallInd
            | PcodeOpcode::CallOther => BoolOrDownstreamUseFamily::BoolOrFeedsData,
            _ => BoolOrDownstreamUseFamily::UnknownBoolOrUse,
        }
    }

    pub(in crate::midend::builder::materialize) fn describe_carry_intrinsic_predicate_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<CarryIntrinsicPredicateProof> {
        let base = self.describe_single_consumer_call_rhs_proof(block, op_idx, output, rhs)?;
        if base.family != SingleConsumerCallRhsFamily::KnownPureIntrinsic
            || base.consumer_kind != DisallowedSingleConsumerConsumerKind::Predicate
            || !Self::materialize_call_target_is_carry_like_intrinsic(&base.call_target)
        {
            return None;
        }
        let (_, args) = Self::first_call_expr_in_materialize_expr(rhs)?;
        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        let (consumer_idx, consumer_op) = *uses.first()?;
        let bool_chain_role = Self::classify_carry_intrinsic_predicate_use_family(consumer_op);
        let args_side_effect_free = args.iter().all(|arg| {
            !Self::materialize_expr_contains_call(arg)
                && !Self::materialize_expr_contains_load(arg)
                && !Self::expr_is_side_effectful_for_materialization_trace(arg)
        });
        let (final_predicate_context, boolor_downstream_use) =
            if consumer_op.opcode == PcodeOpcode::BoolOr {
                if let Some(boolor_output) = consumer_op.output.as_ref() {
                    let downstream_uses = self.collect_output_use_sites_in_block_indexed(
                        block,
                        consumer_idx,
                        boolor_output,
                    );
                    let (cross_block_consumers, _) = self
                        .collect_output_use_sites_outside_block(block.start_address, boolor_output);
                    if downstream_uses.is_empty() && cross_block_consumers == 0 {
                        (CarryIntrinsicFinalPredicateContext::BoolOrOnly, None)
                    } else if downstream_uses.len() == 1 && cross_block_consumers == 0 {
                        let (_, downstream_op) = downstream_uses[0];
                        let family = Self::classify_boolor_downstream_use_family(downstream_op);
                        let context = match family {
                            BoolOrDownstreamUseFamily::BoolOrFeedsBranch => {
                                CarryIntrinsicFinalPredicateContext::BranchPredicate
                            }
                            BoolOrDownstreamUseFamily::BoolOrFeedsCompare => {
                                let compare_zero = downstream_op
                                    .inputs
                                    .iter()
                                    .any(|input| input.is_constant && input.constant_val == 0);
                                if compare_zero {
                                    CarryIntrinsicFinalPredicateContext::CompareZero
                                } else {
                                    CarryIntrinsicFinalPredicateContext::Unknown
                                }
                            }
                            BoolOrDownstreamUseFamily::BoolOrFeedsPredicate => {
                                CarryIntrinsicFinalPredicateContext::PredicateChain
                            }
                            BoolOrDownstreamUseFamily::BoolOrFeedsData
                            | BoolOrDownstreamUseFamily::UnknownBoolOrUse => {
                                CarryIntrinsicFinalPredicateContext::Unknown
                            }
                        };
                        (context, Some(family))
                    } else {
                        (CarryIntrinsicFinalPredicateContext::Unknown, None)
                    }
                } else {
                    (CarryIntrinsicFinalPredicateContext::Unknown, None)
                }
            } else {
                let context = match bool_chain_role {
                    CarryIntrinsicPredicateUseFamily::CarryFeedsCompareZero => {
                        CarryIntrinsicFinalPredicateContext::CompareZero
                    }
                    CarryIntrinsicPredicateUseFamily::CarryFeedsCompareNonZero => {
                        CarryIntrinsicFinalPredicateContext::CompareNonZero
                    }
                    _ => CarryIntrinsicFinalPredicateContext::Unknown,
                };
                (context, None)
            };

        Some(CarryIntrinsicPredicateProof {
            call_target: base.call_target,
            args: args.iter().map(|arg| format!("{arg:?}")).collect(),
            consumer_kind: base.consumer_kind,
            downstream_opcode: base.downstream_opcode.unwrap_or(base.consumer_opcode),
            bool_chain_role,
            rhs_low_cost: base.rhs_low_cost,
            args_side_effect_free,
            final_predicate_context,
            boolor_downstream_use,
        })
    }

    fn classify_intrinsic_compare_only_family(
        call_target: &str,
        compare_const: Option<i64>,
    ) -> IntrinsicCompareOnlyFamily {
        match (call_target, compare_const) {
            ("__sborrow" | "__borrow", Some(0)) => IntrinsicCompareOnlyFamily::BorrowCompareZero,
            ("__carry", Some(0)) => IntrinsicCompareOnlyFamily::CarryCompareZero,
            ("__scarry", Some(0)) => IntrinsicCompareOnlyFamily::SignedCarryCompareZero,
            ("__popcount", Some(0)) => IntrinsicCompareOnlyFamily::PopCountCompareZero,
            _ => IntrinsicCompareOnlyFamily::UnknownIntrinsicCompare,
        }
    }

    fn classify_intrinsic_compare_final_predicate_context(
        consumer_op: &PcodeOp,
    ) -> IntrinsicCompareFinalPredicateContext {
        let compare_const = consumer_op
            .inputs
            .iter()
            .find(|input| input.is_constant)
            .map(|input| input.constant_val);
        match (consumer_op.opcode, compare_const) {
            (PcodeOpcode::IntEqual, Some(0)) => IntrinsicCompareFinalPredicateContext::CompareZero,
            (PcodeOpcode::IntEqual, Some(1)) => IntrinsicCompareFinalPredicateContext::CompareOne,
            (PcodeOpcode::IntNotEqual, Some(0)) => {
                IntrinsicCompareFinalPredicateContext::CompareNonZero
            }
            _ => IntrinsicCompareFinalPredicateContext::Unknown,
        }
    }

    pub(in crate::midend::builder::materialize) fn describe_intrinsic_compare_only_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<IntrinsicCompareOnlyProof> {
        let base = self.describe_single_consumer_call_rhs_proof(block, op_idx, output, rhs)?;
        if base.family != SingleConsumerCallRhsFamily::KnownPureIntrinsic
            || !matches!(
                base.consumer_opcode,
                PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual
            )
        {
            return None;
        }
        let (_, args) = Self::first_call_expr_in_materialize_expr(rhs)?;
        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        let (_, consumer_op) = *uses.first()?;
        let compare_const = consumer_op
            .inputs
            .iter()
            .find(|input| input.is_constant)
            .map(|input| input.constant_val);
        let args_side_effect_free = args.iter().all(|arg| {
            !Self::materialize_expr_contains_call(arg)
                && !Self::materialize_expr_contains_load(arg)
                && !Self::expr_is_side_effectful_for_materialization_trace(arg)
        });
        Some(IntrinsicCompareOnlyProof {
            call_target: base.call_target.clone(),
            args: args.iter().map(|arg| format!("{arg:?}")).collect(),
            downstream_opcode: consumer_op.opcode,
            compare_const,
            family: Self::classify_intrinsic_compare_only_family(&base.call_target, compare_const),
            rhs_low_cost: base.rhs_low_cost,
            args_side_effect_free,
            final_predicate_context: Self::classify_intrinsic_compare_final_predicate_context(
                consumer_op,
            ),
        })
    }

    fn classify_single_consumer_load_rhs_family(
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        consumer_opcode: PcodeOpcode,
    ) -> SingleConsumerLoadRhsFamily {
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::Predicate
            | DisallowedSingleConsumerConsumerKind::BranchCondition => {
                SingleConsumerLoadRhsFamily::LoadFeedsPredicate
            }
            DisallowedSingleConsumerConsumerKind::LoadAddr
            | DisallowedSingleConsumerConsumerKind::StoreAddr => {
                SingleConsumerLoadRhsFamily::LoadFeedsAddressComputation
            }
            DisallowedSingleConsumerConsumerKind::StoreValue
            | DisallowedSingleConsumerConsumerKind::CallArg => {
                SingleConsumerLoadRhsFamily::LoadFeedsStoreOrCall
            }
            DisallowedSingleConsumerConsumerKind::OtherData => match consumer_opcode {
                PcodeOpcode::IntAdd
                | PcodeOpcode::IntSub
                | PcodeOpcode::IntMult
                | PcodeOpcode::IntAnd
                | PcodeOpcode::IntOr
                | PcodeOpcode::IntXor
                | PcodeOpcode::IntEqual
                | PcodeOpcode::IntNotEqual
                | PcodeOpcode::IntLess
                | PcodeOpcode::IntLessEqual
                | PcodeOpcode::IntSLess
                | PcodeOpcode::IntSLessEqual => SingleConsumerLoadRhsFamily::LoadFeedsArithmetic,
                _ => SingleConsumerLoadRhsFamily::LoadFeedsUnknown,
            },
            _ => SingleConsumerLoadRhsFamily::LoadFeedsUnknown,
        }
    }

    fn classify_single_consumer_load_alias_class(
        ptr: &PreHirExpr,
        same_block_store_before: bool,
        same_block_store_after: bool,
        same_block_call_before: bool,
        same_block_call_after: bool,
    ) -> SingleConsumerLoadAliasClass {
        if same_block_store_before || same_block_store_after {
            return SingleConsumerLoadAliasClass::MayAliasSameBlockStore;
        }
        if same_block_call_before || same_block_call_after {
            return SingleConsumerLoadAliasClass::MayAliasCall;
        }
        match ptr {
            PreHirExpr::Var(name)
                if name == "rsp" || name == "rbp" || name == "sp" || name == "bp" =>
            {
                SingleConsumerLoadAliasClass::ReadOnlyLocalLoad
            }
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                match base.as_ref() {
                    PreHirExpr::Var(name)
                        if name == "rsp" || name == "rbp" || name == "sp" || name == "bp" =>
                    {
                        SingleConsumerLoadAliasClass::ReadOnlyLocalLoad
                    }
                    PreHirExpr::Var(_)
                    | PreHirExpr::AddressOfGlobal(_)
                    | PreHirExpr::AddressOfLocal(_) => {
                        SingleConsumerLoadAliasClass::GlobalOrExternalLoad
                    }
                    PreHirExpr::Call { .. } | PreHirExpr::Load { .. } => {
                        SingleConsumerLoadAliasClass::VolatileOrUnknownLoad
                    }
                    _ => SingleConsumerLoadAliasClass::UnknownLoad,
                }
            }
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
                SingleConsumerLoadAliasClass::GlobalOrExternalLoad
            }
            PreHirExpr::Call { .. } | PreHirExpr::Load { .. } => {
                SingleConsumerLoadAliasClass::VolatileOrUnknownLoad
            }
            _ => SingleConsumerLoadAliasClass::UnknownLoad,
        }
    }

    pub(in crate::midend::builder::materialize) fn describe_single_consumer_load_rhs_proof(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<SingleConsumerLoadRhsProof> {
        let base = Self::describe_disallowed_single_consumer_proof(block, op_idx, output, rhs)?;
        if base.reason != DisallowedSingleConsumerReason::RhsHasLoad {
            return None;
        }
        let load_ptr = Self::first_load_expr_in_materialize_expr(rhs)?;
        let same_block_store_before = block.ops[..op_idx]
            .iter()
            .any(|op| matches!(op.opcode, PcodeOpcode::Store));
        let same_block_store_after = block.ops[op_idx + 1..]
            .iter()
            .any(|op| matches!(op.opcode, PcodeOpcode::Store));
        let same_block_call_before = block.ops[..op_idx].iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            )
        });
        let same_block_call_after = block.ops[op_idx + 1..].iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            )
        });
        Some(SingleConsumerLoadRhsProof {
            consumer_block_addr: base.consumer_block_addr,
            consumer_op_seq: base.consumer_op_seq,
            consumer_opcode: base.consumer_opcode,
            consumer_kind: base.consumer_kind,
            load_ptr: format!("{load_ptr:?}"),
            family: Self::classify_single_consumer_load_rhs_family(
                base.consumer_kind,
                base.consumer_opcode,
            ),
            alias_class: Self::classify_single_consumer_load_alias_class(
                load_ptr,
                same_block_store_before,
                same_block_store_after,
                same_block_call_before,
                same_block_call_after,
            ),
            same_block_store_before,
            same_block_store_after,
        })
    }
}
