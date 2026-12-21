use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn output_has_nonlocal_use(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> bool {
        let Some(block_idx) = self.block_position(block) else {
            return false;
        };
        self.first_reaching_output_use_after_block_exit(block_idx, op_idx, output)
            .is_some()
    }

    pub(in crate::midend::builder::materialize) fn classify_alias_unsafe_hazard(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> AliasUnsafeHazard {
        let uses = Self::collect_output_use_sites_in_block(block, op_idx, output);
        if let Some(hazard) = Self::first_intervening_alias_unsafe_hazard(block, op_idx, &uses, rhs)
        {
            return hazard;
        }
        if uses.len() > 1 {
            let second_use = uses.get(1).or_else(|| uses.first());
            return AliasUnsafeHazard::new(
                AliasUnsafeHazardKind::MultipleSameBlockConsumers,
                second_use.map(|(idx, _)| *idx),
                second_use.map(|(idx, _)| *idx),
                second_use.map(|(_, op)| op.opcode),
            );
        }
        if let Some((use_idx, use_op)) = uses.first().copied() {
            if terminator_index.is_some_and(|term_idx| use_idx > term_idx) {
                return AliasUnsafeHazard::new(
                    AliasUnsafeHazardKind::UnknownConsumerAfterTerminator,
                    Some(use_idx),
                    Some(use_idx),
                    Some(use_op.opcode),
                );
            }
            let passthrough_required = Self::expr_requires_passthrough_single_use_inline(rhs);
            let consumer_allows_inline = if passthrough_required {
                Self::use_opcode_allows_passthrough_single_use_builder_inline(use_op.opcode)
            } else {
                Self::use_opcode_allows_single_use_builder_inline(use_op.opcode)
            };
            if !Self::expr_is_low_cost_builder_inline_candidate(rhs) || !consumer_allows_inline {
                return AliasUnsafeHazard::new(
                    if consumer_allows_inline {
                        AliasUnsafeHazardKind::UnknownUnhandledConsumerKind
                    } else {
                        AliasUnsafeHazardKind::DisallowedSingleConsumer
                    },
                    Some(use_idx),
                    Some(use_idx),
                    Some(use_op.opcode),
                );
            }
        }
        if let Some((redef_idx, redef_op)) =
            Self::first_output_redefinition_in_block(block, op_idx, output)
        {
            return AliasUnsafeHazard::new(
                AliasUnsafeHazardKind::UnknownMalformedDefUseWindow,
                None,
                Some(redef_idx),
                Some(redef_op.opcode),
            );
        }
        AliasUnsafeHazard::new(
            AliasUnsafeHazardKind::UnknownNoConsumerFound,
            None,
            None,
            None,
        )
    }

    pub(super) fn materialize_expr_contains_load(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Load { .. } => true,
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                Self::materialize_expr_contains_load(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                Self::materialize_expr_contains_load(lhs)
                    || Self::materialize_expr_contains_load(rhs)
            }
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::materialize_expr_contains_load(base)
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::materialize_expr_contains_load(base)
                    || Self::materialize_expr_contains_load(index)
            }
            PreHirExpr::AggregateCopy { src, .. } => Self::materialize_expr_contains_load(src),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                Self::materialize_expr_contains_load(cond)
                    || Self::materialize_expr_contains_load(then_expr)
                    || Self::materialize_expr_contains_load(else_expr)
            }
            PreHirExpr::Call { .. }
            | PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => false,
        }
    }

    pub(super) fn materialize_expr_contains_call(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Call { .. } => true,
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                Self::materialize_expr_contains_call(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                Self::materialize_expr_contains_call(lhs)
                    || Self::materialize_expr_contains_call(rhs)
            }
            PreHirExpr::Load { ptr, .. } => Self::materialize_expr_contains_call(ptr),
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::materialize_expr_contains_call(base)
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::materialize_expr_contains_call(base)
                    || Self::materialize_expr_contains_call(index)
            }
            PreHirExpr::AggregateCopy { src, .. } => Self::materialize_expr_contains_call(src),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                Self::materialize_expr_contains_call(cond)
                    || Self::materialize_expr_contains_call(then_expr)
                    || Self::materialize_expr_contains_call(else_expr)
            }
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => false,
        }
    }

    pub(super) fn first_call_expr_in_materialize_expr<'b>(
        expr: &'b PreHirExpr,
    ) -> Option<(&'b str, &'b [PreHirExpr])> {
        match expr {
            PreHirExpr::Call { target, args, .. } => Some((target.as_str(), args.as_slice())),
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                Self::first_call_expr_in_materialize_expr(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => Self::first_call_expr_in_materialize_expr(lhs)
                .or_else(|| Self::first_call_expr_in_materialize_expr(rhs)),
            PreHirExpr::Load { ptr, .. } => Self::first_call_expr_in_materialize_expr(ptr),
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::first_call_expr_in_materialize_expr(base)
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::first_call_expr_in_materialize_expr(base)
                    .or_else(|| Self::first_call_expr_in_materialize_expr(index))
            }
            PreHirExpr::AggregateCopy { src, .. } => Self::first_call_expr_in_materialize_expr(src),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => Self::first_call_expr_in_materialize_expr(cond)
                .or_else(|| Self::first_call_expr_in_materialize_expr(then_expr))
                .or_else(|| Self::first_call_expr_in_materialize_expr(else_expr)),
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => None,
        }
    }

    pub(super) fn first_load_expr_in_materialize_expr<'b>(
        expr: &'b PreHirExpr,
    ) -> Option<&'b PreHirExpr> {
        match expr {
            PreHirExpr::Load { ptr, .. } => Some(ptr.as_ref()),
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                Self::first_load_expr_in_materialize_expr(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => Self::first_load_expr_in_materialize_expr(lhs)
                .or_else(|| Self::first_load_expr_in_materialize_expr(rhs)),
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::first_load_expr_in_materialize_expr(base)
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::first_load_expr_in_materialize_expr(base)
                    .or_else(|| Self::first_load_expr_in_materialize_expr(index))
            }
            PreHirExpr::AggregateCopy { src, .. } => Self::first_load_expr_in_materialize_expr(src),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => Self::first_load_expr_in_materialize_expr(cond)
                .or_else(|| Self::first_load_expr_in_materialize_expr(then_expr))
                .or_else(|| Self::first_load_expr_in_materialize_expr(else_expr)),
            PreHirExpr::Call { .. }
            | PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => None,
        }
    }

    pub(in crate::midend::builder::materialize) fn materialize_call_target_is_known_pure_intrinsic(
        target: &str,
    ) -> bool {
        matches!(
            target,
            "__popcount" | "__lzcnt" | "__carry" | "__scarry" | "__sborrow"
        ) || target.starts_with("__pcodeop_")
    }

    pub(super) fn materialize_call_target_is_carry_like_intrinsic(target: &str) -> bool {
        matches!(target, "__carry" | "__scarry")
    }

    pub(in crate::midend::builder::materialize) fn classify_disallowed_single_consumer_rhs_kind(
        rhs: &PreHirExpr,
    ) -> DisallowedSingleConsumerRhsKind {
        match rhs {
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => DisallowedSingleConsumerRhsKind::VarOrConst,
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                ..
            } => DisallowedSingleConsumerRhsKind::UnaryBoolean,
            PreHirExpr::Binary { op, .. }
                if matches!(
                    op,
                    PreHirBinaryOp::LogicalAnd
                        | PreHirBinaryOp::LogicalOr
                        | PreHirBinaryOp::Eq
                        | PreHirBinaryOp::Ne
                        | PreHirBinaryOp::Lt
                        | PreHirBinaryOp::Le
                        | PreHirBinaryOp::SLt
                        | PreHirBinaryOp::SLe
                ) =>
            {
                DisallowedSingleConsumerRhsKind::BinaryBoolean
            }
            PreHirExpr::Binary { .. } => DisallowedSingleConsumerRhsKind::Arithmetic,
            PreHirExpr::Load { .. }
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::FieldAccess { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::AggregateCopy { .. } => DisallowedSingleConsumerRhsKind::LoadLike,
            PreHirExpr::Call { .. } => DisallowedSingleConsumerRhsKind::CallLike,
            PreHirExpr::Cast { expr, .. } => {
                Self::classify_disallowed_single_consumer_rhs_kind(expr)
            }
            PreHirExpr::Unary { .. } => DisallowedSingleConsumerRhsKind::Other,
            PreHirExpr::Select { .. } => DisallowedSingleConsumerRhsKind::Other,
        }
    }

    pub(in crate::midend::builder::materialize) fn classify_disallowed_single_consumer_kind(
        use_op: &PcodeOp,
        matched_inputs: &[usize],
    ) -> DisallowedSingleConsumerConsumerKind {
        match use_op.opcode {
            PcodeOpcode::CBranch | PcodeOpcode::BranchInd => {
                DisallowedSingleConsumerConsumerKind::BranchCondition
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                if matched_inputs.iter().any(|idx| *idx >= 1) {
                    DisallowedSingleConsumerConsumerKind::CallArg
                } else {
                    DisallowedSingleConsumerConsumerKind::UnknownConsumerKind
                }
            }
            PcodeOpcode::Store => {
                if matched_inputs.contains(&1) {
                    DisallowedSingleConsumerConsumerKind::StoreAddr
                } else if matched_inputs.contains(&2) {
                    DisallowedSingleConsumerConsumerKind::StoreValue
                } else {
                    DisallowedSingleConsumerConsumerKind::UnknownConsumerKind
                }
            }
            PcodeOpcode::Load => DisallowedSingleConsumerConsumerKind::LoadAddr,
            PcodeOpcode::MultiEqual => DisallowedSingleConsumerConsumerKind::PhiMerge,
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow
            | PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolXor
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr => DisallowedSingleConsumerConsumerKind::Predicate,
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::PopCount
            | PcodeOpcode::LzCount
            | PcodeOpcode::IntNegate
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub
            | PcodeOpcode::Return => DisallowedSingleConsumerConsumerKind::OtherData,
            _ => DisallowedSingleConsumerConsumerKind::UnknownConsumerKind,
        }
    }

    pub(super) fn classify_unknown_consumer_kind_reason(
        opcode: PcodeOpcode,
        matched_inputs: &[usize],
    ) -> UnknownConsumerKindReason {
        if matched_inputs.len() > 1 {
            return UnknownConsumerKindReason::ConsumerHasMultipleMatchedInputs;
        }
        match opcode {
            PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                UnknownConsumerKindReason::ConsumerIsIndirectUse
            }
            PcodeOpcode::Branch
            | PcodeOpcode::BranchInd
            | PcodeOpcode::CBranch
            | PcodeOpcode::Return => UnknownConsumerKindReason::ConsumerIsControlLike,
            PcodeOpcode::PtrAdd | PcodeOpcode::PtrSub => {
                UnknownConsumerKindReason::ConsumerIsAddressComputation
            }
            PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::Cast
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt => UnknownConsumerKindReason::ConsumerIsSubpieceOrCast,
            PcodeOpcode::Call | PcodeOpcode::Store => {
                UnknownConsumerKindReason::ConsumerInputRoleUnknown
            }
            PcodeOpcode::Copy
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntNegate
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::Load
            | PcodeOpcode::MultiEqual => UnknownConsumerKindReason::ConsumerOpcodeUnhandled,
            _ => UnknownConsumerKindReason::Unknown,
        }
    }

    pub(super) fn classify_popcount_result_use_family(
        use_op: &PcodeOp,
        matched_inputs: &[usize],
    ) -> PopCountResultUseFamily {
        match use_op.opcode {
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual => {
                if use_op.inputs.len() != 2 {
                    return PopCountResultUseFamily::UnknownPopCountUse;
                }
                let lhs_matches = matched_inputs.contains(&0);
                let rhs_matches = matched_inputs.contains(&1);
                let other_input = if lhs_matches && !rhs_matches {
                    use_op.inputs.get(1)
                } else if rhs_matches && !lhs_matches {
                    use_op.inputs.first()
                } else {
                    None
                };
                match other_input {
                    Some(input) if input.is_constant && input.constant_val == 0 => {
                        PopCountResultUseFamily::PopCountFeedsCompareZero
                    }
                    Some(input) if input.is_constant => {
                        PopCountResultUseFamily::PopCountFeedsCompareConst
                    }
                    Some(_) => PopCountResultUseFamily::PopCountFeedsPredicate,
                    None => PopCountResultUseFamily::UnknownPopCountUse,
                }
            }
            PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor
            | PcodeOpcode::CBranch
            | PcodeOpcode::BranchInd
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual => PopCountResultUseFamily::PopCountFeedsPredicate,
            PcodeOpcode::Call
            | PcodeOpcode::CallInd
            | PcodeOpcode::CallOther
            | PcodeOpcode::Store
            | PcodeOpcode::Load => PopCountResultUseFamily::PopCountFeedsStoreOrCall,
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntNegate
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub
            | PcodeOpcode::PopCount => PopCountResultUseFamily::PopCountFeedsArithmetic,
            _ => PopCountResultUseFamily::UnknownPopCountUse,
        }
    }

    pub(super) fn classify_popcount_intand_mask_kind(mask: Option<u64>) -> PopCountIntAndMaskKind {
        match mask {
            Some(1) => PopCountIntAndMaskKind::AndOne,
            Some(0xff) => PopCountIntAndMaskKind::AndByteMask,
            Some(value) if value > 1 && (value + 1).is_power_of_two() => {
                PopCountIntAndMaskKind::AndPowerOfTwoMinusOne
            }
            Some(_) => PopCountIntAndMaskKind::AndNonPowerOfTwoMask,
            None => PopCountIntAndMaskKind::UnknownMask,
        }
    }

    pub(super) fn classify_popcount_intand_downstream_use_family(
        use_op: &PcodeOp,
        matched_inputs: &[usize],
    ) -> PopCountIntAndDownstreamUseFamily {
        match use_op.opcode {
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual => {
                if use_op.inputs.len() != 2 {
                    return PopCountIntAndDownstreamUseFamily::FeedsUnknown;
                }
                let lhs_matches = matched_inputs.contains(&0);
                let rhs_matches = matched_inputs.contains(&1);
                let other_input = if lhs_matches && !rhs_matches {
                    use_op.inputs.get(1)
                } else if rhs_matches && !lhs_matches {
                    use_op.inputs.first()
                } else {
                    None
                };
                match other_input {
                    Some(input) if input.is_constant && input.constant_val == 0 => {
                        PopCountIntAndDownstreamUseFamily::FeedsCompareZero
                    }
                    Some(input) if input.is_constant => {
                        PopCountIntAndDownstreamUseFamily::FeedsCompareConst
                    }
                    Some(_) => PopCountIntAndDownstreamUseFamily::FeedsPredicate,
                    None => PopCountIntAndDownstreamUseFamily::FeedsUnknown,
                }
            }
            PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor
            | PcodeOpcode::CBranch
            | PcodeOpcode::BranchInd
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual => PopCountIntAndDownstreamUseFamily::FeedsPredicate,
            PcodeOpcode::Call
            | PcodeOpcode::CallInd
            | PcodeOpcode::CallOther
            | PcodeOpcode::Store
            | PcodeOpcode::Load => PopCountIntAndDownstreamUseFamily::FeedsStoreOrCall,
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntNegate
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub
            | PcodeOpcode::PopCount
            | PcodeOpcode::MultiEqual => PopCountIntAndDownstreamUseFamily::FeedsArithmetic,
            _ => PopCountIntAndDownstreamUseFamily::FeedsUnknown,
        }
    }

    pub(in crate::midend::builder::materialize) fn parity_chain_materialization_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            matches!(
                std::env::var("FISSION_ENABLE_PARITY_CHAIN_MATERIALIZATION"),
                Ok(value) if matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES")
            )
        })
    }

    pub(in crate::midend::builder::materialize) fn stack_addr_frame_stable_replacement_enabled()
    -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            matches!(
                std::env::var("FISSION_ENABLE_STACK_ADDR_FRAME_STABLE_REPLACEMENT"),
                Ok(value) if matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES")
            )
        })
    }
}
