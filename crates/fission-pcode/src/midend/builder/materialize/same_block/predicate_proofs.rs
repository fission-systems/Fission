use super::*;

impl<'a> PreviewBuilder<'a> {
    fn classify_single_consumer_predicate_family(
        expr: &PreHirExpr,
    ) -> SingleConsumerPredicateFamily {
        match expr {
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
                SingleConsumerPredicateFamily::DirectFlag
            }
            PreHirExpr::Cast { expr, .. } => Self::classify_single_consumer_predicate_family(expr),
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                ..
            } => SingleConsumerPredicateFamily::NegatedFlag,
            PreHirExpr::Unary { .. } => SingleConsumerPredicateFamily::UnknownPredicate,
            PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
                PreHirBinaryOp::Eq => {
                    if matches!(&**lhs, PreHirExpr::Const(0, _))
                        || matches!(&**rhs, PreHirExpr::Const(0, _))
                    {
                        SingleConsumerPredicateFamily::CompareZero
                    } else if matches!(&**lhs, PreHirExpr::Const(_, _))
                        || matches!(&**rhs, PreHirExpr::Const(_, _))
                    {
                        SingleConsumerPredicateFamily::CompareConst
                    } else {
                        SingleConsumerPredicateFamily::CompareOtherVar
                    }
                }
                PreHirBinaryOp::Ne => {
                    if matches!(&**lhs, PreHirExpr::Const(0, _))
                        || matches!(&**rhs, PreHirExpr::Const(0, _))
                    {
                        SingleConsumerPredicateFamily::CompareNonZero
                    } else if matches!(&**lhs, PreHirExpr::Const(_, _))
                        || matches!(&**rhs, PreHirExpr::Const(_, _))
                    {
                        SingleConsumerPredicateFamily::CompareConst
                    } else {
                        SingleConsumerPredicateFamily::CompareOtherVar
                    }
                }
                PreHirBinaryOp::LogicalAnd
                | PreHirBinaryOp::LogicalOr
                | PreHirBinaryOp::Lt
                | PreHirBinaryOp::Le
                | PreHirBinaryOp::SLt
                | PreHirBinaryOp::SLe => SingleConsumerPredicateFamily::ComposedPredicate,
                _ => SingleConsumerPredicateFamily::UnknownPredicate,
            },
            PreHirExpr::Call { .. }
            | PreHirExpr::Load { .. }
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::FieldAccess { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::AggregateCopy { .. }
            | PreHirExpr::Select { .. }
            | PreHirExpr::Const(_, _) => SingleConsumerPredicateFamily::UnknownPredicate,
        }
    }

    fn classify_single_consumer_guard_family(
        use_op: &PcodeOp,
        matched_inputs: &[usize],
    ) -> SingleConsumerPredicateFamily {
        match use_op.opcode {
            PcodeOpcode::BoolNegate if matched_inputs == [0] => {
                SingleConsumerPredicateFamily::NegatedFlag
            }
            PcodeOpcode::IntEqual => {
                if use_op.inputs.len() != 2 {
                    return SingleConsumerPredicateFamily::UnknownPredicate;
                }
                let lhs_matches = matched_inputs.contains(&0);
                let rhs_matches = matched_inputs.contains(&1);
                if lhs_matches && use_op.inputs[1].is_constant && use_op.inputs[1].constant_val == 0
                    || rhs_matches
                        && use_op.inputs[0].is_constant
                        && use_op.inputs[0].constant_val == 0
                {
                    SingleConsumerPredicateFamily::CompareZero
                } else if lhs_matches && use_op.inputs[1].is_constant
                    || rhs_matches && use_op.inputs[0].is_constant
                {
                    SingleConsumerPredicateFamily::CompareConst
                } else if lhs_matches || rhs_matches {
                    SingleConsumerPredicateFamily::CompareOtherVar
                } else {
                    SingleConsumerPredicateFamily::UnknownPredicate
                }
            }
            PcodeOpcode::IntNotEqual => {
                if use_op.inputs.len() != 2 {
                    return SingleConsumerPredicateFamily::UnknownPredicate;
                }
                let lhs_matches = matched_inputs.contains(&0);
                let rhs_matches = matched_inputs.contains(&1);
                if lhs_matches && use_op.inputs[1].is_constant && use_op.inputs[1].constant_val == 0
                    || rhs_matches
                        && use_op.inputs[0].is_constant
                        && use_op.inputs[0].constant_val == 0
                {
                    SingleConsumerPredicateFamily::CompareNonZero
                } else if lhs_matches && use_op.inputs[1].is_constant
                    || rhs_matches && use_op.inputs[0].is_constant
                {
                    SingleConsumerPredicateFamily::CompareConst
                } else if lhs_matches || rhs_matches {
                    SingleConsumerPredicateFamily::CompareOtherVar
                } else {
                    SingleConsumerPredicateFamily::UnknownPredicate
                }
            }
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => matched_inputs
                .iter()
                .any(|idx| *idx < use_op.inputs.len())
                .then_some(SingleConsumerPredicateFamily::ComposedPredicate)
                .unwrap_or(SingleConsumerPredicateFamily::UnknownPredicate),
            PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual => matched_inputs
                .iter()
                .any(|idx| *idx < use_op.inputs.len())
                .then_some(SingleConsumerPredicateFamily::ComposedPredicate)
                .unwrap_or(SingleConsumerPredicateFamily::UnknownPredicate),
            _ => SingleConsumerPredicateFamily::UnknownPredicate,
        }
    }

    fn predicate_families_match(
        predicate_family: SingleConsumerPredicateFamily,
        guard_family: SingleConsumerPredicateFamily,
    ) -> bool {
        predicate_family == guard_family
    }

    fn classify_arithmetic_predicate_shape(
        expr: &PreHirExpr,
    ) -> (ArithmeticPredicateShape, Option<u64>) {
        match expr {
            PreHirExpr::Cast { expr, .. } => Self::classify_arithmetic_predicate_shape(expr),
            PreHirExpr::Binary { op, lhs, rhs, .. } if matches!(op, PreHirBinaryOp::And) => {
                let (value_expr, mask_value) = match (&**lhs, &**rhs) {
                    (PreHirExpr::Const(value, _), other) if *value >= 0 => {
                        (other, Some(*value as u64))
                    }
                    (other, PreHirExpr::Const(value, _)) if *value >= 0 => {
                        (other, Some(*value as u64))
                    }
                    _ => return (ArithmeticPredicateShape::UnknownArithmetic, None),
                };
                let Some(mask_value) = mask_value else {
                    return (ArithmeticPredicateShape::UnknownArithmetic, None);
                };
                let shape = if matches!(
                    value_expr,
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr | PreHirBinaryOp::Sar | PreHirBinaryOp::Shl,
                        ..
                    }
                ) {
                    ArithmeticPredicateShape::ShiftAndMask
                } else if mask_value == 1 {
                    ArithmeticPredicateShape::LowBitAndOne
                } else if mask_value.is_power_of_two() {
                    ArithmeticPredicateShape::PowerOfTwoMask
                } else {
                    ArithmeticPredicateShape::NonPowerOfTwoMask
                };
                (shape, Some(mask_value))
            }
            _ => (ArithmeticPredicateShape::UnknownArithmetic, None),
        }
    }

    fn classify_arithmetic_predicate_stable_reason(
        proof: &SingleConsumerPredicateProof,
        shape: ArithmeticPredicateShape,
    ) -> Option<ArithmeticPredicateStableReason> {
        if !proof.requires_stable_representative {
            return None;
        }
        if shape != ArithmeticPredicateShape::UnknownArithmetic {
            return Some(ArithmeticPredicateStableReason::ArithmeticMask);
        }
        if !proof.same_guard_as_consumer {
            return Some(ArithmeticPredicateStableReason::NonCanonicalPredicate);
        }
        if matches!(
            proof.guard_family,
            SingleConsumerPredicateFamily::CompareZero
                | SingleConsumerPredicateFamily::CompareNonZero
                | SingleConsumerPredicateFamily::CompareConst
                | SingleConsumerPredicateFamily::CompareOtherVar
        ) {
            return Some(ArithmeticPredicateStableReason::ConsumerCompare);
        }
        Some(ArithmeticPredicateStableReason::PredicateSensitive)
    }

    fn low_bit_mask_input_expr<'b>(expr: &'b PreHirExpr) -> Option<&'b PreHirExpr> {
        match expr {
            PreHirExpr::Cast { expr, .. } => Self::low_bit_mask_input_expr(expr),
            PreHirExpr::Binary { op, lhs, rhs, .. } if matches!(op, PreHirBinaryOp::And) => {
                match (&**lhs, &**rhs) {
                    (PreHirExpr::Const(1, _), other) | (other, PreHirExpr::Const(1, _)) => {
                        Some(other)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn expr_boolean_like(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Const(_, ty) => {
                matches!(ty, NirType::Bool) || matches!(ty, NirType::Int { bits, .. } if *bits == 1)
            }
            PreHirExpr::Cast { ty, expr } => match ty {
                NirType::Bool => true,
                NirType::Int { bits, .. } if *bits == 1 => true,
                _ => Self::expr_boolean_like(expr),
            },
            PreHirExpr::Unary { op, ty, expr } => match op {
                PreHirUnaryOp::Not => true,
                _ => {
                    matches!(ty, NirType::Bool)
                        || matches!(ty, NirType::Int { bits, .. } if *bits == 1)
                        || Self::expr_boolean_like(expr)
                }
            },
            PreHirExpr::Binary { op, ty, .. } => {
                matches!(
                    op,
                    PreHirBinaryOp::LogicalAnd
                        | PreHirBinaryOp::LogicalOr
                        | PreHirBinaryOp::Eq
                        | PreHirBinaryOp::Ne
                        | PreHirBinaryOp::Lt
                        | PreHirBinaryOp::Le
                        | PreHirBinaryOp::SLt
                        | PreHirBinaryOp::SLe
                ) || matches!(ty, NirType::Bool)
                    || matches!(ty, NirType::Int { bits, .. } if *bits == 1)
            }
            PreHirExpr::Call { ty, .. } | PreHirExpr::Load { ty, .. } => {
                matches!(ty, NirType::Bool) || matches!(ty, NirType::Int { bits, .. } if *bits == 1)
            }
            PreHirExpr::Select { ty, .. } => {
                matches!(ty, NirType::Bool) || matches!(ty, NirType::Int { bits, .. } if *bits == 1)
            }
            PreHirExpr::PtrOffset { .. }
            | PreHirExpr::FieldAccess { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::AggregateCopy { .. }
            | PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_) => false,
        }
    }

    fn classify_low_bit_mask_input_origin_kind(expr: &PreHirExpr) -> LowBitMaskInputOriginKind {
        match expr {
            PreHirExpr::Cast { expr, .. } => Self::classify_low_bit_mask_input_origin_kind(expr),
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                ..
            } => LowBitMaskInputOriginKind::BoolOp,
            PreHirExpr::Unary { .. } => LowBitMaskInputOriginKind::Unknown,
            PreHirExpr::Binary { op, .. } => match op {
                PreHirBinaryOp::Eq
                | PreHirBinaryOp::Ne
                | PreHirBinaryOp::Lt
                | PreHirBinaryOp::Le
                | PreHirBinaryOp::Gt
                | PreHirBinaryOp::Ge
                | PreHirBinaryOp::SLt
                | PreHirBinaryOp::SLe
                | PreHirBinaryOp::SGt
                | PreHirBinaryOp::SGe => LowBitMaskInputOriginKind::Compare,
                PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::LogicalOr => {
                    LowBitMaskInputOriginKind::BoolOp
                }
                PreHirBinaryOp::And
                | PreHirBinaryOp::Or
                | PreHirBinaryOp::Xor
                | PreHirBinaryOp::Add
                | PreHirBinaryOp::Sub
                | PreHirBinaryOp::Mul
                | PreHirBinaryOp::Div
                | PreHirBinaryOp::Mod
                | PreHirBinaryOp::Shl
                | PreHirBinaryOp::Shr
                | PreHirBinaryOp::Sar => LowBitMaskInputOriginKind::Arithmetic,
            },
            PreHirExpr::Load { .. }
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::FieldAccess { .. }
            | PreHirExpr::Index { .. } => LowBitMaskInputOriginKind::Load,
            PreHirExpr::Call { .. } => LowBitMaskInputOriginKind::Call,
            PreHirExpr::AggregateCopy { .. }
            | PreHirExpr::Select { .. }
            | PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => LowBitMaskInputOriginKind::Unknown,
        }
    }

    fn classify_low_bit_mask_predicate_family(
        input_origin_kind: LowBitMaskInputOriginKind,
        input_is_boolean_like: bool,
    ) -> LowBitMaskPredicateFamily {
        match (input_origin_kind, input_is_boolean_like) {
            (LowBitMaskInputOriginKind::Compare, _) => {
                LowBitMaskPredicateFamily::MaskFromCompareResult
            }
            (LowBitMaskInputOriginKind::BoolOp, true) => LowBitMaskPredicateFamily::BooleanFlagMask,
            (LowBitMaskInputOriginKind::Arithmetic, _) => {
                LowBitMaskPredicateFamily::MaskFromArithmeticValue
            }
            (LowBitMaskInputOriginKind::Load, false)
            | (LowBitMaskInputOriginKind::Call, false)
            | (LowBitMaskInputOriginKind::Unknown, false) => {
                LowBitMaskPredicateFamily::IntegerBitTest
            }
            _ => LowBitMaskPredicateFamily::UnknownLowBitMask,
        }
    }

    pub(in crate::midend::builder::materialize) fn describe_single_consumer_predicate_proof(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<SingleConsumerPredicateProof> {
        let base = Self::describe_disallowed_single_consumer_proof(block, op_idx, output, rhs)?;
        if base.reason != DisallowedSingleConsumerReason::ConsumerIsPredicate {
            return None;
        }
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
        let predicate_family = Self::classify_single_consumer_predicate_family(rhs);
        let guard_family = Self::classify_single_consumer_guard_family(use_op, &matched_inputs);
        let low_cost_if_predicate = Self::expr_is_low_cost_builder_inline_candidate(rhs);
        let requires_stable_representative = Self::replacement_read_requires_stable_representative(
            ReplacementReadClass::PredicateSensitive,
            rhs,
        );
        Some(SingleConsumerPredicateProof {
            consumer_block_addr: base.consumer_block_addr,
            consumer_op_seq: base.consumer_op_seq,
            consumer_opcode: base.consumer_opcode,
            rhs_kind: base.rhs_kind,
            predicate_family,
            guard_family,
            same_guard_as_consumer: Self::predicate_families_match(predicate_family, guard_family),
            requires_stable_representative,
            low_cost_if_predicate,
            has_call: base.rhs_has_call,
            has_load: base.rhs_has_load,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_arithmetic_predicate_proof(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<ArithmeticPredicateProof> {
        let predicate = Self::describe_single_consumer_predicate_proof(block, op_idx, output, rhs)?;
        if predicate.predicate_family != SingleConsumerPredicateFamily::UnknownPredicate {
            return None;
        }
        let (mask_kind, mask_value) = Self::classify_arithmetic_predicate_shape(rhs);
        let boolean_width = mask_value == Some(1) || output.size == 1;
        let stable_required_reason =
            Self::classify_arithmetic_predicate_stable_reason(&predicate, mask_kind);
        Some(ArithmeticPredicateProof {
            consumer_guard: predicate.guard_family,
            mask_kind,
            mask_value,
            boolean_width,
            low_cost: predicate.low_cost_if_predicate,
            stable_required: predicate.requires_stable_representative,
            stable_required_reason,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_low_bit_mask_predicate_proof(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<LowBitMaskPredicateProof> {
        let arithmetic = Self::describe_arithmetic_predicate_proof(block, op_idx, output, rhs)?;
        if arithmetic.mask_kind != ArithmeticPredicateShape::LowBitAndOne {
            return None;
        }
        let mask_input = Self::low_bit_mask_input_expr(rhs)?;
        let input_origin_kind = Self::classify_low_bit_mask_input_origin_kind(mask_input);
        let input_is_boolean_like = Self::expr_boolean_like(mask_input);
        let family =
            Self::classify_low_bit_mask_predicate_family(input_origin_kind, input_is_boolean_like);
        Some(LowBitMaskPredicateProof {
            family,
            mask_input: format!("{mask_input:?}"),
            consumer_guard: arithmetic.consumer_guard,
            feeds_only_predicate: true,
            input_is_boolean_like,
            input_origin_kind,
            stable_required_reason: arithmetic.stable_required_reason,
        })
    }
}
