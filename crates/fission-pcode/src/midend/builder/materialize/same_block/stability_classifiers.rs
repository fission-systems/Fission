use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn should_preserve_materialized_expr(
        expr: &PreHirExpr,
    ) -> bool {
        match expr {
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => false,
            PreHirExpr::Cast { expr, .. } => Self::should_preserve_materialized_expr(expr),
            PreHirExpr::Select { .. } => true,
            PreHirExpr::Unary { .. }
            | PreHirExpr::Binary { .. }
            | PreHirExpr::Call { .. }
            | PreHirExpr::Load { .. }
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::FieldAccess { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::AggregateCopy { .. } => true,
        }
    }

    pub(in crate::midend::builder::materialize) fn expr_is_side_effectful_for_materialization_trace(
        expr: &PreHirExpr,
    ) -> bool {
        match expr {
            PreHirExpr::Call { .. } => true,
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                Self::expr_is_side_effectful_for_materialization_trace(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                Self::expr_is_side_effectful_for_materialization_trace(lhs)
                    || Self::expr_is_side_effectful_for_materialization_trace(rhs)
            }
            PreHirExpr::Load { ptr, .. } => {
                Self::expr_is_side_effectful_for_materialization_trace(ptr)
            }
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::expr_is_side_effectful_for_materialization_trace(base)
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::expr_is_side_effectful_for_materialization_trace(base)
                    || Self::expr_is_side_effectful_for_materialization_trace(index)
            }
            PreHirExpr::AggregateCopy { src, .. } => {
                Self::expr_is_side_effectful_for_materialization_trace(src)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                Self::expr_is_side_effectful_for_materialization_trace(cond)
                    || Self::expr_is_side_effectful_for_materialization_trace(then_expr)
                    || Self::expr_is_side_effectful_for_materialization_trace(else_expr)
            }
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => false,
        }
    }

    pub(in crate::midend::builder::materialize) fn classify_terminator_sensitive_output_use(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
    ) -> Option<ReplacementReadClass> {
        let Some(terminator_index) = terminator_index else {
            return None;
        };
        let use_sites = self.output_use_sites_in_block(block, op_idx, output);
        if use_sites.len() != 1 || use_sites[0].0 != terminator_index {
            return None;
        }
        let terminator = &block.ops[terminator_index];
        Some(match terminator.opcode {
            PcodeOpcode::CBranch => ReplacementReadClass::PredicateSensitive,
            PcodeOpcode::BranchInd => ReplacementReadClass::SelectorSensitive,
            PcodeOpcode::Return => ReplacementReadClass::ReturnPath,
            _ => ReplacementReadClass::SameBlockData,
        })
    }

    pub(in crate::midend::builder::materialize) fn replacement_read_requires_stable_representative(
        read_class: ReplacementReadClass,
        rhs: &PreHirExpr,
    ) -> bool {
        matches!(
            read_class,
            ReplacementReadClass::PredicateSensitive
                | ReplacementReadClass::SelectorSensitive
                | ReplacementReadClass::ReturnPath
        ) && (Self::should_preserve_materialized_expr(rhs)
            || !Self::expr_is_low_cost_builder_inline_candidate(rhs))
    }

    pub(in crate::midend::builder::materialize) fn same_block_replacement_requires_stable_representative(
        rhs: &PreHirExpr,
    ) -> bool {
        Self::should_preserve_materialized_expr(rhs)
    }

    pub(super) fn classify_stable_representative_owner_reason(
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        overlaps_representative_root_attribution: bool,
        overlaps_temp_only_lifecycle: bool,
        overlaps_real_missing_merge: bool,
        downstream_opcode: Option<PcodeOpcode>,
    ) -> StableRepresentativeOwnerReason {
        if overlaps_representative_root_attribution {
            return StableRepresentativeOwnerReason::RootRepresentativeStableRequired;
        }
        if overlaps_temp_only_lifecycle {
            return StableRepresentativeOwnerReason::TempLifecycleStableRequired;
        }
        if overlaps_real_missing_merge {
            return StableRepresentativeOwnerReason::RealMergeStableRequired;
        }
        if matches!(
            consumer_kind,
            DisallowedSingleConsumerConsumerKind::Predicate
                | DisallowedSingleConsumerConsumerKind::BranchCondition
        ) || downstream_opcode == Some(PcodeOpcode::CBranch)
        {
            return StableRepresentativeOwnerReason::PredicateStableRequired;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::StoreValue {
            return StableRepresentativeOwnerReason::StoreValueStableRequired;
        }
        if matches!(
            consumer_kind,
            DisallowedSingleConsumerConsumerKind::OtherData
                | DisallowedSingleConsumerConsumerKind::CallArg
                | DisallowedSingleConsumerConsumerKind::LoadAddr
                | DisallowedSingleConsumerConsumerKind::StoreAddr
                | DisallowedSingleConsumerConsumerKind::PhiMerge
        ) || downstream_opcode.is_some()
        {
            return StableRepresentativeOwnerReason::AliasStableRequired;
        }
        StableRepresentativeOwnerReason::UnknownStableRepresentative
    }

    pub(super) fn classify_alias_stable_required_family(
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
        downstream_opcode: Option<PcodeOpcode>,
    ) -> AliasStableRequiredFamily {
        if consumer_kind == DisallowedSingleConsumerConsumerKind::LoadAddr
            || downstream_opcode == Some(PcodeOpcode::Load)
        {
            return AliasStableRequiredFamily::LoadAddrStableRequired;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::StoreAddr
            || downstream_opcode == Some(PcodeOpcode::Store)
        {
            return AliasStableRequiredFamily::StoreAddrStableRequired;
        }
        if downstream_opcode == Some(PcodeOpcode::BranchInd) {
            return AliasStableRequiredFamily::BranchIndStableRequired;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::OtherData
            && rhs_kind == DisallowedSingleConsumerRhsKind::LoadLike
        {
            return AliasStableRequiredFamily::OtherDataLoadLikeStable;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::OtherData
            && rhs_kind == DisallowedSingleConsumerRhsKind::VarOrConst
            && downstream_opcode == Some(PcodeOpcode::Copy)
        {
            return AliasStableRequiredFamily::OtherDataCopyStable;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::OtherData
            && matches!(
                rhs_kind,
                DisallowedSingleConsumerRhsKind::Arithmetic
                    | DisallowedSingleConsumerRhsKind::BinaryBoolean
                    | DisallowedSingleConsumerRhsKind::UnaryBoolean
            )
        {
            return AliasStableRequiredFamily::ArithmeticStableRequired;
        }
        AliasStableRequiredFamily::UnknownAliasStable
    }

    pub(super) fn classify_address_stable_required_base_kind(
        rhs: &PreHirExpr,
    ) -> AddressStableRequiredBaseKind {
        fn classify_var_name(name: &str) -> AddressStableRequiredBaseKind {
            if name.starts_with("stack_")
                || name.starts_with("local_")
                || name.starts_with("home_")
                || name.starts_with("arg_out_")
                || name.starts_with("ret_scaffold_")
                || matches!(name, "rsp" | "rbp" | "esp" | "ebp")
            {
                AddressStableRequiredBaseKind::StackRelative
            } else if name.starts_with("DAT_") {
                AddressStableRequiredBaseKind::GlobalRelative
            } else if name.starts_with("param_")
                || matches!(
                    name,
                    "rax"
                        | "rbx"
                        | "rcx"
                        | "rdx"
                        | "rsi"
                        | "rdi"
                        | "r8"
                        | "r9"
                        | "r10"
                        | "r11"
                        | "r12"
                        | "r13"
                        | "r14"
                        | "r15"
                        | "eax"
                        | "ebx"
                        | "ecx"
                        | "edx"
                        | "esi"
                        | "edi"
                        | "esp"
                        | "ebp"
                )
                || name.starts_with("tmp_")
                || name.starts_with("uVar")
                || name.starts_with("xVar")
                || name.starts_with("iVar")
                || name.starts_with("bVar")
                || name.starts_with("fVar")
                || name.starts_with("auVar")
                || name.starts_with("puVar")
                || name.starts_with("pp")
            {
                AddressStableRequiredBaseKind::RegisterBase
            } else {
                AddressStableRequiredBaseKind::UnknownBase
            }
        }

        fn merge_base_kinds(
            lhs: AddressStableRequiredBaseKind,
            rhs: AddressStableRequiredBaseKind,
        ) -> AddressStableRequiredBaseKind {
            if lhs == rhs {
                return lhs;
            }
            if lhs == AddressStableRequiredBaseKind::UnknownBase {
                return rhs;
            }
            if rhs == AddressStableRequiredBaseKind::UnknownBase {
                return lhs;
            }
            AddressStableRequiredBaseKind::UnknownBase
        }

        match rhs {
            PreHirExpr::Var(name)
            | PreHirExpr::AddressOfGlobal(name)
            | PreHirExpr::AddressOfLocal(name) => classify_var_name(name),
            PreHirExpr::Const(..) => AddressStableRequiredBaseKind::UnknownBase,
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => {
                Self::classify_address_stable_required_base_kind(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => merge_base_kinds(
                Self::classify_address_stable_required_base_kind(lhs),
                Self::classify_address_stable_required_base_kind(rhs),
            ),
            PreHirExpr::Call { .. } => AddressStableRequiredBaseKind::UnknownBase,
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::classify_address_stable_required_base_kind(base)
            }
            PreHirExpr::Index { base, index, .. } => merge_base_kinds(
                Self::classify_address_stable_required_base_kind(base),
                Self::classify_address_stable_required_base_kind(index),
            ),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => merge_base_kinds(
                Self::classify_address_stable_required_base_kind(cond),
                merge_base_kinds(
                    Self::classify_address_stable_required_base_kind(then_expr),
                    Self::classify_address_stable_required_base_kind(else_expr),
                ),
            ),
        }
    }

    pub(super) fn classify_address_stable_required_expr_kind(
        rhs: &PreHirExpr,
    ) -> AddressStableRequiredExprKind {
        fn merge_expr_kinds(
            lhs: AddressStableRequiredExprKind,
            rhs: AddressStableRequiredExprKind,
        ) -> AddressStableRequiredExprKind {
            use AddressStableRequiredExprKind::*;
            if lhs == HasCall || rhs == HasCall {
                return HasCall;
            }
            if lhs == HasLoad || rhs == HasLoad {
                return HasLoad;
            }
            if lhs == PureArithmetic && rhs == PureArithmetic {
                return PureArithmetic;
            }
            UnknownAddressExpr
        }

        match rhs {
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => AddressStableRequiredExprKind::PureArithmetic,
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                Self::classify_address_stable_required_expr_kind(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => merge_expr_kinds(
                Self::classify_address_stable_required_expr_kind(lhs),
                Self::classify_address_stable_required_expr_kind(rhs),
            ),
            PreHirExpr::Call { .. } => AddressStableRequiredExprKind::HasCall,
            PreHirExpr::Load { .. } | PreHirExpr::AggregateCopy { .. } => {
                AddressStableRequiredExprKind::HasLoad
            }
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::classify_address_stable_required_expr_kind(base)
            }
            PreHirExpr::Index { base, index, .. } => merge_expr_kinds(
                Self::classify_address_stable_required_expr_kind(base),
                Self::classify_address_stable_required_expr_kind(index),
            ),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => merge_expr_kinds(
                Self::classify_address_stable_required_expr_kind(cond),
                merge_expr_kinds(
                    Self::classify_address_stable_required_expr_kind(then_expr),
                    Self::classify_address_stable_required_expr_kind(else_expr),
                ),
            ),
        }
    }

    pub(super) fn scan_intervening_address_stability_hazards(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        uses: &[(usize, &PcodeOp)],
    ) -> (bool, bool) {
        let Some(first_use_idx) = uses.first().map(|(idx, _)| *idx) else {
            return (false, false);
        };
        let mut has_intervening_store = false;
        let mut has_intervening_call = false;
        for candidate in block
            .ops
            .iter()
            .skip(op_idx + 1)
            .take(first_use_idx.saturating_sub(op_idx + 1))
        {
            match candidate.opcode {
                PcodeOpcode::Store => has_intervening_store = true,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                    has_intervening_call = true;
                }
                _ => {}
            }
        }
        (has_intervening_store, has_intervening_call)
    }

    pub(super) fn classify_address_stable_required_family(
        address_base_kind: AddressStableRequiredBaseKind,
        address_expr_kind: AddressStableRequiredExprKind,
        has_intervening_store: bool,
        has_intervening_call: bool,
    ) -> AddressStableRequiredFamily {
        if address_expr_kind == AddressStableRequiredExprKind::HasLoad {
            return AddressStableRequiredFamily::AddressExprHasLoad;
        }
        if address_expr_kind == AddressStableRequiredExprKind::HasCall {
            return AddressStableRequiredFamily::AddressExprHasCall;
        }
        if has_intervening_call {
            return AddressStableRequiredFamily::AddressExprCrossesCall;
        }
        if has_intervening_store {
            return AddressStableRequiredFamily::AddressExprCrossesStore;
        }
        if address_base_kind == AddressStableRequiredBaseKind::StackRelative {
            return AddressStableRequiredFamily::AddressExprStackRelative;
        }
        if address_base_kind == AddressStableRequiredBaseKind::GlobalRelative {
            return AddressStableRequiredFamily::AddressExprGlobalRelative;
        }
        if address_base_kind == AddressStableRequiredBaseKind::RegisterBase {
            return AddressStableRequiredFamily::AddressExprRegisterBase;
        }
        if address_expr_kind == AddressStableRequiredExprKind::PureArithmetic {
            return AddressStableRequiredFamily::AddressExprPureArithmetic;
        }
        AddressStableRequiredFamily::AddressExprUnknownBase
    }

    pub(in crate::midend::builder::materialize) fn classify_stack_address_base_reg(
        rhs: &PreHirExpr,
    ) -> StackAddressBaseReg {
        fn classify_var_name(name: &str) -> StackAddressBaseReg {
            match name {
                "rsp" => StackAddressBaseReg::Rsp,
                "rbp" => StackAddressBaseReg::Rbp,
                "esp" => StackAddressBaseReg::Esp,
                "ebp" => StackAddressBaseReg::Ebp,
                _ => StackAddressBaseReg::Unknown,
            }
        }

        fn merge_base_regs(
            lhs: StackAddressBaseReg,
            rhs: StackAddressBaseReg,
        ) -> StackAddressBaseReg {
            if lhs == rhs {
                return lhs;
            }
            if lhs == StackAddressBaseReg::Unknown {
                return rhs;
            }
            if rhs == StackAddressBaseReg::Unknown {
                return lhs;
            }
            StackAddressBaseReg::Unknown
        }

        match rhs {
            PreHirExpr::Var(name)
            | PreHirExpr::AddressOfGlobal(name)
            | PreHirExpr::AddressOfLocal(name) => classify_var_name(name),
            PreHirExpr::Const(..) | PreHirExpr::Call { .. } => StackAddressBaseReg::Unknown,
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => {
                Self::classify_stack_address_base_reg(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => merge_base_regs(
                Self::classify_stack_address_base_reg(lhs),
                Self::classify_stack_address_base_reg(rhs),
            ),
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                Self::classify_stack_address_base_reg(base)
            }
            PreHirExpr::Index { base, index, .. } => merge_base_regs(
                Self::classify_stack_address_base_reg(base),
                Self::classify_stack_address_base_reg(index),
            ),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => merge_base_regs(
                Self::classify_stack_address_base_reg(cond),
                merge_base_regs(
                    Self::classify_stack_address_base_reg(then_expr),
                    Self::classify_stack_address_base_reg(else_expr),
                ),
            ),
        }
    }

    pub(in crate::midend::builder::materialize) fn extract_stack_address_offset(
        rhs: &PreHirExpr,
    ) -> Option<i64> {
        fn is_stack_base(expr: &PreHirExpr) -> bool {
            PreviewBuilder::classify_stack_address_base_reg(expr) != StackAddressBaseReg::Unknown
        }

        match rhs {
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
                is_stack_base(rhs).then_some(0)
            }
            PreHirExpr::Const(..)
            | PreHirExpr::Unary { .. }
            | PreHirExpr::Call { .. }
            | PreHirExpr::Load { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::Select { .. }
            | PreHirExpr::AggregateCopy { .. } => None,
            PreHirExpr::Cast { expr, .. } => Self::extract_stack_address_offset(expr),
            PreHirExpr::PtrOffset { base, offset } => is_stack_base(base).then_some(*offset),
            PreHirExpr::FieldAccess { base, offset, .. } => {
                is_stack_base(base).then_some(*offset as i64)
            }
            PreHirExpr::Binary { op, lhs, rhs, .. } => match (op, lhs.as_ref(), rhs.as_ref()) {
                (PreHirBinaryOp::Add, base, PreHirExpr::Const(offset, _))
                    if is_stack_base(base) =>
                {
                    Some(*offset)
                }
                (PreHirBinaryOp::Add, PreHirExpr::Const(offset, _), base)
                    if is_stack_base(base) =>
                {
                    Some(*offset)
                }
                (PreHirBinaryOp::Sub, base, PreHirExpr::Const(offset, _))
                    if is_stack_base(base) =>
                {
                    Some(-*offset)
                }
                _ => None,
            },
        }
    }

    pub(super) fn stack_address_frame_relative_candidate(rhs: &PreHirExpr) -> bool {
        fn is_simple_frame_relative_expr(expr: &PreHirExpr) -> bool {
            match expr {
                PreHirExpr::Var(_)
                | PreHirExpr::AddressOfGlobal(_)
                | PreHirExpr::AddressOfLocal(_) => true,
                PreHirExpr::Cast { expr, .. } => is_simple_frame_relative_expr(expr),
                PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                    is_simple_frame_relative_expr(base)
                }
                PreHirExpr::Binary { op, lhs, rhs, .. } => {
                    matches!(op, PreHirBinaryOp::Add | PreHirBinaryOp::Sub)
                        && matches!(rhs.as_ref(), PreHirExpr::Const(..))
                        && is_simple_frame_relative_expr(lhs)
                }
                _ => false,
            }
        }

        Self::classify_address_stable_required_expr_kind(rhs)
            == AddressStableRequiredExprKind::PureArithmetic
            && Self::classify_address_stable_required_base_kind(rhs)
                == AddressStableRequiredBaseKind::StackRelative
            && is_simple_frame_relative_expr(rhs)
    }

    pub(super) fn stack_base_reg_redefined_before_use(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        uses: &[(usize, &PcodeOp)],
        base_reg: StackAddressBaseReg,
    ) -> bool {
        fn output_base_reg(builder: &PreviewBuilder<'_>, output: &Varnode) -> StackAddressBaseReg {
            let name = match output.space_id {
                UNIQUE_SPACE_ID => builder
                    .register_namer()
                    .x86_unique_register_name(output.offset, output.size)
                    .map(str::to_string),
                space_id if is_register_space_id(space_id) => builder
                    .sla_hw_name(output.offset, output.size)
                    .or_else(|| Some("reg".to_string())),
                _ => None,
            };
            match name.as_deref() {
                Some("rsp") => StackAddressBaseReg::Rsp,
                Some("rbp") => StackAddressBaseReg::Rbp,
                Some("esp") => StackAddressBaseReg::Esp,
                Some("ebp") => StackAddressBaseReg::Ebp,
                _ => StackAddressBaseReg::Unknown,
            }
        }

        if base_reg == StackAddressBaseReg::Unknown {
            return false;
        }
        let Some(first_use_idx) = uses.first().map(|(idx, _)| *idx) else {
            return false;
        };
        for candidate in block
            .ops
            .iter()
            .skip(op_idx + 1)
            .take(first_use_idx.saturating_sub(op_idx + 1))
        {
            let Some(output) = candidate.output.as_ref() else {
                continue;
            };
            if output_base_reg(self, output) == base_reg {
                return true;
            }
        }
        false
    }

    pub(super) fn classify_stack_address_stability_reason(
        same_block_use_count: usize,
        nonlocal_use_exists: bool,
        crosses_call: bool,
        crosses_store: bool,
        rsp_redefined_before_use: bool,
        frame_relative_candidate: bool,
        base_reg: StackAddressBaseReg,
    ) -> StackAddressStabilityReason {
        if crosses_call {
            return StackAddressStabilityReason::StackAddrCrossesCall;
        }
        if crosses_store {
            return StackAddressStabilityReason::StackAddrCrossesStore;
        }
        if rsp_redefined_before_use {
            return StackAddressStabilityReason::StackAddrRspMutatedBeforeUse;
        }
        if nonlocal_use_exists {
            return StackAddressStabilityReason::StackAddrEscapes;
        }
        if same_block_use_count > 1 {
            return StackAddressStabilityReason::StackAddrMultipleUse;
        }
        if frame_relative_candidate
            && same_block_use_count == 1
            && base_reg != StackAddressBaseReg::Unknown
        {
            return StackAddressStabilityReason::StackAddrFrameStable;
        }
        if same_block_use_count == 1 {
            return StackAddressStabilityReason::StackAddrSingleUse;
        }
        StackAddressStabilityReason::StackAddrUnknown
    }

    pub(super) fn classify_stack_addr_frame_stable_trial_reason(
        proof: &StackAddressStabilityProof,
        nonlocal_use_exists: bool,
    ) -> Result<(), StackAddrFrameStableTrialReason> {
        if !matches!(
            proof.consumer_kind,
            DisallowedSingleConsumerConsumerKind::LoadAddr
                | DisallowedSingleConsumerConsumerKind::StoreAddr
        ) || !matches!(
            proof.downstream_opcode,
            Some(PcodeOpcode::Load | PcodeOpcode::Store)
        ) {
            return Err(StackAddrFrameStableTrialReason::RejectedConsumerKind);
        }
        if proof.crosses_call || proof.crosses_store {
            return Err(StackAddrFrameStableTrialReason::RejectedCrossesCallOrStore);
        }
        if proof.rsp_redefined_before_use {
            return Err(StackAddrFrameStableTrialReason::RejectedBaseMutation);
        }
        if nonlocal_use_exists || proof.reason == StackAddressStabilityReason::StackAddrEscapes {
            return Err(StackAddrFrameStableTrialReason::RejectedEscapes);
        }
        if proof.same_block_use_count > 1
            || proof.reason == StackAddressStabilityReason::StackAddrMultipleUse
        {
            return Err(StackAddrFrameStableTrialReason::RejectedMultipleUse);
        }
        if proof.reason != StackAddressStabilityReason::StackAddrFrameStable
            || proof.base_reg != StackAddressBaseReg::Rsp
            || !proof.frame_relative_candidate
        {
            return Err(StackAddrFrameStableTrialReason::RejectedNonFrameStable);
        }
        Ok(())
    }
}
