use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder::materialize) fn describe_stable_representative_owner_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<StableRepresentativeOwnerProof> {
        self.describe_stable_representative_owner_proof_with_uses(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn describe_stable_representative_owner_proof_with_uses<'b>(
        &self,
        block: &'b crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
        cached_uses: Option<&[(usize, &'b PcodeOp)]>,
        cached_nonlocal: Option<bool>,
    ) -> Option<StableRepresentativeOwnerProof> {
        let rhs_kind = Self::classify_disallowed_single_consumer_rhs_kind(rhs);
        let owned_uses;
        let use_sites: &[(usize, &PcodeOp)] = match cached_uses {
            Some(uses) => uses,
            None => {
                owned_uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
                &owned_uses
            }
        };
        let output_key = VarnodeKey::from(output);
        let first_use = use_sites.first().map(|(_, op)| *op);
        let mut consumer_kind = DisallowedSingleConsumerConsumerKind::OtherData;
        let mut downstream_opcode = first_use.map(|op| op.opcode);

        let stable_required = if let Some(read_class) =
            self.classify_terminator_sensitive_output_use(block, op_idx, terminator_index, output)
        {
            if !Self::replacement_read_requires_stable_representative(read_class, rhs) {
                return None;
            }
            match read_class {
                ReplacementReadClass::PredicateSensitive => {
                    consumer_kind = DisallowedSingleConsumerConsumerKind::Predicate;
                    downstream_opcode = Some(PcodeOpcode::CBranch);
                }
                ReplacementReadClass::SelectorSensitive => {
                    consumer_kind = DisallowedSingleConsumerConsumerKind::OtherData;
                    downstream_opcode = Some(PcodeOpcode::BranchInd);
                }
                ReplacementReadClass::ReturnPath => {
                    consumer_kind = DisallowedSingleConsumerConsumerKind::OtherData;
                    downstream_opcode = Some(PcodeOpcode::Return);
                }
                ReplacementReadClass::SameBlockData | ReplacementReadClass::Merge => {}
            }
            true
        } else if self.output_replacement_is_complete(block, op_idx, output, rhs)
            && Self::same_block_replacement_requires_stable_representative(rhs)
        {
            if let Some(use_op) = first_use {
                let matched_inputs = use_op
                    .inputs
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, input)| {
                        (VarnodeKey::from(input) == output_key).then_some(idx)
                    })
                    .collect::<Vec<_>>();
                consumer_kind =
                    Self::classify_disallowed_single_consumer_kind(use_op, &matched_inputs);
                downstream_opcode = Some(use_op.opcode);
            }
            true
        } else {
            false
        };

        if !stable_required {
            return None;
        }

        let has_nonlocal =
            cached_nonlocal.unwrap_or_else(|| self.output_has_nonlocal_use(block, op_idx, output));
        let nonlocal_reason = has_nonlocal.then(|| {
            self.classify_nonlocal_materialization_rejection_reason(block, op_idx, output, rhs)
        });
        let overlaps_representative_root_attribution =
            nonlocal_reason == Some(MaterializationRejectionReason::RepresentativeRootAttribution);
        let overlaps_temp_only_lifecycle = matches!(
            nonlocal_reason,
            Some(
                MaterializationRejectionReason::TempOnlyRepresentativeLifecycle
                    | MaterializationRejectionReason::DeadTempRepresentative
            )
        );
        let overlaps_real_missing_merge =
            nonlocal_reason == Some(MaterializationRejectionReason::MissingMergeBinding);
        let reason = Self::classify_stable_representative_owner_reason(
            consumer_kind,
            overlaps_representative_root_attribution,
            overlaps_temp_only_lifecycle,
            overlaps_real_missing_merge,
            downstream_opcode,
        );

        Some(StableRepresentativeOwnerProof {
            consumer_kind,
            rhs_kind,
            overlaps_representative_root_attribution,
            overlaps_temp_only_lifecycle,
            overlaps_real_missing_merge,
            downstream_opcode,
            reason,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_alias_stable_required_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<AliasStableRequiredProof> {
        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        self.describe_alias_stable_required_proof_with_uses(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
            &uses,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn describe_alias_stable_required_proof_with_uses<'b>(
        &self,
        block: &'b crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
        uses: &[(usize, &'b PcodeOp)],
        cached_nonlocal: Option<bool>,
    ) -> Option<AliasStableRequiredProof> {
        let proof = self.describe_stable_representative_owner_proof_with_uses(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
            Some(uses),
            cached_nonlocal,
        )?;
        if proof.reason != StableRepresentativeOwnerReason::AliasStableRequired {
            return None;
        }
        let same_block_use_count = uses.len();
        let rhs_has_load = proof.rhs_kind == DisallowedSingleConsumerRhsKind::LoadLike;
        let rhs_has_call = proof.rhs_kind == DisallowedSingleConsumerRhsKind::CallLike;
        let requires_preserved_expr = Self::should_preserve_materialized_expr(rhs);
        let reason = Self::classify_alias_stable_required_family(
            proof.consumer_kind,
            proof.rhs_kind,
            proof.downstream_opcode,
        );
        Some(AliasStableRequiredProof {
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            downstream_opcode: proof.downstream_opcode,
            same_block_use_count,
            rhs_has_load,
            rhs_has_call,
            requires_preserved_expr,
            reason,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_address_stable_required_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<AddressStableRequiredProof> {
        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        self.describe_address_stable_required_proof_with_uses(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
            &uses,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn describe_address_stable_required_proof_with_uses<'b>(
        &self,
        block: &'b crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
        uses: &[(usize, &'b PcodeOp)],
        cached_nonlocal: Option<bool>,
    ) -> Option<AddressStableRequiredProof> {
        let proof = self.describe_alias_stable_required_proof_with_uses(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
            uses,
            cached_nonlocal,
        )?;
        if !matches!(
            proof.reason,
            AliasStableRequiredFamily::LoadAddrStableRequired
                | AliasStableRequiredFamily::StoreAddrStableRequired
        ) {
            return None;
        }
        let (has_intervening_store, has_intervening_call) =
            Self::scan_intervening_address_stability_hazards(block, op_idx, uses);
        let address_base_kind = Self::classify_address_stable_required_base_kind(rhs);
        let address_expr_kind = Self::classify_address_stable_required_expr_kind(rhs);
        let reason = Self::classify_address_stable_required_family(
            address_base_kind,
            address_expr_kind,
            has_intervening_store,
            has_intervening_call,
        );
        Some(AddressStableRequiredProof {
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            downstream_opcode: proof.downstream_opcode,
            same_block_use_count: proof.same_block_use_count,
            rhs_has_load: proof.rhs_has_load,
            rhs_has_call: proof.rhs_has_call,
            address_base_kind,
            address_expr_kind,
            has_intervening_store,
            has_intervening_call,
            reason,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_stack_address_stability_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<StackAddressStabilityProof> {
        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        let nonlocal_use_exists = self.output_has_nonlocal_use(block, op_idx, output);
        self.describe_stack_address_stability_proof_with_uses(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
            &uses,
            nonlocal_use_exists,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn describe_stack_address_stability_proof_with_uses<'b>(
        &self,
        block: &'b crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
        uses: &[(usize, &'b PcodeOp)],
        nonlocal_use_exists: bool,
    ) -> Option<StackAddressStabilityProof> {
        let proof = self.describe_address_stable_required_proof_with_uses(
            block,
            op_idx,
            terminator_index,
            output,
            rhs,
            uses,
            Some(nonlocal_use_exists),
        )?;
        if proof.reason != AddressStableRequiredFamily::AddressExprStackRelative {
            return None;
        }
        if !matches!(
            proof.consumer_kind,
            DisallowedSingleConsumerConsumerKind::LoadAddr
                | DisallowedSingleConsumerConsumerKind::StoreAddr
        ) {
            return None;
        }
        let same_block_use_count = uses.len();
        let base_reg = Self::classify_stack_address_base_reg(rhs);
        let offset = Self::extract_stack_address_offset(rhs);
        let frame_relative_candidate = Self::stack_address_frame_relative_candidate(rhs);
        let rsp_redefined_before_use =
            self.stack_base_reg_redefined_before_use(block, op_idx, uses, base_reg);
        let reason = Self::classify_stack_address_stability_reason(
            same_block_use_count,
            nonlocal_use_exists,
            proof.has_intervening_call,
            proof.has_intervening_store,
            rsp_redefined_before_use,
            frame_relative_candidate,
            base_reg,
        );
        Some(StackAddressStabilityProof {
            consumer_kind: proof.consumer_kind,
            downstream_opcode: proof.downstream_opcode,
            base_reg,
            offset,
            same_block_use_count,
            crosses_call: proof.has_intervening_call,
            crosses_store: proof.has_intervening_store,
            rsp_redefined_before_use,
            frame_relative_candidate,
            reason,
        })
    }

    pub(in crate::midend::builder::materialize) fn describe_stack_addr_frame_stable_trial(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Result<StackAddressStabilityProof, StackAddrFrameStableTrialReason> {
        let uses = self.collect_output_use_sites_in_block_indexed(block, op_idx, output);
        let nonlocal_use_exists = self.output_has_nonlocal_use(block, op_idx, output);
        let proof = self
            .describe_stack_address_stability_proof_with_uses(
                block,
                op_idx,
                terminator_index,
                output,
                rhs,
                &uses,
                nonlocal_use_exists,
            )
            .ok_or(StackAddrFrameStableTrialReason::RejectedNonFrameStable)?;
        Self::classify_stack_addr_frame_stable_trial_reason(&proof, nonlocal_use_exists)?;
        Ok(proof)
    }
}
