//! Diagnostic proofs describing why an explicit merge binding is missing or rejected.

use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in super::super) fn explicit_merge_binding_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            matches!(
                std::env::var("FISSION_ENABLE_EXPLICIT_MERGE_BINDING"),
                Ok(value) if matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES")
            )
        })
    }

    pub(in super::super) fn first_output_use_site_outside_block(
        &self,
        current_block_addr: u64,
        def_op_idx: usize,
        output: &Varnode,
    ) -> Option<(u64, usize, u32)> {
        let current_block_idx = self
            .analysis
            .address_to_index
            .get(&current_block_addr)
            .copied()?;
        self.first_output_use_site_outside_block_by_index(current_block_idx, def_op_idx, output)
            .map(|(_, block_addr, op_idx, seq_num)| (block_addr, op_idx, seq_num))
    }

    pub(in super::super) fn first_output_use_site_outside_block_by_index(
        &self,
        current_block_idx: usize,
        def_op_idx: usize,
        output: &Varnode,
    ) -> Option<(usize, u64, usize, u32)> {
        self.first_reaching_output_use_after_block_exit(current_block_idx, def_op_idx, output)
    }

    fn classify_missing_merge_binding_relation(
        &self,
        def_block_idx: usize,
        merge_block_idx: usize,
        consumer_op: &PcodeOp,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        predecessor_count: usize,
        has_existing_binding: bool,
    ) -> MissingMergeBindingRelation {
        if has_existing_binding {
            return MissingMergeBindingRelation::RepresentativeOnlyMissing;
        }
        if consumer_op.opcode == PcodeOpcode::MultiEqual {
            return MissingMergeBindingRelation::PhiLikeMergeMissing;
        }
        if matches!(
            consumer_kind,
            DisallowedSingleConsumerConsumerKind::Predicate
                | DisallowedSingleConsumerConsumerKind::BranchCondition
        ) {
            return MissingMergeBindingRelation::PredicateMergeMissing;
        }
        if predecessor_count > 1 {
            if self.block_can_reach(merge_block_idx, def_block_idx, merge_block_idx) {
                return MissingMergeBindingRelation::LoopHeaderMergeMissing;
            }
            return MissingMergeBindingRelation::JoinMergeMissing;
        }
        if self.block_can_reach(merge_block_idx, def_block_idx, merge_block_idx) {
            return MissingMergeBindingRelation::BackedgeMergeMissing;
        }
        MissingMergeBindingRelation::UnknownMissingMerge
    }

    pub(super) fn classify_unknown_missing_merge_attribution_reason(
        &self,
        block_addr: u64,
        merge_block: u64,
        function_entry_block: u64,
        merge_block_is_entry: bool,
        predecessor_count: usize,
        successor_count: usize,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> UnknownMissingMergeAttributionReason {
        if merge_block_is_entry && merge_block == block_addr {
            return UnknownMissingMergeAttributionReason::SelfMergeAtFunctionEntry;
        }
        if merge_block_is_entry && predecessor_count == 0 && successor_count > 1 {
            return UnknownMissingMergeAttributionReason::SyntheticRootBlock;
        }
        if merge_block_is_entry && merge_block == function_entry_block {
            return UnknownMissingMergeAttributionReason::EntryBlockAttribution;
        }
        if predecessor_count == 0 {
            return UnknownMissingMergeAttributionReason::MissingCfgPredecessors;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::StoreValue {
            return UnknownMissingMergeAttributionReason::StoreValueRepresentative;
        }
        if consumer_kind == DisallowedSingleConsumerConsumerKind::OtherData {
            return UnknownMissingMergeAttributionReason::OtherDataRepresentative;
        }
        UnknownMissingMergeAttributionReason::UnknownAttribution
    }

    pub(in super::super) fn describe_missing_merge_binding_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<MissingMergeBindingProof> {
        self.describe_missing_merge_binding_proof_with_rhs_kind(
            block,
            op_idx,
            output,
            Self::classify_disallowed_single_consumer_rhs_kind(rhs),
        )
    }

    pub(in super::super) fn describe_missing_merge_binding_proof_with_rhs_kind(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<MissingMergeBindingProof> {
        let def_block_idx = self.lowering_block_index(block);
        let first_use =
            self.first_output_use_site_outside_block_by_index(def_block_idx, op_idx, output);
        if first_use.is_none() && is_register_space_id(output.space_id) {}
        let (merge_block_idx, merge_block_addr, consumer_op_idx, _) = first_use?;
        let merge_block = self.pcode.blocks.get(merge_block_idx)?;
        let consumer_op = merge_block.ops.get(consumer_op_idx)?;
        let key = VarnodeKey::from(output);
        let matched_inputs = consumer_op
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(idx, input)| Self::varnode_matches_key(input, &key).then_some(idx))
            .collect::<Vec<_>>();
        let consumer_kind =
            Self::classify_disallowed_single_consumer_kind(consumer_op, &matched_inputs);
        let predecessor_count = self.predecessors.get(merge_block_idx).map_or(0, Vec::len);
        let incoming_value_count = if consumer_op.opcode == PcodeOpcode::MultiEqual {
            consumer_op.inputs.len()
        } else {
            predecessor_count.max(1)
        };
        let has_existing_binding = merge_block.ops[..consumer_op_idx].iter().any(|candidate| {
            candidate
                .output
                .as_ref()
                .is_some_and(|output| Self::varnode_matches_key(output, &key))
        });
        let relation = self.classify_missing_merge_binding_relation(
            def_block_idx,
            merge_block_idx,
            consumer_op,
            consumer_kind,
            predecessor_count,
            has_existing_binding,
        );
        Some(MissingMergeBindingProof {
            merge_block: merge_block_addr,
            predecessor_count,
            incoming_value_count,
            has_existing_binding,
            consumer_kind,
            rhs_kind,
            relation,
        })
    }

    pub(super) fn classify_merge_binding_candidate_incoming_kind(
        op: &PcodeOp,
    ) -> MergeBindingCandidateIncomingKind {
        match op.opcode {
            PcodeOpcode::Copy
            | PcodeOpcode::SubPiece
            | PcodeOpcode::Piece
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt => MergeBindingCandidateIncomingKind::VarOrConst,
            PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolXor
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow => MergeBindingCandidateIncomingKind::Predicate,
            PcodeOpcode::Load => MergeBindingCandidateIncomingKind::LoadLike,
            PcodeOpcode::CallOther | PcodeOpcode::ValueUserOp if op.output.is_some() => {
                MergeBindingCandidateIncomingKind::UserOpValue
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                MergeBindingCandidateIncomingKind::CallLike
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntNegate
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::PopCount
            | PcodeOpcode::LzCount
            | PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatInt2Float => MergeBindingCandidateIncomingKind::Arithmetic,
            _ => MergeBindingCandidateIncomingKind::Unknown,
        }
    }

    pub(super) fn collect_join_incoming_values(
        &self,
        merge_block_idx: usize,
        output: &Varnode,
    ) -> Option<(
        Vec<u64>,
        Vec<String>,
        usize,
        bool,
        bool,
        usize,
        BTreeSet<MergeBindingCandidateIncomingKind>,
    )> {
        let predecessor_idxs = self.predecessors.get(merge_block_idx)?.clone();
        let predecessor_blocks = predecessor_idxs
            .iter()
            .filter_map(|idx| self.pcode.blocks.get(*idx).map(|block| block.start_address))
            .collect::<Vec<_>>();
        let mut incoming_values = Vec::new();
        let mut defined_values = Vec::new();
        let mut incoming_value_kinds = BTreeSet::new();

        for pred_idx in predecessor_idxs {
            let pred_block = self.pcode.blocks.get(pred_idx)?;
            let mut pred_value = Self::first_output_redefinition_in_block_from(
                pred_block, 0, output,
            )
            .map(|(_, op)| {
                incoming_value_kinds
                    .insert(Self::classify_merge_binding_candidate_incoming_kind(op));
                Self::format_incoming_value(op)
            });
            if pred_value.is_none() {
                if let Some((best_idx, _, best_op_idx, _, _, _, value)) =
                    self.best_prior_definition_for_missing_pred(pred_idx, output)
                {
                    if let Some(best_block) = self.pcode.blocks.get(best_idx) {
                        if let Some(best_op) = best_block.ops.get(best_op_idx) {
                            incoming_value_kinds.insert(
                                Self::classify_merge_binding_candidate_incoming_kind(best_op),
                            );
                            pred_value = Some(value);
                        }
                    }
                }
            }
            if let Some(value) = pred_value.clone() {
                defined_values.push(value);
            }
            incoming_values.push(format!(
                "pred=0x{:x}:{}",
                pred_block.start_address,
                pred_value.unwrap_or_else(|| "none".to_string())
            ));
        }

        let incoming_value_count = defined_values.len();
        let distinct_values = defined_values.iter().cloned().collect::<HashSet<_>>();
        let values_same_across_preds = !defined_values.is_empty() && distinct_values.len() == 1;
        let has_conflicting_incoming = distinct_values.len() > 1;
        Some((
            predecessor_blocks,
            incoming_values,
            incoming_value_count,
            values_same_across_preds,
            has_conflicting_incoming,
            distinct_values.len(),
            incoming_value_kinds,
        ))
    }

    pub(super) fn classify_join_merge_missing_reason(
        values_same_across_preds: bool,
        has_missing_incoming: bool,
        has_conflicting_incoming: bool,
        incoming_value_count: usize,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> JoinMergeMissingReason {
        if values_same_across_preds && !has_missing_incoming {
            return JoinMergeMissingReason::AllIncomingSame;
        }
        if has_missing_incoming {
            return JoinMergeMissingReason::MissingIncomingForSomePred;
        }
        if has_conflicting_incoming {
            return JoinMergeMissingReason::ConflictingIncomingValues;
        }
        if incoming_value_count == 1 {
            return JoinMergeMissingReason::SinglePredValueOnly;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                JoinMergeMissingReason::StoreValueMerge
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                JoinMergeMissingReason::OtherDataMerge
            }
            DisallowedSingleConsumerConsumerKind::Predicate
            | DisallowedSingleConsumerConsumerKind::BranchCondition => {
                JoinMergeMissingReason::PredicateMerge
            }
            _ => JoinMergeMissingReason::UnknownJoinMerge,
        }
    }

    pub(in super::super) fn describe_join_merge_missing_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<JoinMergeMissingProof> {
        self.describe_join_merge_missing_proof_with_rhs_kind(
            block,
            op_idx,
            output,
            Self::classify_disallowed_single_consumer_rhs_kind(rhs),
        )
    }

    pub(in super::super) fn describe_join_merge_missing_proof_with_rhs_kind(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<JoinMergeMissingProof> {
        let proof = self
            .describe_missing_merge_binding_proof_with_rhs_kind(block, op_idx, output, rhs_kind)?;
        if !matches!(
            proof.relation,
            MissingMergeBindingRelation::JoinMergeMissing
                | MissingMergeBindingRelation::LoopHeaderMergeMissing
                | MissingMergeBindingRelation::PredicateMergeMissing
        ) {
            return None;
        }
        let def_block_idx = self.lowering_block_index(block);
        let (merge_block_idx, merge_block_addr, _, _) =
            self.first_output_use_site_outside_block_by_index(def_block_idx, op_idx, output)?;
        if merge_block_addr != proof.merge_block {
            return None;
        }
        let (
            predecessor_blocks,
            incoming_values,
            incoming_value_count,
            values_same_across_preds,
            has_conflicting_incoming,
            _distinct_incoming_value_count,
            _incoming_value_kinds,
        ) = self.collect_join_incoming_values(merge_block_idx, output)?;
        let has_missing_incoming = incoming_value_count < predecessor_blocks.len();
        let reason = Self::classify_join_merge_missing_reason(
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            incoming_value_count,
            proof.consumer_kind,
        );
        Some(JoinMergeMissingProof {
            event_block: block.start_address,
            merge_block: proof.merge_block,
            predecessor_blocks,
            incoming_value_count,
            incoming_values,
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            consumer_kind: proof.consumer_kind,
            rhs_kind,
            reason,
        })
    }

    pub(super) fn classify_merge_binding_candidate_result(
        missing_incoming_count: usize,
        conflicting_incoming_count: usize,
        incoming_value_kinds: &BTreeSet<MergeBindingCandidateIncomingKind>,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> MergeBindingCandidateResult {
        if missing_incoming_count > 0 {
            return MergeBindingCandidateResult::MissingIncomingSemanticsRequired;
        }
        if conflicting_incoming_count == 0 {
            return MergeBindingCandidateResult::InsufficientConflictingIncoming;
        }
        let incoming_kinds_safe = incoming_value_kinds.iter().all(|kind| {
            matches!(
                kind,
                MergeBindingCandidateIncomingKind::VarOrConst
                    | MergeBindingCandidateIncomingKind::Predicate
                    | MergeBindingCandidateIncomingKind::Arithmetic
                    | MergeBindingCandidateIncomingKind::UserOpValue
            )
        });
        let consumer_safe = matches!(
            consumer_kind,
            DisallowedSingleConsumerConsumerKind::OtherData
                | DisallowedSingleConsumerConsumerKind::Predicate
                | DisallowedSingleConsumerConsumerKind::StoreValue
        );
        if incoming_kinds_safe && consumer_safe {
            return MergeBindingCandidateResult::PhiLikeBindingCandidate;
        }
        MergeBindingCandidateResult::IncomingKindsUnsafe
    }

    pub(super) fn classify_missing_incoming_semantics_result(
        all_missing_dead_only: bool,
        all_missing_entry_default: bool,
        any_unsafe_prior_def_reuse: bool,
        any_temp_only_leakage: bool,
        any_path_sensitive_missing: bool,
    ) -> MissingIncomingSemanticsResult {
        if all_missing_dead_only && !any_unsafe_prior_def_reuse {
            return MissingIncomingSemanticsResult::DeadOnlyMissing;
        }
        if all_missing_entry_default {
            return MissingIncomingSemanticsResult::EntryDefaultRequired;
        }
        if any_unsafe_prior_def_reuse {
            return MissingIncomingSemanticsResult::UnsafePriorDefReuse;
        }
        if any_temp_only_leakage {
            return MissingIncomingSemanticsResult::TempOnlyLeakage;
        }
        if any_path_sensitive_missing {
            return MissingIncomingSemanticsResult::PathSensitiveMissing;
        }
        MissingIncomingSemanticsResult::NoSafeSemantics
    }

    pub(in super::super) fn describe_merge_binding_candidate_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<MergeBindingCandidateProof> {
        self.describe_merge_binding_candidate_proof_with_rhs_kind(
            block,
            op_idx,
            output,
            Self::classify_disallowed_single_consumer_rhs_kind(rhs),
        )
    }

    pub(in super::super) fn describe_merge_binding_candidate_proof_with_rhs_kind(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<MergeBindingCandidateProof> {
        let proof =
            self.describe_join_merge_missing_proof_with_rhs_kind(block, op_idx, output, rhs_kind)?;
        let def_block_idx = self.lowering_block_index(block);
        let (merge_block_idx, merge_block_addr, _, _) =
            self.first_output_use_site_outside_block_by_index(def_block_idx, op_idx, output)?;
        if merge_block_addr != proof.merge_block {
            return None;
        }
        let (
            predecessor_blocks,
            _incoming_values,
            incoming_value_count,
            _values_same_across_preds,
            _has_conflicting_incoming,
            distinct_incoming_value_count,
            incoming_value_kinds,
        ) = self.collect_join_incoming_values(merge_block_idx, output)?;
        let missing_incoming_count = predecessor_blocks
            .len()
            .saturating_sub(incoming_value_count);
        let conflicting_incoming_count = distinct_incoming_value_count.saturating_sub(1);
        let result = Self::classify_merge_binding_candidate_result(
            missing_incoming_count,
            conflicting_incoming_count,
            &incoming_value_kinds,
            proof.consumer_kind,
        );
        Some(MergeBindingCandidateProof {
            merge_block: proof.merge_block,
            predecessor_count: predecessor_blocks.len(),
            missing_incoming_count,
            conflicting_incoming_count,
            incoming_value_kinds: incoming_value_kinds.into_iter().collect(),
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            can_synthesize_phi_like_binding: matches!(
                result,
                MergeBindingCandidateResult::PhiLikeBindingCandidate
            ),
            result,
        })
    }

    pub(in super::super) fn describe_missing_incoming_semantics_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<MissingIncomingSemanticsProof> {
        let missing = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        if missing.relation != MissingMergeBindingRelation::JoinMergeMissing {
            return None;
        }
        let join = self.describe_join_merge_missing_proof(block, op_idx, output, rhs)?;
        let candidate = self.describe_merge_binding_candidate_proof(block, op_idx, output, rhs)?;
        if candidate.result != MergeBindingCandidateResult::MissingIncomingSemanticsRequired {
            return None;
        }

        let missing_preds = self.describe_missing_incoming_pred_proofs(
            block.start_address,
            join.merge_block,
            output,
        );
        if missing_preds.is_empty() {
            return None;
        }

        let mut missing_pred_kinds = Vec::new();
        let mut prior_def_statuses = Vec::new();
        let mut any_unsafe_prior_def_reuse = false;
        let mut any_path_sensitive_missing = false;
        let mut all_missing_dead_only = true;
        let mut all_missing_entry_default = true;

        for pred in &missing_preds {
            missing_pred_kinds.push(format!("{:?}", pred.incoming_kind));
            match pred.incoming_kind {
                MissingIncomingPredKind::MissingBecauseDeadPred => {
                    all_missing_entry_default = false;
                }
                MissingIncomingPredKind::MissingBecauseEntryDefault => {
                    all_missing_dead_only = false;
                }
                MissingIncomingPredKind::MissingBecausePriorDefDominates => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    any_unsafe_prior_def_reuse = true;
                    let status = self
                        .describe_dominating_prior_def_incoming_proof(
                            pred.merge_block,
                            pred.pred_block,
                            output,
                            missing.consumer_kind,
                            missing.rhs_kind,
                        )
                        .map(|proof| format!("{:?}", proof.proof_result))
                        .unwrap_or_else(|| "PriorDefProofMissing".to_string());
                    prior_def_statuses.push(status);
                }
                MissingIncomingPredKind::MissingBecausePathSensitive => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    any_path_sensitive_missing = true;
                    if pred.pred_has_prior_definition {
                        any_unsafe_prior_def_reuse = true;
                        prior_def_statuses.push("PathSensitivePriorDef".to_string());
                    } else {
                        prior_def_statuses.push("PathSensitiveMissing".to_string());
                    }
                }
                MissingIncomingPredKind::MissingBecauseNoPriorDef => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    let status = self
                        .describe_missing_no_prior_def_proof(
                            pred.merge_block,
                            pred.pred_block,
                            output,
                            missing.consumer_kind,
                            missing.rhs_kind,
                        )
                        .map(|proof| format!("{:?}", proof.reason))
                        .unwrap_or_else(|| "NoPriorDef".to_string());
                    prior_def_statuses.push(status);
                }
                MissingIncomingPredKind::MissingBecauseLoopBackedge
                | MissingIncomingPredKind::UnknownMissingIncoming => {
                    all_missing_dead_only = false;
                    all_missing_entry_default = false;
                    prior_def_statuses.push(format!("{:?}", pred.incoming_kind));
                }
            }
        }

        let temp_only_leakage = self
            .describe_temp_only_representative_site_proof(block, op_idx, output, rhs)
            .is_some()
            || prior_def_statuses.iter().any(|status| {
                matches!(
                    status.as_str(),
                    "TempOnlyNoDef"
                        | "TempRepresentativeResidue"
                        | "RootAttributedTemp"
                        | "OtherDataTemp"
                        | "DeadPredNoDef"
                        | "DeadTempRepresentative"
                )
            });

        let result = Self::classify_missing_incoming_semantics_result(
            all_missing_dead_only,
            all_missing_entry_default,
            any_unsafe_prior_def_reuse,
            temp_only_leakage,
            any_path_sensitive_missing,
        );
        let candidate_semantics = match result {
            MissingIncomingSemanticsResult::DeadOnlyMissing => "dead-only-missing",
            MissingIncomingSemanticsResult::EntryDefaultRequired => "entry-default-required",
            MissingIncomingSemanticsResult::PathSensitiveMissing => "path-sensitive-missing",
            MissingIncomingSemanticsResult::TempOnlyLeakage => "temp-only-leakage",
            MissingIncomingSemanticsResult::UnsafePriorDefReuse => "unsafe-prior-def-reuse",
            MissingIncomingSemanticsResult::NoSafeSemantics => "no-safe-semantics",
        }
        .to_string();
        let missing_pred_has_prior_def = missing_preds
            .iter()
            .any(|pred| pred.pred_has_prior_definition);
        let missing_pred_prior_def_status = if prior_def_statuses.is_empty() {
            "none".to_string()
        } else {
            let mut counts = BTreeMap::<String, usize>::new();
            for status in prior_def_statuses {
                *counts.entry(status).or_insert(0) += 1;
            }
            counts
                .into_iter()
                .map(|(status, count)| format!("{status}={count}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        Some(MissingIncomingSemanticsProof {
            merge_block: join.merge_block,
            predecessor_count: candidate.predecessor_count,
            missing_pred_count: candidate.missing_incoming_count,
            defined_pred_count: candidate
                .predecessor_count
                .saturating_sub(candidate.missing_incoming_count),
            defined_incoming_values: join.incoming_values,
            missing_pred_kinds,
            missing_pred_has_prior_def,
            missing_pred_prior_def_status,
            consumer_kind: missing.consumer_kind,
            rhs_kind: missing.rhs_kind,
            candidate_semantics,
            result,
        })
    }

    pub(in super::super) fn describe_explicit_merge_binding_trial(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Result<MergeBindingCandidateProof, ExplicitMergeBindingTrialReason> {
        let Some(missing_proof) =
            self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)
        else {
            return Err(ExplicitMergeBindingTrialReason::RejectedNotJoinMerge);
        };
        if !matches!(
            missing_proof.relation,
            MissingMergeBindingRelation::JoinMergeMissing
                | MissingMergeBindingRelation::LoopHeaderMergeMissing
                | MissingMergeBindingRelation::PredicateMergeMissing
        ) {
            return Err(ExplicitMergeBindingTrialReason::RejectedNotJoinMerge);
        }
        let Some(proof) = self.describe_merge_binding_candidate_proof(block, op_idx, output, rhs)
        else {
            return Err(ExplicitMergeBindingTrialReason::RejectedNotJoinMerge);
        };
        if proof.predecessor_count != 2 {
            return Err(ExplicitMergeBindingTrialReason::RejectedNonBinaryPreds);
        }
        if proof.missing_incoming_count > 0 {
            return Err(ExplicitMergeBindingTrialReason::RejectedMissingIncoming);
        }
        if proof.conflicting_incoming_count != 1 {
            return Err(ExplicitMergeBindingTrialReason::RejectedMultipleConflicts);
        }
        if !matches!(
            proof.consumer_kind,
            DisallowedSingleConsumerConsumerKind::OtherData
                | DisallowedSingleConsumerConsumerKind::StoreValue
        ) {
            return Err(ExplicitMergeBindingTrialReason::RejectedConsumerKind);
        }
        if !proof.incoming_value_kinds.iter().all(|kind| {
            matches!(
                kind,
                MergeBindingCandidateIncomingKind::VarOrConst
                    | MergeBindingCandidateIncomingKind::Arithmetic
            )
        }) {
            return Err(ExplicitMergeBindingTrialReason::RejectedUnsafeIncomingKind);
        }
        if !proof.can_synthesize_phi_like_binding {
            return Err(ExplicitMergeBindingTrialReason::RejectedUnsafeIncomingKind);
        }
        Ok(proof)
    }
}
