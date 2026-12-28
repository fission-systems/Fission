//! Diagnostic classification and proofs for missing, ambiguous and cross-block incoming definitions.

use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(super) fn classify_missing_incoming_pred_kind(
        pred_is_entry: bool,
        pred_reachable_from_entry: bool,
        merge_reaches_pred: bool,
        pred_has_prior_definition: bool,
        prior_def_dominates_pred: bool,
    ) -> MissingIncomingPredKind {
        if pred_is_entry {
            return MissingIncomingPredKind::MissingBecauseEntryDefault;
        }
        if !pred_reachable_from_entry {
            return MissingIncomingPredKind::MissingBecauseDeadPred;
        }
        if merge_reaches_pred {
            return MissingIncomingPredKind::MissingBecauseLoopBackedge;
        }
        if pred_has_prior_definition && prior_def_dominates_pred {
            return MissingIncomingPredKind::MissingBecausePriorDefDominates;
        }
        if pred_has_prior_definition {
            return MissingIncomingPredKind::MissingBecausePathSensitive;
        }
        MissingIncomingPredKind::MissingBecauseNoPriorDef
    }

    pub(super) fn classify_dominating_prior_def_proof_result(
        prior_def_dominates_merge: bool,
        redefined_between_prior_and_merge: bool,
        redefined_on_pred_path: bool,
        crosses_call_or_store: bool,
    ) -> DominatingPriorDefProofResult {
        if !prior_def_dominates_merge {
            if redefined_on_pred_path || redefined_between_prior_and_merge {
                return DominatingPriorDefProofResult::PriorDefPathSensitive;
            }
            return DominatingPriorDefProofResult::PriorDefDoesNotDominateMerge;
        }
        if redefined_on_pred_path || redefined_between_prior_and_merge {
            return DominatingPriorDefProofResult::PriorDefRedefinedBeforeMerge;
        }
        if crosses_call_or_store {
            return DominatingPriorDefProofResult::PriorDefCrossesCallOrStore;
        }
        DominatingPriorDefProofResult::PriorDefStableToMerge
    }

    pub(super) fn classify_missing_no_prior_def_reason(
        pred_is_entry: bool,
        pred_is_dead: bool,
        output: &Varnode,
    ) -> (MissingNoPriorDefReason, String) {
        if pred_is_dead {
            return (
                MissingNoPriorDefReason::DeadPredNoDef,
                "dead-pred".to_string(),
            );
        }
        if pred_is_entry {
            return (
                MissingNoPriorDefReason::EntryDefaultCandidate,
                "entry-default".to_string(),
            );
        }
        if output.space_id == REGISTER_SPACE_ID {
            return (
                MissingNoPriorDefReason::RegisterDefault,
                "register-default".to_string(),
            );
        }
        if output.space_id == UNIQUE_SPACE_ID && !output.is_constant {
            return (
                MissingNoPriorDefReason::TempOnlyNoDef,
                "temp-only".to_string(),
            );
        }
        if output.is_constant {
            return (
                MissingNoPriorDefReason::UndefinedIncoming,
                "const-undef".to_string(),
            );
        }
        (MissingNoPriorDefReason::TrueNoPriorDef, "none".to_string())
    }

    pub(super) fn classify_temp_only_representative_reason(
        root_attributed: bool,
        dead_pred: bool,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        source_event: &str,
    ) -> TempOnlyRepresentativeReason {
        if dead_pred {
            return TempOnlyRepresentativeReason::DeadTempRepresentative;
        }
        if root_attributed {
            return TempOnlyRepresentativeReason::RootAttributedTemp;
        }
        if source_event == "TempOnlyNoDef" {
            return TempOnlyRepresentativeReason::TempRepresentativeResidue;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                TempOnlyRepresentativeReason::StoreValueTemp
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                TempOnlyRepresentativeReason::OtherDataTemp
            }
            _ => TempOnlyRepresentativeReason::MergeCrossingTemp,
        }
    }

    pub(in super::super) fn describe_missing_incoming_pred_proofs(
        &self,
        event_block: u64,
        merge_block: u64,
        output: &Varnode,
    ) -> Vec<MissingIncomingPredProof> {
        let Some(merge_block_idx) = self.analysis.address_to_index.get(&merge_block).copied()
        else {
            return Vec::new();
        };
        let Some(entry_block_addr) = self.pcode.blocks.first().map(|block| block.start_address)
        else {
            return Vec::new();
        };
        let Some(entry_block_idx) = self
            .analysis
            .address_to_index
            .get(&entry_block_addr)
            .copied()
        else {
            return Vec::new();
        };
        let Some(predecessor_idxs) = self.predecessors.get(merge_block_idx) else {
            return Vec::new();
        };

        predecessor_idxs
            .iter()
            .filter_map(|pred_idx| {
                let pred_block = self.pcode.blocks.get(*pred_idx)?;
                let pred_has_definition =
                    Self::first_output_redefinition_in_block_from(pred_block, 0, output).is_some();
                if pred_has_definition {
                    return None;
                }

                let best_prior_def = self.best_prior_definition_for_missing_pred(*pred_idx, output);

                let pred_reaches_merge =
                    self.block_can_reach(*pred_idx, merge_block_idx, merge_block_idx);
                let pred_reachable_from_entry = self
                    .shortest_forward_distance(entry_block_idx, *pred_idx)
                    .is_some();
                let pred_has_prior_definition = best_prior_def.is_some();
                let prior_def_dominates_pred = best_prior_def
                    .as_ref()
                    .map(|candidate| candidate.4)
                    .unwrap_or(false);
                let incoming_kind = Self::classify_missing_incoming_pred_kind(
                    pred_block.start_address == entry_block_addr,
                    pred_reachable_from_entry,
                    self.block_can_reach(merge_block_idx, *pred_idx, merge_block_idx),
                    pred_has_prior_definition,
                    prior_def_dominates_pred,
                );

                Some(MissingIncomingPredProof {
                    event_block,
                    merge_block,
                    pred_block: pred_block.start_address,
                    pred_reaches_merge,
                    pred_has_definition,
                    pred_has_prior_definition,
                    prior_def_block: best_prior_def.as_ref().map(|candidate| candidate.1),
                    prior_def_op_seq: best_prior_def.as_ref().map(|candidate| candidate.3),
                    incoming_kind,
                })
            })
            .collect()
    }

    pub(in super::super) fn describe_dominating_prior_def_incoming_proof(
        &self,
        merge_block: u64,
        pred_block: u64,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<DominatingPriorDefIncomingProof> {
        let merge_block_idx = self.analysis.address_to_index.get(&merge_block).copied()?;
        let pred_block_idx = self.analysis.address_to_index.get(&pred_block).copied()?;
        let best_prior_def = self.best_prior_definition_for_missing_pred(pred_block_idx, output)?;
        if !best_prior_def.4 {
            return None;
        }
        let prior_def_dominates_merge = self.dom_tree.dominates(best_prior_def.0, merge_block_idx);
        let redefined_between_prior_and_merge = self.path_slice_has_output_redefinition(
            best_prior_def.0,
            Some(best_prior_def.2),
            merge_block_idx,
            output,
        );
        let redefined_on_pred_path =
            self.path_slice_has_output_redefinition(pred_block_idx, None, merge_block_idx, output);
        let crosses_call_or_store = self.path_slice_crosses_call_or_store(
            best_prior_def.0,
            Some(best_prior_def.2),
            merge_block_idx,
        );
        let proof_result = Self::classify_dominating_prior_def_proof_result(
            prior_def_dominates_merge,
            redefined_between_prior_and_merge,
            redefined_on_pred_path,
            crosses_call_or_store,
        );
        Some(DominatingPriorDefIncomingProof {
            merge_block,
            pred_block,
            prior_def_block: best_prior_def.1,
            prior_def_op_seq: best_prior_def.3,
            prior_def_rhs: best_prior_def.6,
            prior_def_dominates_pred: best_prior_def.4,
            prior_def_dominates_merge,
            redefined_between_prior_and_merge,
            redefined_on_pred_path,
            consumer_kind,
            rhs_kind,
            proof_result,
        })
    }

    pub(in super::super) fn describe_missing_no_prior_def_proof(
        &self,
        merge_block: u64,
        pred_block: u64,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
    ) -> Option<MissingNoPriorDefProof> {
        let merge_block_idx = self.analysis.address_to_index.get(&merge_block).copied()?;
        let pred_block_idx = self.analysis.address_to_index.get(&pred_block).copied()?;
        let entry_block_addr = self.pcode.blocks.first()?.start_address;
        let entry_block_idx = self
            .analysis
            .address_to_index
            .get(&entry_block_addr)
            .copied()?;
        let pred_block_ref = self.pcode.blocks.get(pred_block_idx)?;
        if Self::first_output_redefinition_in_block_from(pred_block_ref, 0, output).is_some() {
            return None;
        }
        if self
            .best_prior_definition_for_missing_pred(pred_block_idx, output)
            .is_some()
        {
            return None;
        }
        let pred_reaches_merge =
            self.block_can_reach(pred_block_idx, merge_block_idx, merge_block_idx);
        let pred_is_entry = pred_block == entry_block_addr;
        let pred_is_dead = self
            .shortest_forward_distance(entry_block_idx, pred_block_idx)
            .is_none();
        let (reason, default_candidate) =
            Self::classify_missing_no_prior_def_reason(pred_is_entry, pred_is_dead, output);
        Some(MissingNoPriorDefProof {
            merge_block,
            pred_block,
            pred_reaches_merge,
            pred_is_entry,
            pred_is_dead,
            output_space: output.space_id,
            output_size: output.size,
            consumer_kind,
            rhs_kind,
            default_candidate,
            reason,
        })
    }

    pub(in super::super) fn describe_temp_only_representative_proof(
        &self,
        merge_block: u64,
        pred_block: Option<u64>,
        output: &Varnode,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
        rhs_kind: DisallowedSingleConsumerRhsKind,
        source_event: &str,
        root_attributed: bool,
        dead_pred: bool,
    ) -> Option<TempOnlyRepresentativeProof> {
        if output.space_id != UNIQUE_SPACE_ID || output.is_constant {
            return None;
        }
        let reason = Self::classify_temp_only_representative_reason(
            root_attributed,
            dead_pred,
            consumer_kind,
            source_event,
        );
        Some(TempOnlyRepresentativeProof {
            merge_block,
            pred_block,
            consumer_kind,
            rhs_kind,
            defining_event: format!(
                "space:{} off:0x{:x} size:{}",
                output.space_id, output.offset, output.size
            ),
            materialization_event: source_event.to_string(),
            has_real_storage: false,
            has_later_use: true,
            crosses_merge: true,
            root_attributed,
            reason,
        })
    }

    pub(in super::super) fn describe_temp_only_representative_site_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<TempOnlyRepresentativeProof> {
        let missing = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        if missing.relation == MissingMergeBindingRelation::RepresentativeOnlyMissing {
            return self.describe_temp_only_representative_proof(
                missing.merge_block,
                None,
                output,
                missing.consumer_kind,
                missing.rhs_kind,
                "RepresentativeOnlyMissing",
                false,
                false,
            );
        }
        if let Some(unknown) =
            self.describe_unknown_missing_merge_attribution(block, op_idx, output, rhs)
        {
            let source_event = match unknown.reason {
                UnknownMissingMergeAttributionReason::SyntheticRootBlock => {
                    Some(("SyntheticRootBlock", true))
                }
                UnknownMissingMergeAttributionReason::OtherDataRepresentative => {
                    Some(("OtherDataRepresentative", false))
                }
                _ => None,
            };
            if let Some((source_event, root_attributed)) = source_event {
                return self.describe_temp_only_representative_proof(
                    unknown.merge_block,
                    None,
                    output,
                    unknown.consumer_kind,
                    unknown.rhs_kind,
                    source_event,
                    root_attributed,
                    false,
                );
            }
        }
        for incoming in self.describe_missing_incoming_pred_proofs(
            block.start_address,
            missing.merge_block,
            output,
        ) {
            if matches!(
                incoming.incoming_kind,
                MissingIncomingPredKind::MissingBecauseNoPriorDef
                    | MissingIncomingPredKind::MissingBecauseDeadPred
                    | MissingIncomingPredKind::MissingBecauseEntryDefault
            ) {
                if let Some(no_prior) = self.describe_missing_no_prior_def_proof(
                    incoming.merge_block,
                    incoming.pred_block,
                    output,
                    missing.consumer_kind,
                    missing.rhs_kind,
                ) {
                    let source_event = match no_prior.reason {
                        MissingNoPriorDefReason::TempOnlyNoDef => Some(("TempOnlyNoDef", false)),
                        MissingNoPriorDefReason::DeadPredNoDef => Some(("DeadPredNoDef", false)),
                        _ => None,
                    };
                    if let Some((source_event, root_attributed)) = source_event {
                        return self.describe_temp_only_representative_proof(
                            no_prior.merge_block,
                            Some(no_prior.pred_block),
                            output,
                            no_prior.consumer_kind,
                            no_prior.rhs_kind,
                            source_event,
                            root_attributed,
                            no_prior.reason == MissingNoPriorDefReason::DeadPredNoDef,
                        );
                    }
                }
            }
        }
        None
    }

    pub(in super::super) fn describe_unknown_missing_merge_attribution(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<UnknownMissingMergeAttributionProof> {
        let proof = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        if proof.relation != MissingMergeBindingRelation::UnknownMissingMerge {
            return None;
        }
        let function_entry_block = self.pcode.blocks.first()?.start_address;
        let merge_block_idx = self
            .analysis
            .address_to_index
            .get(&proof.merge_block)
            .copied();
        let merge_block_is_entry = proof.merge_block == function_entry_block;
        let successor_count = merge_block_idx
            .and_then(|idx| self.successors.get(idx))
            .map_or(0, Vec::len);
        let reason = self.classify_unknown_missing_merge_attribution_reason(
            block.start_address,
            proof.merge_block,
            function_entry_block,
            merge_block_is_entry,
            proof.predecessor_count,
            successor_count,
            proof.consumer_kind,
        );
        Some(UnknownMissingMergeAttributionProof {
            merge_block: proof.merge_block,
            function_entry_block,
            merge_block_is_entry,
            predecessor_count: proof.predecessor_count,
            successor_count,
            incoming_value_count: proof.incoming_value_count,
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            reason,
        })
    }

    fn classify_synthetic_root_merge_reason(
        selected_is_entry: bool,
        nearest_join_block: Option<usize>,
        nearest_postdom_join: Option<usize>,
        has_existing_binding: bool,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> SyntheticRootMergeAttributionReason {
        if has_existing_binding {
            return SyntheticRootMergeAttributionReason::RootRepresentativeOnly;
        }
        if nearest_join_block.is_none() && nearest_postdom_join.is_none() {
            return SyntheticRootMergeAttributionReason::NoNearestJoinFound;
        }
        if nearest_join_block.is_some() || nearest_postdom_join.is_some() {
            return SyntheticRootMergeAttributionReason::ForwardJoinExistsButNotSelected;
        }
        if selected_is_entry {
            return SyntheticRootMergeAttributionReason::EntryBlockAsMergeFallback;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                SyntheticRootMergeAttributionReason::StoreValueAtRoot
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                SyntheticRootMergeAttributionReason::OtherDataAtRoot
            }
            _ => SyntheticRootMergeAttributionReason::UnknownRootAttribution,
        }
    }

    pub(in super::super) fn describe_synthetic_root_merge_attribution(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<SyntheticRootMergeAttributionProof> {
        let unknown =
            self.describe_unknown_missing_merge_attribution(block, op_idx, output, rhs)?;
        if unknown.reason != UnknownMissingMergeAttributionReason::SyntheticRootBlock {
            return None;
        }
        let event_block_idx = self.block_position(block)?;
        let entry_block_idx = self
            .analysis
            .address_to_index
            .get(&unknown.function_entry_block)
            .copied()?;
        let selected_merge_idx = self
            .analysis
            .address_to_index
            .get(&unknown.merge_block)
            .copied()?;
        let nearest_join = self.nearest_forward_join_block(event_block_idx);
        let nearest_postdom_join = self.nearest_postdom_join_block(event_block_idx);
        let missing = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        let reason = Self::classify_synthetic_root_merge_reason(
            unknown.merge_block_is_entry,
            nearest_join.map(|(idx, _)| idx),
            nearest_postdom_join.map(|(idx, _)| idx),
            missing.has_existing_binding,
            unknown.consumer_kind,
        );
        Some(SyntheticRootMergeAttributionProof {
            event_block: block.start_address,
            entry_block: unknown.function_entry_block,
            selected_merge_block: unknown.merge_block,
            selected_is_entry: unknown.merge_block_is_entry,
            event_block_is_entry: block.start_address == unknown.function_entry_block,
            event_block_dominates: self.dom_tree.dominates(event_block_idx, selected_merge_idx),
            nearest_join_block: nearest_join
                .map(|(idx, _)| self.pcode.blocks.get(idx).map(|b| b.start_address))
                .flatten(),
            nearest_join_distance: nearest_join.map(|(_, distance)| distance),
            nearest_postdom_join: nearest_postdom_join
                .map(|(idx, _)| self.pcode.blocks.get(idx).map(|b| b.start_address))
                .flatten(),
            postdom_distance: nearest_postdom_join.map(|(_, distance)| distance),
            block_successor_count: self.successors.get(event_block_idx).map_or(0, Vec::len),
            entry_successor_count: self.successors.get(entry_block_idx).map_or(0, Vec::len),
            consumer_kind: unknown.consumer_kind,
            rhs_kind: unknown.rhs_kind,
            reason,
        })
    }

    pub(super) fn classify_forward_join_not_selected_rejected_reason(
        &self,
        event_block_idx: usize,
        forward_join_idx: usize,
        event_reaches_forward_join: bool,
        forward_join_postdominates_event: Option<bool>,
        forward_join_predecessor_count: usize,
        crosses_switch_boundary: bool,
    ) -> ForwardJoinNotSelectedRejectedReason {
        if !event_reaches_forward_join {
            return ForwardJoinNotSelectedRejectedReason::JoinNotReachableFromEvent;
        }
        if crosses_switch_boundary {
            return ForwardJoinNotSelectedRejectedReason::JoinCrossesSwitchBoundary;
        }
        if self.block_can_reach(forward_join_idx, event_block_idx, forward_join_idx) {
            return ForwardJoinNotSelectedRejectedReason::JoinCrossesLoopBoundary;
        }
        let Some(forward_join_postdominates_event) = forward_join_postdominates_event else {
            return ForwardJoinNotSelectedRejectedReason::JoinDominanceUnknown;
        };
        if !forward_join_postdominates_event {
            return ForwardJoinNotSelectedRejectedReason::JoinDoesNotPostdominate;
        }
        if forward_join_predecessor_count > 2 {
            return ForwardJoinNotSelectedRejectedReason::JoinHasMultipleAmbiguousPreds;
        }
        ForwardJoinNotSelectedRejectedReason::JoinRejectedByCurrentSelectionPolicy
    }

    pub(in super::super) fn describe_forward_join_not_selected_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<ForwardJoinNotSelectedProof> {
        let synthetic =
            self.describe_synthetic_root_merge_attribution(block, op_idx, output, rhs)?;
        if synthetic.reason != SyntheticRootMergeAttributionReason::ForwardJoinExistsButNotSelected
        {
            return None;
        }
        let event_block_idx = self
            .analysis
            .address_to_index
            .get(&synthetic.event_block)
            .copied()?;
        let forward_join = self
            .nearest_postdom_join_block(event_block_idx)
            .or_else(|| self.nearest_forward_join_block(event_block_idx))?;
        let forward_join_idx = forward_join.0;
        let forward_join_block = self.pcode.blocks.get(forward_join_idx)?;
        let event_reaches_forward_join = self
            .shortest_forward_distance(event_block_idx, forward_join_idx)
            .is_some();
        let forward_join_postdominates_event = self
            .cfg_facts
            .postdominators()
            .postdominators()
            .get(&event_block_idx)
            .map(|set| set.contains(&forward_join_idx));
        let forward_join_predecessor_count =
            self.predecessors.get(forward_join_idx).map_or(0, Vec::len);
        let forward_join_successor_count =
            self.successors.get(forward_join_idx).map_or(0, Vec::len);
        let crosses_switch_boundary = self
            .path_crosses_switch_boundary(event_block_idx, forward_join_idx)
            .unwrap_or(false);
        let rejected_reason = self.classify_forward_join_not_selected_rejected_reason(
            event_block_idx,
            forward_join_idx,
            event_reaches_forward_join,
            forward_join_postdominates_event,
            forward_join_predecessor_count,
            crosses_switch_boundary,
        );
        Some(ForwardJoinNotSelectedProof {
            event_block: synthetic.event_block,
            selected_merge_block: synthetic.selected_merge_block,
            forward_join_block: forward_join_block.start_address,
            forward_join_distance: Some(forward_join.1),
            forward_join_predecessor_count,
            forward_join_successor_count,
            event_reaches_forward_join,
            forward_join_postdominates_event: forward_join_postdominates_event.unwrap_or(false),
            consumer_kind: synthetic.consumer_kind,
            rhs_kind: synthetic.rhs_kind,
            rejected_reason,
        })
    }

    pub(in super::super) fn describe_ambiguous_join_pred_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<AmbiguousJoinPredProof> {
        let proof = self.describe_forward_join_not_selected_proof(block, op_idx, output, rhs)?;
        if proof.rejected_reason
            != ForwardJoinNotSelectedRejectedReason::JoinHasMultipleAmbiguousPreds
        {
            return None;
        }
        let event_block_idx = self
            .analysis
            .address_to_index
            .get(&proof.event_block)
            .copied()?;
        let forward_join_idx = self
            .analysis
            .address_to_index
            .get(&proof.forward_join_block)
            .copied()?;
        let predecessor_idxs = self.predecessors.get(forward_join_idx)?.clone();
        let predecessor_blocks = predecessor_idxs
            .iter()
            .filter_map(|idx| self.pcode.blocks.get(*idx).map(|block| block.start_address))
            .collect::<Vec<_>>();
        let mut incoming_values = Vec::new();
        let mut event_pred_index = None;
        let mut event_pred_value = None;

        for (pred_list_idx, pred_idx) in predecessor_idxs.iter().enumerate() {
            let pred_block = self.pcode.blocks.get(*pred_idx)?;
            let pred_value = Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                .map(|(_, op)| Self::format_incoming_value(op));
            if event_pred_index.is_none()
                && self.block_can_reach(event_block_idx, *pred_idx, forward_join_idx)
            {
                event_pred_index = Some(pred_list_idx);
                event_pred_value = pred_value.clone();
            }
            incoming_values.push(format!(
                "pred=0x{:x}:{}",
                pred_block.start_address,
                pred_value.clone().unwrap_or_else(|| "none".to_string())
            ));
        }

        let defined_values = predecessor_idxs
            .iter()
            .filter_map(|pred_idx| {
                self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                    Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                        .map(|(_, op)| Self::format_incoming_value(op))
                })
            })
            .collect::<Vec<_>>();
        let incoming_value_count = defined_values.len();
        let distinct_values = defined_values.iter().cloned().collect::<HashSet<_>>();
        let values_same_across_preds = !defined_values.is_empty() && distinct_values.len() == 1;
        let has_missing_incoming = incoming_value_count < predecessor_idxs.len();
        let has_conflicting_incoming = distinct_values.len() > 1;
        let reason = Self::classify_ambiguous_join_pred_reason(
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            event_pred_index.is_some() && event_pred_value.is_some(),
            incoming_value_count,
            proof.consumer_kind,
        );

        Some(AmbiguousJoinPredProof {
            event_block: proof.event_block,
            forward_join_block: proof.forward_join_block,
            predecessor_blocks,
            incoming_value_count,
            incoming_values,
            event_pred_index,
            event_pred_value,
            values_same_across_preds,
            has_missing_incoming,
            has_conflicting_incoming,
            consumer_kind: proof.consumer_kind,
            rhs_kind: proof.rhs_kind,
            reason,
        })
    }

    pub(super) fn classify_ambiguous_join_pred_reason(
        values_same_across_preds: bool,
        has_missing_incoming: bool,
        has_conflicting_incoming: bool,
        event_pred_has_value: bool,
        incoming_value_count: usize,
        consumer_kind: DisallowedSingleConsumerConsumerKind,
    ) -> AmbiguousJoinPredReason {
        if values_same_across_preds && !has_missing_incoming {
            return AmbiguousJoinPredReason::AllIncomingSame;
        }
        if has_missing_incoming {
            return AmbiguousJoinPredReason::MissingIncomingForSomePred;
        }
        if has_conflicting_incoming {
            return AmbiguousJoinPredReason::ConflictingIncomingValues;
        }
        if event_pred_has_value && incoming_value_count == 1 {
            return AmbiguousJoinPredReason::EventPredOnlyValue;
        }
        match consumer_kind {
            DisallowedSingleConsumerConsumerKind::StoreValue => {
                AmbiguousJoinPredReason::StoreValueAmbiguous
            }
            DisallowedSingleConsumerConsumerKind::OtherData => {
                AmbiguousJoinPredReason::OtherDataAmbiguous
            }
            _ => AmbiguousJoinPredReason::UnknownAmbiguousJoin,
        }
    }

    pub(in super::super) fn classify_malformed_def_use_window_relation(
        def_op_idx: usize,
        terminator_idx: Option<usize>,
        first_same_block_consumer_idx: Option<usize>,
        first_cross_block_consumer: Option<(u64, usize, u32)>,
        block_index_present: bool,
        has_redefinition: bool,
    ) -> MalformedDefUseWindowRelation {
        if !block_index_present {
            return MalformedDefUseWindowRelation::BlockMismatch;
        }
        let Some(terminator_idx) = terminator_idx else {
            return MalformedDefUseWindowRelation::TerminatorMissing;
        };
        if def_op_idx > terminator_idx {
            return MalformedDefUseWindowRelation::DefAfterTerminator;
        }
        if let Some(consumer_idx) = first_same_block_consumer_idx {
            if consumer_idx < def_op_idx {
                return MalformedDefUseWindowRelation::ConsumerBeforeDef;
            }
            if consumer_idx > terminator_idx {
                return MalformedDefUseWindowRelation::ConsumerAfterTerminator;
            }
        }
        if first_cross_block_consumer.is_some() {
            return MalformedDefUseWindowRelation::ConsumerInDifferentBlock;
        }
        if has_redefinition {
            return MalformedDefUseWindowRelation::RedefinitionBeforeConsumer;
        }
        MalformedDefUseWindowRelation::UnknownWindow
    }

    pub(in super::super) fn describe_malformed_def_use_window(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> MalformedDefUseWindowDetail {
        let rhs_kind = Self::classify_no_consumer_suppression_rhs_kind(rhs);
        let terminator_idx = self.block_terminator_index(block);
        let block_index_present = self
            .analysis
            .address_to_index
            .contains_key(&block.start_address);
        if op_idx >= block.ops.len() {
            return MalformedDefUseWindowDetail {
                relation: MalformedDefUseWindowRelation::OpIndexMissing,
                def_op_idx: op_idx,
                terminator_idx,
                consumer_count: 0,
                first_consumer_block: None,
                first_consumer_idx: None,
                first_consumer_op_seq: None,
                rhs_kind,
            };
        }
        let same_block_consumers =
            Self::collect_output_use_sites_in_block_unbounded(block, op_idx, output);
        let first_same_block_consumer = same_block_consumers.first().copied();
        let first_cross_block_consumer =
            self.first_output_use_site_outside_block(block.start_address, op_idx, output);
        let relation = Self::classify_malformed_def_use_window_relation(
            op_idx,
            terminator_idx,
            first_same_block_consumer.map(|(idx, _)| idx),
            first_cross_block_consumer,
            block_index_present,
            Self::first_output_redefinition_in_block(block, op_idx, output).is_some(),
        );
        let consumer_count =
            same_block_consumers.len() + usize::from(first_cross_block_consumer.is_some());
        let (first_consumer_block, first_consumer_idx, first_consumer_op_seq) =
            if let Some((idx, op)) = first_same_block_consumer {
                (Some(block.start_address), Some(idx), Some(op.seq_num))
            } else if let Some((consumer_block, consumer_idx, consumer_op_seq)) =
                first_cross_block_consumer
            {
                (
                    Some(consumer_block),
                    Some(consumer_idx),
                    Some(consumer_op_seq),
                )
            } else {
                (None, None, None)
            };
        MalformedDefUseWindowDetail {
            relation,
            def_op_idx: op_idx,
            terminator_idx,
            consumer_count,
            first_consumer_block,
            first_consumer_idx,
            first_consumer_op_seq,
            rhs_kind,
        }
    }

    pub(in super::super) fn describe_cross_block_consumer_provenance(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<(Option<u64>, Option<u32>, CrossBlockConsumerProvenance)> {
        let (consumer_block_addr, consumer_idx, consumer_op_seq) =
            self.first_output_use_site_outside_block(block.start_address, op_idx, output)?;
        let def_block_idx = self.block_position(block)?;
        let consumer_block_idx = self
            .analysis
            .address_to_index
            .get(&consumer_block_addr)
            .copied()?;
        let consumer_block = self.pcode.blocks.get(consumer_block_idx)?;
        let consumer_op = consumer_block.ops.get(consumer_idx)?;
        let consumer_is_multiequal = consumer_op.opcode == PcodeOpcode::MultiEqual;
        let immediate_successor = self
            .successors
            .get(def_block_idx)
            .is_some_and(|succs| succs.contains(&consumer_block_idx));
        let consumer_predecessor_count = self
            .predecessors
            .get(consumer_block_idx)
            .map_or(0, Vec::len);
        let consumer_is_join = consumer_predecessor_count > 1;
        let redefined_before_consumer =
            Self::first_output_redefinition_in_block(block, op_idx, output).is_some();
        let consumer_dominates_def = self.dom_tree.dominates(consumer_block_idx, def_block_idx);
        let consumer_postdominates_def = self
            .cfg_facts
            .postdominators()
            .postdominators()
            .get(&def_block_idx)
            .is_some_and(|set| set.contains(&consumer_block_idx));
        let relation = if consumer_is_multiequal {
            CrossBlockConsumerRelation::MergePhiConsumer
        } else if consumer_dominates_def && !consumer_postdominates_def {
            CrossBlockConsumerRelation::LoopBackedge
        } else if immediate_successor && !consumer_is_join {
            CrossBlockConsumerRelation::SuccessorBlock
        } else if consumer_is_join {
            CrossBlockConsumerRelation::JoinBlock
        } else if consumer_postdominates_def {
            CrossBlockConsumerRelation::PostDominatorBlock
        } else if immediate_successor {
            CrossBlockConsumerRelation::SuccessorBlock
        } else if self
            .analysis
            .address_to_index
            .contains_key(&consumer_block_addr)
        {
            CrossBlockConsumerRelation::OrdinaryDataConsumer
        } else {
            CrossBlockConsumerRelation::UnreachableOrUnclassified
        };
        Some((
            Some(consumer_block_addr),
            Some(consumer_op_seq),
            CrossBlockConsumerProvenance {
                relation,
                consumer_opcode: Some(consumer_op.opcode),
                consumer_is_multiequal,
                immediate_successor,
                consumer_is_join,
                redefined_before_consumer,
                def_successor_count: self.successors.get(def_block_idx).map_or(0, Vec::len),
                consumer_predecessor_count,
            },
        ))
    }

    pub(in super::super) fn describe_cross_block_replacement_proof(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<CrossBlockReplacementProof> {
        let (_, _, provenance) =
            self.describe_cross_block_consumer_provenance(block, op_idx, output)?;
        let def_block_idx = self.block_position(block)?;
        let (consumer_block_addr, _, _) =
            self.first_output_use_site_outside_block(block.start_address, op_idx, output)?;
        let consumer_block_idx = self
            .analysis
            .address_to_index
            .get(&consumer_block_addr)
            .copied()?;
        let dominates_consumer = self.dom_tree.dominates(def_block_idx, consumer_block_idx);
        let rhs_low_cost = Self::expr_is_low_cost_builder_inline_candidate(rhs);
        let preserve_materialization = Self::should_preserve_materialized_expr(rhs);
        let no_redefinition_before_consumer =
            Self::first_output_redefinition_in_block(block, op_idx, output).is_none();
        let narrow_candidate = matches!(
            provenance.relation,
            CrossBlockConsumerRelation::SuccessorBlock
                | CrossBlockConsumerRelation::PostDominatorBlock
                | CrossBlockConsumerRelation::OrdinaryDataConsumer
        ) && provenance.def_successor_count == 1
            && !provenance.consumer_is_multiequal
            && rhs_low_cost
            && !preserve_materialization
            && no_redefinition_before_consumer
            && dominates_consumer;
        Some(CrossBlockReplacementProof {
            relation: provenance.relation,
            dominates_consumer,
            rhs_low_cost,
            preserve_materialization,
            no_redefinition_before_consumer,
            merge_phi: provenance.consumer_is_multiequal,
            def_successor_count: provenance.def_successor_count,
            consumer_predecessor_count: provenance.consumer_predecessor_count,
            narrow_candidate,
            consumer_opcode: provenance.consumer_opcode,
        })
    }

    pub(in super::super) fn describe_cross_block_redefinition_detail(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        consumer_block_addr: Option<u64>,
    ) -> Option<CrossBlockRedefinitionDetail> {
        let def_block_idx = self.block_position(block)?;
        let consumer_block_addr = consumer_block_addr?;
        let consumer_block_idx = self
            .analysis
            .address_to_index
            .get(&consumer_block_addr)
            .copied()?;
        let consumer_block = self.pcode.blocks.get(consumer_block_idx)?;
        let (consumer_idx, consumer_op) =
            consumer_block
                .ops
                .iter()
                .enumerate()
                .find(|(_, candidate)| {
                    candidate
                        .inputs
                        .iter()
                        .any(|input| VarnodeKey::from(input) == VarnodeKey::from(output))
                })?;
        let consumer_relation = self
            .describe_cross_block_consumer_provenance(block, op_idx, output)
            .map(|(_, _, provenance)| provenance.relation)
            .unwrap_or(CrossBlockConsumerRelation::UnreachableOrUnclassified);

        let terminator_idx = self.block_terminator_index(block);

        if let Some((redef_idx, redef_op)) =
            Self::first_output_redefinition_in_block(block, op_idx, output)
        {
            return Some(CrossBlockRedefinitionDetail {
                relation: CrossBlockRedefinitionRelation::RedefinedInDefBlockAfterDef,
                redef_block_addr: block.start_address,
                redef_op_idx: redef_idx,
                redef_op_seq: redef_op.seq_num,
                redef_opcode: redef_op.opcode,
                redef_rhs_kind: Self::classify_same_block_overwrite_rhs_kind(redef_op.opcode),
                overwrite_shape: Self::classify_same_block_overwrite_shape(
                    consumer_relation,
                    redef_idx,
                    redef_op.opcode,
                    terminator_idx,
                ),
                def_to_redef_gap: redef_idx.saturating_sub(op_idx),
                redef_to_terminator_gap: terminator_idx.map(|term| term.saturating_sub(redef_idx)),
            });
        }

        if let Some((redef_idx, redef_op)) =
            Self::first_output_redefinition_in_block_from(consumer_block, 0, output)
        {
            if redef_idx < consumer_idx {
                return Some(CrossBlockRedefinitionDetail {
                    relation: CrossBlockRedefinitionRelation::RedefinedInConsumerBlockBeforeUse,
                    redef_block_addr: consumer_block.start_address,
                    redef_op_idx: redef_idx,
                    redef_op_seq: redef_op.seq_num,
                    redef_opcode: redef_op.opcode,
                    redef_rhs_kind: Self::classify_same_block_overwrite_rhs_kind(redef_op.opcode),
                    overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                    def_to_redef_gap: redef_idx,
                    redef_to_terminator_gap: self
                        .block_terminator_index(consumer_block)
                        .map(|term| term.saturating_sub(redef_idx)),
                });
            }
        }

        if consumer_op.opcode == PcodeOpcode::MultiEqual {
            if let Some((pred_block_addr, redef_op_seq)) = self
                .predecessors
                .get(consumer_block_idx)
                .into_iter()
                .flat_map(|preds| preds.iter())
                .filter(|pred_idx| **pred_idx != def_block_idx)
                .find_map(|pred_idx| {
                    self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                        Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                            .map(|(_, op)| (pred_block.start_address, op.seq_num))
                    })
                })
            {
                return Some(CrossBlockRedefinitionDetail {
                    relation: CrossBlockRedefinitionRelation::PhiRedefinition,
                    redef_block_addr: pred_block_addr,
                    redef_op_idx: 0,
                    redef_op_seq,
                    redef_opcode: PcodeOpcode::MultiEqual,
                    redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                    overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                    def_to_redef_gap: 0,
                    redef_to_terminator_gap: None,
                });
            }
        }

        if self.dom_tree.dominates(consumer_block_idx, def_block_idx) {
            if let Some((redef_block_addr, redef_op_seq)) = self
                .predecessors
                .get(consumer_block_idx)
                .into_iter()
                .flat_map(|preds| preds.iter())
                .find_map(|pred_idx| {
                    self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                        Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                            .map(|(_, op)| (pred_block.start_address, op.seq_num))
                    })
                })
            {
                return Some(CrossBlockRedefinitionDetail {
                    relation: CrossBlockRedefinitionRelation::LoopCarriedRedefinition,
                    redef_block_addr,
                    redef_op_idx: 0,
                    redef_op_seq,
                    redef_opcode: PcodeOpcode::MultiEqual,
                    redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                    overwrite_shape: SameBlockOverwriteShapeKind::OverwriteAtLoopUpdate,
                    def_to_redef_gap: 0,
                    redef_to_terminator_gap: None,
                });
            }
        }

        if let Some((edge_block_addr, redef_op_seq)) = self
            .successors
            .get(def_block_idx)
            .into_iter()
            .flat_map(|succs| succs.iter())
            .filter(|succ_idx| **succ_idx != consumer_block_idx)
            .find_map(|succ_idx| {
                self.pcode.blocks.get(*succ_idx).and_then(|succ_block| {
                    Self::first_output_redefinition_in_block_from(succ_block, 0, output)
                        .map(|(_, op)| (succ_block.start_address, op.seq_num))
                })
            })
        {
            return Some(CrossBlockRedefinitionDetail {
                relation: CrossBlockRedefinitionRelation::RedefinedOnEdge,
                redef_block_addr: edge_block_addr,
                redef_op_idx: 0,
                redef_op_seq,
                redef_opcode: PcodeOpcode::Copy,
                redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                def_to_redef_gap: 0,
                redef_to_terminator_gap: None,
            });
        }

        if let Some((pred_block_addr, redef_op_seq)) = self
            .predecessors
            .get(consumer_block_idx)
            .into_iter()
            .flat_map(|preds| preds.iter())
            .filter(|pred_idx| **pred_idx != def_block_idx)
            .find_map(|pred_idx| {
                self.pcode.blocks.get(*pred_idx).and_then(|pred_block| {
                    Self::first_output_redefinition_in_block_from(pred_block, 0, output)
                        .map(|(_, op)| (pred_block.start_address, op.seq_num))
                })
            })
        {
            return Some(CrossBlockRedefinitionDetail {
                relation: CrossBlockRedefinitionRelation::RedefinedInSiblingPredecessor,
                redef_block_addr: pred_block_addr,
                redef_op_idx: 0,
                redef_op_seq,
                redef_opcode: PcodeOpcode::Copy,
                redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                def_to_redef_gap: 0,
                redef_to_terminator_gap: None,
            });
        }

        self.pcode
            .blocks
            .iter()
            .filter(|candidate| {
                candidate.start_address != block.start_address
                    && candidate.start_address != consumer_block_addr
            })
            .find_map(|candidate| {
                Self::first_output_redefinition_in_block_from(candidate, 0, output).map(
                    |(_, op)| CrossBlockRedefinitionDetail {
                        relation: CrossBlockRedefinitionRelation::UnknownRedefinition,
                        redef_block_addr: candidate.start_address,
                        redef_op_idx: 0,
                        redef_op_seq: op.seq_num,
                        redef_opcode: op.opcode,
                        redef_rhs_kind: SameBlockOverwriteRhsKind::Unknown,
                        overwrite_shape: SameBlockOverwriteShapeKind::OverwriteUnknown,
                        def_to_redef_gap: 0,
                        redef_to_terminator_gap: None,
                    },
                )
            })
    }
}
