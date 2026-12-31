//! Synthesis of explicit merge bindings and selects at merge blocks.

use super::*;
use fission_midend_core::ir::SsaOpSite;

impl<'a> PreviewBuilder<'a> {
    /// The bindings (and the conditional-loop-exit accumulator bindings under
    /// them) are emitted at the head of the merge block, while their incoming
    /// values and select conditions are lowered at the predecessors' sites:
    /// the join-web check places them at the merge (op 0).
    pub(in super::super) fn synthesize_explicit_merge_bindings_for_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        let site = LoweringSite {
            block_idx: self.lowering_block_index(block),
            op_idx: 0,
        };
        self.with_join_web_pin(site, |this| {
            this.synthesize_explicit_merge_bindings_unpinned(block)
        })
    }

    fn synthesize_explicit_merge_bindings_unpinned(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        let block_idx = self.lowering_block_index(block);
        let Some(predecessor_idxs) = self.predecessors.get(block_idx).cloned() else {
            return Ok(Vec::new());
        };
        let diag = preview_builder_diag_enabled();
        let stage_started = diag.then(std::time::Instant::now);
        self.ensure_conditional_loop_exit_accumulator_bindings_for_block(&predecessor_idxs)?;
        if let Some(started) = stage_started {
            eprintln!(
                "[DIAG] merge synthesis accumulator proof: block={} predecessors={} elapsed_ms={:.3}",
                block_idx,
                predecessor_idxs.len(),
                started.elapsed().as_secs_f64() * 1000.0
            );
        }
        let allow_fallback_intrinsic = Self::explicit_merge_binding_enabled();

        struct PendingMergeBinding {
            output: Varnode,
            predecessor_blocks: Vec<u64>,
            incoming_value_kinds: Vec<MergeBindingCandidateIncomingKind>,
            incoming_values: Vec<String>,
            rhs_kind: DisallowedSingleConsumerRhsKind,
            incoming_by_pred: HashMap<u64, PreHirExpr>,
        }

        let scan_started = diag.then(std::time::Instant::now);
        let mut lowered_candidate_count = 0usize;
        let mut pending: HashMap<VarnodeKey, PendingMergeBinding> = HashMap::default();
        // Avoid recomputing `collect_join_incoming_values(block_idx, output)`
        // multiple times per candidate op across the predecessors.
        let mut join_cache: HashMap<
            VarnodeKey,
            Option<(
                Vec<u64>,
                Vec<String>,
                usize,
                bool,
                bool,
                usize,
                BTreeSet<MergeBindingCandidateIncomingKind>,
            )>,
        > = HashMap::default();
        let has_binary_preds = predecessor_idxs.len() == 2;
        for pred_idx in predecessor_idxs {
            let Some(pred_block) = self.pcode.blocks.get(pred_idx) else {
                continue;
            };
            for (op_idx, op) in pred_block.ops.iter().enumerate() {
                let Some(output) = &op.output else {
                    continue;
                };
                // A write after a conditional jump inside the block (a cmov)
                // reaches the merge on one of the block's two edges only.
                if pred_block.ops[..op_idx]
                    .iter()
                    .any(|earlier| earlier.opcode == PcodeOpcode::CBranch)
                {
                    continue;
                }
                // The plan already carries every write reaching this merge
                // under one name; a select rebuilt from two of them would be
                // a second, unsynchronized copy of the same value.
                if self.ssa_emission_owns(output) {
                    continue;
                }
                // A global merges in memory. A select standing for it is a copy
                // that a call or a store through a pointer leaves behind.
                if self.output_is_mapped_global_memory(output) {
                    continue;
                }
                if !matches!(
                    Self::classify_merge_binding_candidate_incoming_kind(op),
                    MergeBindingCandidateIncomingKind::VarOrConst
                        | MergeBindingCandidateIncomingKind::Arithmetic
                ) {
                    continue;
                }
                let Some((consumer_block_idx, consumer_block_addr, consumer_op_idx, _)) =
                    self.first_output_use_site_outside_block_by_index(pred_idx, op_idx, output)
                else {
                    continue;
                };
                if consumer_block_idx != block_idx {
                    continue;
                }
                lowered_candidate_count += 1;
                // Preserve exact lowering order/side effects (`lower_varnode` can
                // seed passthrough register bindings) even when the candidate
                // fails the structural join filters below.
                let Some(rhs) = self.with_lowering_site(
                    LoweringSite {
                        block_idx: pred_idx,
                        op_idx,
                    },
                    |this| this.try_lower_materialized_output_rhs(pred_block.start_address, op),
                )?
                else {
                    continue;
                };
                let rhs =
                    self.prefer_materialized_self_update_var(pred_block, op_idx, op, output, rhs);
                if !has_binary_preds || consumer_block_addr != block.start_address {
                    continue;
                }
                let Some(consumer_op) = block.ops.get(consumer_op_idx) else {
                    continue;
                };
                if consumer_op.opcode == PcodeOpcode::MultiEqual {
                    continue;
                }
                let key = VarnodeKey::from(output);
                if block.ops[..consumer_op_idx].iter().any(|candidate| {
                    candidate
                        .output
                        .as_ref()
                        .is_some_and(|out| Self::varnode_matches_key(out, &key))
                }) {
                    continue;
                }
                let matched_inputs = consumer_op
                    .inputs
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, input)| {
                        Self::varnode_matches_key(input, &key).then_some(idx)
                    })
                    .collect::<Vec<_>>();
                let consumer_kind =
                    Self::classify_disallowed_single_consumer_kind(consumer_op, &matched_inputs);
                if !matches!(
                    consumer_kind,
                    DisallowedSingleConsumerConsumerKind::OtherData
                        | DisallowedSingleConsumerConsumerKind::StoreValue
                ) {
                    continue;
                }

                let join_info = join_cache
                    .entry(key.clone())
                    .or_insert_with(|| self.collect_join_incoming_values(block_idx, output));
                let Some((
                    predecessor_blocks,
                    incoming_values,
                    incoming_value_count,
                    _values_same_across_preds,
                    _has_conflicting_incoming,
                    distinct_incoming_value_count,
                    incoming_value_kinds,
                )) = join_info.as_ref()
                else {
                    continue;
                };
                if predecessor_blocks.len() != 2 {
                    continue;
                }
                let missing_incoming_count = predecessor_blocks
                    .len()
                    .saturating_sub(*incoming_value_count);
                if missing_incoming_count > 0 {
                    continue;
                }
                let conflicting_incoming_count = distinct_incoming_value_count.saturating_sub(1);
                if conflicting_incoming_count != 1 {
                    continue;
                }
                if !incoming_value_kinds.iter().all(|kind| {
                    matches!(
                        kind,
                        MergeBindingCandidateIncomingKind::VarOrConst
                            | MergeBindingCandidateIncomingKind::Arithmetic
                    )
                }) {
                    continue;
                }
                let result = Self::classify_merge_binding_candidate_result(
                    missing_incoming_count,
                    conflicting_incoming_count,
                    incoming_value_kinds,
                    consumer_kind,
                );
                if !matches!(result, MergeBindingCandidateResult::PhiLikeBindingCandidate) {
                    continue;
                }
                let site = SsaOpSite {
                    block: pred_idx as u32,
                    op: op_idx as u32,
                };
                let Some(rhs) = self.value_read_at_merge(site, (pred_idx, block_idx), op, rhs)
                else {
                    continue;
                };
                let rhs_kind = Self::classify_disallowed_single_consumer_rhs_kind(&rhs);
                let entry = pending.entry(key).or_insert_with(|| PendingMergeBinding {
                    output: output.clone(),
                    predecessor_blocks: predecessor_blocks.clone(),
                    incoming_value_kinds: incoming_value_kinds.iter().copied().collect(),
                    incoming_values: incoming_values.clone(),
                    rhs_kind,
                    incoming_by_pred: HashMap::default(),
                });
                entry.incoming_by_pred.insert(pred_block.start_address, rhs);
            }
        }
        if let Some(started) = scan_started {
            eprintln!(
                "[DIAG] merge synthesis explicit scan: block={} candidates={} pending={} elapsed_ms={:.3}",
                block_idx,
                lowered_candidate_count,
                pending.len(),
                started.elapsed().as_secs_f64() * 1000.0
            );
        }

        // The scan above only ever finds a candidate when a predecessor
        // happens to contain a directly-scannable producer op whose first
        // cross-block use lands exactly here -- it can't see a value
        // flowing in through a longer chain, and it silently produces
        // nothing at all when even one of the (assumed exactly two)
        // predecessors doesn't have one. `scalar_ssa` already placed a
        // real, dominance-frontier-correct phi for every storage that's
        // live across this merge, independent of how deep any
        // predecessor's own definition chain runs. But "live across this
        // merge" is a much weaker condition than the scan's own
        // `consumer_block_idx == block_idx` gate -- a phi exists here for
        // any storage merely passing *through* this block on its way to a
        // later use (e.g. feeding a further phi downstream), and eagerly
        // materializing a binding for one of those duplicates whatever the
        // real control-flow branches already compute, rather than filling
        // a genuine gap (confirmed the hard way: an earlier version of this
        // fix without `varnode_merged_for_reads_in_block` synthesized a
        // redundant `uVarN = cond ? a : b` alongside branches that already
        // computed the same value, on real corpus functions). Require a
        // *real* use of the phi's own output within this exact block --
        // the same "first use lands here" bar the scan itself already
        // clears -- before ever treating it as a synthesis candidate.
        //
        // `resolve_ssa_value_to_expr` additionally excludes any operand
        // whose defining op sits inside a loop body -- see its own doc
        // comment for why: a value redefined every iteration means "the
        // op that defines this SSA value" is only a *one-iteration* delta,
        // not the value actually reaching the merge block, wherever that
        // merge sits relative to the loop (confirmed on `___chkstk_ms` in
        // the dev corpus, where the merge block itself was NOT the loop
        // header -- it was the join *after* the whole if-guarded loop --
        // so gating on "is this merge block a loop head" alone missed it;
        // the real invariant has to live at the operand, not the merge
        // site).
        if let Some(phis) = self.scalar_ssa.phis.get(&(block_idx as u32)).cloned() {
            for phi in &phis {
                if self.ssa_emission.storages.contains(&phi.storage) {
                    continue;
                }
                let Some(varnode) = self.varnode_merged_for_reads_in_block(block_idx, phi) else {
                    continue;
                };
                if self.output_is_mapped_global_memory(&varnode) {
                    continue;
                }
                let key = VarnodeKey::from(&varnode);
                let scan_result_is_usable = pending.get(&key).is_some_and(|entry| {
                    entry.predecessor_blocks.len() == 2
                        && entry
                            .predecessor_blocks
                            .iter()
                            .all(|pred| entry.incoming_by_pred.contains_key(pred))
                });
                if scan_result_is_usable {
                    continue;
                }
                let Some((predecessor_blocks, incoming_by_pred)) =
                    self.resolve_ssa_phi_incoming_by_pred(phi, &varnode, block_idx)
                else {
                    continue;
                };
                pending.insert(
                    key,
                    PendingMergeBinding {
                        output: varnode,
                        predecessor_blocks,
                        incoming_value_kinds: Vec::new(),
                        incoming_values: vec!["<scalar_ssa phi>".to_string()],
                        rhs_kind: DisallowedSingleConsumerRhsKind::Other,
                        incoming_by_pred,
                    },
                );
            }
        }

        let mut entries = pending.into_iter().collect::<Vec<_>>();
        entries.sort_by_key(|(key, _)| (key.space_id, key.offset, key.size));

        let mut stmts = Vec::new();
        for (_key, pending) in entries {
            if pending.predecessor_blocks.len() != 2
                || !pending
                    .predecessor_blocks
                    .iter()
                    .all(|pred| pending.incoming_by_pred.contains_key(pred))
            {
                continue;
            }
            // Nothing reads the merged value: a binding for it only adds reads of
            // what the two ways in computed.
            if !self.is_observed_from_block_head(block_idx, &pending.output) {
                continue;
            }
            let args = pending
                .predecessor_blocks
                .iter()
                .filter_map(|pred| pending.incoming_by_pred.get(pred).cloned())
                .collect::<Vec<_>>();
            if args.len() != 2 {
                continue;
            }
            let select_rhs = self.synthesize_explicit_merge_select(
                block_idx,
                &pending.predecessor_blocks,
                &pending.incoming_by_pred,
                &pending.output,
            );
            if select_rhs.is_none() && !allow_fallback_intrinsic {
                continue;
            }
            let binding = self.ensure_explicit_merge_binding_for_block(block_idx, &pending.output);
            self.trace_explicit_merge_binding_trial(
                block.start_address,
                &pending.output,
                &pending.predecessor_blocks,
                &pending.incoming_values,
                &pending.incoming_value_kinds,
                pending.rhs_kind,
                &binding.name,
                true,
                ExplicitMergeBindingTrialReason::PhiLikeBindingMaterialized,
            );
            self.telemetry
                .materialization
                .replacement_plan_merge_binding_count += 1;
            stmts.push(PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(binding.name),
                rhs: select_rhs.unwrap_or_else(|| PreHirExpr::Call {
                    origin: None,
                    target: "__fission_merge2".to_string(),
                    args,
                    ty: type_from_size(pending.output.size, false),
                }),
            });
        }

        Ok(stmts)
    }

    fn ensure_conditional_loop_exit_accumulator_bindings_for_block(
        &mut self,
        predecessor_idxs: &[usize],
    ) -> Result<(), MlilPreviewError> {
        let pcode = self.pcode;
        let predecessor_blocks = predecessor_idxs
            .iter()
            .filter_map(|pred_idx| pcode.blocks.get(*pred_idx))
            .collect::<Vec<_>>();
        for pred_block in predecessor_blocks {
            for (op_idx, op) in pred_block.ops.iter().enumerate() {
                let Some(output) = op.output.as_ref() else {
                    continue;
                };
                if output.size != self.options.pointer_size
                    || !self.is_conditional_loop_exit_accumulator_site_candidate(
                        pred_block, op_idx, output,
                    )
                {
                    continue;
                }
                let Some(rhs) = self.with_lowering_site(
                    LoweringSite {
                        block_idx: self.lowering_block_index(pred_block),
                        op_idx,
                    },
                    |this| this.try_lower_materialized_output_rhs(pred_block.start_address, op),
                )?
                else {
                    continue;
                };
                let _ = self.merge_binding_name_for_conditional_loop_exit_accumulator(
                    pred_block, op_idx, output, &rhs,
                );
            }
        }
        Ok(())
    }

    /// What a binding for `phi` has to hold for the operations of `block_idx`
    /// that read it, or `None` when none does -- the same "first use lands
    /// here" bar the ad hoc predecessor-op scan in
    /// `synthesize_explicit_merge_bindings_for_block` already requires of its
    /// own candidates (`consumer_block_idx == block_idx`). A phi existing at
    /// `block_idx` only proves the storage is live *across* this merge, not
    /// that anything in this specific block reads it -- synthesizing a binding
    /// for the former is unsound: see the doc comment at the phi loop's call
    /// site for the corpus regression this gate exists to prevent.
    ///
    /// SSA cuts a register into the pieces its accesses use: one read of `w0`
    /// gives `x0` a phi for each of its halves. An operation that reads all of
    /// `x0` needs both, and a binding for the low one would be read as a
    /// zero-extended `w0`. Such a read takes the whole register when its pieces
    /// merge the same definitions. Otherwise no select of two definitions is
    /// the value it reads.
    pub(super) fn varnode_merged_for_reads_in_block(
        &self,
        block_idx: usize,
        phi: &NirPhiNode,
    ) -> Option<Varnode> {
        let block = u32::try_from(block_idx).ok()?;
        let first_use_in = |block| SsaUseSite {
            block,
            op: 0,
            input: 0,
        };
        let uses = first_use_in(block)..first_use_in(block.checked_add(1)?);
        let ops = &self.pcode.blocks.get(block_idx)?.ops;
        let mut merged = Varnode {
            space_id: phi.storage.space_id,
            offset: phi.storage.offset,
            size: phi.storage.size,
            is_constant: false,
            constant_val: 0,
        };
        let piece_key = VarnodeKey::from(&merged);
        let mut is_read = false;
        for (site, pieces) in self.scalar_ssa.operation_inputs.range(uses) {
            if !pieces.iter().any(|piece| piece.value == phi.output) {
                continue;
            }
            is_read = true;
            let read = ops.get(site.op as usize)?.inputs.get(site.input as usize)?;
            if read.size <= merged.size {
                continue;
            }
            if pieces
                .iter()
                .all(|piece| self.merges_the_definitions_of(block, phi, piece.value))
            {
                merged = read.clone();
            } else if self.register_key_zero_extends(&piece_key, &VarnodeKey::from(read)) {
                return None;
            }
        }
        is_read.then_some(merged)
    }

    /// Whether `value` merges at `block` what the same operations define as
    /// `phi` does, on the same edges.
    fn merges_the_definitions_of(&self, block: u32, phi: &NirPhiNode, value: SsaValueId) -> bool {
        let definition = |value: SsaValueId| {
            let value = self.scalar_ssa.values.get(value.0 as usize)?;
            match value.definition {
                SsaValueDefinition::Operation(site) => Some(site),
                _ => None,
            }
        };
        let merged_here = self.scalar_ssa.phis.get(&block);
        value == phi.output
            || merged_here
                .and_then(|phis| phis.iter().find(|other| other.output == value))
                .is_some_and(|other| {
                    phi.operands.iter().all(|operand| {
                        let site = definition(operand.value);
                        site.is_some()
                            && other.operands.iter().any(|sibling| {
                                sibling.predecessor == operand.predecessor
                                    && definition(sibling.value) == site
                            })
                    })
                })
    }

    /// Resolve every operand of a scalar-SSA phi into the same
    /// `(predecessor start address -> PreHirExpr)` shape the ad hoc scan in
    /// `synthesize_explicit_merge_bindings_for_block` builds for its own
    /// candidates, using the SSA congruence facts as ground truth instead of
    /// "did I happen to find a producer op with a directly visible
    /// cross-block use." `None` if any single operand can't be resolved
    /// (see `resolve_ssa_value_to_expr`) -- a partial phi is not a safe
    /// substitute for the scan's own best-effort result, so this only ever
    /// adds a binding the scan didn't already provide, never removes one.
    /// Each expression, assigned to a variable of `merged`'s width, is the
    /// value `merged` has on that edge.
    fn resolve_ssa_phi_incoming_by_pred(
        &mut self,
        phi: &NirPhiNode,
        merged: &Varnode,
        merge_block_idx: usize,
    ) -> Option<(Vec<u64>, HashMap<u64, PreHirExpr>)> {
        let mut predecessor_blocks = Vec::with_capacity(phi.operands.len());
        let mut incoming_by_pred = HashMap::default();
        for operand in &phi.operands {
            if operand.predecessor == fission_midend_core::ir::SSA_ENTRY_PREDECESSOR {
                return None;
            }
            let pred_addr = self
                .pcode
                .blocks
                .get(operand.predecessor as usize)?
                .start_address;
            if !self.definition_ends_low_with(operand.value, merged) {
                return None;
            }
            let edge = (operand.predecessor as usize, merge_block_idx);
            let expr = self.resolve_ssa_value_to_expr(operand.value, edge)?;
            predecessor_blocks.push(pred_addr);
            incoming_by_pred.insert(pred_addr, expr);
        }
        Some((predecessor_blocks, incoming_by_pred))
    }

    /// Whether assigning all that the operation defining `value` writes to a
    /// variable of `merged`'s width leaves `merged` in it.
    pub(super) fn definition_ends_low_with(&self, value: SsaValueId, merged: &Varnode) -> bool {
        let definition = self.scalar_ssa.values.get(value.0 as usize);
        let Some(SsaValueDefinition::Operation(site)) = definition.map(|value| value.definition)
        else {
            return false;
        };
        let block = self.pcode.blocks.get(site.block as usize);
        let op = block.and_then(|block| block.ops.get(site.op as usize));
        let low_end = |varnode: &Varnode| match self.options.is_big_endian {
            true => varnode.offset + u64::from(varnode.size),
            false => varnode.offset,
        };
        op.and_then(|op| op.output.as_ref()).is_some_and(|written| {
            written.size >= merged.size && low_end(written) == low_end(merged)
        })
    }

    /// Resolve an SSA value to a `PreHirExpr` by walking to its defining
    /// p-code operation and lowering it the same way the ad hoc
    /// predecessor-op scan already does for its own candidates. Declines
    /// (`None`) rather than guessing for three cases:
    ///
    /// - The defining op sits inside a natural loop body that does *not*
    ///   also contain `merge_block_idx`. "The op that defines this SSA
    ///   value" is only a *one-iteration* delta relative to whatever the
    ///   value was on entry to that iteration -- resolving it as a flat
    ///   expression and evaluating it once at a merge point outside the
    ///   loop silently drops every iteration but the last (confirmed on
    ///   `___chkstk_ms` in the dev corpus: a synthesized
    ///   `eax < 4096 ? iVar4 : ptr - 1024` applied the loop latch's
    ///   one-iteration decrement as if the loop could only ever run once,
    ///   producing a wrong pointer for any stack probe spanning more than
    ///   one 4KiB page). When the merge block is *inside* the same loop
    ///   (an if/else joining back within one iteration), the defining op
    ///   still only runs once per pass through the merge, so that case
    ///   stays allowed. Loop-carried values crossing an iteration boundary
    ///   are already handled correctly elsewhere, by the
    ///   `loop_carried_lhs_name`-style heuristics in `materialize/mod.rs`
    ///   that reuse a name across iterations instead of trying to
    ///   precompute a closed-form merged value.
    /// - A value whose definition is itself another phi (would need a
    ///   correctly-ordered recursive materialization this pass doesn't
    ///   attempt -- the defining block may not have had its own merge
    ///   bindings synthesized yet, depending on lowering order).
    /// - A function-entry value (`Input`, ambiguous between "a genuine
    ///   calling-convention parameter" and "just the first read of a
    ///   caller-saved scratch register" without deeper integration than
    ///   this fix adds).
    ///
    /// All three fall back to whatever the existing ad hoc scan already
    /// produces (or doesn't) for that storage, unchanged.
    pub(in crate::midend::builder) fn resolve_ssa_value_to_expr(
        &mut self,
        value_id: SsaValueId,
        edge: (usize, usize),
    ) -> Option<PreHirExpr> {
        let (_, merge_block_idx) = edge;
        let value = self.scalar_ssa.values.get(value_id.0 as usize)?.clone();
        let SsaValueDefinition::Operation(site) = value.definition else {
            return None;
        };
        let defining_block = site.block as usize;
        let crosses_loop_iteration_boundary = self.loop_bodies.iter().any(|loop_body| {
            loop_body.body.contains(&defining_block) && !loop_body.body.contains(&merge_block_idx)
        });
        if crosses_loop_iteration_boundary {
            return None;
        }
        let block = self.pcode.blocks.get(site.block as usize)?;
        let block_addr = block.start_address;
        let op = block.ops.get(site.op as usize)?.clone();
        // A conditional jump earlier in the block (a cmov's skip branch) means
        // this definition runs on only one of the block's edges into the
        // merge; the other edge carries whatever the register held before.
        // One value per predecessor cannot name both.
        if block.ops[..site.op as usize]
            .iter()
            .any(|earlier| earlier.opcode == PcodeOpcode::CBranch)
        {
            return None;
        }
        if let Some(output) = op.output.as_ref()
            && (((site.op as usize + 1)..block.ops.len())
                .any(|idx| self.op_clobbers_return_register_definition(block, idx, output))
                || self
                    .prove_definition_reaches_block_entry(
                        site.block as usize,
                        site.op as usize,
                        output,
                        merge_block_idx,
                    )
                    .is_none())
        {
            return None;
        }
        let rhs = self
            .with_lowering_site(
                LoweringSite {
                    block_idx: site.block as usize,
                    op_idx: site.op as usize,
                },
                |this| this.try_lower_materialized_output_rhs(block_addr, &op),
            )
            .ok()
            .flatten()?;
        let Some(output) = op.output.as_ref() else {
            return Some(rhs);
        };
        let rhs =
            self.prefer_materialized_self_update_var(block, site.op as usize, &op, output, rhs);
        self.value_read_at_merge(site, edge, &op, rhs)
    }

    /// `rhs`, the value of the write at `site`, as a binding at the head of a
    /// merge can read it when the merge is entered through `edge`.
    ///
    /// The binding is assigned after everything on the way to the merge has
    /// run. Where some of that assigns a variable `rhs` reads
    /// (`b = c + 1; c = c - a`), computing `rhs` again uses the new value; the
    /// variable the write itself assigned still holds the right one.
    fn value_read_at_merge(
        &mut self,
        site: SsaOpSite,
        edge: (usize, usize),
        op: &PcodeOp,
        rhs: PreHirExpr,
    ) -> Option<PreHirExpr> {
        let read = Self::variables_read_by(&rhs);
        if read.is_empty() || !self.assigned_on_the_way(site, edge, &read) {
            return Some(rhs);
        }
        let name = self.name_kept_for_definition(site.block as usize, op, true);
        if let Some(name) = &name {
            let own = HashSet::from_iter([name.clone()]);
            if !self.assigned_on_the_way(site, edge, &own) {
                return Some(PreHirExpr::Var(name.clone()));
            }
        }
        // An arm lowered without a variable for the value never assigns one: a
        // merge left without a binding would read a register no arm writes.
        let refused =
            name.is_some() && self.assigned_on_the_way(site, edge, &self.parameters_among(read));
        (!refused).then_some(rhs)
    }

    /// Whether a write that can run after the one at `site`, on a way into the
    /// merge through `edge`, assigns one of `variables`. A block that only
    /// leads to the merge's other edges is on none.
    fn assigned_on_the_way(
        &mut self,
        site: SsaOpSite,
        (predecessor, merge): (usize, usize),
        variables: &HashSet<String>,
    ) -> bool {
        let defining = site.block as usize;
        if self.assigns_one_of(defining, site.op as usize + 1..usize::MAX, variables) {
            return true;
        }
        if defining == predecessor {
            return false;
        }
        let ends = [defining, merge];
        let after = Self::blocks_reached(&self.successors, defining, ends);
        let mut before = Self::blocks_reached(&self.predecessors, predecessor, ends);
        before.insert(predecessor);
        after
            .into_iter()
            .filter(|block| before.contains(block))
            .any(|block| self.assigns_one_of(block, 0..usize::MAX, variables))
    }

    /// The blocks `edges` lead to from `start` without entering `ends`.
    fn blocks_reached(edges: &[Vec<usize>], start: usize, ends: [usize; 2]) -> BTreeSet<usize> {
        let mut reached = BTreeSet::new();
        let mut pending = vec![start];
        while let Some(block) = pending.pop() {
            for &next in edges.get(block).into_iter().flatten() {
                if !ends.contains(&next) && reached.insert(next) {
                    pending.push(next);
                }
            }
        }
        reached
    }

    /// If `block` already materialized `op` in place into a binding that `rhs`
    /// itself reads (e.g. `x = x - 1`), a merge block observes the post-update
    /// value in that binding; re-evaluating `rhs` applies the update twice.
    fn prefer_materialized_self_update_var(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
        rhs: PreHirExpr,
    ) -> PreHirExpr {
        let Some(lhs_name) = self
            .materialized_vns
            .get(&MaterializedVarnodeKey::new(output, op))
        else {
            return rhs;
        };
        let mut read_vars = HashSet::default();
        Self::collect_var_names_in_expr(&rhs, &mut read_vars);
        if !read_vars.contains(lhs_name) {
            return rhs;
        }
        let overwritten_later = block.ops[op_idx + 1..].iter().any(|later| {
            later.output.as_ref().is_some_and(|later_out| {
                self.materialized_vns
                    .get(&MaterializedVarnodeKey::new(later_out, later))
                    .is_some_and(|name| name == lhs_name)
            })
        });
        if overwritten_later {
            rhs
        } else {
            PreHirExpr::Var(lhs_name.clone())
        }
    }

    /// Whether the merge of `arms` in `output` must not select on `cond`, which
    /// was computed before the arms in `after` ran: they assign a variable it
    /// reads. Without the select the merge reads the variable the arms assign,
    /// so the select stays where they are known to share none. Where that is
    /// not decided, only a parameter's update is reason enough to give it up:
    /// guarded writes make those in place.
    fn condition_is_stale_at_merge(
        &mut self,
        cond: &PreHirExpr,
        output: &Varnode,
        arms: [usize; 2],
        after: &[usize],
    ) -> bool {
        let read = Self::variables_read_by(cond);
        if !self.one_of_them_assigns(after, &read) {
            return false;
        }
        match self.arms_share_a_variable(output, arms) {
            Some(shared) => shared,
            None => self.one_of_them_assigns(after, &self.parameters_among(read)),
        }
    }

    fn one_of_them_assigns(&mut self, blocks: &[usize], variables: &HashSet<String>) -> bool {
        !variables.is_empty()
            && blocks
                .iter()
                .any(|&block| self.assigns_one_of(block, 0..usize::MAX, variables))
    }

    /// Whether one variable holds what the two arms leave in `output`: their
    /// last writes of it went to the same one. `None` where that is not decided:
    /// an arm that is not lowered yet takes the name of what reads it, and a
    /// read of the merge makes a zero the initial value of the variable the
    /// other arm assigns.
    pub(super) fn arms_share_a_variable(&self, output: &Varnode, arms: [usize; 2]) -> Option<bool> {
        let mut assigned = Vec::new();
        let mut undecided = false;
        for arm in arms {
            let block = self.pcode.blocks.get(arm)?;
            let end = self
                .block_terminator_index(block)
                .unwrap_or(block.ops.len());
            let (_, op) = self.last_register_redefinition_before(block, end, output)?;
            if self.register_redefinition_is_zero(block, end, op) {
                return None;
            }
            let key = op
                .output
                .as_ref()
                .map(|written| MaterializedVarnodeKey::new(written, op));
            match key.and_then(|key| self.materialized_vns.get(&key)) {
                Some(name) => assigned.push(name),
                None if self
                    .lowered_block_stmts_cache
                    .contains_key(&self.pcode_block_idx(arm)) =>
                {
                    return Some(false);
                }
                None => undecided = true,
            }
        }
        (!undecided).then(|| assigned.windows(2).all(|pair| pair[0] == pair[1]))
    }

    fn synthesize_explicit_merge_select(
        &mut self,
        merge_block_idx: usize,
        predecessor_blocks: &[u64],
        incoming_by_pred: &HashMap<u64, PreHirExpr>,
        output: &Varnode,
    ) -> Option<PreHirExpr> {
        if predecessor_blocks.len() != 2 {
            return None;
        }
        let merge_target = self.block_target_key(merge_block_idx);
        let ty = type_from_size(output.size, false);

        // Case 1: One of the direct predecessors has the CBranch
        for pred_addr in predecessor_blocks {
            let pred_idx = *self.address_to_index.get(pred_addr)?;
            let other_addr = predecessor_blocks
                .iter()
                .copied()
                .find(|candidate| candidate != pred_addr)?;
            let other_idx = *self.address_to_index.get(&other_addr)?;
            let other_target = self.block_target_key(other_idx);
            let false_target = self.pcode_fallthrough_address(pred_idx)?;
            if let Some((true_target, cond)) = self.lower_cbranch_condition_for_block(pred_idx) {
                let true_expr = if true_target == merge_target {
                    incoming_by_pred.get(pred_addr)?.clone()
                } else if true_target == other_target {
                    incoming_by_pred.get(&other_addr)?.clone()
                } else {
                    continue;
                };
                let else_expr = if false_target == merge_target {
                    incoming_by_pred.get(pred_addr)?.clone()
                } else if false_target == other_target {
                    incoming_by_pred.get(&other_addr)?.clone()
                } else {
                    continue;
                };
                let arms = [pred_idx, other_idx];
                if self.condition_is_stale_at_merge(&cond, output, arms, &[other_idx]) {
                    return None;
                }
                return Some(PreHirExpr::Select {
                    cond: Box::new(cond),
                    then_expr: Box::new(true_expr),
                    else_expr: Box::new(else_expr),
                    ty,
                });
            }
        }

        // Case 2: Diamond branch (the branch is a predecessor of the two direct predecessors)
        let pred_addr_a = predecessor_blocks[0];
        let pred_addr_b = predecessor_blocks[1];
        let pred_idx_a = *self.address_to_index.get(&pred_addr_a)?;
        let pred_idx_b = *self.address_to_index.get(&pred_addr_b)?;

        if let Some((branch_idx, _)) =
            self.find_diamond_branch_for_predecessors(pred_idx_a, pred_idx_b)
        {
            if let Some((true_target_key, cond)) =
                self.lower_cbranch_condition_for_block(branch_idx)
            {
                let target_key_a = self.block_target_key(pred_idx_a);
                let target_key_b = self.block_target_key(pred_idx_b);
                let (true_addr, false_addr) = if true_target_key == target_key_a {
                    (pred_addr_a, pred_addr_b)
                } else if true_target_key == target_key_b {
                    (pred_addr_b, pred_addr_a)
                } else {
                    return None;
                };

                let arms = [pred_idx_a, pred_idx_b];
                if self.condition_is_stale_at_merge(&cond, output, arms, &arms) {
                    return None;
                }

                let true_expr = incoming_by_pred.get(&true_addr)?.clone();
                let false_expr = incoming_by_pred.get(&false_addr)?.clone();

                return Some(PreHirExpr::Select {
                    cond: Box::new(cond),
                    then_expr: Box::new(true_expr),
                    else_expr: Box::new(false_expr),
                    ty,
                });
            }
        }

        None
    }
}
