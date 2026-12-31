use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend) fn try_lower_intra_instruction_conditional_return(
        &mut self,
    ) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
        if !self.options.is_64bit || self.pcode.blocks.len() != 3 {
            return Ok(None);
        }
        let branch_block_idx = 0usize;
        let branch_block = &self.pcode.blocks[branch_block_idx];
        let Some(branch_term_idx) = self.block_terminator_index(branch_block) else {
            return Ok(None);
        };
        let branch_op = &branch_block.ops[branch_term_idx];
        if branch_op.opcode != PcodeOpcode::CBranch || branch_op.inputs.len() < 2 {
            return Ok(None);
        }
        // This shortcut synthesizes only the selected return value. A branch
        // or return block that also calls/stores does real work before the
        // selection; collapsing it to `cond ? a : b` drops that work.
        let has_effect = |ops: &[PcodeOp]| {
            ops.iter().any(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Store
                        | PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::CallOther
                        | PcodeOpcode::Branch
                        | PcodeOpcode::BranchInd
                        | PcodeOpcode::Return
                )
            })
        };
        if has_effect(&branch_block.ops[..branch_term_idx]) {
            return Ok(None);
        }
        let successors = self
            .successors
            .get(branch_block_idx)
            .cloned()
            .unwrap_or_default();
        if successors.len() != 2 {
            return Ok(None);
        }
        let Some(target_idx) = resolve_branch_target_index(
            self.pcode,
            &self.address_to_index,
            branch_block_idx,
            branch_op,
            &branch_op.inputs[0],
        ) else {
            return Ok(None);
        };
        let Some(copy_idx) = successors.iter().copied().find(|idx| *idx != target_idx) else {
            return Ok(None);
        };
        if target_idx >= self.pcode.blocks.len() || copy_idx >= self.pcode.blocks.len() {
            return Ok(None);
        }
        let copy_block = &self.pcode.blocks[copy_idx];
        let return_block = &self.pcode.blocks[target_idx];
        if self.successors.get(copy_idx).map(Vec::as_slice) != Some(&[target_idx][..]) {
            return Ok(None);
        }
        if copy_block.ops.len() != 1 || copy_block.ops[0].opcode != PcodeOpcode::Copy {
            return Ok(None);
        }
        let Some(copy_output) = copy_block.ops[0].output.as_ref() else {
            return Ok(None);
        };
        let Some(return_term_idx) = self.block_terminator_index(return_block) else {
            return Ok(None);
        };
        if return_block.ops[return_term_idx].opcode != PcodeOpcode::Return {
            return Ok(None);
        }
        if has_effect(&return_block.ops[..return_term_idx]) {
            return Ok(None);
        }
        if self
            .conditional_return_value_source(return_block, return_term_idx, copy_output)
            .is_none()
        {
            return Ok(None);
        }
        let Some((default_op_idx, default_vn)) =
            self.last_def_of_varnode_before(branch_block, branch_term_idx, copy_output)
        else {
            return Ok(None);
        };

        let cond = self.with_lowering_site(
            LoweringSite {
                block_idx: branch_block_idx,
                op_idx: branch_term_idx,
            },
            |this| this.lower_wrapped_varnode(&branch_op.inputs[1], &mut HashSet::default()),
        )?;
        let default_expr = self.lower_def_op_at(
            LoweringSite {
                block_idx: branch_block_idx,
                op_idx: default_op_idx,
            },
            &branch_block.ops[default_op_idx],
            &mut HashSet::default(),
        )?;
        let alt_expr = self.lower_def_op_at(
            LoweringSite {
                block_idx: copy_idx,
                op_idx: 0,
            },
            &copy_block.ops[0],
            &mut HashSet::default(),
        )?;

        Ok(Some(vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond,
                then_body: vec![PreHirStmt::Return(Some(default_expr), Default::default())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(Some(alt_expr), Default::default()),
        ]))
    }

    pub(in crate::midend) fn try_lower_conditional_tailcall_after_return(
        &mut self,
    ) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
        if !self.options.is_64bit || self.pcode.blocks.len() > 4 {
            return Ok(None);
        }
        let LoweredTerminator::Cond {
            cond,
            true_target,
            false_target: Some(false_target),
            ..
        } = self.lower_block_terminator(0)?
        else {
            return Ok(None);
        };

        let true_idx = self.address_to_index.get(&true_target).copied();
        let false_idx = self.address_to_index.get(&false_target).copied();
        let (return_on_true, return_idx, tail_idx) = match (true_idx, false_idx) {
            (Some(true_idx), Some(false_idx))
                if matches!(
                    self.lower_block_terminator(true_idx)?,
                    LoweredTerminator::Return(None, _)
                ) =>
            {
                (true, true_idx, false_idx)
            }
            (Some(true_idx), Some(false_idx))
                if matches!(
                    self.lower_block_terminator(false_idx)?,
                    LoweredTerminator::Return(None, _)
                ) =>
            {
                (false, false_idx, true_idx)
            }
            _ => return Ok(None),
        };
        let pcode = self.pcode;
        if !self
            .lower_block_stmts(&pcode.blocks[return_idx])?
            .is_empty()
        {
            return Ok(None);
        }

        let tail_block = &pcode.blocks[tail_idx];
        let mut tail_body = self.lower_block_stmts(tail_block)?;
        if tail_body.len() > 3 {
            return Ok(None);
        }
        match self.lower_block_terminator(tail_idx)? {
            LoweredTerminator::Unsupported {
                evidence,
                target_expr,
            } if matches!(
                evidence.failure_family,
                UnsupportedControlFamily::ExternalTarget
            ) =>
            {
                tail_body.push(self.emit_unsupported_control_surface(evidence, target_expr));
            }
            LoweredTerminator::Goto(target) if self.address_to_index.get(&target).is_none() => {
                tail_body.push(PreHirStmt::Goto(block_label(target)));
            }
            LoweredTerminator::Fallthrough(None) | LoweredTerminator::Return(None, _) => {}
            _ => return Ok(None),
        }
        // The tail-jump surface may already end in its own `return`.
        let ends_in_return = |stmt: &PreHirStmt| match stmt {
            PreHirStmt::Return(_, _) => true,
            PreHirStmt::Block(body) => matches!(body.last(), Some(PreHirStmt::Return(_, _))),
            _ => false,
        };
        if !tail_body.last().is_some_and(ends_in_return) {
            tail_body.push(PreHirStmt::Return(None, Default::default()));
        }

        let return_cond = if return_on_true {
            cond
        } else {
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(cond),
                ty: NirType::Bool,
            }
        };
        Ok(Some(vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: return_cond,
                then_body: vec![PreHirStmt::Return(None, Default::default())].into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Block(tail_body.into()),
        ]))
    }

    /// The instruction ending block `idx` (see `LoweredTerminator::origin`).
    pub(in crate::midend) fn block_terminator_origin(&self, idx: usize) -> StmtOrigin {
        let Some(block) = self.pcode.blocks.get(self.pcode_block_idx(idx)) else {
            return StmtOrigin::NONE;
        };
        self.block_terminator_index(block)
            .and_then(|term_idx| block.ops.get(term_idx))
            .map_or(StmtOrigin::NONE, |op| StmtOrigin::at(op.address))
    }

    pub(in crate::midend) fn lower_block_terminator(
        &mut self,
        idx: usize,
    ) -> Result<LoweredTerminator, MlilPreviewError> {
        if self.join_web.aborted.get().is_some() {
            return Err(MlilPreviewError::UnsupportedPattern(
                "join web rebuild discarded",
            ));
        }
        if let Some(cached) = self.terminator_cache.get(&idx) {
            let cached = cached.clone();
            self.replay_terminator_web_reads(idx);
            return Ok(cached);
        }
        let web_reads_before = self.join_web.web_reads;

        let pcode_idx = self.pcode_block_idx(idx);
        let block = &self.pcode.blocks[pcode_idx];
        let mut skip_terminator_cache = false;
        let mut lowered = if crate::midend::cfg::block_ends_in_proven_noreturn_call(
            block,
            self.options,
            self.binary,
            self.type_context,
        ) || fission_pcode_ir::block_cfg::block_ends_in_terminal_userop(
            self.pcode, block,
        ) {
            LoweredTerminator::Return(None, Default::default())
        } else if let Some(term_idx) = self.block_terminator_index(block) {
            let op = &block.ops[term_idx];
            self.with_lowering_site(
                LoweringSite {
                    block_idx: pcode_idx,
                    op_idx: term_idx,
                },
                |this| {
                    let mut visiting = HashSet::default();
                    match op.opcode {
                        PcodeOpcode::Return => Ok(LoweredTerminator::Return(this.lower_return_terminator(idx, block, term_idx)?, Default::default())),
                        PcodeOpcode::Branch if op.inputs.len() == 1 => {
                            if let Some(target_vn) = op.inputs.first()
                                && let Some(tail_call_expr) = this
                                    .recover_known_external_tail_call_expr(
                                        idx, block, term_idx, target_vn,
                                    )
                            {
                                let evidence = UnsupportedControlEvidence {
                                    opcode: format!("{:?}", op.opcode),
                                    source_block: Some(block.start_address),
                                    target_expr: Some(print_prehir_expr(&tail_call_expr)),
                                    successor_targets: Vec::new(),
                                    failure_family: UnsupportedControlFamily::ExternalTarget,
                                    surface: IndirectControlSurface::BranchInd,
                                    confidence: 72,
                                };
                                return Ok(LoweredTerminator::Unsupported {
                                    evidence,
                                    target_expr: Some(tail_call_expr),
                                });
                            }
                            let target_idx = op.inputs.first().and_then(|input| {
                                this.resolve_branch_target_index_with_recovery(idx, op, input)
                            });
                            if let Some(target_idx) = target_idx {
                                return Ok(LoweredTerminator::Goto(
                                    this.block_target_key(target_idx),
                                ));
                            }
                            if let Some(target_vn) = op.inputs.first() {
                                let target_expr = this
                                    .lower_wrapped_varnode(target_vn, &mut HashSet::default())
                                    .ok();
                                let succ_addrs = block
                                    .successors
                                    .iter()
                                    .filter_map(|succ_idx| {
                                        this.pcode
                                            .blocks
                                            .get(*succ_idx as usize)
                                            .map(|succ| succ.start_address)
                                    })
                                    .collect::<Vec<_>>();
                                this.debug_branch_target_resolution_failure(
                                    "terminator_branch_target_resolve_fail",
                                    idx,
                                    block.start_address,
                                    op,
                                    target_vn,
                                    &succ_addrs,
                                );

                                if let Some(fallback_target) =
                                    this.infer_unconditional_branch_successor_target(idx)
                                {
                                    return Ok(LoweredTerminator::Goto(fallback_target));
                                }

                                // If the branch target points outside the current p-code slice,
                                // degrade to explicit unsupported marker instead of aborting render.
                                if this.branch_target_address(target_vn).is_some() {
                                    let tail_call_expr = target_expr.as_ref().and_then(|expr| {
                                        this.recover_tail_call_expr_from_target_expr(
                                            idx, block, term_idx, expr,
                                        )
                                    });
                                    let evidence = if tail_call_expr.is_some() {
                                        UnsupportedControlEvidence {
                                            opcode: format!("{:?}", op.opcode),
                                            source_block: Some(block.start_address),
                                            target_expr: tail_call_expr
                                                .as_ref()
                                                .or(target_expr.as_ref())
                                                .map(print_prehir_expr),
                                            successor_targets: succ_addrs,
                                            failure_family:
                                                UnsupportedControlFamily::ExternalTarget,
                                            surface: IndirectControlSurface::BranchInd,
                                            confidence: 48,
                                        }
                                    } else {
                                        this.build_unsupported_control_evidence(
                                            op.opcode,
                                            Some(block.start_address),
                                            target_expr.as_ref(),
                                            succ_addrs,
                                            UnsupportedControlFamily::ExternalTarget,
                                            IndirectControlSurface::BranchInd,
                                            48,
                                        )
                                    };
                                    return Ok(LoweredTerminator::Unsupported {
                                        evidence,
                                        target_expr: tail_call_expr.or(target_expr),
                                    });
                                }
                            }
                            if this.options.is_data_ref_origin {
                                return Err(MlilPreviewError::NotAFunctionOrphanBlock);
                            }
                            Err(MlilPreviewError::UnsupportedCfgBranchTarget)
                        }
                        PcodeOpcode::CBranch | PcodeOpcode::Branch if op.inputs.len() >= 2 => {
                            let true_target = if let Some(true_target_idx) = this
                                .resolve_branch_target_index_with_recovery(idx, op, &op.inputs[0])
                            {
                                this.block_target_key(true_target_idx)
                            } else {
                                if let Some(target_vn) = op.inputs.first() {
                                    let target_expr = this
                                        .lower_wrapped_varnode(target_vn, &mut HashSet::default())
                                        .ok();
                                    let succ_addrs = block
                                        .successors
                                        .iter()
                                        .filter_map(|succ_idx| {
                                            this.pcode
                                                .blocks
                                                .get(*succ_idx as usize)
                                                .map(|succ| succ.start_address)
                                        })
                                        .collect::<Vec<_>>();
                                    this.debug_branch_target_resolution_failure(
                                        "terminator_cbranch_target_resolve_fail",
                                        idx,
                                        block.start_address,
                                        op,
                                        target_vn,
                                        &succ_addrs,
                                    );

                                    if let Some(fallback_target) =
                                        this.infer_cbranch_true_target_from_successors(idx)
                                    {
                                        // Keep conditional structure if CFG successors provide a unique
                                        // non-fallthrough edge even when direct target resolution fails.
                                        fallback_target
                                    } else if this.branch_target_address(target_vn).is_some() {
                                        // Same policy as Branch: keep rendering by degrading to explicit
                                        // unsupported marker when target resolution is external/unknown.
                                        let evidence = this.build_unsupported_control_evidence(
                                            op.opcode,
                                            Some(block.start_address),
                                            target_expr.as_ref(),
                                            succ_addrs,
                                            UnsupportedControlFamily::ExternalTarget,
                                            IndirectControlSurface::BranchInd,
                                            40,
                                        );
                                        return Ok(LoweredTerminator::Unsupported {
                                            evidence,
                                            target_expr,
                                        });
                                    } else {
                                        if this.options.is_data_ref_origin {
                                            return Err(MlilPreviewError::NotAFunctionOrphanBlock);
                                        }
                                        return Err(MlilPreviewError::UnsupportedCfgBranchTarget);
                                    }
                                } else {
                                    if this.options.is_data_ref_origin {
                                        return Err(MlilPreviewError::NotAFunctionOrphanBlock);
                                    }
                                    return Err(MlilPreviewError::UnsupportedCfgBranchTarget);
                                }
                            };
                            this.name_rewritten_condition_inputs(idx);
                            let recovered_cond = this
                                .try_recover_branch_condition(&op.inputs[1])?
                                .filter(|expr| !Self::branch_cond_too_complex(expr));
                            let cond = recovered_cond
                                .map(Ok)
                                .unwrap_or_else(|| {
                                    this.lower_wrapped_varnode(&op.inputs[1], &mut HashSet::default())
                                })
                                .map_err(|err| {
                                    this.debug_lowering_error(
                                        "terminator_cond",
                                        block.start_address,
                                        u64::from(op.seq_num),
                                        op.opcode,
                                        &err,
                                    );
                                    err
                                })?;
                            let false_target = {
                                let mut f_target = this.pcode_fallthrough_address(idx);
                                if let Some(succs) = this.successors.get(idx) {
                                    for succ_idx in succs {
                                        let succ_addr = this.block_target_key(*succ_idx);
                                        if succ_addr != true_target {
                                            f_target = Some(succ_addr);
                                            break;
                                        }
                                    }
                                }
                                f_target
                            };
                            Ok(LoweredTerminator::Cond { origin: Default::default(),
                                cond,
                                true_target,
                                false_target,
                            })
                        }
                        PcodeOpcode::BranchInd => {
                            let switch_var = &op.inputs[0];
                            let switch_expr =
                                this.lower_branchind_switch_expr(idx, switch_var, &mut visiting)?;
                            if preview_builder_diag_enabled() {
                                eprintln!(
                                    "[DIAG] branchind_switch_expr block=0x{:x} seq=0x{:x} expr={}",
                                    block.start_address,
                                    op.seq_num,
                                    print_prehir_expr(&switch_expr)
                                );
                            }
                            let mut targets = Vec::new();
                            let had_successor_targets = !block.successors.is_empty();
                            for succ_idx in &block.successors {
                                let succ_idx = *succ_idx as usize;
                                if succ_idx < this.pcode.blocks.len() {
                                    targets.push(this.block_target_key(succ_idx));
                                }
                            }
                            let selector_alias =
                                this.recover_branchind_jump_table_selector_varnode(idx);
                            let mut inferred_single_input_target = false;
                            let mut recovered_case_map = None;
                            let mut recovered_selector_cardinality = None;
                            let block_key = this.block_target_key(idx);
                            let inferred_targets = this
                                .infer_branchind_targets_from_jump_table_expr(
                                    idx,
                                    &switch_expr,
                                    selector_alias.as_ref(),
                                )
                                .inspect(|found| {
                                    // Keep the case map as table positions: its
                                    // values are in terms of the selector this
                                    // lowering found (`orig` when it saw
                                    // `orig - min`), and a later lowering can
                                    // find the already-subtracted variable.
                                    let min_val = super::super::switch_table::recover_switch_discriminant(
                                        &switch_expr,
                                        &this.options,
                                    )
                                    .map_or(0, |recovered| recovered.min_val);
                                    this.dispatch.jump_table_targets.insert(
                                        block_key,
                                        (
                                            found.unique_targets.clone(),
                                            found
                                                .recovered_cases
                                                .iter()
                                                .map(|(value, target)| {
                                                    (value.wrapping_sub(min_val), *target)
                                                })
                                                .collect(),
                                            found.selector_cardinality,
                                            found.decode_mode,
                                        ),
                                    );
                                })
                                .or_else(|| {
                                    // Only when this lowering still shows the table:
                                    // a stale answer must not apply to some other
                                    // dispatch that merely shares a block key.
                                    let min_val = super::super::switch_table::recover_switch_discriminant(
                                        &switch_expr,
                                        &this.options,
                                    )?
                                    .min_val;
                                    let (unique_targets, positions, cardinality, mode) =
                                        this.dispatch.jump_table_targets.get(&block_key)?.clone();
                                    let recovered_cases = positions
                                        .into_iter()
                                        .map(|(position, target)| {
                                            (position.wrapping_add(min_val), target)
                                        })
                                        .collect();
                                    Some(InferredJumpTableTargets {
                                        unique_targets,
                                        recovered_cases,
                                        selector_cardinality: cardinality,
                                        decode_mode: mode,
                                    })
                                });
                            if let Some(recovered_targets) = inferred_targets {
                                merge_inferred_branchind_targets(
                                    &mut targets,
                                    recovered_targets,
                                    &mut recovered_case_map,
                                    &mut recovered_selector_cardinality,
                                );
                            } else if let Some(recovered_targets) = this
                                .emulate_branchind_targets_with_emulator(
                                    idx,
                                    op,
                                    switch_var,
                                )
                            {
                                // Record emulator-recovered jump-table cases just like
                                // `infer_branchind_targets_from_jump_table_expr` so a later
                                // lowering after materializing the loaded entry still
                                // remembers the table expression and recovers the index
                                // discriminant instead of switching on the label address.
                                if let Some(selector) =
                                    super::super::switch_table::recover_switch_discriminant(
                                        &switch_expr,
                                        &this.options,
                                    )
                                {
                                    this.dispatch.jump_table_targets.insert(
                                        block_key,
                                        (
                                            recovered_targets.unique_targets.clone(),
                                            recovered_targets
                                                .recovered_cases
                                                .iter()
                                                .map(|(value, target)| {
                                                    (value.wrapping_sub(selector.min_val), *target)
                                                })
                                                .collect(),
                                            recovered_targets.selector_cardinality,
                                            recovered_targets.decode_mode,
                                        ),
                                    );
                                }
                                merge_inferred_branchind_targets(
                                    &mut targets,
                                    recovered_targets,
                                    &mut recovered_case_map,
                                    &mut recovered_selector_cardinality,
                                );
                            }
                            // A single resolved successor that is not a table
                            // dispatch (for example a hardware-loop latch
                            // branching through a loop-start register) is a
                            // direct edge in the CFG, not a one-case switch.
                            if had_successor_targets
                                && targets.len() == 1
                                && !super::super::switch_table::has_jump_table_surface(
                                    &switch_expr,
                                    &this.options,
                                )
                                && this
                                    .infer_branchind_target_from_input(idx, op, switch_var)
                                    .is_some()
                            {
                                return Ok(LoweredTerminator::Goto(targets[0]));
                            }
                            let mut recovered_missing_target_selector =
                                super::super::switch_table::recover_switch_discriminant(
                                    &switch_expr,
                                    &this.options,
                                );
                            if recovered_missing_target_selector.is_none()
                                && let Some(recovered_expr) = this
                                    .recover_branchind_switch_expr_from_predecessors(
                                        idx,
                                        switch_var,
                                        &mut visiting,
                                    )
                            {
                                recovered_missing_target_selector =
                                    super::super::switch_table::recover_switch_discriminant(
                                        &recovered_expr,
                                        &this.options,
                                    );
                            }
                            if targets.is_empty()
                                && let Some(recovered_selector) =
                                    recovered_missing_target_selector.clone()
                                && let Some(ret_expr) = this
                                    .live_primary_return_register_expr(block, term_idx)?
                                    .or_else(|| {
                                        this.predecessor_primary_return_expr(idx).ok().flatten()
                                    })
                                    .or(Some(recovered_selector.discriminant))
                            {
                                this.record_unsupported_inventory_event(
                                    "terminator_branchind_jump_table_targets_missing",
                                    Some(switch_var),
                                    Some(op),
                                    Some(op.opcode),
                                    Some(block.start_address),
                                    Some(u64::from(op.seq_num)),
                                    true,
                                    "jump_table_targets_missing_return_register_fallback",
                                );
                                return Ok(LoweredTerminator::Return(Some(ret_expr), Default::default()));
                            }
                            if targets.is_empty()
                                && this.options.calling_convention == CallingConvention::Arm32
                                && this
                                    .predecessors
                                    .get(idx)
                                    .is_some_and(|preds| !preds.is_empty())
                                && matches!(switch_expr, PreHirExpr::Var(_))
                            {
                                this.record_unsupported_inventory_event(
                                    "terminator_branchind_arm32_targets_missing",
                                    Some(switch_var),
                                    Some(op),
                                    Some(op.opcode),
                                    Some(block.start_address),
                                    Some(u64::from(op.seq_num)),
                                    true,
                                    "arm32_branchind_targets_missing_value_fallback",
                                );
                                return Ok(LoweredTerminator::Return(Some(PreHirExpr::Const(
                                    0,
                                    NirType::Int {
                                        bits: 32,
                                        signed: false,
                                    },
                                )), Default::default()));
                            }
                            if targets.is_empty() {
                                let tail_call_expr = this
                                    .recover_tail_call_expr_from_branchind_target(
                                        idx,
                                        block,
                                        term_idx,
                                        switch_var,
                                        &switch_expr,
                                    );
                                if tail_call_expr.is_some() {
                                    this.record_unsupported_inventory_event(
                                        "terminator_branchind_tail_call",
                                        Some(switch_var),
                                        Some(op),
                                        Some(op.opcode),
                                        Some(block.start_address),
                                        Some(u64::from(op.seq_num)),
                                        true,
                                        "branchind_tail_call_recovered",
                                    );
                                    let evidence = this.build_unsupported_control_evidence(
                                        op.opcode,
                                        Some(block.start_address),
                                        tail_call_expr.as_ref(),
                                        Vec::new(),
                                        UnsupportedControlFamily::MissingTargets,
                                        IndirectControlSurface::BranchInd,
                                        32,
                                    );
                                    return Ok(LoweredTerminator::Unsupported {
                                        evidence,
                                        target_expr: tail_call_expr,
                                    });
                                }
                            }
                            if targets.is_empty()
                                && let Some(inferred_target) =
                                    this.infer_branchind_target_from_input(idx, op, switch_var)
                            {
                                inferred_single_input_target = true;
                                targets.push(inferred_target);
                            }
                            if targets.is_empty() {
                                let tail_call_expr = this
                                    .recover_tail_call_expr_from_branchind_target(
                                        idx,
                                        block,
                                        term_idx,
                                        switch_var,
                                        &switch_expr,
                                    );
                                this.record_unsupported_inventory_event(
                                    "terminator_branchind_no_targets",
                                    Some(switch_var),
                                    Some(op),
                                    Some(op.opcode),
                                    Some(block.start_address),
                                    Some(u64::from(op.seq_num)),
                                    true,
                                    "branchind_targets_missing",
                                );
                                let evidence = this.build_unsupported_control_evidence(
                                    op.opcode,
                                    Some(block.start_address),
                                    tail_call_expr.as_ref().or(Some(&switch_expr)),
                                    Vec::new(),
                                    UnsupportedControlFamily::MissingTargets,
                                    IndirectControlSurface::BranchInd,
                                    32,
                                );
                                Ok(LoweredTerminator::Unsupported {
                                    evidence,
                                    target_expr: tail_call_expr.or(Some(switch_expr)),
                                })
                            } else {
                                if inferred_single_input_target
                                    && super::super::switch_table::has_jump_table_surface(
                                        &switch_expr,
                                        &this.options,
                                    )
                                {
                                    let rendered_target_expr = selector_alias
                                        .as_ref()
                                        .map(|alias| {
                                            this.recover_branchind_render_selector_expr(
                                                idx,
                                                alias,
                                                switch_expr.clone(),
                                                &mut visiting,
                                            )
                                        })
                                        .or_else(|| {
                                            this.recover_branchind_switch_expr_from_predecessors(
                                                idx,
                                                switch_var,
                                                &mut visiting,
                                            )
                                        })
                                        .unwrap_or_else(|| switch_expr.clone());
                                    this.telemetry.indirect_control.indirect_target_set_refined_count += 1;
                                    this.telemetry.indirect_control.dispatcher_shape_recovered_count += 1;
                                    let evidence = this.build_unsupported_control_evidence(
                                        op.opcode,
                                        Some(block.start_address),
                                        Some(&rendered_target_expr),
                                        targets,
                                        UnsupportedControlFamily::NonStructuralDispatcher,
                                        IndirectControlSurface::DispatcherLike,
                                        52,
                                    );
                                    return Ok(LoweredTerminator::Unsupported {
                                        evidence,
                                        target_expr: Some(rendered_target_expr),
                                    });
                                }
                                let default_target =
                                    this.infer_switch_default_target(idx, &targets);
                                // Attempt to recover a proof-bearing selector before we synthesize
                                // a switch. Single-target self-loop dispatcher shapes stay as
                                // explicit indirect surfaces instead of becoming degenerate switches.
                                let mut used_cached_table_selector = false;
                                let recovered_selector =
                                    super::super::switch_table::recover_switch_discriminant(
                                        &switch_expr,
                                        &this.options,
                                    )
                                    .or_else(|| {
                                        if targets.len() < 2 {
                                            return None;
                                        }
                                        let cached = this
                                            .dispatch
                                            .jump_table_exprs
                                            .get(&block_key)
                                            .and_then(|cached| {
                                                super::super::switch_table::recover_switch_discriminant(
                                                    cached,
                                                    &this.options,
                                                )
                                            })?;
                                        used_cached_table_selector = true;
                                        Some(cached)
                                    });
                                let single_target_dispatcher =
                                    super::super::switch_table::proves_single_target_dispatcher_surface(
                                        &switch_expr,
                                        &targets,
                                        this.block_target_key(idx),
                                        &this.options,
                                    );
                                let dispatcher_recovered =
                                    recovered_selector.is_some() || single_target_dispatcher;
                                let (expr, min_val) =
                                    recovered_selector
                                        .as_ref()
                                        .map(|selector| {
                                            let (load_mutated, mutated_load_binding) =
                                                selector_alias
                                                    .as_ref()
                                                    .map(|alias| {
                                                        this.selector_alias_binding_if_load_mutated(
                                                            idx, term_idx, alias,
                                                        )
                                                    })
                                                    .unwrap_or((false, None));
                                            if load_mutated && mutated_load_binding.is_none() {
                                                // Avoid caching an unsound `*ptr` switch expr
                                                // before `lower_block_stmts` binds the loaded
                                                // selector.
                                                skip_terminator_cache = true;
                                            }
                                            let render_expr = if let Some(binding) =
                                                mutated_load_binding
                                            {
                                                binding
                                            } else if !used_cached_table_selector && Self::selector_expr_is_side_effect_free(
                                                &selector.discriminant,
                                            ) {
                                                selector.discriminant.clone()
                                            } else {
                                                selector_alias
                                                    .as_ref()
                                                    .map(|alias| {
                                                        this.recover_branchind_render_selector_expr(
                                                            idx,
                                                            alias,
                                                            selector.discriminant.clone(),
                                                            &mut visiting,
                                                        )
                                                    })
                                                    .unwrap_or_else(|| {
                                                        selector.discriminant.clone()
                                                    })
                                            };
                                            this.normalize_rendered_selector_expr(
                                                render_expr,
                                                selector.min_val,
                                            )
                                        })
                                        .unwrap_or_else(|| (switch_expr.clone(), 0));
                                let normalization = recovered_selector.as_ref().map(|selector| {
                                    this.selector_normalization_for_branchind(
                                        &expr,
                                        selector.min_val,
                                        selector.entry_size,
                                        recovered_case_map.as_deref(),
                                    )
                                });
                                let side_effect_free_selector =
                                    Self::selector_expr_is_side_effect_free(&expr);
                                let recovered_cases = recovered_case_map.unwrap_or_else(|| {
                                    targets
                                        .iter()
                                        .copied()
                                        .enumerate()
                                        .filter_map(|(ordinal, target)| {
                                            (Some(target) != default_target)
                                                .then_some((min_val + ordinal as i64, target))
                                        })
                                        .collect::<Vec<_>>()
                                });
                                let selector_cardinality =
                                    recovered_selector_cardinality.unwrap_or(recovered_cases.len());
                                let target_cardinality = recovered_cases
                                    .iter()
                                    .map(|(_, target)| *target)
                                    .collect::<std::collections::BTreeSet<_>>()
                                    .len();
                                let ordinal_domain_complete = selector_cardinality >= 2
                                    && !recovered_cases.is_empty()
                                    && recovered_cases.len() >= selector_cardinality;
                                let shared_tail_conflict = false;
                                let case_map_source = match (
                                    had_successor_targets,
                                    recovered_selector_cardinality.is_some(),
                                ) {
                                    (true, true) => DispatcherCaseMapSource::Merged,
                                    (false, true) => DispatcherCaseMapSource::JumpTableRecovered,
                                    (true, false) => DispatcherCaseMapSource::SuccessorOnly,
                                    (false, false) => DispatcherCaseMapSource::SuccessorOnly,
                                };
                                let mut guard_set = vec!["successor_bounded".to_string()];
                                if recovered_selector.is_some() {
                                    guard_set.push("selector_normalized".to_string());
                                }
                                if default_target.is_some() {
                                    guard_set.push("follow_candidate".to_string());
                                }
                                if ordinal_domain_complete {
                                    guard_set.push("ordinal_domain_complete".to_string());
                                }
                                let follow_or_bounded =
                                    default_target.is_some() || ordinal_domain_complete;
                                let proof_complete = follow_or_bounded
                                    && ordinal_domain_complete
                                    && side_effect_free_selector
                                    && !single_target_dispatcher
                                    && !shared_tail_conflict;
                                let failure_family = if proof_complete {
                                    None
                                } else if !side_effect_free_selector {
                                    Some(ProofFailureFamily::NonSideEffectFreeSelector)
                                } else if !ordinal_domain_complete {
                                    Some(ProofFailureFamily::MissingOrdinalCoverage)
                                } else if !follow_or_bounded {
                                    Some(ProofFailureFamily::MissingFollow)
                                } else if shared_tail_conflict {
                                    Some(ProofFailureFamily::SharedTailConflict)
                                } else {
                                    Some(ProofFailureFamily::AmbiguousTargetMap)
                                };
                                let legality_witness = Some(DispatcherLegality {
                                    follow_block: default_target,
                                    postdom_ok: follow_or_bounded,
                                    side_effect_free_selector,
                                    ordinal_domain_complete,
                                    shared_tail_conflict,
                                    valid: proof_complete,
                                });
                                let proof = Some(DispatcherProofUnit {
                                    selector_expr: print_prehir_expr(&expr),
                                    rendered_selector_expr: Some(print_prehir_expr(&expr)),
                                    candidate_targets: targets.clone(),
                                    recovered_cases,
                                    selector_cardinality,
                                    target_cardinality,
                                    case_map_source,
                                    default_target,
                                    guard_set,
                                    follow_block: default_target,
                                    normalization,
                                    legality_witness,
                                    proof_scope: DispatcherProofScope::TerminatorLocal,
                                    proof_complete,
                                    failure_family,
                                });
                                this.telemetry.dispatcher.dispatcher_proof_unit_count += 1;
                                if proof_complete {
                                    this.telemetry.dispatcher.dispatcher_proof_completed_count += 1;
                                } else {
                                    this.telemetry.dispatcher.dispatcher_proof_failed_count += 1;
                                }
                                this.telemetry.indirect_control.indirect_target_set_refined_count += 1;
                                if dispatcher_recovered {
                                    this.telemetry.indirect_control.dispatcher_shape_recovered_count += 1;
                                }
                                if target_cardinality == 0 || single_target_dispatcher {
                                    let evidence = UnsupportedControlEvidence {
                                        opcode: format!("{:?}", op.opcode),
                                        source_block: Some(block.start_address),
                                        target_expr: Some(print_prehir_expr(&expr)),
                                        successor_targets: targets,
                                        failure_family:
                                            UnsupportedControlFamily::NonStructuralDispatcher,
                                        surface: IndirectControlSurface::DispatcherLike,
                                        confidence: if dispatcher_recovered { 60 } else { 40 },
                                    };
                                    return Ok(LoweredTerminator::Unsupported {
                                        evidence,
                                        target_expr: Some(expr),
                                    });
                                }
                                Ok(LoweredTerminator::Switch { origin: Default::default(),
                                    expr,
                                    targets,
                                    default_target,
                                    min_val,
                                    proof,
                                })
                            }
                        }
                        _ => Ok(LoweredTerminator::Fallthrough(this.pcode_fallthrough_address(idx))),
                    }
                },
            )?
        } else {
            LoweredTerminator::Fallthrough(self.pcode_fallthrough_address(idx))
        };

        // Cache invalidation does not revoke an emitted edge decision. The
        // actual plan, rather than a cache entry, owns its snapshot identity.
        if let LoweredTerminator::Cond { cond, .. } = &mut lowered
            && let Some(snapshot) = self.ssa_conditional_snapshot(idx).map(str::to_owned)
        {
            // The snapshot statement prints the condition the prelude
            // lowered, before any web was named. A rebuild whose own
            // lowering of this condition reads a web, or is structurally
            // unequal to that expression, would emit a stale one.
            let stale = !self.join_web.applied_is_empty()
                && (self.join_web.web_reads != web_reads_before
                    || self.ssa_conditional_edge_condition(idx) != Some(&*cond));
            *cond = PreHirExpr::Var(snapshot);
            if !self.join_web.applied_is_empty() {
                self.join_web.conditional_checked.insert(idx);
                if stale {
                    let detail = (idx, "conditional-copy snapshot condition");
                    self.join_web_abort(
                        crate::midend::builder::join_web::JoinWebRepairFailure::Reevaluation,
                        &detail,
                    );
                }
            }
        }
        // A test, dispatch or return built from this terminator stands for
        // the block's terminating instruction.
        lowered.fill_origin(self.block_terminator_origin(idx));
        if self.join_web.web_reads != web_reads_before {
            self.join_web.terminator_web_reads.insert(idx);
        }
        if !skip_terminator_cache {
            self.terminator_cache.insert(idx, lowered.clone());
        }
        Ok(lowered)
    }

    /// A terminator served from `terminator_cache` was lowered at its own
    /// branch; reused anywhere else it carries the web reads it made then
    /// (V5). The placement is the pin or the outermost site being lowered; a
    /// hit with no placement at all (a top-level call) places nothing and is
    /// not recorded.
    pub(in crate::midend::builder) fn replay_terminator_web_reads(&mut self, idx: usize) {
        if !self.join_web.terminator_web_reads.contains(&idx) {
            return;
        }
        let Some(placed) = self.join_web.pin.or(self.lowering.placement_site) else {
            return;
        };
        let pcode_idx = self.pcode_block_idx(idx);
        let term_idx = self
            .pcode
            .blocks
            .get(pcode_idx)
            .and_then(|block| self.block_terminator_index(block));
        let record = crate::midend::builder::join_web::JoinWebPlacement {
            read: term_idx.map(|op_idx| LoweringSite {
                block_idx: pcode_idx,
                op_idx,
            }),
            placed: Some(placed),
            web: 0,
        };
        if record.read != record.placed {
            if self.join_web_placement_declines(&record) {
                self.join_web_abort(
                    crate::midend::builder::join_web::JoinWebRepairFailure::Reevaluation,
                    &record,
                );
            }
            self.join_web.placements.push(record);
        }
    }
}
