use super::*;

mod accumulator;
mod accumulator_inputs;
mod branch_inputs;
mod call_results;
mod contracts;
mod cover_diagnostics;
mod cross_block;
mod gpr_names;
mod incremental;
mod instruction_loops;
mod load_roles;
mod loop_carried;
mod loop_proofs;
mod merge_policy;
mod merge_scans;
mod no_consumer;
mod partial_gpr;
mod reaching_use;
mod register_join;
mod replacement_plan;
mod same_block;
mod scans;
mod stack_home;
mod terminators;
#[cfg(test)]
pub(super) mod test_support;
mod trace;

pub(crate) use instruction_loops::InstructionLoop;

pub(in crate::midend::builder) use self::contracts::MaterializeOwnerRepartition;
use self::contracts::*;
pub(in crate::midend::builder) use self::cross_block::ForwardDistances;
pub(in crate::midend::builder) use self::loop_carried::{
    BlockKeyScan, LoopCarriedDefinitionProof, PhiFlow,
};
pub(in crate::midend::builder) use self::no_consumer::{OutsideUseSummary, SpaceOpIndex};
pub(in crate::midend::builder) use self::reaching_use::{KeyBlockEvents, ReachingUseIndex};
use self::scans::DefinitionReachesReturnProof;

pub(in crate::midend::builder) struct SameBlockRegisterJoinProof {
    pub(in crate::midend::builder) binding_name: String,
    pub(in crate::midend::builder) prior_op_idx: usize,
    /// The guarded write is narrower than the variable it joins; the byte
    /// width it must be zero-extended to so the variable holds a clean value.
    widen_to_bytes: Option<u32>,
}

impl<'a> PreviewBuilder<'a> {
    fn saved_register_input<'b>(&self, def: &'b PcodeOp) -> Option<&'b Varnode> {
        let namer = self.register_namer();
        match def.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                def.inputs.first()
            }
            // An encoded link-register save XORs the register with a frame key.
            PcodeOpcode::IntXor => def.inputs.iter().find(|input| {
                namer.is_return_target_register(input)
                    || namer.is_frame_pointer_varnode(input)
                    || namer.is_stack_pointer_varnode(input)
            }),
            _ => None,
        }
    }

    fn saved_register_origin(&self, saved: &Varnode) -> (Varnode, bool) {
        let register_namer = self.register_namer();
        let mut saved_origin = saved.clone();
        let mut saved_name = None;
        for _ in 0..6 {
            if let Some(name) = register_namer.hw_name(&saved_origin) {
                saved_name = Some(name);
                break;
            }
            let Some((_, def)) = self.lookup_def_site(&saved_origin) else {
                break;
            };
            let Some(input) = self.saved_register_input(def) else {
                break;
            };
            saved_origin = input.clone();
        }
        // Frame-prologue save of the link register or frame pointer (Hexagon
        // `allocframe`, ARM `stmfd sp!, {.., lr}`): `unaffected` does not list
        // the link register (calls clobber it), but it is equally ABI
        // bookkeeping and not a source-visible store.
        let preserved = register_namer.is_return_target_register(&saved_origin)
            || self.is_returned_link_register(&saved_origin)
            || saved_name.is_some_and(|saved_name| {
                self.options.cspec_unaffected_offsets.iter().any(|offset| {
                    register_namer
                        .hw_name_at(*offset, saved_origin.size)
                        .is_some_and(|name| name.eq_ignore_ascii_case(&saved_name))
                })
            });

        (saved_origin, preserved)
    }

    fn instruction_pushes_register(&self, op: &PcodeOp, saved: &Varnode) -> bool {
        // `asm_mnemonic` contains p-code opcode labels in the Rust-SLEIGH
        // pipeline, not disassembly.  Prove a push from its semantic shape:
        // the same machine instruction subtracts exactly one saved value
        // from SP and stores that preserved register through the new SP.
        self.pcode.blocks.first().is_some_and(|entry| {
            entry.ops.iter().any(|candidate| {
                if candidate.address != op.address
                    || !matches!(candidate.opcode, PcodeOpcode::IntSub | PcodeOpcode::PtrSub)
                    || candidate.inputs.len() < 2
                {
                    return false;
                }
                let writes_stack_pointer = candidate
                    .output
                    .as_ref()
                    .is_some_and(|output| self.output_is_stack_pointer_register(output));
                if !writes_stack_pointer {
                    return false;
                }
                // Direct `push`: the stack pointer is decremented by the
                // saved value's width. Multi-register prologue saves
                // (Hexagon `memd` beside `allocframe`, ARM `stmfd`) adjust
                // SP through a temporary in the same instruction, so the
                // exact-width check cannot be the only proof.
                let direct_push = self.output_is_stack_pointer_register(&candidate.inputs[0])
                    && const_offset(&candidate.inputs[1]) == Some(i64::from(saved.size));
                direct_push
                    || self
                        .resolve_stack_address(&op.inputs[1])
                        .is_some_and(|(base, _)| base == StackBase::Rsp)
            })
        })
    }

    pub(in crate::midend::builder) fn is_callee_saved_push_store(&self, op: &PcodeOp) -> bool {
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        let saved = &op.inputs[2];
        let (saved_origin, preserved) = self.saved_register_origin(saved);
        if preserved && self.instruction_pushes_register(op, saved) {
            return true;
        }

        // Caller-allocated save area (e.g. s390x `stmg r11, r15, 88(r15)` paired
        // with `lmg`): a preserved register still holding its entry value is
        // stored to `SP + const` in the entry block and restored at a return
        // block without being read as a source value afterwards.
        if preserved && self.is_paired_save(op, &saved_origin) {
            return true;
        }

        // Preserve the legacy path for callers that provide real disassembly
        // text but no resolved `.cspec` model.
        let Some(asm) = op.asm_mnemonic.as_deref() else {
            return false;
        };
        let asm = asm.trim().to_ascii_uppercase();
        asm.starts_with("PUSH RSI")
            || asm.starts_with("PUSH RDI")
            || asm.starts_with("PUSH RBX")
            || asm.starts_with("PUSH RBP")
            || asm.starts_with("PUSH R12")
            || asm.starts_with("PUSH R13")
            || asm.starts_with("PUSH R14")
            || asm.starts_with("PUSH R15")
    }

    fn is_returned_link_register(&self, saved: &Varnode) -> bool {
        !self.options.calling_convention.call_pushes_return_address()
            && self.options.cspec_return_offset != Some(saved.offset)
            && self.pcode.blocks.iter().any(|block| {
                block.ops.iter().any(|ret_op| {
                    ret_op.opcode == PcodeOpcode::Return
                        && ret_op.inputs.first().is_some_and(|inp| {
                            inp.space_id == saved.space_id
                                && inp.offset == saved.offset
                                && inp.size == saved.size
                        })
                })
            })
    }

    fn is_paired_save(&self, op: &PcodeOp, saved: &Varnode) -> bool {
        let Some(site) = self
            .current_lowering_site
            .filter(|site| site.block_idx == 0)
        else {
            return false;
        };
        let Some(offset) = self.resolve_stack_pointer_plus_const_at(&op.inputs[1], site, 8) else {
            return false;
        };
        let Some(before) = self
            .pcode
            .blocks
            .first()
            .and_then(|block| block.ops.get(..site.op_idx))
        else {
            return false;
        };
        let overwritten = before
            .iter()
            .filter_map(|op| op.output.as_ref())
            .any(|out| {
                out.space_id == saved.space_id
                    && out.offset < saved.offset.saturating_add(u64::from(saved.size))
                    && saved.offset < out.offset.saturating_add(u64::from(out.size))
            });
        !overwritten && self.has_epilogue_restore_for_register(saved, offset)
    }

    fn resolve_stack_pointer_plus_const_at(
        &self,
        vn: &Varnode,
        use_site: LoweringSite,
        depth: usize,
    ) -> Option<i64> {
        let register_namer = self.register_namer();
        if register_namer.is_stack_pointer_varnode(vn) {
            return Some(0);
        }
        let depth = depth.checked_sub(1)?;
        let (def_site, def) = self.lookup_def_site_at(vn, Some(use_site))?;
        match def.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.resolve_stack_pointer_plus_const_at(def.inputs.first()?, def_site, depth)
            }
            PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd if def.inputs.len() >= 2 => {
                let add = |base, offset| {
                    let base = self.resolve_stack_pointer_plus_const_at(base, def_site, depth)?;
                    let delta = self.constant_value_at(offset, def_site)?;
                    base.checked_add(delta as i64)
                };
                add(&def.inputs[0], &def.inputs[1]).or_else(|| add(&def.inputs[1], &def.inputs[0]))
            }
            PcodeOpcode::IntSub | PcodeOpcode::PtrSub if def.inputs.len() >= 2 => {
                let base =
                    self.resolve_stack_pointer_plus_const_at(&def.inputs[0], def_site, depth)?;
                let c = self.constant_value_at(&def.inputs[1], def_site)?;
                base.checked_sub(c as i64)
            }
            _ => None,
        }
    }

    fn has_epilogue_restore_for_register(&self, saved: &Varnode, offset: i64) -> bool {
        let is_return = self.register_namer().is_return_target_register(saved)
            || self.is_returned_link_register(saved);
        (0..self.pcode.blocks.len())
            .any(|idx| self.block_restores_saved_slot(idx, saved, offset, is_return))
    }

    fn block_restores_saved_slot(
        &self,
        block_idx: usize,
        saved: &Varnode,
        offset: i64,
        is_return: bool,
    ) -> bool {
        let block = &self.pcode.blocks[block_idx];
        let Some(ret_idx) = block
            .ops
            .iter()
            .position(|op| op.opcode == PcodeOpcode::Return)
        else {
            return false;
        };
        let ret_addr = block.ops[ret_idx].address;
        let Some(load_idx) = block.ops[..ret_idx].iter().rposition(|op| {
            op.opcode == PcodeOpcode::Load
                && op.output.as_ref().is_some_and(|out| {
                    out.space_id == saved.space_id
                        && out.offset == saved.offset
                        && out.size == saved.size
                })
        }) else {
            return false;
        };
        let site = LoweringSite {
            block_idx,
            op_idx: load_idx,
        };
        if block.ops[load_idx]
            .inputs
            .get(1)
            .and_then(|addr| self.resolve_stack_pointer_plus_const_at(addr, site, 8))
            != Some(offset)
        {
            return false;
        }
        let load_addr = block.ops[load_idx].address;
        // All ops from the restore load to the return belong to the
        // epilogue (either the same multi-register restore instruction or
        // the return itself), and non-return registers are not read before
        // returning.
        Self::clean_restore_tail(
            &block.ops[load_idx + 1..ret_idx],
            saved,
            load_addr,
            ret_addr,
            is_return,
        )
    }

    fn clean_restore_tail(
        ops: &[PcodeOp],
        saved: &Varnode,
        load_addr: u64,
        ret_addr: u64,
        is_return: bool,
    ) -> bool {
        ops.iter().all(|mid| {
            (mid.address == load_addr || mid.address == ret_addr)
                && (is_return
                    || !mid.inputs.iter().any(|inp| {
                        inp.space_id == saved.space_id
                            && inp.offset < saved.offset + u64::from(saved.size)
                            && saved.offset < inp.offset + u64::from(inp.size)
                    }))
        })
    }

    /// Element/value type for a store/load varnode: float when the defining
    /// p-code op is float-class, otherwise the integer size default.
    fn memory_value_type_for_varnode(&self, vn: &Varnode) -> NirType {
        let mut current = vn.clone();
        // Peel a short Copy/Cast chain so FLOAT_MULT → unique → Store sees float.
        for _ in 0..6 {
            let Some((_, def)) = self.lookup_def_site(&current) else {
                break;
            };
            match def.opcode {
                PcodeOpcode::Copy | PcodeOpcode::Cast if !def.inputs.is_empty() => {
                    current = def.inputs[0].clone();
                    continue;
                }
                opcode => {
                    return pcode_output_type_from_size(opcode, vn.size);
                }
            }
        }
        type_from_size(vn.size, false)
    }

    pub(in crate::midend) fn lower_block_stmts(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        if self.join_web.aborted.get().is_some() {
            return Err(MlilPreviewError::UnsupportedPattern(
                "join web rebuild discarded",
            ));
        }
        let block_idx = self.pcode_block_idx(block.index as usize);
        if let Some(cached) = self.lowered_block_stmts_cache.get(&block_idx) {
            return Ok(cached.as_ref().clone());
        }

        // Tail-of-block cmov (absolute CBranch + guarded body still in this BB)
        // is not a materialize CFG terminator: it must lower via the same-block
        // forward path. Keeping it as terminator bare-skips the guard and either
        // drops or unconditionally applies INT_MIN/INT_MAX-style copies.
        let terminator_index = self.materialize_block_terminator_index(block);
        let materialized_before = self.materialized_vns.len();
        let diag = preview_builder_diag_enabled();
        let stage_started = diag.then(std::time::Instant::now);
        let mut body = self.composed_entry_stmts(block_idx);
        body.extend(self.synthesize_explicit_merge_bindings_for_block(block)?);
        if let Some(started) = stage_started {
            eprintln!(
                "[DIAG] lower_block_stmts merge: block={} ops={} elapsed_ms={:.3}",
                block_idx,
                block.ops.len(),
                started.elapsed().as_secs_f64() * 1000.0
            );
        }
        let stage_started = diag.then(std::time::Instant::now);
        let lowered = self.lower_block_ops_range(block, 0, block.ops.len(), terminator_index)?;
        if diag {
            Self::report_large_statements(block_idx, &lowered);
        }
        body.extend(lowered);
        body.extend(self.composed_exit_stmts(block_idx));
        self.append_ssa_edge_copies(block_idx, &mut body)?;
        self.append_split_join_copies(block_idx, &mut body);
        self.insert_stale_read_copies(block_idx, &mut body);
        if let Some(started) = stage_started {
            eprintln!(
                "[DIAG] lower_block_stmts ops: block={} ops={} elapsed_ms={:.3}",
                block_idx,
                block.ops.len(),
                started.elapsed().as_secs_f64() * 1000.0
            );
        }

        self.lowered_block_stmts_cache
            .insert(block_idx, std::rc::Rc::new(body.clone()));
        self.refresh_materialized_terminators(block_idx, materialized_before);
        Ok(body)
    }

    fn report_large_statements(block_idx: usize, lowered: &[PreHirStmt]) {
        // Which *statement* carries a runaway expression, so a blow-up can
        // be attributed to one op rather than to the block as a whole.
        for (i, stmt) in lowered.iter().enumerate() {
            let size = diag_stmt_expr_size(stmt);
            if size > 200 {
                eprintln!(
                    "[DIAG] huge stmt: block={} stmt={} expr_nodes={} target={}",
                    block_idx,
                    i,
                    size,
                    diag_stmt_target(stmt)
                );
            }
        }
    }

    fn refresh_materialized_terminators(&mut self, block_idx: usize, materialized_before: usize) {
        // Lookahead can cache a hardware name before its binding exists.
        if self.materialized_vns.len() == materialized_before {
            return;
        }
        self.terminator_cache.remove(&block_idx);
        let first_virtual = self.pcode.blocks.len();
        for (offset, &source) in self.virtual_block_map.iter().enumerate() {
            if source == block_idx {
                self.terminator_cache.remove(&(first_virtual + offset));
            }
        }
    }

    fn lower_block_ops_range(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        start_idx: usize,
        end_idx: usize,
        terminator_index: Option<usize>,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        let mut body = Vec::new();
        let block_idx = self.lowering_block_index(block);
        let mut op_idx = start_idx;
        // Each pass of the loop below lowers the op at `op_idx` (sometimes
        // with the ops it absorbs) into the statements it appends; those
        // statements came from that op's instruction.
        let mut stamped = 0;
        let mut stamp = StmtOrigin::NONE;
        let mut visiting = HashSet::default();
        while op_idx < end_idx {
            let op = &block.ops[op_idx];
            fill_stmt_origins(&mut body[stamped..], stamp);
            stamped = body.len();
            stamp = StmtOrigin::at(op.address);
            let site = LoweringSite { block_idx, op_idx };
            body.extend(self.composed_snapshot_stmts(site, &mut visiting));

            // A loop inside one instruction: `while (1) { .. }` over the
            // region its back edge closes (see `instruction_loops`).
            if let Some(found) = self.instruction_loop(block_idx, op.address)
                && op_idx == found.head
                && found.back < end_idx
                && self.instruction_loop_exit != Some(found.back + 1)
            {
                let outer_exit = self.instruction_loop_exit.replace(found.back + 1);
                let loop_body = self.lower_block_ops_range(block, found.head, found.back, None);
                self.instruction_loop_exit = outer_exit;
                body.push(PreHirStmt::While {
                    origin: Default::default(),
                    cond: PreHirExpr::Const(1, NirType::Bool),
                    body: loop_body?.into(),
                });
                op_idx = found.back + 1;
                continue;
            }
            // Inside that loop, a branch to the op after the back edge leaves it.
            if let Some(exit) = self.instruction_loop_exit
                && op.opcode == PcodeOpcode::CBranch
                && op.inputs.len() >= 2
                && crate::midend::cfg::instruction_local_branch_target_seq(op, &op.inputs[0])
                    .is_some_and(|seq| {
                        block.ops.get(exit).is_some_and(|target| {
                            target.seq_num == seq && target.address == op.address
                        })
                    })
            {
                let cond = self.with_lowering_site(site, |this| {
                    visiting.clear();
                    this.lower_varnode(&op.inputs[1], &mut visiting)
                })?;
                body.push(PreHirStmt::If {
                    origin: Default::default(),
                    cond,
                    then_body: vec![PreHirStmt::Break].into(),
                    else_body: Vec::new().into(),
                });
                op_idx += 1;
                continue;
            }
            // Every write of a loop-carried temporary assigns its variable.
            if let Some(output) = op.output.as_ref()
                && let Some(name) = self.instruction_loop_var(block_idx, op.address, output)
            {
                visiting.clear();
                let rhs = self.lower_def_op_at(site, op, &mut visiting)?;
                body.push(PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var(name),
                    rhs,
                });
                op_idx += 1;
                continue;
            }

            // Bare-skip real CFG terminators, but keep same-block-forward CBranch
            // tails (x86 cmov body after absolute CBranch to next BB). Those must
            // lower as guarded skips; skipping them drops INT_MIN/INT_MAX arms or
            // applies the guarded Copy unconditionally.
            if Some(op_idx) == terminator_index {
                let is_same_block_forward_cmov = op.opcode == PcodeOpcode::CBranch
                    && op.inputs.len() >= 2
                    && crate::midend::cfg::same_block_forward_branch_target_op_idx(
                        block,
                        op_idx,
                        end_idx,
                        op,
                        &op.inputs[0],
                    )
                    .is_some_and(|target| target > op_idx + 1);
                if !is_same_block_forward_cmov {
                    op_idx += 1;
                    continue;
                }
            }

            // Handle intra-block control flow (e.g. from cmov).
            // Targets may be relative p-code deltas *or* absolute next-instruction
            // addresses (x86 SLEIGH cmov); both must lower as guarded skips.
            if op.opcode == PcodeOpcode::CBranch && op.inputs.len() >= 2 {
                if let Some(target_op_idx) =
                    crate::midend::cfg::same_block_forward_branch_target_op_idx(
                        block,
                        op_idx,
                        end_idx,
                        op,
                        &op.inputs[0],
                    )
                {
                    // Scope condition lowering to this op so reused unique temps
                    // (x86 cmov BoolNegate slots) resolve to the *prior* def, not a
                    // later cmov in the same block.
                    let site = LoweringSite { block_idx, op_idx };
                    let cond = self.with_lowering_site(site, |this| {
                        visiting.clear();
                        this.lower_varnode(&op.inputs[1], &mut visiting)
                    })?;
                    let inverted_cond = PreHirExpr::Unary {
                        op: PreHirUnaryOp::Not,
                        expr: Box::new(cond),
                        ty: NirType::Bool,
                    };
                    // Body range is after this CBranch; clear terminator so nested
                    // lowering does not bare-skip an outer index.
                    let nested_body =
                        self.lower_block_ops_range(block, op_idx + 1, target_op_idx, None)?;
                    if preview_builder_diag_enabled() {
                        eprintln!(
                            "[DIAG] same_block_cmov block=0x{:x} op_idx={} target={} body_stmts={} term_is={:?} end={}",
                            block.start_address,
                            op_idx,
                            target_op_idx,
                            nested_body.len(),
                            terminator_index,
                            end_idx
                        );
                        for (i, stmt) in nested_body.iter().enumerate() {
                            eprintln!("[DIAG]   cmov_body[{i}]={stmt:?}");
                        }
                    }
                    body.push(PreHirStmt::If {
                        origin: Default::default(),
                        cond: inverted_cond,
                        then_body: nested_body.into(),
                        else_body: Vec::new().into(),
                    });
                    op_idx = target_op_idx;
                    continue;
                }
            } else if op.opcode == PcodeOpcode::Branch && !op.inputs.is_empty() {
                if let Some(target_op_idx) =
                    crate::midend::cfg::same_block_forward_branch_target_op_idx(
                        block,
                        op_idx,
                        end_idx,
                        op,
                        &op.inputs[0],
                    )
                {
                    op_idx = target_op_idx;
                    continue;
                }
            }

            let site = LoweringSite { block_idx, op_idx };
            let maybe_stmt = self.with_lowering_site(
                site,
                |this| -> Result<Option<PreHirStmt>, MlilPreviewError> {
                    visiting.clear();
                    match op.opcode {
                        PcodeOpcode::Store => {
                            if op.inputs.len() < 3 {
                                this.debug_lowering_error(
                                    "store_malformed_skip",
                                    block.start_address,
                                    u64::from(op.seq_num),
                                    op.opcode,
                                    &MlilPreviewError::UnsupportedExprMemoryBackedVarnode,
                                );
                                return Ok(None);
                            }
                            if this.is_callee_saved_push_store(op)
                                || this.is_call_return_scaffold_store(block, op_idx, op)
                                || this.store_is_recovered_call_arg(block, op_idx)
                            {
                                return Ok(None);
                            }
                            // Prefer float element type when the stored value is
                            // produced by float p-code (FLOAT_MULT/ADD/…); size
                            // alone cannot distinguish float32 from uint32.
                            let store_ty = this.memory_value_type_for_varnode(&op.inputs[2]);
                            let lhs = if let Some((slot_name, _slot_ty)) = this
                                .try_stack_slot_lvalue_for_memory_op(
                                    op,
                                    &op.inputs[1],
                                    store_ty.clone(),
                                ) {
                                PreHirLValue::Var(slot_name)
                            } else if let Some(global_lvalue) =
                                this.try_global_memory_lvalue(op, &op.inputs[1], store_ty.clone())
                            {
                                global_lvalue
                            } else {
                                PreHirLValue::Deref {
                                    ptr: Box::new(
                                        this.lower_memory_pointer(&op.inputs[1], &mut visiting)
                                            .map_err(|err| {
                                                this.debug_lowering_error(
                                                    "store_ptr",
                                                    block.start_address,
                                                    u64::from(op.seq_num),
                                                    op.opcode,
                                                    &err,
                                                );
                                                err
                                            })?,
                                    ),
                                    ty: store_ty.clone(),
                                }
                            };
                            let rhs = if let Some(expr) = this
                                .recover_aggregate_store_rhs_from_block(
                                    block,
                                    op_idx,
                                    &op.inputs[2],
                                )? {
                                expr
                            } else if let PreHirLValue::Var(slot_name) = &lhs
                                && let Some(expr) = this.stack_home_accumulator_store_rhs(
                                    block,
                                    op_idx,
                                    op,
                                    slot_name,
                                    &op.inputs[2],
                                )
                            {
                                expr
                            } else {
                                visiting.clear();
                                this.lower_varnode(&op.inputs[2], &mut visiting)
                                    .map_err(|err| {
                                        this.debug_lowering_error(
                                            "store_rhs",
                                            block.start_address,
                                            u64::from(op.seq_num),
                                            op.opcode,
                                            &err,
                                        );
                                        err
                                    })?
                            };
                            // If the lowered RHS is float-typed but the lvalue
                            // was sized as int (copy/zext chain), align Deref ty.
                            let lhs = match lhs {
                                PreHirLValue::Deref { ptr, ty }
                                    if matches!(
                                        (expr_type(&rhs), &ty),
                                        (NirType::Float { bits: rb }, NirType::Int { bits: ib, .. })
                                            if rb == *ib
                                    ) =>
                                {
                                    PreHirLValue::Deref {
                                        ptr,
                                        ty: expr_type(&rhs),
                                    }
                                }
                                other => other,
                            };
                            let _ = store_ty;
                            Ok(Some(PreHirStmt::Assign {
                                origin: Default::default(),
                                lhs,
                                rhs,
                            }))
                        }
                        PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                            if this.call_is_return_target_artifact(block, op_idx)
                                || this.call_is_terminal_branchind_artifact(block, op_idx)
                                || this.callother_is_same_instruction_call_marker(block, op_idx)
                                || this.callother_is_guarded_trap_marker(block, op_idx)
                            {
                                return Ok(None);
                            }
                            if op.output.is_none() {
                                let recovered_args =
                                    if op.opcode == PcodeOpcode::CallOther || op.inputs.len() > 1 {
                                        None
                                    } else {
                                        this.recover_call_args_from_block(block, op_idx)?
                                    };
                                let expr = this
                                    .lower_call(op, recovered_args, &mut visiting)
                                    .map_err(|err| {
                                        this.debug_lowering_error(
                                            "call_expr",
                                            block.start_address,
                                            u64::from(op.seq_num),
                                            op.opcode,
                                            &err,
                                        );
                                        err
                                    })?;
                                if (op.opcode != PcodeOpcode::CallOther
                                    || crate::midend::builder::init::op_is_supervisor_call(
                                        this.options,
                                        op,
                                    ))
                                    && this.call_result_is_observed(block, op_idx)
                                {
                                    let lhs = PreHirLValue::Var(
                                        this.ensure_call_result_binding(site, op),
                                    );
                                    Ok(Some(PreHirStmt::Assign {
                                        origin: Default::default(),
                                        lhs,
                                        rhs: expr,
                                    }))
                                } else {
                                    Ok(Some(PreHirStmt::Expr(expr, Default::default())))
                                }
                            } else {
                                this.maybe_materialize_output_stmt(
                                    block.start_address,
                                    block,
                                    op_idx,
                                    terminator_index,
                                    op,
                                )
                            }
                        }
                        _ => this.maybe_materialize_output_stmt(
                            block.start_address,
                            block,
                            op_idx,
                            terminator_index,
                            op,
                        ),
                    }
                },
            )?;
            let userop_copy = self.composed_userop_copy(site, maybe_stmt.as_ref(), &mut visiting);
            match maybe_stmt {
                // An op whose output the emission plan names in pieces lowers
                // to several assignments. They join the block as statements
                // of their own: wrapped, the passes that fold a temporary
                // into its one reader do not see through the wrapper, and a
                // loop header keeps statements a condition would have held.
                Some(PreHirStmt::Block(pieces)) => body.extend(
                    pieces
                        .iter()
                        .filter(|piece| !crate::midend::is_identity_var_assign_stmt(piece))
                        .cloned(),
                ),
                // Skip pure `x = x` when multiple p-code ops share one binding.
                Some(stmt) if !crate::midend::is_identity_var_assign_stmt(&stmt) => {
                    body.push(stmt);
                }
                _ => {}
            }
            body.extend(userop_copy);
            op_idx += 1;
        }
        fill_stmt_origins(&mut body[stamped..], stamp);
        Ok(body)
    }

    pub(in crate::midend::builder) fn lowering_block_index(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> usize {
        self.block_position(block).unwrap_or(0)
    }

    /// Position of `block` in `self.pcode.blocks`.
    ///
    /// A block's identity is its index, not its start address: two blocks
    /// can start at one address when the lifter ends a block inside an
    /// instruction (a repeat prefix's exit test and its body), and an
    /// address lookup would hand the body's definitions to the exit test.
    /// The address map is the fallback for a block that is not from this
    /// function's own list.
    pub(in crate::midend::builder) fn block_position(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Option<usize> {
        let indexed = block.index as usize;
        if self.pcode.blocks.get(indexed).is_some_and(|candidate| {
            candidate.start_address == block.start_address && candidate.ops.len() == block.ops.len()
        }) {
            return Some(indexed);
        }
        self.address_to_index.get(&block.start_address).copied()
    }

    fn may_write_global(
        &self,
        block_idx: usize,
        op_idx: usize,
        candidate: &PcodeOp,
        read_address: u64,
        addresses: &[u64],
    ) -> bool {
        (matches!(candidate.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
            && candidate.address != read_address)
            || self.is_ordered_userop(candidate)
            || (candidate.opcode == PcodeOpcode::Store
                && self.store_may_write_global(block_idx, op_idx, addresses))
            || candidate.output.as_ref().is_some_and(|written| {
                !written.is_constant
                    && self.output_is_mapped_global_memory(written)
                    && addresses.iter().any(|address| {
                        written.offset <= *address
                            && *address < written.offset + u64::from(written.size)
                    })
            })
    }

    /// Whether the `Store` at `op_idx` of block `block_idx` may write one of
    /// the globals at `addresses`. Only a store proven to go to the frame, or
    /// to an absolute address away from all of them, cannot.
    pub(in crate::midend::builder) fn store_may_write_global(
        &self,
        block_idx: usize,
        op_idx: usize,
        addresses: &[u64],
    ) -> bool {
        use fission_midend_core::ir::{SsaMemoryRegion, SsaOpSite};
        // The widest global read: one that starts below the store reaches it.
        const WIDEST_READ: i128 = 16;
        let guard = u32::try_from(block_idx)
            .ok()
            .zip(u32::try_from(op_idx).ok())
            .and_then(|(block, op)| self.scalar_ssa.dynamic_guards.get(&SsaOpSite { block, op }));
        let Some(guard) = guard else {
            return true;
        };
        match (guard.region, guard.maximum_offset_exclusive) {
            (Some(SsaMemoryRegion::Stack), _) => false,
            (Some(SsaMemoryRegion::Ram), Some(end)) => addresses.iter().any(|&address| {
                let address = i128::from(address);
                guard.minimum_offset < address + WIDEST_READ && address < end
            }),
            _ => true,
        }
    }

    /// Whether this op's output names a location in memory rather than a
    /// register or a temporary.
    ///
    /// SLEIGH lowers an absolute-addressed write (`mov dword ptr [rip+N], 0`)
    /// to an ordinary op whose *output varnode lives in ram space* -- not to a
    /// `Store`. The runtime numbers that space 3, which collides with the
    /// legacy engine's unique space, so such an output reaches the generic
    /// path and is judged by the same "does anything read it?" rules that
    /// govern a temporary. Nothing reads a global inside the function that
    /// writes it, so the write was dropped: 64 of 65 such stores across the
    /// benchmark's binaries never reached the emitted C at all.
    ///
    /// The offset is the discriminator the space id cannot be: a legacy unique
    /// offset is a small slot index, while this is an address the loader
    /// actually mapped, and one no legacy unique register name claims.
    /// Whether a global that `op`'s value reads is written before `output` is
    /// used.
    ///
    /// A global read prints as the global's name, which is a load wherever the
    /// expression ends up. Inlined at a use after a write to that global, it
    /// reads the new value: `mov eax, [n]; lea edx, [rax+1]; mov [n], edx;
    /// mov edx, eax; mov [buf+rdx], cl` printed `n = n + 1; buf[n] = c`
    /// (gzip `send_bits`). The definition is kept as a binding instead, a
    /// snapshot taken where the machine read memory.
    ///
    /// The globals read are those `op` takes directly and, when its value has
    /// been lowered (`rhs`), every global the expression names -- the read can
    /// sit behind a widening (`rax = zext(eax)`, `eax = [n]`). A write is an op
    /// whose output covers the global's address, a call in a later instruction
    /// (it may write any global), or a store not proven to go elsewhere
    /// ([`Self::store_may_write_global`]).
    pub(in crate::midend::builder) fn def_reads_global_written_before_use(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
        rhs: Option<&PreHirExpr>,
    ) -> bool {
        let mut addresses: Vec<u64> = op
            .inputs
            .iter()
            .filter(|input| self.output_is_mapped_global_memory(input))
            .map(|input| input.offset)
            .collect();
        if let Some(rhs) = rhs {
            self.collect_global_read_addresses(rhs, &mut addresses);
        }
        // Nothing writes a constant, whatever the store or call.
        addresses.retain(|&address| !self.is_constant_storage(address));
        if addresses.is_empty() {
            return false;
        }
        let block_idx = self.block_position(block);
        // A block with no position has no store guards to ask: assume a write.
        let writes = |at: Option<usize>, idx: usize, candidate: &PcodeOp| {
            at.is_none_or(|at| self.may_write_global(at, idx, candidate, op.address, &addresses))
        };
        // Reads of any part of `output`, until a write covers all of it: the
        // read that matters is often a narrower view (`mov edx, eax` after
        // `rax = zext(eax)`), which an exact-key use scan does not see.
        let overlaps = |vn: &Varnode| {
            !vn.is_constant
                && vn.space_id == output.space_id
                && vn.offset < output.offset + u64::from(output.size)
                && output.offset < vn.offset + u64::from(vn.size)
        };
        let mut last_use = None;
        for (idx, candidate) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if candidate.inputs.iter().any(&overlaps) {
                last_use = Some(idx);
            }
            if candidate.output.as_ref().is_some_and(|written| {
                written.space_id == output.space_id
                    && written.offset <= output.offset
                    && output.offset + u64::from(output.size)
                        <= written.offset + u64::from(written.size)
            }) {
                break;
            }
        }
        if let Some(last_use) = last_use
            && block
                .ops
                .iter()
                .enumerate()
                .take(last_use)
                .skip(op_idx + 1)
                .any(|(idx, candidate)| writes(block_idx, idx, candidate))
        {
            return true;
        }
        if !self.output_has_nonlocal_use(block, op_idx, output) {
            return false;
        }
        // A use in another block: any write after the definition in this
        // block, or in any block reachable from it, may come first.
        if block
            .ops
            .iter()
            .enumerate()
            .skip(op_idx + 1)
            .any(|(idx, candidate)| writes(block_idx, idx, candidate))
        {
            return true;
        }
        let Some(start) = self.block_position(block) else {
            return true;
        };
        let start = self.pcode_block_idx(start);
        let mut seen = vec![false; self.pcode.blocks.len()];
        let mut work: Vec<usize> = self.pcode.blocks[start]
            .successors
            .iter()
            .map(|successor| *successor as usize)
            .collect();
        while let Some(index) = work.pop() {
            let Some(candidate) = self.pcode.blocks.get(index) else {
                continue;
            };
            if std::mem::replace(&mut seen[index], true) {
                continue;
            }
            if candidate
                .ops
                .iter()
                .enumerate()
                .any(|(idx, op)| writes(Some(index), idx, op))
            {
                return true;
            }
            work.extend(
                candidate
                    .successors
                    .iter()
                    .map(|successor| *successor as usize),
            );
        }
        false
    }

    /// Addresses of the globals `expr` reads: a symbol name, or a name
    /// spelled as a mapped address (`tmp_1a004`).
    fn collect_global_read_addresses(&self, expr: &PreHirExpr, out: &mut Vec<u64>) {
        match expr {
            PreHirExpr::Var(name) => {
                // Every address the symbol table gives this name. The caller
                // only asks whether a write covers one of them, so their order
                // is immaterial; reading them from the by-name index replaces
                // a comparison against every symbol of the binary per name.
                let symbols = self.global_name_index.get_or_init(|| {
                    fission_midend_core::ir::GlobalNameIndex::of(&self.options.global_names)
                });
                out.extend_from_slice(symbols.addresses(name));
                if let Some(address) = name
                    .strip_prefix("tmp_")
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                    .filter(|address| self.options.is_mapped_global(*address))
                {
                    out.push(address);
                }
            }
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => {
                self.collect_global_read_addresses(expr, out)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.collect_global_read_addresses(lhs, out);
                self.collect_global_read_addresses(rhs, out);
            }
            PreHirExpr::Index { base, index, .. } => {
                self.collect_global_read_addresses(base, out);
                self.collect_global_read_addresses(index, out);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.collect_global_read_addresses(cond, out);
                self.collect_global_read_addresses(then_expr, out);
                self.collect_global_read_addresses(else_expr, out);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.collect_global_read_addresses(arg, out);
                }
            }
            PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => {}
        }
    }

    pub(in crate::midend::builder) fn output_is_mapped_global_memory(
        &self,
        output: &Varnode,
    ) -> bool {
        !output.is_constant
            && output.space_id == UNIQUE_SPACE_ID
            && self.pcode_uses_runtime_space_numbering()
            && self.options.is_mapped_global(output.offset)
    }

    /// The address an access of global memory `vn` makes inside a named
    /// object of known size, when the access is not that whole object.
    ///
    /// A name is the object, so `g` reads and writes all of it: spelling a
    /// 4-byte store to an 8-byte `g` as `g = v` writes the 4 bytes after it
    /// too, and the second `int` of `int pgrp_pipe[2]` became its own
    /// variable `tmp_13b73c`, which `pipe(&pgrp_pipe)` then never writes.
    /// `None` when `vn` is exactly a named object (or lies in none), which is
    /// spelled by its name as before.
    pub(in crate::midend::builder) fn global_view_pointer(
        &self,
        vn: &Varnode,
    ) -> Option<PreHirExpr> {
        if !self.output_is_mapped_global_memory(vn) {
            return None;
        }
        let end = vn.offset.checked_add(u64::from(vn.size))?;
        if self.options.global_names.contains_key(&vn.offset)
            && self
                .options
                .global_sizes
                .get(&vn.offset)
                .is_none_or(|&size| size == u64::from(vn.size))
        {
            return None;
        }
        let (base, size, name) = self.sized_global_at_or_below(vn.offset)?;
        // A 16-byte object's lanes are projected from its value by
        // `opaque_integer_scalar_view` (`(int)(g >> 32)`), which owns them.
        if end > base + size || (*base == vn.offset && *size == u64::from(vn.size)) || *size == 16 {
            return None;
        }
        let object = PreHirExpr::AddressOfGlobal(name.clone());
        Some(match vn.offset - base {
            0 => object,
            offset => PreHirExpr::PtrOffset {
                base: Box::new(object),
                offset: i64::try_from(offset).ok()?,
            },
        })
    }

    /// The named object of known size with the highest base at or below
    /// `address`, which is the one that holds it if any does.
    fn sized_global_at_or_below(&self, address: u64) -> Option<&(u64, u64, String)> {
        // One index per binary: it reads nothing but the symbol tables, and a
        // builder is made for every function and every callee preview.
        static SIZED_GLOBALS: fission_midend_core::ir::DerivedTables<Vec<(u64, u64, String)>> =
            fission_midend_core::ir::DerivedTables::new();
        let index = self.sized_global_index.get_or_init(|| {
            let options = self.options;
            SIZED_GLOBALS.get_or_build(&[&options.global_names, &options.global_sizes], || {
                let mut globals: Vec<(u64, u64, String)> = options
                    .global_names
                    .iter()
                    .filter_map(|(base, name)| {
                        let size = *options.global_sizes.get(base)?;
                        (size > 0 && base.checked_add(size).is_some())
                            .then(|| (*base, size, name.clone()))
                    })
                    .collect();
                globals.sort();
                globals
            })
        });
        index[..index.partition_point(|(base, _, _)| *base <= address)].last()
    }

    /// Whether a read of the global `vn` printed where it happens sees what
    /// the function's writes of those bytes stored.
    ///
    /// It does inside a named object of known size, where every part is read
    /// and written through the object's address. Not inside a 16-byte object,
    /// which is read by its whole name (it has no view) unless the access is
    /// all of it; nor, with no such object around them, where overlapping
    /// bytes are accessed at another width: an unnamed global is one variable
    /// per address, so an 8-byte store and a 4-byte read of its second half
    /// are two variables.
    pub(in crate::midend::builder) fn global_reread_is_faithful(&self, vn: &Varnode) -> bool {
        if self.options.indirect_global_names.contains_key(&vn.offset) {
            return false;
        }
        let ranges = self.global_access_ranges.get_or_init(|| {
            let mut ranges: Vec<(u64, u32)> = self
                .pcode
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .flat_map(|op| op.output.iter().chain(op.inputs.iter()))
                .filter(|vn| self.output_is_mapped_global_memory(vn))
                .map(|vn| (vn.offset, vn.size))
                .collect();
            ranges.sort_unstable();
            ranges.dedup();
            ranges
        });
        let end = vn.offset.saturating_add(u64::from(vn.size));
        let mut overlapping = ranges.iter().filter(|&&(offset, size)| {
            offset < end && vn.offset < offset.saturating_add(u64::from(size))
        });
        let object = self
            .sized_global_at_or_below(vn.offset)
            .filter(|(base, size, _)| vn.offset < base + size);
        match object {
            Some(&(base, size, _)) if size != 16 => overlapping.all(|&(offset, width)| {
                offset >= base && offset.saturating_add(u64::from(width)) <= base + size
            }),
            object => {
                object
                    .is_none_or(|&(base, size, _)| base == vn.offset && size == u64::from(vn.size))
                    && overlapping.all(|&range| range == (vn.offset, vn.size))
            }
        }
    }

    /// Whether `address` is in memory the program cannot write: every section
    /// that holds it is read-only, sealed after relocation (ELF
    /// `PT_GNU_RELRO`, which the loader reports as read-only), or a Mach-O GOT.
    pub(in crate::midend) fn is_constant_storage(&self, address: u64) -> bool {
        self.binary.is_some_and(|binary| {
            let mut holding = binary
                .inner()
                .sections
                .iter()
                .filter(|section| {
                    let start = section.virtual_address;
                    // `.tbss` takes no address space: the sections after it
                    // share its range.
                    !section.name.starts_with(".tbss")
                        && start
                            .checked_add(section.virtual_size)
                            .is_some_and(|end| (start..end).contains(&address))
                })
                .peekable();
            holding.peek().is_some()
                && holding.all(|section| {
                    section.is_readable && (!section.is_writable || section.name == "__got")
                })
        })
    }

    /// The names this function reads constant memory by
    /// ([`Self::is_constant_storage`]). They are not storage: no store or call
    /// changes what they read, though the address is mapped.
    pub(in crate::midend) fn constant_storage_names(&self) -> Vec<String> {
        let mut read = std::collections::BTreeSet::new();
        let mut written = std::collections::BTreeSet::new();
        for op in self.pcode.blocks.iter().flat_map(|block| &block.ops) {
            for input in &op.inputs {
                if self.output_is_mapped_global_memory(input) {
                    read.insert(input.offset);
                }
            }
            if let Some(output) = &op.output
                && self.output_is_mapped_global_memory(output)
            {
                written.insert(output.offset);
            }
        }
        let symbols = self.global_name_index.get_or_init(|| {
            fission_midend_core::ir::GlobalNameIndex::of(&self.options.global_names)
        });
        read.difference(&written)
            .filter(|&&address| self.is_constant_storage(address))
            .flat_map(|&address| {
                // A symbol name several addresses share stays storage unless
                // all of them are constant.
                let symbol = self.options.global_names.get(&address).filter(|name| {
                    symbols
                        .addresses(name)
                        .iter()
                        .all(|&address| self.is_constant_storage(address))
                });
                symbol
                    .cloned()
                    .into_iter()
                    .chain([format!("tmp_{address:x}"), format!("DAT_{address:x}")])
            })
            .collect()
    }

    /// Whether this function's p-code came from the rust-sleigh runtime.
    ///
    /// Decided from the space ids the op stream actually uses: the runtime
    /// numbers unique 2 and registers 4/5, the legacy engine unique 3 and
    /// registers 1. Either sighting settles it, and space 3 then means ram
    /// rather than unique. Offsets cannot stand in for this -- a PIE image
    /// maps sections from a low base, so `is_mapped_global` is true of the
    /// runtime's own unique offsets too.
    pub(in crate::midend::builder) fn pcode_uses_runtime_space_numbering(&self) -> bool {
        if let Some(known) = self.runtime_space_numbering.get() {
            return known;
        }
        let runtime = self.pcode.blocks.iter().any(|block| {
            block.ops.iter().any(|op| {
                op.output.iter().chain(op.inputs.iter()).any(|vn| {
                    !vn.is_constant
                        && (vn.space_id == RUST_SLEIGH_UNIQUE_SPACE_ID
                            || vn.space_id == RUST_SLEIGH_REGISTER_SPACE_ID
                            || vn.space_id == RUST_SLEIGH_ALT_REGISTER_SPACE_ID)
                })
            })
        });
        self.runtime_space_numbering.set(Some(runtime));
        runtime
    }

    /// Whether `vn` is storage nothing outside this function sees: a
    /// register, or a temporary in this function's own space numbering
    /// ([`Self::pcode_uses_runtime_space_numbering`]). Not memory: SLEIGH
    /// lifts a directly addressed global (`mov [0x404000], ecx`) to a
    /// varnode in RAM, space 3 in the runtime numbering, which the legacy
    /// numbering uses for temporaries.
    pub(in crate::midend::builder) fn is_scratch_varnode(&self, vn: &Varnode) -> bool {
        if vn.is_constant {
            return false;
        }
        if self.pcode_uses_runtime_space_numbering() {
            matches!(
                vn.space_id,
                RUST_SLEIGH_UNIQUE_SPACE_ID
                    | RUST_SLEIGH_REGISTER_SPACE_ID
                    | RUST_SLEIGH_ALT_REGISTER_SPACE_ID
            )
        } else {
            matches!(vn.space_id, UNIQUE_SPACE_ID | REGISTER_SPACE_ID)
        }
    }

    fn output_is_read_by_phi(&self, block_idx: Option<usize>, op_idx: usize) -> bool {
        let Some(block_idx) = block_idx else {
            return false;
        };
        let values = self
            .phi_operand_values
            .get_or_init(|| Self::operands_of_needed_phis(&self.scalar_ssa));
        if values.is_empty() {
            return false;
        }
        let key = fission_midend_core::ir::SsaOpSite {
            block: block_idx as u32,
            op: op_idx as u32,
        };
        self.scalar_ssa
            .operation_outputs
            .get(&key)
            .is_some_and(|pieces| pieces.iter().any(|piece| values.contains(&piece.value)))
    }

    /// The operands of the phis whose own output is actually consumed.
    ///
    /// Ghidra places `MULTIEQUAL` on a liveness-pruned frontier, so a value
    /// that dies at the merge is never a phi operand there; ours places one
    /// for every storage crossing the merge, so a pure branch condition --
    /// read by its own CBranch and dead after -- looks like a phi operand and
    /// would be forced explicit for nothing, which costs short-circuit
    /// folding.
    ///
    /// A phi is *needed* when a real op reads its output, or when a needed
    /// phi has it as an operand. Seeded from real reads and run to a
    /// fixpoint: counting phi operands as "consumed" up front lets a dead phi
    /// keep another dead phi alive, which is how a pure branch condition kept
    /// looking live.
    pub(in crate::midend::builder) fn operands_of_needed_phis(
        ssa: &NirScalarSsa,
    ) -> rustc_hash::FxHashSet<SsaValueId> {
        let mut needed = rustc_hash::FxHashSet::default();
        for pieces in ssa.operation_inputs.values() {
            for piece in pieces {
                needed.insert(piece.value);
            }
        }
        loop {
            let mut grew = false;
            for phis in ssa.phis.values() {
                for phi in phis {
                    if !needed.contains(&phi.output) {
                        continue;
                    }
                    for operand in &phi.operands {
                        grew |= needed.insert(operand.value);
                    }
                }
            }
            if !grew {
                break;
            }
        }
        let mut operands = rustc_hash::FxHashSet::default();
        for phis in ssa.phis.values() {
            for phi in phis {
                if !needed.contains(&phi.output) {
                    continue;
                }
                for operand in &phi.operands {
                    operands.insert(operand.value);
                }
            }
        }
        operands
    }

    /// Ghidra's `max_implied_ref` (`architecture.cc`: "2 is best"). A value
    /// read more times than this gets its own statement and is referred to by
    /// name; below it, it may be inlined into its uses.
    const MAX_IMPLIED_REF: usize = 2;

    /// Whether the definition at this site must keep a statement purely
    /// because too many places read the value it produces.
    ///
    /// This is the half of Ghidra's explicit/implied rule Fission never had.
    /// The existing completeness proofs count uses *inside one block*
    /// (`output_use_sites_in_block`), so a value used once where it is defined
    /// and read by every successor looks inlineable -- and `lower_varnode`,
    /// whose `visiting` set is scoped to one path, then rebuilds it once per
    /// path. That is the duplication the work budgets exist to survive.
    ///
    /// The set is computed once, before any of it is needed, from the SSA
    /// def-use graph -- which is what makes it equivalent to Ghidra's rule.
    /// An earlier attempt counted uses by *storage* (`use_counts`), and a
    /// register holding two hundred values across a function reads as "used
    /// two hundred times" there, which would force every definition explicit.
    fn output_exceeds_implied_ref_limit(&mut self, block_idx: usize, op_idx: usize) -> bool {
        if !Self::use_count_explicit_rule_enabled() {
            return false;
        }
        self.ensure_explicit_def_sites();
        let site = fission_midend_core::ir::SsaOpSite {
            block: block_idx as u32,
            op: op_idx as u32,
        };
        self.explicit_def_sites
            .as_ref()
            .is_some_and(|sites| sites.contains(&site))
    }

    /// The name an explicit definition ships under, deriving and recording it
    /// if this is the first side to ask.
    ///
    /// Lowering reaches a use before the defining block is materialized
    /// whenever control flows backwards, so the name cannot be left for the
    /// materializer to choose.
    pub(in crate::midend) fn explicit_binding_name(
        &mut self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> String {
        let key = (block_idx, op_idx, VarnodeKey::from(output));
        if let Some(name) = self.materialized_output_names.get(&key) {
            return name.clone();
        }
        let base = is_register_varnode(output)
            .then(|| self.sla_hw_name(output.offset, output.size))
            .flatten()
            .unwrap_or_else(|| format!("tmp_{:x}", output.offset));
        let name = self.ensure_live_register_binding(&base, output.size);
        self.materialized_output_names.insert(key, name.clone());
        name
    }

    /// Whether the definition at this site was settled as explicit.
    pub(in crate::midend) fn def_site_is_explicit(
        &mut self,
        block_idx: usize,
        op_idx: usize,
    ) -> bool {
        if !Self::use_count_explicit_rule_enabled() {
            return false;
        }
        self.ensure_explicit_def_sites();
        let site = fission_midend_core::ir::SsaOpSite {
            block: block_idx as u32,
            op: op_idx as u32,
        };
        self.explicit_def_sites
            .as_ref()
            .is_some_and(|sites| sites.contains(&site))
    }

    /// Ghidra's `ActionMarkExplicit`, as a pass rather than a question asked
    /// mid-lowering: every SSA value's readers are counted once, and the
    /// definitions that exceed `MAX_IMPLIED_REF` are settled before the first
    /// expression is built.
    fn ensure_explicit_def_sites(&mut self) {
        if self.explicit_def_sites.is_some() {
            return;
        }
        let mut reads: HashMap<fission_midend_core::ir::SsaValueId, usize> = HashMap::default();
        for pieces in self.scalar_ssa.operation_inputs.values() {
            for piece in pieces {
                *reads.entry(piece.value).or_insert(0) += 1;
            }
        }
        let mut sites = std::collections::HashSet::new();
        for value in &self.scalar_ssa.values {
            let fission_midend_core::ir::SsaValueDefinition::Operation(site) = value.definition
            else {
                continue;
            };
            if reads.get(&value.id).copied().unwrap_or(0) > Self::MAX_IMPLIED_REF {
                sites.insert(site);
            }
        }
        self.explicit_def_sites = Some(sites);
    }

    fn use_count_explicit_rule_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            matches!(
                std::env::var("FISSION_USE_COUNT_EXPLICIT"),
                Ok(value) if matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES")
            )
        })
    }

    /// The statement for `op`'s output, followed by the copy of it that a
    /// branch lowered ahead of the block reads.
    fn maybe_materialize_output_stmt(
        &mut self,
        block_addr: u64,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        op: &PcodeOp,
    ) -> Result<Option<PreHirStmt>, MlilPreviewError> {
        let statement =
            self.materialize_output_stmt(block_addr, block, op_idx, terminator_index, op)?;
        self.with_branch_copy(block_addr, op, statement)
    }

    fn materialize_output_stmt(
        &mut self,
        block_addr: u64,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        op: &PcodeOp,
    ) -> Result<Option<PreHirStmt>, MlilPreviewError> {
        let Some(output) = &op.output else {
            return Ok(None);
        };
        if let Some(name) = self.ssa_emitted_definition(self.lowering_block_index(block), op_idx) {
            let Some(rhs) = self.try_lower_materialized_output_rhs(block_addr, op)? else {
                return Err(MlilPreviewError::UnsupportedPattern(
                    "planned SSA definition has no RHS",
                ));
            };
            self.materialized_output_names.insert(
                (
                    self.lowering_block_index(block),
                    op_idx,
                    VarnodeKey::from(output),
                ),
                name.clone(),
            );
            self.materialized_vns
                .insert(MaterializedVarnodeKey::new(output, op), name.clone());
            let assignment = PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(name.clone()),
                rhs,
            };
            let mut pieces =
                self.ssa_definition_piece_stmts(self.lowering_block_index(block), op_idx, &name);
            return Ok(Some(if pieces.is_empty() {
                assignment
            } else {
                pieces.insert(0, assignment);
                PreHirStmt::Block(pieces.into())
            }));
        }
        // Restoring a callee-saved register from its frame slot on the way out
        // is ABI bookkeeping, not source state: the matching prologue save is
        // suppressed as a callee-saved push store, so materializing the
        // epilogue load only reads a slot this tree never wrote. The guard
        // matters on predicated epilogues (Hexagon `memd.if` before
        // `dealloc_return`), where the restore sits in a same-block forward
        // cmov body instead of a terminal block.
        if self.output_is_callee_saved_stack_restore(block, op_idx, op, output) {
            return Ok(None);
        }
        // A write to memory is observable whether or not this function reads
        // it back, so it is decided before every suppression rule below --
        // all of which reason about a value's consumers.
        if self.output_is_mapped_global_memory(output) {
            // Keep the memory identity in the IR. A bare `Var(name)` reaches
            // `rescue_undeclared_bindings`, which correctly makes ordinary
            // undeclared names Temp locals but thereby turns this global write
            // into an automatic local. `AddressOfGlobal` is the existing
            // provenance-bearing representation used by the Store path.
            let ptr = self.global_view_pointer(output).unwrap_or_else(|| {
                PreHirExpr::AddressOfGlobal(
                    self.options
                        .global_names
                        .get(&output.offset)
                        .cloned()
                        .unwrap_or_else(|| format!("tmp_{:x}", output.offset)),
                )
            });
            if let Some(rhs) = self.try_lower_materialized_output_rhs(block_addr, op)? {
                return Ok(Some(PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Deref {
                        ptr: Box::new(ptr),
                        ty: type_from_size(output.size, false),
                    },
                    rhs,
                }));
            }
        }
        if self.output_used_only_as_stack_return_target(block, op_idx, terminator_index, op, output)
        {
            return Ok(None);
        }
        // A merged read lowered before this definition already printed the
        // name it ships under (`merged_read_name_claim`): that read is a
        // consumer no rule below can see.
        let merged_read_claim = self
            .merged_read_name_claims
            .get(&MaterializedVarnodeKey::new(output, op))
            .cloned();
        // A guarded write takes the name of the value it replaces
        // (`guarded_write_carried_name`); if that value has no name yet, its
        // writes claim the one chosen below.
        let (guarded_carried_name, guarded_unnamed_carriers) =
            match self.guarded_write_carried_name(self.lowering_block_index(block), op_idx) {
                Ok(named) => (Some(named), Vec::new()),
                Err(unnamed) => (None, unnamed),
            };
        let call_argument_snapshot_required = self
            .output_use_sites_in_block(block, op_idx, output)
            .into_iter()
            .any(|(use_idx, use_op)| {
                use_op.opcode == PcodeOpcode::Store
                    && self.recovered_call_arg_needs_value_snapshot(block, use_idx)
            });
        // A read lowered first has the name this statement assigns, or the
        // branch reads it: no rule below may leave the statement out.
        let read_by_name = self.statement_is_required(block, op_idx, terminator_index);
        let snapshot_required = read_by_name
            || call_argument_snapshot_required
            || self.def_reads_global_written_before_use(block, op_idx, op, output, None);
        // Ordinary `sub/add rsp, N` prologue/epilogue adjustments are always
        // invisible bookkeeping (their effect is fully captured by the
        // stack-slot addressing model elsewhere), so this stays suppressed
        // by default. The one exception -- see `block_writes_rsp_register`
        // in stack_slots.rs for the full rationale and false-positive
        // history (calls' own implicit rsp bookkeeping) -- is a call-free,
        // self-looping block's own direct arithmetic write to rsp: GCC/
        // Linux's inlined stack-probe loop for a >1-page frame (`sub
        // rsp,0x1000; or [rsp],0; cmp rsp,r11; jnz`) re-adjusts rsp on
        // every iteration, so a later bare read of rsp (the loop's own exit
        // condition) needs a real, visible value to compare against --
        // suppressing it here left `while (rsp != r11)` with nothing in its
        // body ever able to make that true. Confirmed on a real
        // GCC-compiled >16KB-local fixture.
        if self.output_is_stack_pointer_register(output)
            && !self.block_writes_rsp_register(self.lowering_block_index(block))
        {
            return Ok(None);
        }
        // Stack-adjust flag soup (`sub rsp, N` sets ZF/CF/…): never program
        // predicates. Materializing them yields undeclared `rsp` compares.
        if self.flag_def_is_stack_pointer_only(op, output) {
            return Ok(None);
        }
        if !snapshot_required
            && merged_read_claim.is_none()
            && self.output_used_only_by_single_store(block, op_idx, output)
        {
            return Ok(None);
        }
        if !snapshot_required
            && merged_read_claim.is_none()
            && self.rebuilt_at_branch(block, op_idx, terminator_index)
        {
            return Ok(None);
        }
        let loop_carried_lhs_name = self
            .loop_carried_output_binding_name(block, op_idx, op, output)
            .or_else(|| {
                self.loop_carried_passthrough_output_binding_name(block, op_idx, op, output)
            })
            .or_else(|| self.loop_head_phi_latch_binding_name(block, op_idx, output));
        if loop_carried_lhs_name.is_none()
            && merged_read_claim.is_none()
            && !snapshot_required
            && self.output_used_only_by_passthrough_chain(block, op_idx, output)
        {
            return Ok(None);
        }
        let block_idx_for_rhs = self.block_position(block);
        let scoped_loop_keys = loop_carried_lhs_name.as_ref().and_then(|name| {
            let block_idx = block_idx_for_rhs?;
            let output_key = VarnodeKey::from(output);
            let mut keys = vec![output_key.clone()];
            for input in &op.inputs {
                if input.is_constant {
                    continue;
                }
                let input_key = VarnodeKey::from(input);
                if input_key != output_key
                    && Self::varnode_key_may_alias_output(&input_key, &output_key)
                {
                    keys.push(input_key);
                }
            }
            keys.sort_by_key(|key| (key.space_id, key.offset, key.size));
            keys.dedup();
            let previous = keys
                .into_iter()
                .map(|key| {
                    let scoped_key = (block_idx, key);
                    let previous = self
                        .explicit_merge_bindings
                        .insert(scoped_key.clone(), name.clone());
                    (scoped_key, previous)
                })
                .collect::<Vec<_>>();
            self.invalidate_materialization_dependent_caches();
            Some(previous)
        });
        let register_param_width_mark = self.register_param_width_checkpoint();
        let rhs = if scoped_loop_keys.is_some()
            && let Some(block_idx) = block_idx_for_rhs
        {
            self.with_lowering_site(LoweringSite { block_idx, op_idx }, |this| {
                this.try_lower_materialized_output_rhs(block_addr, op)
            })
        } else {
            self.try_lower_materialized_output_rhs(block_addr, op)
        };
        if let Some(previous_bindings) = scoped_loop_keys {
            for (key, previous) in previous_bindings {
                if let Some(previous) = previous {
                    self.explicit_merge_bindings.insert(key, previous);
                } else {
                    self.explicit_merge_bindings.remove(&key);
                }
            }
            self.invalidate_materialization_dependent_caches();
        }
        let rhs = match rhs {
            Ok(Some(rhs)) => rhs,
            Ok(None) => {
                self.rollback_register_param_widths(register_param_width_mark);
                return Ok(None);
            }
            Err(err) => {
                self.rollback_register_param_widths(register_param_width_mark);
                return Err(err);
            }
        };
        let legacy_inline_candidate =
            self.output_replacement_is_complete(block, op_idx, output, &rhs);
        let replacement_plan =
            self.build_replacement_value_plan(block, op_idx, terminator_index, output, &rhs);
        let direct_successor_merge_lhs_name =
            self.merge_binding_name_for_direct_successor_accumulator(block, op_idx, output, &rhs);
        let merge_lhs_name = if loop_carried_lhs_name.is_none() {
            self.merge_binding_name_for_materialized_output(block, op_idx, output, &rhs)
        } else {
            None
        };
        let call_result_merge_lhs_name = block_idx_for_rhs.and_then(|block_idx| {
            self.call_result_name_merging_with_definition(block_idx, op_idx, output)
        });
        let primary_return_live_out_name = self
            .register_namer()
            .is_primary_return_register(output)
            .then_some(block_idx_for_rhs)
            .flatten()
            .and_then(|block_idx| {
                self.prove_definition_reaches_return(block_idx, op_idx, output)
                    .map(|proof| (block_idx, proof))
            })
            .and_then(|(block_idx, proof)| {
                self.primary_return_name_from_live_out_proof(output, block_idx, op_idx, proof)
            });
        if replacement_plan.is_complete()
            && !snapshot_required
            && !self.def_reads_global_written_before_use(block, op_idx, op, output, Some(&rhs))
            && !block_idx_for_rhs
                .is_some_and(|block_idx| self.output_exceeds_implied_ref_limit(block_idx, op_idx))
            && loop_carried_lhs_name.is_none()
            && merged_read_claim.is_none()
            && merge_lhs_name.is_none()
            && call_result_merge_lhs_name.is_none()
            && !self.output_is_read_by_phi(block_idx_for_rhs, op_idx)
            // SLEIGH Return inputs are control/stack targets, so same-block
            // consumer analysis under-counts ABI live-out. Preserve the
            // binding only when this exact definition has a kill-free path to
            // a machine return; unrelated register roles may still be inlined.
            && primary_return_live_out_name.is_none()
        {
            self.trace_materialization_plan(
                block_addr,
                op,
                output,
                &rhs,
                replacement_plan,
                "representative_downgrade",
            );
            self.telemetry
                .materialization
                .representative_downgrade_count += 1;
            self.rollback_register_param_widths(register_param_width_mark);
            return Ok(None);
        }
        let no_consumer_profile =
            self.analyze_no_consumer_materialization_profile(block, op_idx, output, &rhs);
        let no_consumer_hazard = if replacement_plan.rejection_reason()
            == Some(MaterializationRejectionReason::AliasUnsafe)
        {
            Some(Self::classify_alias_unsafe_hazard(
                block,
                op_idx,
                terminator_index,
                output,
                &rhs,
            ))
        } else {
            None
        };
        let no_consumer_decision = Self::classify_no_consumer_materialization_decision(
            output,
            &rhs,
            legacy_inline_candidate,
            replacement_plan,
            no_consumer_hazard,
            no_consumer_profile,
            self.is_hidden_pspec_register_output(output),
        );
        match no_consumer_decision {
            NoConsumerMaterializationDecision::Suppress
            | NoConsumerMaterializationDecision::SuppressAlways => {
                let suppression_enabled = matches!(
                    no_consumer_decision,
                    NoConsumerMaterializationDecision::SuppressAlways
                ) || Self::no_consumer_suppression_enabled();
                self.trace_no_consumer_materialization(
                    block_addr,
                    op.seq_num,
                    if suppression_enabled {
                        "suppressed"
                    } else {
                        "suppression_candidate"
                    },
                    output,
                    &rhs,
                    Self::should_preserve_materialized_expr(&rhs),
                    legacy_inline_candidate,
                    no_consumer_profile,
                );
                self.trace_no_consumer_suppression_detail(
                    block,
                    op_idx,
                    output,
                    &rhs,
                    suppression_enabled,
                );
                if !read_by_name
                    && merge_lhs_name.is_none()
                    && direct_successor_merge_lhs_name.is_none()
                    && merged_read_claim.is_none()
                {
                    // A provably consumer-free pure temporary op is dead even
                    // when builder-side suppression is disabled (normalize DCE
                    // deletes it); do not let its speculative read lock an ABI
                    // parameter's width.
                    self.rollback_register_param_widths(register_param_width_mark);
                    if suppression_enabled {
                        self.trace_no_consumer_suppressed(block_addr, op.seq_num, output, &rhs);
                        return Ok(None);
                    }
                }
                self.trace_no_consumer_kept(
                    block_addr,
                    op.seq_num,
                    output,
                    &rhs,
                    NoConsumerMaterializationKeepReason::SuppressionDisabled,
                );
            }
            NoConsumerMaterializationDecision::Keep(reason) => {
                if reason != NoConsumerMaterializationKeepReason::NotUnknownNoConsumerFound {
                    self.trace_no_consumer_materialization(
                        block_addr,
                        op.seq_num,
                        "kept",
                        output,
                        &rhs,
                        Self::should_preserve_materialized_expr(&rhs),
                        legacy_inline_candidate,
                        no_consumer_profile,
                    );
                    self.trace_no_consumer_kept(block_addr, op.seq_num, output, &rhs, reason);
                }
            }
        }
        if legacy_inline_candidate {
            self.telemetry
                .materialization
                .materialization_inline_suppressed_count += 1;
            self.trace_materialization_plan(
                block_addr,
                op,
                output,
                &rhs,
                replacement_plan,
                "inline_suppressed",
            );
        } else {
            self.trace_materialization_plan(
                block_addr,
                op,
                output,
                &rhs,
                replacement_plan,
                "materialized_binding",
            );
        }
        let preserve_materialization = Self::should_preserve_materialized_expr(&rhs);
        let name_claim_is_safe = |this: &Self, name: &str| {
            block_idx_for_rhs.is_none_or(|bi| {
                !this.cover_proves_existing_name_claim_interferes(bi, op_idx, output, name)
            })
        };
        let mut lhs_name_is_proven_loop_carried = false;
        let mut guarded_join_widen_to: Option<u32> = None;
        let mut lhs_name = if let Some(name) = self
            .materialized_vns
            .get(&MaterializedVarnodeKey::new(output, op))
            .filter(|_| {
                self.early_named_definitions
                    .contains(&MaterializedVarnodeKey::new(output, op))
            })
            .cloned()
        {
            // A read past a cmov's guard that arrived before this statement
            // (a return is lowered ahead of its block) already named this
            // write, and the default it selects against, as one variable.
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if let Some(name) = self.instruction_select_half_binding_name(block, op_idx, output)
        {
            // The guarded half of one instruction's select must write the
            // variable its default half wrote; any other name splits the
            // select and leaves one path reading something else. This comes
            // before every naming heuristic below, which choose a name for a
            // value, not for one half of a value.
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if let Some(name) = merged_read_claim.filter(|n| name_claim_is_safe(self, n)) {
            self.bind_materialized_output_to_existing_name(op, output, &name, true);
            name
        } else if let Some((name, widen_to)) =
            guarded_carried_name.filter(|(n, _)| name_claim_is_safe(self, n))
        {
            guarded_join_widen_to = widen_to;
            self.bind_materialized_output_to_existing_name(op, output, &name, true);
            name
        } else if let Some(name) = loop_carried_lhs_name.filter(|n| name_claim_is_safe(self, n)) {
            self.seed_loop_carried_binding_initializer_from_edge_zero(block, output, &name);
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            lhs_name_is_proven_loop_carried = true;
            name
        } else if let Some(name) =
            direct_successor_merge_lhs_name.filter(|n| name_claim_is_safe(self, n))
        {
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if let Some(name) = merge_lhs_name.filter(|n| name_claim_is_safe(self, n)) {
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if let Some(name) =
            call_result_merge_lhs_name.filter(|n| name_claim_is_safe(self, n))
        {
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if let Some(name) = self
            .full_width_primary_return_surface_name(block, op_idx, op, output)
            .filter(|n| name_claim_is_safe(self, n))
        {
            // A full-width primary-return extension must establish the ABI
            // surface when it overwrites an observed call carrier. Reusing the
            // narrower lane's binding leaves later cross-block RAX reads able
            // to select the pre-extension call result instead of this value.
            self.ensure_live_register_binding(&name, self.options.pointer_size);
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if let Some((name, binding_size)) = self
            .live_register_lhs_name_for_partial_gpr_join_family(output)
            .filter(|(n, _)| name_claim_is_safe(self, n))
        {
            self.ensure_live_register_binding(&name, binding_size);
            self.bind_materialized_output_to_existing_name(op, output, &name, true);
            name
        } else if let Some((name, binding_size)) = self
            .live_register_lhs_name_for_passthrough_join_store_producer(block, op_idx, output, &rhs)
            .filter(|(n, _)| name_claim_is_safe(self, n))
        {
            self.ensure_live_register_binding(&name, binding_size);
            self.bind_materialized_output_to_existing_name(op, output, &name, true);
            name
        } else if let Some((name, binding_size)) = self
            .live_register_lhs_name_for_safe_missing_merge(
                block,
                op_idx,
                op,
                output,
                &rhs,
                replacement_plan,
            )
            .filter(|(n, _)| name_claim_is_safe(self, n))
        {
            self.ensure_live_register_binding(&name, binding_size);
            self.bind_materialized_output_to_existing_name(op, output, &name, true);
            name
        } else if let Some(proof) = self.prove_same_block_register_join(block, op_idx, output) {
            let name = proof.binding_name;
            guarded_join_widen_to = proof.widen_to_bytes;
            // Reuse the prior same-block binding for register redefs (cmov default
            // + overrides on EAX/RAX). Without this, each write to the primary
            // return register gets a fresh temp and the cmov chain cannot compose.
            // When the prior is a full-width primary-return surface (rax) and this
            // write is EAX, alias join already returns that name.
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if let Some(name) = self
            .same_block_cmov_entry_register_binding_name(block, op_idx, output)
            .filter(|n| name_claim_is_safe(self, n))
        {
            // A guarded cmov write may be the first definition of an
            // entry-owned register in this block. Keep the ABI parameter as
            // the sequential carrier so the fall-through path retains the
            // incoming value when the guarded write is skipped.
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else if primary_return_live_out_name.is_some()
            && !Self::output_has_consumed_interval_before_redefinition(block, op_idx, output)
            // ARM/AArch64 r0/x0 are both param and return; forcing the HW name
            // there collapses call-arg vs result identity. x86 eax/rax is
            // return-only under the active CCs.
            && !self
                .register_namer()
                .register_name_with_param_owned(output.offset, output.size)
                .is_some_and(|(_, idx)| idx.is_some())
            // Always prefer the ABI return register surface for non-param
            // primary-return writes so sum/cmov arms share one name with
            // `return eax`/`return rax`. Normalize folds adjacent
            // `eax = C; return eax` via collapse_trivial_assign_returns.
            && let Some(name) =
                primary_return_live_out_name.filter(|n| name_claim_is_safe(self, n))
        {
            // Cross-block cmov tails (e.g. saturating_add underflow): the guarded
            // Copy writes the ABI return register with no prior def in *this*
            // block. A fresh uVar is dead after epilogue `return eax` recovery
            // and is stripped by eliminate_dead_temp_assigns — keep the HW name.
            self.ensure_live_register_binding(&name, output.size);
            self.bind_materialized_output_to_existing_name(
                op,
                output,
                &name,
                preserve_materialization,
            );
            name
        } else {
            let site = block_idx_for_rhs.map(|block_idx| LoweringSite { block_idx, op_idx });
            let (name, feeds_loop) =
                self.unclaimed_output_binding_name(site, (op, output), preserve_materialization);
            lhs_name_is_proven_loop_carried = feeds_loop;
            name
        };
        // A name proven loop-carried (`prove_loop_carried_register_update`)
        // already established that THIS definition is the update feeding the
        // next iteration's read of the same register -- e.g. `cur = cur->next`
        // reusing `cur`'s name for the reloaded pointer. The load-address-role
        // check below exists to catch a *different*, unproven case (a name
        // used as a load address elsewhere getting silently repurposed for an
        // unrelated raw-integer value), and doesn't know about that proof; it
        // would otherwise strip the correct name into a fresh temp because the
        // reloaded pointer's p-code type is still a plain integer (`Node *`
        // isn't recognized as `Ptr` until later type inference), leaving the
        // loop's induction variable never reassigned -- an infinite loop at
        // runtime, not merely a readability regression.
        //
        // A definition that reaches a merge with no binding of its own
        // (`MissingMergeBinding`) is in the same position: the merged read
        // prints the register's name, not this definition's, so a fresh temp
        // here leaves that read with the value from before it. Measured on an
        // i686 `-O2` row: `mov ebp, [esi+4]` before a loop that advances
        // `ebp` printed `p = *(esi + 4)` while the loop read `ebp`, the
        // caller's value.
        if !lhs_name_is_proven_loop_carried
            && replacement_plan.rejection_reason()
                != Some(MaterializationRejectionReason::MissingMergeBinding)
            && self.materialized_lhs_conflicts_with_load_address_role(&lhs_name, &rhs)
        {
            lhs_name = self.bind_materialized_output_to_fresh_temp(
                op,
                output,
                expr_type(&rhs),
                preserve_materialization,
            );
        }
        self.record_load_value_roles(&lhs_name, &rhs);
        if self.emit_ready_trace_enabled_for_current_fn() {
            self.emit_ready_trace(format!(
                "materialized-output-binding block=0x{:x} op_seq={} output=space:{} off:0x{:x} size:{} lhs={} rhs={:?}",
                block_addr,
                op.seq_num,
                output.space_id,
                output.offset,
                output.size,
                lhs_name,
                rhs,
            ));
        }
        // One name per def site, first writer wins. A use lowered before this
        // block reaches materialization derives the name itself
        // (`explicit_binding_name`); whichever side is first, both must spell
        // the value the same way or the definition ships under one name and
        // its readers reference another.
        let mut lhs_name = lhs_name;
        if Self::use_count_explicit_rule_enabled() {
            let key = (
                self.lowering_block_index(block),
                op_idx,
                VarnodeKey::from(output),
            );
            match self.materialized_output_names.get(&key) {
                Some(existing) => lhs_name = existing.clone(),
                None => {
                    self.materialized_output_names.insert(key, lhs_name.clone());
                }
            }
        }
        for &(site, carrier) in &guarded_unnamed_carriers {
            self.merged_read_name_claim(site, carrier, &lhs_name);
        }
        let merge_copy = self.call_argument_merge_copy(
            self.lowering_block_index(block),
            op_idx,
            output,
            &lhs_name,
        );
        // A guarded write narrower than the variable it joins is zero-extended
        // into it, as the machine's 32-bit write is. The bytes above the write
        // are never observed (`guarded_write_observed_only_at_its_own_width`),
        // but the variable is declared wider and a bare signed source would
        // sign-extend into it where the machine zero-extends, changing the
        // value of the variable itself.
        let rhs = match guarded_join_widen_to {
            Some(bytes) if bytes > output.size => {
                let unsigned = |bytes: u32| NirType::Int {
                    bits: bytes * 8,
                    signed: false,
                };
                PreHirExpr::Cast {
                    ty: unsigned(bytes),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: unsigned(output.size),
                        expr: Box::new(rhs),
                    }),
                }
            }
            _ => rhs,
        };
        let assign = self.assignment_to(MaterializedVarnodeKey::new(output, op), &lhs_name, rhs);
        let lane_assigns = self.wide_register_lane_assignments(output, &lhs_name);
        let mut stmts = vec![assign];
        if let Some(copy) = merge_copy {
            stmts.push(copy);
        }
        stmts.extend(lane_assigns);
        Ok(Some(if stmts.len() == 1 {
            stmts.pop().expect("one statement")
        } else {
            PreHirStmt::Block(stmts.into())
        }))
    }

    /// Whether a wider register seed spans another independently accessed
    /// lane (for example a 64-bit pair `R17R16` while both `R16` and `R17`
    /// are used as separate 32-bit registers). Such a seed is not a single
    /// scalar value for one narrow lane: the lanes must keep their own
    /// bindings instead of sharing the wide carrier.
    pub(super) fn wider_output_has_independent_lane_access(
        &self,
        wide: &Varnode,
        lane: &Varnode,
    ) -> bool {
        if wide.size <= lane.size || lane.size == 0 || wide.size % lane.size != 0 {
            return false;
        }
        if wide.space_id != lane.space_id
            || lane.offset < wide.offset
            || lane.offset + u64::from(lane.size) > wide.offset + u64::from(wide.size)
        {
            return false;
        }
        // The answer is a fact about the whole function's p-code: remember it
        // per pair instead of walking every varnode of every op per question.
        let pair = (VarnodeKey::from(wide), VarnodeKey::from(lane));
        if let Some(&known) = self.independent_lane_access.borrow().get(&pair) {
            return known;
        }
        let found = self
            .pcode
            .blocks
            .iter()
            .flat_map(|block| block.ops.iter())
            .any(|op| {
                op.inputs.iter().chain(op.output.iter()).any(|vn| {
                    !vn.is_constant
                        && vn.space_id == wide.space_id
                        && vn.size == lane.size
                        && vn.offset >= wide.offset
                        && vn.offset + u64::from(vn.size) <= wide.offset + u64::from(wide.size)
                        && vn.offset != lane.offset
                })
            });
        self.independent_lane_access
            .borrow_mut()
            .insert(pair, found);
        found
    }

    /// Whether the function's entry block saves this same wide preserved
    /// register pair to the stack (the matching prologue spill).
    fn entry_has_callee_saved_prologue_spill(&self, output: &Varnode) -> bool {
        let Some(entry) = self.pcode.blocks.first() else {
            return false;
        };
        let Some(output_name) = self.register_namer().hw_name(output) else {
            return false;
        };
        entry.ops.iter().any(|op| {
            if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
                return false;
            }
            let mut current = op.inputs[2].clone();
            for _ in 0..4 {
                if let Some(name) = self.register_namer().hw_name(&current) {
                    return name.eq_ignore_ascii_case(&output_name);
                }
                let Some((_, def)) = self.lookup_def_site(&current) else {
                    return false;
                };
                match def.opcode {
                    PcodeOpcode::Copy
                    | PcodeOpcode::Cast
                    | PcodeOpcode::IntZExt
                    | PcodeOpcode::IntSExt
                        if !def.inputs.is_empty() =>
                    {
                        current = def.inputs[0].clone();
                    }
                    _ => return false,
                }
            }
            false
        })
    }

    /// Whether `op` writes a callee-saved register by reloading it from a
    /// stack slot in an epilogue position (`block` ends in a return or the
    /// write is a guarded cmov-body restore before the return).
    fn output_is_callee_saved_stack_restore(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
    ) -> bool {
        if !is_register_varnode(output)
            || output.size <= self.options.pointer_size
            || !matches!(
                op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
            || !self.is_callee_saved_register_varnode(output)
            || op.inputs.is_empty()
            || !self.entry_has_callee_saved_prologue_spill(output)
        {
            return false;
        }
        let epilogue_position = self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
            || self.block_terminator_index(block).is_some_and(|term_idx| {
                block
                    .ops
                    .get(term_idx)
                    .is_some_and(|candidate| candidate.opcode == PcodeOpcode::Return)
            });
        if !epilogue_position {
            return false;
        }
        let mut current = op.inputs[0].clone();
        for _ in 0..4 {
            if current.is_constant || is_register_varnode(&current) {
                return false;
            }
            let site = LoweringSite {
                block_idx: self.lowering_block_index(block),
                op_idx,
            };
            let Some((_, def)) = self.lookup_def_site_at(&current, Some(site)) else {
                return false;
            };
            match def.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt => {
                    let Some(input) = def.inputs.first() else {
                        return false;
                    };
                    current = input.clone();
                }
                PcodeOpcode::Load => {
                    return def
                        .inputs
                        .get(1)
                        .and_then(|ptr| self.resolve_stack_address(ptr))
                        .is_some();
                }
                _ => return false,
            }
        }
        false
    }

    /// Hardware name for an exact `(offset, size)` register variant only.
    /// [`Self::sla_hw_name`] falls back to a larger covering register when
    /// the requested sub-register does not exist (for example the high half
    /// of a big-endian AArch64 `x8`, where no 4-byte register sits at the
    /// parent's offset). Synthesizing a lane assignment from that fallback
    /// would emit `x8 = x8 >> 32` and clobber the parent binding itself.
    fn exact_register_name(&self, offset: u64, size: u32) -> Option<String> {
        let namer = self.register_namer();
        if let Some(map) = namer.sla_map.as_ref()
            && let Some(name) = map.get(&(offset, size))
        {
            return Some(name.clone());
        }
        namer
            .model
            .as_ref()
            .and_then(|model| model.exact_name_for(offset, size))
            .map(str::to_string)
    }

    /// Every `(space, offset, size)` a non-constant varnode of the function
    /// has, as an input or an output. Built on first use from the p-code,
    /// which never changes, and shared with every fork.
    pub(in crate::midend::builder) fn accessed_storages(
        &self,
    ) -> std::rc::Rc<super::state::BuilderCacheSet<(u64, u64, u32)>> {
        std::rc::Rc::clone(self.accessed_storage_set.get_or_init(|| {
            std::rc::Rc::new(
                self.pcode
                    .blocks
                    .iter()
                    .flat_map(|block| block.ops.iter())
                    .flat_map(|op| op.inputs.iter().chain(op.output.iter()))
                    .filter(|vn| !vn.is_constant)
                    .map(|vn| (vn.space_id, vn.offset, vn.size))
                    .collect(),
            )
        }))
    }

    /// Keep the disjoint half-register bindings of a wide register pair in
    /// sync with a materialized wide assignment, when the function also
    /// accesses those halves as narrower registers.
    ///
    /// A pair register such as `R17R16` overlaps two architectural 32-bit
    /// registers `R16`/`R17`; code can read or update the halves independently
    /// (a loop-carried `n -= 2; acc += r`). The wide assignment alone leaves
    /// those lane bindings uninitialized or stale. When both half registers
    /// exist in the SLA map and are accessed in this function, project the
    /// assigned wide value onto them; otherwise leave the wide assignment
    /// unchanged.
    fn wide_register_lane_assignments(
        &mut self,
        output: &Varnode,
        wide_name: &str,
    ) -> Vec<PreHirStmt> {
        if output.is_constant || !is_register_space_id(output.space_id) || output.size < 2 {
            return Vec::new();
        }
        let half_size = output.size / 2;
        let low_offset = if self.options.is_big_endian {
            output.offset + u64::from(half_size)
        } else {
            output.offset
        };
        let high_offset = if self.options.is_big_endian {
            output.offset
        } else {
            output.offset + u64::from(half_size)
        };
        let Some(low_name) = self.exact_register_name(low_offset, half_size) else {
            return Vec::new();
        };
        let Some(high_name) = self.exact_register_name(high_offset, half_size) else {
            return Vec::new();
        };
        if low_name.eq_ignore_ascii_case(&high_name) || low_name.eq_ignore_ascii_case(wide_name) {
            return Vec::new();
        }
        // Whether the function names the half register at all: a fact about
        // its p-code, read from the set of storages it touches instead of a
        // walk over every op for each wide assignment.
        let storages = self.accessed_storages();
        let accessed = |offset: u64| storages.contains(&(output.space_id, offset, half_size));
        if !accessed(low_offset) && !accessed(high_offset) {
            return Vec::new();
        }
        let half_bits = half_size.saturating_mul(8);
        let half_ty = NirType::Int {
            bits: half_bits,
            signed: false,
        };
        let wide_ty = NirType::Int {
            bits: output.size.saturating_mul(8),
            signed: false,
        };
        let wide_var = PreHirExpr::Var(wide_name.to_string());
        let low_expr = PreHirExpr::Cast {
            ty: half_ty.clone(),
            expr: Box::new(wide_var.clone()),
        };
        let high_shift = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(wide_var),
            rhs: Box::new(PreHirExpr::Const(i64::from(half_bits), wide_ty.clone())),
            ty: wide_ty,
        };
        let high_expr = PreHirExpr::Cast {
            ty: half_ty,
            expr: Box::new(high_shift),
        };
        let low_name = self.ensure_live_register_binding(&low_name, half_size);
        let high_name = self.ensure_live_register_binding(&high_name, half_size);
        vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(low_name),
                rhs: low_expr,
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(high_name),
                rhs: high_expr,
            },
        ]
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod materialize_tests;

#[cfg(test)]
mod cmov_default_join_tests;
#[cfg(test)]
mod cmov_merge_select_tests;
#[cfg(test)]
mod fcs_host_tests;
#[cfg(test)]
mod fcs_loop_tests;
#[cfg(test)]
mod fcs_switch_tests;
#[cfg(test)]
mod join_web_repair_tests;
#[cfg(test)]
mod join_web_tests;
#[cfg(test)]
mod split_join_tests;
#[cfg(test)]
mod stale_read_tests;

/// Expression nodes carried by one statement -- diagnostics only, so a runaway
/// expression can be attributed to the statement that carries it.
#[allow(dead_code)]
fn diag_stmt_expr_size(stmt: &PreHirStmt) -> usize {
    use fission_midend_structuring::structuring_quality::expr_size;
    match stmt {
        PreHirStmt::Assign { rhs, .. } => expr_size(rhs),
        PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => expr_size(e),
        PreHirStmt::If { cond, .. } => expr_size(cond),
        PreHirStmt::While { cond, .. } | PreHirStmt::DoWhile { cond, .. } => expr_size(cond),
        PreHirStmt::Switch { expr, .. } => expr_size(expr),
        _ => 0,
    }
}

/// The name a statement writes to, for the runaway-expression diagnostic.
#[allow(dead_code)]
fn diag_stmt_target(stmt: &PreHirStmt) -> String {
    match stmt {
        PreHirStmt::Assign { lhs, .. } => format!("{lhs:?}"),
        other => format!("{:?}", std::mem::discriminant(other)),
    }
}
