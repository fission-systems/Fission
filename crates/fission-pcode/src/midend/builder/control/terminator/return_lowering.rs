use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(super) fn side_effect_consumes_primary_return_register_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> bool {
        let ret_regs = self.register_namer().primary_return_registers();
        if ret_regs.is_empty() {
            return false;
        }
        block.ops.iter().take(term_idx).any(|op| {
            matches!(op.opcode, PcodeOpcode::Store)
                && op.inputs.iter().skip(1).any(|input| {
                    ret_regs.iter().any(|ret_reg| {
                        self.varnode_aliases_value(ret_reg, input)
                            || self.varnode_aliases_value(input, ret_reg)
                    })
                })
        })
    }

    /// A store before the terminator writes the primary return register's
    /// *value* to memory (`mov [g], rax`): the register then holds something
    /// the function stored, not necessarily what it returns. Using the
    /// register as the store's address (`mov [rax], cl`) says nothing of the
    /// kind -- `mov rax, rdi; ...; mov [rax], cl; ret` is the shape of a
    /// `memcpy` that returns its destination.
    fn side_effect_stores_primary_return_register_value_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> bool {
        let ret_regs = self.register_namer().primary_return_registers();
        if ret_regs.is_empty() {
            return false;
        }
        block.ops.iter().take(term_idx).any(|op| {
            matches!(op.opcode, PcodeOpcode::Store)
                && op.inputs.iter().skip(2).any(|input| {
                    ret_regs.iter().any(|ret_reg| {
                        self.varnode_aliases_value(ret_reg, input)
                            || self.varnode_aliases_value(input, ret_reg)
                    })
                })
        })
    }

    fn side_effect_consumes_exact_primary_return_register_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> bool {
        let ret_regs = self.register_namer().primary_return_registers();
        if ret_regs.is_empty() {
            return false;
        }
        block.ops.iter().take(term_idx).any(|op| {
            matches!(op.opcode, PcodeOpcode::Store)
                && op
                    .inputs
                    .iter()
                    .skip(1)
                    .any(|input| ret_regs.iter().any(|ret_reg| input == ret_reg))
        })
    }

    fn primary_return_value_flows_to_later_store(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_op_idx: usize,
        term_idx: usize,
        ret_vn: &Varnode,
    ) -> bool {
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .skip(ret_op_idx + 1)
            .any(|(op_idx, op)| {
                matches!(op.opcode, PcodeOpcode::Store)
                    && op.inputs.iter().skip(1).any(|input| {
                        self.varnode_derives_from_varnode_before(block, op_idx, input, ret_vn, 0)
                    })
            })
    }

    fn varnode_derives_from_varnode_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        before_idx: usize,
        value: &Varnode,
        source: &Varnode,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        if self.varnode_aliases_value(source, value) || self.varnode_aliases_value(value, source) {
            return true;
        }
        let Some((_def_idx, def)) =
            block
                .ops
                .iter()
                .enumerate()
                .take(before_idx)
                .rev()
                .find(|(_, op)| {
                    op.output
                        .as_ref()
                        .is_some_and(|output| self.varnode_aliases_value(output, value))
                })
        else {
            return false;
        };
        if !matches!(
            def.opcode,
            PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
        ) {
            return false;
        }
        def.inputs.first().is_some_and(|input| {
            self.varnode_derives_from_varnode_before(block, before_idx, input, source, depth + 1)
        })
    }

    pub(in crate::midend) fn lower_return_join_expr_for_predecessor(
        &mut self,
        pred_idx: usize,
        return_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let return_pcode_idx = self.pcode_block_idx(return_idx);
        let Some(return_block) = self.pcode.blocks.get(return_pcode_idx) else {
            return Ok(None);
        };
        let Some(return_term_idx) = self.block_terminator_index(return_block) else {
            return Ok(None);
        };
        // The caller may replace the entire incoming edge with a return.
        // Recovering its value does not account for effects in the destination:
        // a store, a call, or a classed user operation (a barrier, an
        // `UNLOCK`, or a value the returned register takes), which keeps the
        // registers but must still be performed.
        if return_block.ops[return_term_idx].opcode != PcodeOpcode::Return
            || self
                .last_call_barrier(return_block, return_term_idx)
                .is_some()
            || return_block.ops[..return_term_idx].iter().any(|op| {
                op.opcode == PcodeOpcode::Store
                    || self.is_classed_userop(op)
                    || op
                        .output
                        .as_ref()
                        .is_some_and(|output| self.output_is_mapped_global_memory(output))
            })
        {
            return Ok(None);
        }
        if self.options.calling_convention == CallingConvention::SystemVAmd64
            && self.returns_a_pair()
        {
            return Ok(self.lower_return_pair_for_predecessor(
                pred_idx,
                return_block,
                return_term_idx,
            ));
        }
        if self.options.is_64bit
            && let Some(source_vn) = self.return_join_source_register(return_block, return_term_idx)
        {
            let pred_pcode_idx = self.pcode_block_idx(pred_idx);
            let pcode = self.pcode;
            let Some(pred_block) = pcode.blocks.get(pred_pcode_idx) else {
                return Ok(None);
            };
            let pred_term_idx = self
                .block_terminator_index(pred_block)
                .unwrap_or(pred_block.ops.len());
            return self
                .with_lowering_site(
                    LoweringSite {
                        block_idx: pred_pcode_idx,
                        op_idx: pred_term_idx,
                    },
                    |this| this.lower_wrapped_varnode(&source_vn, &mut HashSet::default()),
                )
                .map(Some);
        }
        // Multi-pred return join: predecessors define the primary return register
        // (EAX on x86-32 / RAX on x64) and a shared exit block ends in RET.
        //
        // - 64-bit: keep the pure-join requirement (existing behavior).
        // - 32-bit: pure join OR epilogue-style join (pop/leave noise). Do not open
        //   join recovery for arbitrary impure exits — that eats natural while
        //   loops (count_bits) by treating the loop exit as a return diamond.
        if !self.return_join_has_primary_return_evidence(return_idx) {
            return Ok(None);
        }
        if self.options.is_64bit {
            // A shared x64 RET may contain epilogue/return-target mechanics
            // while leaving the primary return register untouched. Accept
            // that non-pure join only for an edge whose predecessor itself
            // defines the ABI return register; this preserves direct
            // value-bearing loop exits without opening arbitrary impure loop
            // exits as returns.
            if !self.is_pure_return_join_block(return_idx)
                && (!self.is_epilogue_style_return_join_block(return_idx)
                    || !self.block_has_primary_return_def_before_terminator(pred_idx))
            {
                return Ok(None);
            }
        } else if !self.is_pure_return_join_block(return_idx)
            && !self.is_epilogue_style_return_join_block(return_idx)
        {
            return Ok(None);
        }
        let pred_pcode_idx = self.pcode_block_idx(pred_idx);
        let pcode = self.pcode;
        let Some(pred_block) = pcode.blocks.get(pred_pcode_idx) else {
            return Ok(None);
        };
        let pred_term_idx = self
            .block_terminator_index(pred_block)
            .unwrap_or(pred_block.ops.len());
        if let Some(whole) =
            self.return_register_around_last_write(return_pcode_idx, pred_pcode_idx, pred_term_idx)
        {
            // Only a read whose every byte names the SSA value that reaches the
            // edge. The other ways to lower a register may read the older bits
            // from a variable the last write has replaced, or call them zero.
            let value = self.with_lowering_site(
                LoweringSite {
                    block_idx: pred_pcode_idx,
                    op_idx: pred_term_idx,
                },
                |this| this.ssa_emitted_read(&whole),
            );
            if value.is_some() {
                return Ok(value);
            }
        }
        if let Some(expr) =
            self.lower_primary_return_expr_from_block(pred_pcode_idx, pred_block, pred_term_idx)?
        {
            return Ok(Some(expr));
        }
        let Some(mut ret_vn) = self
            .register_namer()
            .primary_return_registers()
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        if let Some(pcode_reg_space) = self.pcode_register_space_id_for_offset(ret_vn.offset) {
            ret_vn.space_id = pcode_reg_space;
        }
        self.with_lowering_site(
            LoweringSite {
                block_idx: pred_pcode_idx,
                op_idx: pred_term_idx,
            },
            |this| this.lower_wrapped_varnode(&ret_vn, &mut HashSet::default()),
        )
        .map(Some)
    }

    /// The return register as the other edges into `return_idx` write it, when
    /// the last write on the edge from `pred_idx` leaves some of it as it was:
    /// `mov eax, edi; shr al, 2` returns all of `eax`.
    ///
    /// The bits around the last write are returned only when this function put
    /// them there on every path. After `call f; mov al, 9` they are what `f`
    /// left, which no source `return` can name, so the value is the 9. When they
    /// are zero on every path the narrow value already is the whole one.
    fn return_register_around_last_write(
        &self,
        return_idx: usize,
        pred_idx: usize,
        pred_term_idx: usize,
    ) -> Option<Varnode> {
        let pred = self.pcode.blocks.get(pred_idx)?;
        let (_, own) = self.last_primary_return_def_after_barrier(pred, pred_term_idx)?;
        if own.size >= self.options.pointer_size {
            return None;
        }
        let whole = self
            .heritage_predecessors
            .get(return_idx)?
            .iter()
            .filter_map(|&idx| {
                let block = self.pcode.blocks.get(idx)?;
                let end = self
                    .block_terminator_index(block)
                    .unwrap_or(block.ops.len());
                let (at, vn) = self.last_primary_return_def_after_barrier(block, end)?;
                Some(
                    self.narrow_zero_extended_primary_return_source(block, at, &vn)
                        .unwrap_or(vn),
                )
            })
            // Wider than one register is a pair, whose other half is not
            // "around" this write.
            .filter(|vn| {
                vn.size > own.size
                    && vn.size <= self.options.pointer_size
                    && Self::varnode_covers(vn, &own)
            })
            .max_by_key(|vn| vn.size)?;
        self.function_writes_bits_around(&whole, &own, pred_idx, pred_term_idx)
            .then_some(whole)
    }

    /// When a block's final write to the return register is narrower than the
    /// ABI return register (`movzx eax, sil; shl eax, cl; or al, [rdx]; ret`),
    /// return the whole register if every path wrote it and bits outside `own`
    /// are not proven zero.
    fn single_block_return_register_around_last_write(
        &self,
        block_idx: usize,
        term_idx: usize,
        own: &Varnode,
    ) -> Option<Varnode> {
        let mut whole = self
            .register_namer()
            .primary_return_registers()
            .into_iter()
            .find(|vn| {
                vn.size > own.size
                    && vn.size <= self.options.pointer_size
                    && Self::varnode_covers(vn, own)
            })?;
        if let Some(pcode_reg_space) = self.pcode_register_space_id_for_offset(whole.offset) {
            whole.space_id = pcode_reg_space;
        }
        let pcode_idx = self.pcode_block_idx(block_idx);
        self.function_writes_bits_around(&whole, own, pcode_idx, term_idx)
            .then_some(whole)
    }

    /// Fallback for single-block narrow return writes when scalar SSA was not
    /// admitted (e.g. `movzx eax, sil; shl eax, cl; or al, [rdx]; ret`).
    ///
    /// Finds the most recent write in the same block (after the last register
    /// barrier) that covers all of `ret_vn` at a wider register width. If the
    /// bits outside `ret_vn` are not proven zero, recombines them with the
    /// narrow return expression.
    fn compose_narrow_return_with_upper_bytes(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        ret_op_idx: usize,
        ret_vn: &Varnode,
        low_expr: &PreHirExpr,
    ) -> Option<PreHirExpr> {
        if self.primary_return_def_is_same_block_cmov_body(block, ret_op_idx) {
            return None;
        }
        let start = self
            .last_register_barrier(block, term_idx)
            .map_or(0, |idx| idx + 1);
        let pcode_idx = self.pcode_block_idx(block_idx);
        let is_low_part = |part: &Varnode, of: &Varnode| match self.options.is_big_endian {
            true => part.offset + u64::from(part.size) == of.offset + u64::from(of.size),
            false => part.offset == of.offset,
        };

        let mut wide_site: Option<(usize, Varnode)> = None;
        for op_idx in (start..ret_op_idx).rev() {
            let op = block.ops.get(op_idx)?;
            let Some(out) = op.output.as_ref() else {
                continue;
            };
            if out.space_id != ret_vn.space_id {
                continue;
            }
            if !predicate_matching::varnodes_overlap(out, ret_vn)
                && !(out.offset >= ret_vn.offset
                    && out.offset < ret_vn.offset + u64::from(self.options.pointer_size))
            {
                continue;
            }
            // Skip writes strictly inside `ret_vn` itself.
            if Self::varnode_covers(ret_vn, out) {
                continue;
            }
            // Only accept writes covering `ret_vn` up to pointer width.
            if out.size <= ret_vn.size
                || out.size > self.options.pointer_size
                || !Self::varnode_covers(out, ret_vn)
            {
                return None;
            }
            // Unwrap `rax = zext(eax)` so we inspect the real producer of `eax`.
            if op.opcode == PcodeOpcode::IntZExt
                && let Some(from) = op.inputs.first()
                && from.space_id == ret_vn.space_id
                && from.size > ret_vn.size
                && Self::varnode_covers(out, from)
                && is_low_part(from, out)
            {
                continue;
            }
            // Skip same-block cmov bodies; scalar lowering cannot represent them safely here.
            if self.op_is_inside_same_block_forward_cmov_body(block, op_idx) {
                return None;
            }
            let site = LoweringSite {
                block_idx: pcode_idx,
                op_idx,
            };
            if self.writes_zero_above(op, site, ret_vn.size, 8) {
                return None;
            }
            wide_site = Some((op_idx, out.clone()));
            break;
        }

        let (wide_op_idx, wide_out) = wide_site?;
        // Ensure no intervening op between wide_op_idx and ret_op_idx partially
        // overwrote the upper bytes of wide_out outside ret_vn.
        for op_idx in (wide_op_idx + 1)..ret_op_idx {
            let op = block.ops.get(op_idx)?;
            let Some(out) = op.output.as_ref() else {
                continue;
            };
            if predicate_matching::varnodes_overlap(out, &wide_out)
                && !Self::varnode_covers(ret_vn, out)
                && !(op.opcode == PcodeOpcode::IntZExt && Self::varnode_covers(out, &wide_out))
            {
                return None;
            }
        }

        let wide_op = block.ops.get(wide_op_idx)?;
        let mat_key = MaterializedVarnodeKey::new(&wide_out, wide_op);
        let mut clobbered_names: HashSet<String> = block.ops[(wide_op_idx + 1)..=ret_op_idx]
            .iter()
            .filter_map(|op| {
                let out = op.output.as_ref()?;
                self.materialized_vns
                    .get(&MaterializedVarnodeKey::new(out, op))
                    .cloned()
            })
            .collect();
        if let PreHirExpr::Var(low_name) = low_expr {
            clobbered_names.insert(low_name.clone());
        }
        let wide_expr = if let Some(name) = self.materialized_vns.get(&mat_key)
            && !clobbered_names.contains(name)
        {
            PreHirExpr::Var(name.clone())
        } else {
            if matches!(
                wide_op.opcode,
                PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::CallOther
                    | PcodeOpcode::Store
            ) {
                return None;
            }
            if wide_op.opcode == PcodeOpcode::Load
                && block.ops[(wide_op_idx + 1)..ret_op_idx]
                    .iter()
                    .any(|op| op.opcode == PcodeOpcode::Store)
            {
                return None;
            }
            // Temporarily hide materialized names that are overwritten by the
            // intervening/final narrow write so `lower_def_op_at` does not
            // read the post-narrow-write value of a reused register variable
            // (e.g. `movzx eax, sil; shl eax, cl; or al, [rdx]` sharing `uVar0`).
            let saved_mat: Vec<(MaterializedVarnodeKey, String)> = self
                .materialized_vns
                .iter()
                .filter(|(_, name)| clobbered_names.contains(name.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, _) in &saved_mat {
                self.materialized_vns.remove(k);
            }
            let lowered = self
                .lower_def_op_at(
                    LoweringSite {
                        block_idx: pcode_idx,
                        op_idx: wide_op_idx,
                    },
                    wide_op,
                    &mut HashSet::default(),
                )
                .ok();
            for (k, v) in saved_mat {
                self.materialized_vns.insert(k, v);
            }
            lowered?
        };

        let rel_offset = ret_vn.offset.checked_sub(wide_out.offset)?;
        let shift_bytes = if self.options.is_big_endian {
            u64::from(wide_out.size)
                .checked_sub(rel_offset)?
                .checked_sub(u64::from(ret_vn.size))?
        } else {
            rel_offset
        };
        let shift_bits = shift_bytes * 8;
        let wide_bits = wide_out.size * 8;
        let low_bits = ret_vn.size * 8;
        let full_mask = if wide_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << wide_bits) - 1
        };
        let part_mask = ((1u64 << low_bits) - 1) << shift_bits;
        let clear_mask = full_mask & !part_mask;
        let wide_ty = NirType::Int {
            bits: wide_bits,
            signed: false,
        };
        let low_ty = NirType::Int {
            bits: low_bits,
            signed: false,
        };

        let upper_part = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Cast {
                ty: wide_ty.clone(),
                expr: Box::new(wide_expr),
            }),
            rhs: Box::new(PreHirExpr::Const(clear_mask as i64, wide_ty.clone())),
            ty: wide_ty.clone(),
        };
        let low_cast = PreHirExpr::Cast {
            ty: wide_ty.clone(),
            expr: Box::new(PreHirExpr::Cast {
                ty: low_ty,
                expr: Box::new(low_expr.clone()),
            }),
        };
        let low_part = if shift_bits == 0 {
            low_cast
        } else {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(low_cast),
                rhs: Box::new(PreHirExpr::Const(shift_bits as i64, wide_ty.clone())),
                ty: wide_ty.clone(),
            }
        };
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(upper_part),
            rhs: Box::new(low_part),
            ty: wide_ty,
        })
    }

    /// Whether every path to `end_idx` in `block_idx` writes all of `whole` at
    /// once with no call after that write, and some path leaves bits outside
    /// `part` that are not known to be zero.
    ///
    /// A write its own block can skip (`cmove eax, esi`) is not on every path,
    /// and scalar SSA takes it for the only one, so meeting one is a "no".
    fn function_writes_bits_around(
        &self,
        whole: &Varnode,
        part: &Varnode,
        block_idx: usize,
        end_idx: usize,
    ) -> bool {
        let is_low_part = |part: &Varnode, of: &Varnode| match self.options.is_big_endian {
            true => part.offset + u64::from(part.size) == of.offset + u64::from(of.size),
            false => part.offset == of.offset,
        };
        let mut any_bits = !is_low_part(part, whole);
        let mut seen = HashSet::default();
        let mut pending = vec![(block_idx, end_idx, whole.clone())];
        'paths: while let Some((idx, end, mut whole)) = pending.pop() {
            let Some(block) = self.pcode.blocks.get(idx) else {
                return false;
            };
            let call = self.last_call_barrier(block, end);
            for at in (call.map_or(0, |at| at + 1)..end).rev() {
                let op = &block.ops[at];
                let Some(output) = &op.output else {
                    continue;
                };
                if predicate_matching::varnodes_overlap(output, &whole)
                    && self.op_is_inside_same_block_forward_cmov_body(block, at)
                {
                    return false;
                }
                if Self::varnode_covers(output, &whole) {
                    let from = op.inputs.first();
                    // `rax = zext(eax)`: an older write made `eax`, and the
                    // rest is zero.
                    if op.opcode == PcodeOpcode::IntZExt
                        && let Some(from) = from
                        && from.size > part.size
                        && Self::varnode_covers(output, from)
                        && is_low_part(from, output)
                    {
                        if from.size < whole.size {
                            whole = from.clone();
                        }
                        continue;
                    }
                    let site = LoweringSite {
                        block_idx: idx,
                        op_idx: at,
                    };
                    any_bits |= !self.writes_zero_above(op, site, part.size, 8);
                    continue 'paths;
                }
                any_bits |= predicate_matching::varnodes_overlap(output, &whole)
                    && !Self::varnode_covers(part, output);
            }
            // Block 0 is also entered from the caller.
            let predecessors = self.heritage_predecessors.get(idx);
            if call.is_some() || idx == 0 || predecessors.is_none_or(|preds| preds.is_empty()) {
                return false;
            }
            for &pred in predecessors.into_iter().flatten() {
                if seen.insert((pred, whole.size)) {
                    let end = self.pcode.blocks.get(pred).map_or(0, |b| b.ops.len());
                    pending.push((pred, end, whole.clone()));
                }
            }
        }
        any_bits
    }

    /// Whether `op`, at `site`, gives its output a value that fits in its low
    /// `size` bytes: a zero extension from there, a small constant, a register
    /// cleared by combining it with itself, a mask, or a copy or zero extension
    /// of such a value, looked for through `depth` definitions.
    fn writes_zero_above(&self, op: &PcodeOp, site: LoweringSite, size: u32, depth: u32) -> bool {
        let fits = |vn: &Varnode| {
            vn.is_constant && size < 8 && (vn.constant_val as u64) >> (size * 8) == 0
        };
        match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::IntZExt, [from]) if from.size <= size => true,
            (PcodeOpcode::Copy | PcodeOpcode::IntZExt, [from]) if from.is_constant => fits(from),
            (PcodeOpcode::Copy | PcodeOpcode::IntZExt, [from]) => {
                depth > 0
                    && self
                        .lookup_def_site_at(from, Some(site))
                        .is_some_and(|(at, def)| {
                            def.output.as_ref().is_some_and(|output| {
                                output.offset == from.offset && Self::varnode_covers(output, from)
                            }) && !self.pcode.blocks.get(at.block_idx).is_some_and(|block| {
                                self.op_is_inside_same_block_forward_cmov_body(block, at.op_idx)
                            }) && self.writes_zero_above(def, at, size, depth - 1)
                        })
            }
            (PcodeOpcode::IntXor | PcodeOpcode::IntSub, [left, right]) => left == right,
            (PcodeOpcode::IntAnd, inputs) => inputs.iter().any(fits),
            _ => false,
        }
    }

    pub(super) fn last_def_of_varnode_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        target: &Varnode,
    ) -> Option<(usize, Varnode)> {
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .rev()
            .find_map(|(op_idx, op)| {
                op.output
                    .as_ref()
                    .filter(|output| *output == target)
                    .map(|output| (op_idx, output.clone()))
            })
    }

    pub(super) fn conditional_return_value_source(
        &self,
        return_block: &crate::pcode::PcodeBasicBlock,
        return_term_idx: usize,
        merge_vn: &Varnode,
    ) -> Option<(usize, Varnode)> {
        if self.register_namer().is_primary_return_register(merge_vn) {
            return Some((return_term_idx, merge_vn.clone()));
        }

        let start = return_block
            .ops
            .iter()
            .take(return_term_idx)
            .rposition(|op| self.clobbers_call_registers(op) || op.opcode == PcodeOpcode::Store)
            .map_or(0, |idx| idx + 1);

        return_block
            .ops
            .iter()
            .enumerate()
            .take(return_term_idx)
            .skip(start)
            .rev()
            .find_map(|(op_idx, op)| {
                let output = op.output.as_ref()?;
                if !self.register_namer().is_primary_return_register(output) {
                    return None;
                }
                op.inputs
                    .iter()
                    .any(|input| input == merge_vn)
                    .then(|| (op_idx, merge_vn.clone()))
            })
    }

    pub(super) fn predecessor_primary_return_expr(
        &mut self,
        return_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let Some(preds) = self.predecessors.get(return_idx) else {
            return Ok(None);
        };
        let mut recovered: Vec<PreHirExpr> = Vec::new();
        for pred_idx in preds.clone() {
            if pred_idx == return_idx {
                continue;
            }
            let pred_pcode_idx = self.pcode_block_idx(pred_idx);
            let pcode = self.pcode;
            let Some(pred_block) = pcode.blocks.get(pred_pcode_idx) else {
                continue;
            };
            let pred_term_idx = self
                .block_terminator_index(pred_block)
                .unwrap_or(pred_block.ops.len());
            let outer = self.join_web.returned_from.replace(pred_pcode_idx);
            let expr = self.lower_primary_return_expr_from_block(
                pred_pcode_idx,
                pred_block,
                pred_term_idx,
            );
            self.join_web.returned_from = outer;
            let Some(expr) = expr? else {
                return Ok(None);
            };
            recovered.push(expr);
        }
        let Some(first) = recovered.first().cloned() else {
            return Ok(None);
        };
        let canonical = strip_casts(&first);
        if recovered.iter().all(|expr| strip_casts(expr) == canonical) {
            Ok(Some(first))
        } else {
            Ok(None)
        }
    }

    pub(super) fn lower_return_terminator(
        &mut self,
        idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let expr = self.lower_return_terminator_impl(idx, block, term_idx)?;
        Ok(expr.filter(|expr| !self.expr_repeats_an_emitted_call(expr)))
    }

    /// Whether `expr` is a call instruction lowered a second time.
    ///
    /// Every call instruction is emitted as its own statement. When the return
    /// register's reaching definition is a call nothing bound a result for --
    /// the function shows no other evidence of returning a value, so the call
    /// was not observed -- lowering that register rebuilds the call, without
    /// its arguments: `f(x); ... return f();` runs `f` twice. Such a return
    /// has no value the function is known to produce, and is left bare.
    /// A tail call's origin is a jump, which is not emitted anywhere else, so
    /// `return f(x)` built from one stays.
    fn expr_repeats_an_emitted_call(&self, expr: &PreHirExpr) -> bool {
        let mut expr = expr;
        while let PreHirExpr::Cast { expr: inner, .. } = expr {
            expr = inner;
        }
        let PreHirExpr::Call {
            origin: Some(origin),
            ..
        } = expr
        else {
            return false;
        };
        self.pcode.blocks.iter().any(|block| {
            block.ops.iter().any(|op| {
                op.address == origin.instruction_address
                    && matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
            })
        })
    }

    fn lower_return_terminator_impl(
        &mut self,
        idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if self.uses_primary_return_registers()
            && let Some(expr) = self.lower_return_pair_expr_from_block(idx, block, term_idx)?
        {
            return Ok(Some(expr));
        }
        if self.uses_primary_return_registers()
            && let Some((ret_op_idx, ret_vn)) =
                self.last_primary_return_def_after_barrier(block, term_idx)
        {
            if matches!(
                self.options.calling_convention,
                CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
            ) && self
                .primary_return_value_flows_to_later_store(block, ret_op_idx, term_idx, &ret_vn)
            {
                return Ok(None);
            }
            let ret_vn = self
                .narrow_zero_extended_primary_return_source(block, ret_op_idx, &ret_vn)
                .unwrap_or(ret_vn);
            let ret_vn = self
                .widen_lane0_of_vector_return_def(block, ret_op_idx, term_idx, &ret_vn)
                .unwrap_or(ret_vn);
            // x86 cmov: last def of EAX may be a guarded Copy inside a same-block
            // CBranch skip. Inlining that Copy's RHS always is wrong (it only runs
            // on the taken path). Prefer the live register *name* so prior
            // default + guarded overrides compose as:
            //   eax = hi; if (le) eax = value; if (lt) eax = lo; return eax;
            if self.primary_return_def_is_same_block_cmov_body(block, ret_op_idx)
                && let Some(expr) =
                    self.cmov_live_primary_return_register_var(block, &ret_vn, ret_op_idx)
            {
                if preview_builder_diag_enabled() {
                    eprintln!(
                        "[DIAG] return recovery: block={} path=cmov_live_register op_idx={} expr={:?}",
                        idx, ret_op_idx, expr
                    );
                }
                return Ok(Some(expr));
            }
            let expr = Some(
                self.lower_local_primary_return_value(idx, block, term_idx, ret_op_idx, &ret_vn)?,
            );
            if preview_builder_diag_enabled() {
                eprintln!(
                    "[DIAG] return recovery: block={} path=local_primary_def op_idx={} source={:?} expr={:?}",
                    idx, ret_op_idx, ret_vn, expr
                );
            }
            return Ok(expr);
        }
        // A declared-void call still clobbers the ABI result slot. With no
        // definition of that slot after the call, an earlier scratch value in
        // the same register cannot be the function's source return value.
        if self.uses_primary_return_registers()
            && self.final_call_result_is_proven_non_source(block, term_idx)
        {
            return Ok(None);
        }
        // The predecessors' value of the return register reaches the `ret`
        // only if nothing in this block replaces it; a call does.
        if self.uses_primary_return_registers()
            && self.last_register_barrier(block, term_idx).is_none()
            && (!self.side_effect_consumes_primary_return_register_before(block, term_idx)
                || self.side_effect_consumes_exact_primary_return_register_before(block, term_idx))
            && let Some(expr) = self.predecessor_primary_return_expr(idx)?
        {
            return Ok(Some(expr));
        }
        // Epilogue-style multi-pred RET (e.g. x86-32 pop/leave + ret): Return's
        // p-code input is the return address, not the ABI return register.
        // Predecessor arms may write *different* values into the primary return
        // register (sum vs INT_MIN cmov). Do not require equal lowered pred
        // exprs — emit the live primary return binding at the join.
        if self.uses_primary_return_registers() && self.is_epilogue_style_return_join_block(idx) {
            if let Some(expr) = self.live_primary_return_register_expr(block, term_idx)? {
                if preview_builder_diag_enabled() {
                    eprintln!(
                        "[DIAG] return recovery: block={} path=epilogue_join_live_primary expr={:?}",
                        idx, expr
                    );
                }
                return Ok(Some(expr));
            }
        }
        if self.uses_primary_return_registers()
            && !self.side_effect_stores_primary_return_register_value_before(block, term_idx)
            && self
                .predecessors
                .get(idx)
                .is_some_and(|preds| !preds.is_empty())
            && let Some(input) = block.ops[term_idx].inputs.last()
            && self.return_input_is_control_target(input)
        {
            // Stack/return-address RET input is control-only. Prefer the live
            // ABI primary return register when this function ever defines that
            // register (loop index / found-path early RET). Only emit bare
            // `return` when there is no function-wide primary-return evidence
            // (void-like). Previously `!return_join_has_primary_return_evidence`
            // alone forced bare return on match-path blocks whose predecessors
            // end in CBranch without a local EAX/RAX def, dropping a live
            // loop-carried return index (`linear_search`-class).
            if self.return_input_is_stack_target(input)
                && !self.return_join_has_primary_return_evidence(idx)
                && !self.block_has_primary_return_def_before_terminator(idx)
                && !self.function_has_primary_return_def()
                && !self
                    .last_call_barrier(block, term_idx)
                    .is_some_and(|call| self.function_tail_calls_callee_of(&block.ops[call]))
            {
                return Ok(None);
            }
            return self.live_primary_return_register_expr(block, term_idx);
        }
        if self.uses_primary_return_registers()
            && let Some(input) = block.ops[term_idx].inputs.last()
            && !self.return_input_is_control_target(input)
        {
            return self
                .lower_wrapped_varnode(input, &mut HashSet::default())
                .map(Some);
        }
        if self.uses_primary_return_registers()
            && !self.function_has_primary_return_def()
            && let Some(result) = self.forwarded_integer_result(
                block,
                LoweringSite {
                    block_idx: idx,
                    op_idx: term_idx,
                },
            )
        {
            return Ok(Some(result));
        }
        // Last resort: control-target RET with no pred map still recovers the
        // live ABI return register when the function wrote it -- but only if
        // that write wasn't already consumed by an intervening side effect
        // (e.g. stored to a global) before this RET, same guard the more
        // specific branch above respects. Without this, a function that
        // writes the primary return register for an unrelated reason (a
        // value later stored elsewhere, not actually returned) then returns
        // void via the link register got a return value synthesized for it
        // that was never live (`aarch64_return_join_with_terminal_store_
        // does_not_synthesize_live_return`-class).
        if self.uses_primary_return_registers()
            && self.function_has_primary_return_def()
            && !self.side_effect_stores_primary_return_register_value_before(block, term_idx)
            && let Some(expr) = self.live_primary_return_register_expr(block, term_idx)?
        {
            if preview_builder_diag_enabled() {
                eprintln!(
                    "[DIAG] return recovery: block={} path=function_wide_live_primary expr={:?}",
                    idx, expr
                );
            }
            return Ok(Some(expr));
        }
        // Whole-vector return (e.g. x86-64 `pxor xmm1, xmm0; ret` or AArch64
        // `fmla v0.4s, v1.4s, v2.4s; ret`): scalar `is_float_return_register`
        // excludes >8-byte writes to avoid epilogue zeroing, so when no scalar
        // return register is defined anywhere in the function, recover a live
        // non-zeroing vector definition that does not flow into a later store.
        if self.uses_primary_return_registers()
            && !self.function_has_primary_return_def()
            && let Some((ret_op_idx, ret_vn)) =
                self.last_vector_return_def_after_barrier(block, term_idx)
            && !self.primary_return_value_flows_to_later_store(block, ret_op_idx, term_idx, &ret_vn)
        {
            let expr = self.with_lowering_site(
                LoweringSite {
                    block_idx: idx,
                    op_idx: term_idx,
                },
                |this| this.lower_wrapped_varnode(&ret_vn, &mut HashSet::default()),
            )?;
            if preview_builder_diag_enabled() {
                eprintln!(
                    "[DIAG] return recovery: block={} path=vector_return_def op_idx={} source={:?} expr={:?}",
                    idx, ret_op_idx, ret_vn, expr
                );
            }
            return Ok(Some(expr));
        }
        if self.uses_primary_return_registers()
            && let Some(call_idx) = self.last_call_barrier(block, term_idx)
            && let Some(name) = self.guarded_call_carrier_name(block, call_idx)
        {
            if preview_builder_diag_enabled() {
                eprintln!(
                    "[DIAG] return recovery: block={} path=guarded_call_carrier call_idx={} name={}",
                    idx, call_idx, name
                );
            }
            return Ok(Some(PreHirExpr::Var(name)));
        }
        if self.uses_primary_return_registers()
            && self
                .telemetry
                .indirect_control
                .unsupported_indirect_control_count
                == 0
        {
            return Ok(None);
        }

        let op = &block.ops[term_idx];
        op.inputs
            .last()
            .map(|input| self.lower_wrapped_varnode(input, &mut HashSet::default()))
            .transpose()
    }

    // A call implicitly defines the ABI result. A wrapper passing its
    // first argument through unchanged may have no explicit register
    // write at all. Only forward the binding of the last call itself.
    fn forwarded_integer_result(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        site: LoweringSite,
    ) -> Option<PreHirExpr> {
        let ty = self
            .type_context?
            .function_hints
            .as_ref()?
            .return_type_name
            .as_deref()?;
        crate::midend::builder::type_hints::surface_integer_return_type(ty)?;
        let last = self.last_call_barrier(block, site.op_idx)?;
        let ret = self
            .register_namer()
            .primary_return_registers()
            .into_iter()
            .next()?;
        let (binding, name) =
            self.with_lowering_site(site, |this| this.live_call_result_for_return_register(&ret))?;
        (binding.block_idx == site.block_idx && binding.op_idx == last)
            .then_some(PreHirExpr::Var(name))
    }

    pub(super) fn live_primary_return_register_expr(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let Some(mut ret_vn) = self
            .register_namer()
            .primary_return_registers()
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        if let Some(pcode_reg_space) = self.pcode_register_space_id_for_offset(ret_vn.offset) {
            ret_vn.space_id = pcode_reg_space;
        }
        let Some(block_idx) = self.block_position(block) else {
            return Ok(None);
        };
        // No path defines the register: every one ends in a call that leaves
        // no value in it. A merge of the writes before those calls (scalar SSA
        // places one) is not a value to return.
        if self.return_register_left_by_calls_without_result(block_idx, term_idx) {
            return Ok(None);
        }
        self.with_lowering_site(
            LoweringSite {
                block_idx,
                op_idx: term_idx,
            },
            |this| this.lower_wrapped_varnode(&ret_vn, &mut HashSet::default()),
        )
        .map(Some)
    }

    /// When a lane-expanded SIMD instruction (e.g. x86-64 `addps xmm0, xmm1`
    /// or AArch64 `cnt v0.16b, v0.16b` / `eor v0.16b, v0.16b, v1.16b`) writes
    /// all 16 bytes of the float return slot across multiple non-overlapping
    /// lanes at the same instruction address, return the full 16-byte register
    /// instead of silently dropping lanes 1..N as a scalar lane-0 return.
    pub(super) fn widen_lane0_of_vector_return_def(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_op_idx: usize,
        term_idx: usize,
        ret_vn: &Varnode,
    ) -> Option<Varnode> {
        const VECTOR_BYTES: u64 = 16;
        const FULL_MASK: u16 = 0xffff;
        if ret_vn.size >= VECTOR_BYTES as u32
            || !self.register_namer().is_float_return_register(ret_vn)
        {
            return None;
        }
        let lane0_addr = block.ops.get(ret_op_idx)?.address;
        let whole = Varnode {
            size: VECTOR_BYTES as u32,
            ..ret_vn.clone()
        };
        // A later instruction can consume the lanes as a temporary mask or
        // replace them. Coverage alone then cannot establish a vector return.
        if block.ops.get(ret_op_idx + 1..term_idx)?.iter().any(|op| {
            op.address != lane0_addr
                && op.inputs.iter().chain(op.output.iter()).any(|vn| {
                    vn.space_id == whole.space_id
                        && predicate_matching::varnodes_overlap(vn, &whole)
                })
        }) {
            return None;
        }
        let base_off = ret_vn.offset;
        let mut covered: u16 = 0;
        let mut non_zeroing_writes = 0usize;
        for op in block.ops.iter().take(term_idx) {
            if op.address != lane0_addr {
                continue;
            }
            let Some(out) = op.output.as_ref() else {
                continue;
            };
            if !is_register_space_id(out.space_id) || out.size == 0 {
                continue;
            }
            let rel_start = out.offset.checked_sub(base_off)?;
            if rel_start >= VECTOR_BYTES {
                continue;
            }
            let rel_end = rel_start.saturating_add(u64::from(out.size));
            if rel_end > VECTOR_BYTES {
                continue;
            }
            for byte in rel_start..rel_end {
                covered |= 1u16 << byte;
            }
            let self_clearing = match (op.opcode, op.inputs.as_slice()) {
                (PcodeOpcode::IntXor | PcodeOpcode::IntSub, [left, right]) => left == right,
                (PcodeOpcode::Copy, [src]) => src.is_constant && src.constant_val == 0,
                _ => false,
            };
            if !self_clearing {
                non_zeroing_writes += 1;
            }
        }
        // Require at least two non-zeroing lane writes so a scalar AArch64
        // `fadd d0, d0, d1` paired with its architectural upper-half zero clear
        // stays scalar instead of widening to 16 bytes.
        (non_zeroing_writes >= 2 && covered == FULL_MASK).then_some(whole)
    }

    /// True when `ret_op_idx` is a Copy that a same-block CBranch can skip
    /// (SLEIGH cmov body). Absolute or relative forward targets both count.
    fn primary_return_def_is_same_block_cmov_body(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(ret_op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Copy || op.output.is_none() {
            return false;
        }
        // Walk micro-ops of the same machine instruction for a guarding CBranch.
        for i in (0..ret_op_idx).rev() {
            let cand = &block.ops[i];
            if cand.address != op.address {
                break;
            }
            if cand.opcode != PcodeOpcode::CBranch || cand.inputs.is_empty() {
                continue;
            }
            if let Some(target_op_idx) = crate::midend::cfg::same_block_forward_branch_target_op_idx(
                block,
                i,
                block.ops.len(),
                cand,
                &cand.inputs[0],
            ) {
                if target_op_idx > ret_op_idx {
                    return true;
                }
            }
        }
        // Adjacent pattern: CBranch immediately before the Copy.
        if ret_op_idx > 0 {
            let prev = &block.ops[ret_op_idx - 1];
            if prev.opcode == PcodeOpcode::CBranch && !prev.inputs.is_empty() {
                if let Some(target_op_idx) =
                    crate::midend::cfg::same_block_forward_branch_target_op_idx(
                        block,
                        ret_op_idx - 1,
                        block.ops.len(),
                        prev,
                        &prev.inputs[0],
                    )
                {
                    return target_op_idx > ret_op_idx;
                }
            }
        }
        false
    }

    /// Prefer a stable register/temp binding for a cmov-updated return register
    /// without inlining the last guarded Copy RHS.
    pub(super) fn lower_local_primary_return_value(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        ret_op_idx: usize,
        ret_vn: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let scratch_wide = self.primary_return_def_is_scratch_wide_pair(ret_vn);
        // An extension (`movzx eax, al`) writes the full destination register;
        // do not splice its narrowed source into an earlier wide definition.
        let is_extension = block
            .ops
            .get(ret_op_idx)
            .is_some_and(|op| matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt));
        if !scratch_wide
            && !is_extension
            && !self.primary_return_def_is_same_block_cmov_body(block, ret_op_idx)
            && let Some((covering_idx, covering_vn)) =
                self.wider_covering_primary_return_def_after_barrier(block, ret_op_idx, ret_vn)
            // Splicing is redundant only if the last covering write cleared
            // every upper byte and no later write could have restored one.
            && !(if self.options.is_big_endian {
                covering_vn.offset + u64::from(covering_vn.size) == ret_vn.offset + u64::from(ret_vn.size)
            } else { covering_vn.offset == ret_vn.offset }
            && self.writes_zero_above(&block.ops[covering_idx], LoweringSite {
                block_idx: self.pcode_block_idx(block_idx), op_idx: covering_idx
            }, ret_vn.size, 8)
            && block.ops[covering_idx+1..ret_op_idx].iter().all(|op| op.output.as_ref().is_none_or(|out|
                !predicate_matching::varnodes_overlap(out, &covering_vn) || Self::varnode_covers(ret_vn, out))))
        {
            let spliced = self.with_lowering_site(
                LoweringSite {
                    block_idx,
                    op_idx: term_idx,
                },
                |this| {
                    this.try_lower_spliced_partial_register(&covering_vn, &mut HashSet::default())
                },
            )?;
            if let Some(expr) = spliced {
                if let Some(narrow) = self.narrow_zero_extended_primary_return_source(
                    block,
                    covering_idx,
                    &covering_vn,
                ) && narrow.size < covering_vn.size
                    && Self::varnode_covers(&narrow, ret_vn)
                {
                    return Ok(PreHirExpr::Cast {
                        ty: type_from_size(narrow.size, false),
                        expr: Box::new(expr),
                    });
                }
                return Ok(expr);
            }
        }
        if !scratch_wide
            && self
                .wider_covering_primary_return_def_after_barrier(block, ret_op_idx, ret_vn)
                .is_none()
            && !self.primary_return_def_is_same_block_cmov_body(block, ret_op_idx)
            && let Some(wide_vn) = self.partial_return_splice_target(block, term_idx, ret_vn)
            && let Some(spliced) = self.with_lowering_site(
                LoweringSite {
                    block_idx,
                    op_idx: term_idx,
                },
                |this| this.try_lower_spliced_partial_register(&wide_vn, &mut HashSet::default()),
            )?
        {
            return Ok(spliced);
        }
        let partial = !scratch_wide
            && !is_extension
            && ret_vn.size < self.options.pointer_size
            && !self.primary_return_def_is_same_block_cmov_body(block, ret_op_idx);
        if partial
            && let Some(whole) =
                self.single_block_return_register_around_last_write(block_idx, term_idx, ret_vn)
            && let Some(expr) = self.with_lowering_site(
                LoweringSite {
                    block_idx,
                    op_idx: term_idx,
                },
                |this| this.ssa_emitted_read(&whole),
            )
        {
            return Ok(expr);
        }
        let expr = self.with_lowering_site(
            LoweringSite {
                block_idx,
                op_idx: term_idx,
            },
            |this| this.lower_wrapped_varnode(ret_vn, &mut HashSet::default()),
        )?;
        Ok(if scratch_wide {
            self.truncate_wide_primary_return_expr(expr, ret_vn)
        } else if partial {
            self.compose_narrow_return_with_upper_bytes(
                block_idx, block, term_idx, ret_op_idx, ret_vn, &expr,
            )
            .unwrap_or(expr)
        } else {
            expr
        })
    }

    /// When the last primary return write after the barrier is a narrow
    /// sub-register write (e.g. `sar ax, 0xf`) and an earlier write in the
    /// same block after the barrier covers a strictly wider slice of that
    /// register (e.g. `mov eax, edi`), return that covering write so the
    /// return expression splices the narrow lane into the preserved upper bits.
    fn wider_covering_primary_return_def_after_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_op_idx: usize,
        ret_vn: &Varnode,
    ) -> Option<(usize, Varnode)> {
        if ret_vn.is_constant || !is_register_space_id(ret_vn.space_id) {
            return None;
        }
        let start = self
            .last_register_barrier(block, ret_op_idx)
            .map_or(0, |idx| idx + 1);
        let ret_end = ret_vn.offset.saturating_add(u64::from(ret_vn.size));
        block
            .ops
            .iter()
            .enumerate()
            .take(ret_op_idx)
            .skip(start)
            .rev()
            .find_map(|(op_idx, op)| {
                let output = op.output.as_ref()?;
                if output.is_constant
                    || output.space_id != ret_vn.space_id
                    || !self.register_namer().is_primary_return_register(output)
                    || self.is_return_target_copy(op, output)
                    || self.is_unproduced_incidental_copy_register(output)
                {
                    return None;
                }
                let out_end = output.offset.saturating_add(u64::from(output.size));
                (output.offset <= ret_vn.offset && out_end >= ret_end && output.size > ret_vn.size)
                    .then(|| (op_idx, output.clone()))
            })
    }

    fn cmov_live_primary_return_register_var(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_vn: &Varnode,
        ret_op_idx: usize,
    ) -> Option<PreHirExpr> {
        // Prefer the name chosen when the guarded Copy was materialized.
        if let Some(op) = block.ops.get(ret_op_idx)
            && let Some(output) = op.output.as_ref()
        {
            let key = MaterializedVarnodeKey::new(output, op);
            if let Some(name) = self.materialized_vns.get(&key) {
                return Some(PreHirExpr::Var(name.clone()));
            }
        }
        // Fall back to the hardware return-register name.
        if let Some(name) = self.sla_hw_name(ret_vn.offset, ret_vn.size) {
            return Some(PreHirExpr::Var(name));
        }
        None
    }

    pub(super) fn return_input_is_control_target(&self, input: &Varnode) -> bool {
        self.return_input_derives_from_control_target(input, 0)
    }

    fn return_input_derives_from_control_target(&self, input: &Varnode, depth: usize) -> bool {
        if depth > 6 {
            return false;
        }
        if self.return_input_is_stack_target(input) {
            return true;
        }
        if self.register_namer().is_return_target_register(input) {
            return true;
        }
        self.lookup_def_site(input).is_some_and(|(site, op)| {
            op.output.as_ref().is_some_and(|output| {
                output == input && self.op_derives_return_target(op, site, depth + 1)
            })
        })
    }

    fn op_derives_return_target(&self, op: &PcodeOp, site: LoweringSite, depth: usize) -> bool {
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                op.inputs.first().is_some_and(|input| {
                    self.return_input_derives_from_control_target(input, depth)
                })
            }
            PcodeOpcode::IntAnd => {
                let [lhs, rhs] = op.inputs.as_slice() else {
                    return false;
                };
                // The mask is a literal (ARM) or a value the instruction
                // computes just before (MIPS `jr`: `t = -2; t = t & ra`).
                let is_mask = |vn: &Varnode| {
                    self.constant_value_at(vn, site)
                        .is_some_and(|value| is_mode_bit_mask(value as i64))
                };
                (is_mask(lhs) && self.return_input_derives_from_control_target(rhs, depth))
                    || (is_mask(rhs) && self.return_input_derives_from_control_target(lhs, depth))
            }
            _ => false,
        }
    }

    pub(in crate::midend::builder) fn call_is_return_target_artifact(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if !matches!(
            op.opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
        ) {
            return false;
        }
        let Some(target) = op.inputs.first() else {
            return false;
        };
        let Some(term_idx) = self.block_terminator_index(block) else {
            return false;
        };
        if term_idx <= op_idx || block.ops[term_idx].opcode != PcodeOpcode::Return {
            return false;
        }
        if self.uses_primary_return_registers()
            && op.output.is_none()
            && op.address == block.ops[term_idx].address
        {
            return true;
        }
        if self.return_input_is_control_target(target) {
            return true;
        }
        block.ops[term_idx]
            .inputs
            .last()
            .is_some_and(|input| input == target)
    }

    pub(in crate::midend::builder) fn call_is_terminal_branchind_artifact(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if !matches!(
            op.opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
        ) || op.output.is_some()
        {
            return false;
        }
        let Some(term_idx) = self.block_terminator_index(block) else {
            return false;
        };
        term_idx > op_idx
            && block.ops[term_idx].opcode == PcodeOpcode::BranchInd
            && block.ops[term_idx].address == op.address
    }

    pub(in crate::midend::builder) fn op_is_terminal_branchind_target_artifact(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if !matches!(
            op.opcode,
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
        ) {
            return false;
        }
        let Some(output) = op.output.as_ref() else {
            return false;
        };
        let Some(term_idx) = self.block_terminator_index(block) else {
            return false;
        };
        term_idx > op_idx
            && block.ops[term_idx].opcode == PcodeOpcode::BranchInd
            && block.ops[term_idx]
                .inputs
                .first()
                .is_some_and(|input| input == output)
    }

    fn return_input_is_stack_target(&self, input: &Varnode) -> bool {
        if self.lookup_def_site(input).is_some_and(|(_, op)| {
            op.opcode == PcodeOpcode::Load
                && op
                    .inputs
                    .get(1)
                    .is_some_and(|address| self.is_stack_pointer_operand(address))
        }) {
            return true;
        }
        // A link register reloaded from the frame is the convention's own
        // return target, not a value an instruction popped.
        !self.register_namer().is_return_target_register(input)
            && self.is_popped_return_address(input, self.current_lowering_site, 0)
    }

    /// Whether `value`, read at `scope`, is an address popped off the stack as
    /// the return instruction puts it together: AVR swaps the popped bytes, the
    /// 6502's `RTS` adds one, STM8's `RET` moves the stack pointer first.
    ///
    /// Such a value is made of the popped bytes and constants only, so it says
    /// where the function returns to and nothing about what it returns.
    fn is_popped_return_address(
        &self,
        value: &Varnode,
        scope: Option<LoweringSite>,
        depth: usize,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        let Some((site, op)) = self.lookup_def_site_at(value, scope) else {
            return false;
        };
        if op.output.as_ref() != Some(value) {
            return false;
        }
        match op.opcode {
            PcodeOpcode::Load => op
                .inputs
                .get(1)
                .is_some_and(|address| self.is_stack_pointer_plus_constant(address, site)),
            PcodeOpcode::Copy
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntAdd => {
                let mut popped = false;
                op.inputs.iter().all(|part| {
                    self.constant_value_at(part, site).is_some() || {
                        popped = self.is_popped_return_address(part, Some(site), depth + 1);
                        popped
                    }
                }) && popped
            }
            _ => false,
        }
    }

    /// Whether `address`, read at `scope`, is the stack pointer moved by a
    /// constant.
    fn is_stack_pointer_plus_constant(&self, address: &Varnode, scope: LoweringSite) -> bool {
        if self.is_stack_pointer_operand(address) {
            return true;
        }
        self.lookup_def_site_at(address, Some(scope))
            .is_some_and(|(site, op)| {
                matches!(op.opcode, PcodeOpcode::IntAdd | PcodeOpcode::IntSub)
                    && op
                        .inputs
                        .first()
                        .is_some_and(|base| self.is_stack_pointer_operand(base))
                    && op
                        .inputs
                        .get(1)
                        .is_some_and(|delta| self.constant_value_at(delta, site).is_some())
            })
    }
}
