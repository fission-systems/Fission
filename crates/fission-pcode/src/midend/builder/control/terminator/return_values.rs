use super::super::super::state::PairReturns;
use super::super::super::type_hints::surface_type_byte_size;
use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Return-pair register layout `(low_offset, high_offset, part_bytes, pair_bits)`.
    pub(super) fn return_pair_layout(&self) -> Option<(u64, u64, u32, u32)> {
        match self.options.calling_convention {
            CallingConvention::Arm32 => Some((0x20, 0x24, 4, 64)),
            // Not every x86-64 prototype has `rdx` as its second one: Go's is `rbx`.
            CallingConvention::SystemVAmd64 if self.options.is_64bit => Some((
                self.options.cspec_return_offset?,
                self.options.cspec_return_second_offset?,
                8,
                128,
            )),
            _ => None,
        }
    }

    /// The writes of all of either half before the `return` at `term_idx`. A
    /// narrower write may follow one ([`Self::lower_return_half`]).
    pub(super) fn return_pair_def_after_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<((usize, Varnode), (usize, Varnode))> {
        let (low_off, high_off, part_bytes, _) = self.return_pair_layout()?;
        let is_sysv_x64 = self.options.calling_convention == CallingConvention::SystemVAmd64;
        let start = block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .rposition(|(idx, op)| {
                self.clobbers_call_registers(op) && !self.call_is_return_target_artifact(block, idx)
            })
            .map_or(0, |idx| idx + 1);
        let mut low = None;
        let mut high = None;
        for (op_idx, op) in block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .skip(start)
            .rev()
        {
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if !is_register_space_id(output.space_id) || output.size != part_bytes {
                continue;
            }
            if output.offset == low_off && low.is_none() && !self.is_return_target_copy(op, output)
            {
                if self.return_pair_def_materializes_address(op) {
                    return None;
                }
                low = Some((op_idx, output.clone()));
            } else if output.offset == high_off && high.is_none() {
                if self.return_pair_def_materializes_address(op) {
                    return None;
                }
                high = Some((op_idx, output.clone()));
            }
            if low.is_some() && high.is_some() {
                break;
            }
        }
        let (low_idx, low_vn) = low?;
        let (high_idx, high_vn) = high?;
        if is_sysv_x64 {
            // A low half read again before the `ret` is scratch, but for the
            // flags its own instruction sets from it.
            let low_addr = block.ops[low_idx].address;
            let low_is_read = block.ops[low_idx + 1..term_idx].iter().any(|later| {
                later.address != low_addr
                    && later.inputs.iter().any(|input| {
                        is_register_space_id(input.space_id)
                            && predicate_matching::varnodes_overlap(input, &low_vn)
                    })
            });
            if low_is_read
                || !second_return_half::is_written_for_the_caller(
                    &block.ops,
                    term_idx,
                    low_idx,
                    &high_vn,
                    |register| self.is_stack_pointer_operand(register),
                )
            {
                return None;
            }
        }
        Some(((low_idx, low_vn), (high_idx, high_vn)))
    }

    /// Whether `op` puts an address into its register, which on ARM is a
    /// literal-pool or GOT step towards something else. SysV halves have their
    /// own evidence, and may well be addresses (a string and its length).
    fn return_pair_def_materializes_address(&self, op: &PcodeOp) -> bool {
        if self.options.calling_convention != CallingConvention::Arm32 {
            return false;
        }
        if self.options.relocation_names.contains_key(&op.address) {
            return true;
        }
        if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
            return false;
        }
        self.resolve_global_address(&op.inputs[1], 8)
            .is_some_and(|address| {
                self.options.relocation_names.contains_key(&address)
                    || self.options.global_names.contains_key(&address)
            })
    }

    pub(super) fn compose_return_pair(
        &self,
        first: PreHirExpr,
        second: PreHirExpr,
        part_bytes: u32,
        pair_bits: u32,
    ) -> PreHirExpr {
        let (low, high) = if self.options.is_big_endian {
            (second, first)
        } else {
            (first, second)
        };
        let pair_ty = NirType::Int {
            bits: pair_bits,
            signed: false,
        };
        // Neither half reaches into the other, whatever its own type says: the
        // sign of a `(long long)(int)x` would fill the high half.
        let part_ty = type_from_size(part_bytes, false);
        let widened = |half: PreHirExpr| {
            let half = match expr_type(&half) == part_ty {
                true => half,
                false => PreHirExpr::Cast {
                    ty: part_ty.clone(),
                    expr: Box::new(half),
                },
            };
            Box::new(PreHirExpr::Cast {
                ty: pair_ty.clone(),
                expr: Box::new(half),
            })
        };
        let shifted_high = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: widened(high),
            rhs: Box::new(PreHirExpr::Const(
                i64::from(part_bytes * 8),
                pair_ty.clone(),
            )),
            ty: pair_ty.clone(),
        };
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(shifted_high),
            rhs: widened(low),
            ty: pair_ty,
        }
    }

    fn return_pair_part_is_address_like(&self, expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::Index { .. } => true,
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                self.return_pair_part_is_address_like(expr)
            }
            PreHirExpr::FieldAccess { base, ty, .. } => {
                matches!(ty, NirType::Ptr(_)) || self.return_pair_part_is_address_like(base)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.return_pair_part_is_address_like(lhs)
                    || self.return_pair_part_is_address_like(rhs)
            }
            PreHirExpr::Load { ptr, ty } => {
                matches!(ty, NirType::Ptr(_)) || self.return_pair_part_is_address_like(ptr)
            }
            PreHirExpr::Call { ty, .. } => matches!(ty, NirType::Ptr(_)),
            PreHirExpr::AggregateCopy { src, .. } => self.return_pair_part_is_address_like(src),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.return_pair_part_is_address_like(cond)
                    || self.return_pair_part_is_address_like(then_expr)
                    || self.return_pair_part_is_address_like(else_expr)
            }
            PreHirExpr::Var(name) => {
                self.options
                    .global_names
                    .values()
                    .any(|global| global == name)
                    || self
                        .options
                        .relocation_names
                        .values()
                        .any(|global| sanitize_c_identifier(global) == *name)
            }
            PreHirExpr::Const(_, _) => false,
        }
    }

    /// A function returning a two-register pair (ARM32 `r0:r1` or SysV AMD64
    /// `rax:rdx`) defines both registers on every return path. If some return
    /// block returns only the primary register, the other paths' second
    /// register is scratch, not a high word. On SysV one of them has to return
    /// more than a zero there: a cleared scratch register is no high half. A
    /// path that ends in a tail call returns what the callee does, of which no
    /// instruction here shows a second half, and one that hands on the second
    /// half of a call returns what has no value here ([`callee_second_half`]).
    pub(super) fn function_returns_consistent_pair(&self) -> bool {
        let zero_is_evidence = self.options.calling_convention == CallingConvention::Arm32;
        let mut halves = None;
        let mut saw_pair = false;
        for block in &self.pcode.blocks {
            let Some(term_idx) = self.block_terminator_index(block) else {
                continue;
            };
            if block.ops.get(term_idx).map(|op| op.opcode) != Some(PcodeOpcode::Return) {
                continue;
            }
            let Some(((_, low), (_, high))) = self.return_pair_def_after_barrier(block, term_idx)
            else {
                return false;
            };
            saw_pair |=
                zero_is_evidence || !second_return_half::is_zeroed(&block.ops[..term_idx], &high);
            halves = Some((low, high));
        }
        saw_pair
            && (zero_is_evidence
                || !self.hands_its_return_to_another_function()
                    && !halves.is_some_and(|(low, high)| self.returns_a_callee_half(&low, &high)))
    }

    /// Whether the declared return type (debug info or type context) has no
    /// second half: it fits the first register (`void` included), or is too
    /// large for both. The second register is then scratch or argument state,
    /// and composing a pair would put it into the result -- into its low half
    /// on big-endian ARM.
    pub(super) fn declared_return_is_no_pair(&self, part_bytes: u32) -> bool {
        let declared_size = self.type_context.and_then(|context| {
            let hints = context.function_hints.as_ref()?;
            let name = hints.return_type_name.as_deref()?;
            surface_type_byte_size(name, self.options.pointer_size, context)
        });
        declared_size.is_some_and(|size| size <= part_bytes || size > 2 * part_bytes)
    }

    pub(super) fn lower_return_pair_expr_from_block(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let Some((_, _, part_bytes, pair_bits)) = self.return_pair_layout() else {
            return Ok(None);
        };
        if !self.returns_a_pair() {
            return Ok(None);
        }
        let Some(((_low_op_idx, low_vn), (_high_op_idx, high_vn))) =
            self.return_pair_def_after_barrier(block, term_idx)
        else {
            return Ok(None);
        };
        if self.options.calling_convention == CallingConvention::SystemVAmd64 {
            let halves = [&low_vn, &high_vn]
                .map(|half| self.lower_return_half(block_idx, block, term_idx, half));
            let [Ok(Some(low)), Ok(Some(high))] = halves else {
                self.pair_returns = PairReturns::Incomplete;
                return Ok(None);
            };
            return Ok(Some(
                self.compose_return_pair(low, high, part_bytes, pair_bits),
            ));
        }
        self.with_lowering_site(
            LoweringSite {
                block_idx,
                op_idx: term_idx,
            },
            |this| {
                let low = this.lower_wrapped_varnode(&low_vn, &mut HashSet::default())?;
                let high = this.lower_wrapped_varnode(&high_vn, &mut HashSet::default())?;
                // As in `return_pair_def_materializes_address`.
                if this.return_pair_part_is_address_like(&high)
                    || this.return_pair_part_is_address_like(&low)
                {
                    return Ok(None);
                }
                Ok(Some(
                    this.compose_return_pair(low, high, part_bytes, pair_bits),
                ))
            },
        )
    }

    pub(super) fn uses_primary_return_registers(&self) -> bool {
        self.options.is_64bit
            || (!self.options.is_64bit
                && self.options.pointer_size == 4
                && matches!(
                    self.options.calling_convention,
                    CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
                ))
            || matches!(
                self.options.calling_convention,
                CallingConvention::Arm32
                    | CallingConvention::X86_32
                    | CallingConvention::PowerPc32
                    | CallingConvention::LoongArch32
                    | CallingConvention::Mips32
                    | CallingConvention::RiscV32
                    | CallingConvention::Generic
            )
    }

    pub(super) fn is_return_target_copy(&self, op: &PcodeOp, output: &Varnode) -> bool {
        op.opcode == PcodeOpcode::Copy
            && is_register_space_id(output.space_id)
            && output.offset == 0
            && op
                .inputs
                .first()
                .is_some_and(|input| self.register_namer().is_return_target_register(input))
    }

    pub(super) fn lower_primary_return_expr_from_block(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if let Some(expr) = self.lower_return_pair_expr_from_block(block_idx, block, term_idx)? {
            return Ok(Some(expr));
        }
        let Some((ret_op_idx, ret_vn)) =
            self.last_primary_return_def_after_barrier(block, term_idx)
        else {
            return Ok(None);
        };
        let ret_vn = self
            .narrow_zero_extended_primary_return_source(block, ret_op_idx, &ret_vn)
            .unwrap_or(ret_vn);
        Ok(Some(self.lower_local_primary_return_value(
            block_idx, block, term_idx, ret_op_idx, &ret_vn,
        )?))
    }

    /// When a same-block write strictly inside a wider primary return register
    /// follows a covering write (without zero-extending to the full width, e.g.
    /// `ax` or `ah` written after `eax`/`rax`), return the wider register so
    /// [`Self::try_lower_spliced_partial_register`] merges the updated bytes
    /// with the untouched ones.
    pub(super) fn partial_return_splice_target(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        ret_vn: &Varnode,
    ) -> Option<Varnode> {
        let start = self
            .last_register_barrier(block, term_idx)
            .map_or(0, |idx| idx + 1);
        let ret_end = ret_vn.offset.saturating_add(u64::from(ret_vn.size));
        let mut wide: Option<(usize, Varnode)> = None;
        for (idx, op) in block.ops.iter().enumerate().take(term_idx).skip(start) {
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if output.is_constant
                || output.space_id != ret_vn.space_id
                || !matches!(output.size, 2 | 4 | 8)
                || !self.register_namer().is_primary_return_register(output)
            {
                continue;
            }
            let out_end = output.offset.saturating_add(u64::from(output.size));
            let covers_ret = output.offset <= ret_vn.offset && ret_end <= out_end;
            if covers_ret && wide.as_ref().is_none_or(|(_, cur)| output.size >= cur.size) {
                wide = Some((idx, output.clone()));
            }
        }
        let (wide_idx, wide_vn) = wide?;
        let wide_end = wide_vn.offset.saturating_add(u64::from(wide_vn.size));
        let last_overlap = block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .skip(wide_idx + 1)
            .rev()
            .find_map(|(_, op)| {
                let output = op.output.as_ref()?;
                if output.is_constant
                    || output.space_id != wide_vn.space_id
                    || !Self::varnode_ranges_overlap(
                        output.offset,
                        output.size,
                        wide_vn.offset,
                        wide_vn.size,
                    )
                {
                    return None;
                }
                Some(output)
            })?;
        let last_end = last_overlap
            .offset
            .saturating_add(u64::from(last_overlap.size));
        let strictly_inside = last_overlap.offset >= wide_vn.offset
            && last_end <= wide_end
            && last_overlap.size < wide_vn.size;
        let zero_extends = self.register_key_zero_extends(
            &VarnodeKey::from(last_overlap),
            &VarnodeKey::from(&wide_vn),
        );
        (strictly_inside && !zero_extends).then_some(wide_vn)
    }

    /// A register pair write (`R1R0`) at the primary return location is only
    /// a wide return if every return path defines the full pair. When some
    /// return path defines just the single-word return slot, a wider write on
    /// another path is an instruction side effect (for example a jump-table
    /// `combine` that also writes the high scratch word); the source value
    /// returned is the low word.
    pub(super) fn primary_return_def_is_scratch_wide_pair(&self, ret_vn: &Varnode) -> bool {
        if self.options.is_64bit {
            return false;
        }
        let slot = self.options.pointer_size;
        if slot == 0 || ret_vn.size <= slot || ret_vn.size != slot.saturating_mul(2) {
            return false;
        }
        let mut saw_narrow = false;
        for block in &self.pcode.blocks {
            let Some(term_idx) = self.block_terminator_index(block) else {
                continue;
            };
            if block.ops.get(term_idx).map(|op| op.opcode) != Some(PcodeOpcode::Return) {
                continue;
            }
            if let Some((_, vn)) = self.last_primary_return_def_after_barrier(block, term_idx)
                && vn.size <= slot
            {
                saw_narrow = true;
                break;
            }
        }
        saw_narrow
    }

    /// Project the ABI return-width word out of a wider pair expression.
    pub(super) fn truncate_wide_primary_return_expr(
        &self,
        expr: PreHirExpr,
        ret_vn: &Varnode,
    ) -> PreHirExpr {
        let slot_bits = self.options.pointer_size * 8;
        let slot_ty = NirType::Int {
            bits: slot_bits,
            signed: false,
        };
        let expr = if self.options.is_big_endian {
            let wide_ty = NirType::Int {
                bits: ret_vn.size * 8,
                signed: false,
            };
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(expr),
                rhs: Box::new(PreHirExpr::Const(i64::from(slot_bits), wide_ty.clone())),
                ty: wide_ty,
            }
        } else {
            expr
        };
        PreHirExpr::Cast {
            ty: slot_ty,
            expr: Box::new(expr),
        }
    }

    pub(super) fn narrow_zero_extended_primary_return_source(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        ret_op_idx: usize,
        ret_vn: &Varnode,
    ) -> Option<Varnode> {
        if !self.options.is_64bit {
            return None;
        }
        let op = block.ops.get(ret_op_idx)?;
        if op.opcode != PcodeOpcode::IntZExt || op.output.as_ref() != Some(ret_vn) {
            return None;
        }
        let input = op.inputs.first()?;
        if input.size >= ret_vn.size || !is_register_space_id(input.space_id) {
            return None;
        }
        self.register_namer()
            .is_primary_return_register(input)
            .then_some(input.clone())
    }

    pub(super) fn block_has_primary_return_def_before_terminator(&self, idx: usize) -> bool {
        let pcode_idx = self.pcode_block_idx(idx);
        let Some(block) = self.pcode.blocks.get(pcode_idx) else {
            return false;
        };
        let term_idx = self
            .block_terminator_index(block)
            .unwrap_or(block.ops.len());
        self.last_primary_return_def_after_barrier(block, term_idx)
            .is_some()
    }

    pub(super) fn is_pure_return_join_block(&self, idx: usize) -> bool {
        let pcode_idx = self.pcode_block_idx(idx);
        let Some(block) = self.pcode.blocks.get(pcode_idx) else {
            return false;
        };
        let Some(term_idx) = self.block_terminator_index(block) else {
            return false;
        };
        if block.ops[term_idx].opcode != PcodeOpcode::Return {
            return false;
        }
        block.ops.iter().take(term_idx).all(|op| {
            op.output
                .as_ref()
                .is_some_and(|output| self.is_return_target_copy(op, output))
        })
    }

    /// x86-32 shared RET block after a diamond: epilogue may restore the frame
    /// (pop ebp / leave) without defining the primary return register. The
    /// return value lives in predecessor arms (mov eax, imm / mov eax, reg).
    pub(super) fn is_epilogue_style_return_join_block(&self, idx: usize) -> bool {
        let pcode_idx = self.pcode_block_idx(idx);
        let Some(block) = self.pcode.blocks.get(pcode_idx) else {
            return false;
        };
        let Some(term_idx) = self.block_terminator_index(block) else {
            return false;
        };
        if block.ops[term_idx].opcode != PcodeOpcode::Return {
            return false;
        }
        // Join must not redefine the primary return register — value comes from preds.
        // A call in the join redefines it as surely as a `mov`: p-code gives
        // the call no output, so the search above (which starts after the
        // last call) finds nothing, and the arms' values were taken for the
        // return value with the join's own body -- the call -- dropped
        // (`if (c) { x = 1; return 1; } return f(x);`).
        if self
            .last_primary_return_def_after_barrier(block, term_idx)
            .is_some()
            || self.last_call_barrier(block, term_idx).is_some()
        {
            return false;
        }
        // At least two predecessors (diamond / multi-arm join).
        let pred_count = self
            .predecessors
            .get(idx)
            .map(|p| p.iter().filter(|p| **p != idx).count())
            .unwrap_or(0);
        if pred_count < 2 {
            return false;
        }
        // Ops before RET must not store through the return register (real work).
        !self.side_effect_consumes_primary_return_register_before(block, term_idx)
    }

    pub(super) fn return_join_source_register(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<Varnode> {
        let (mut cursor_idx, mut cursor_vn) =
            self.last_primary_return_def_after_barrier(block, term_idx)?;
        loop {
            let op = block.ops.get(cursor_idx)?;
            let output = op.output.as_ref()?;
            if !self.varnode_aliases_value(output, &cursor_vn)
                || op.inputs.len() != 1
                || !matches!(
                    op.opcode,
                    PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
                )
            {
                return None;
            }
            let input = op.inputs.first()?;
            if !is_register_space_id(input.space_id) {
                return None;
            }
            if !self.register_namer().is_primary_return_register(input) {
                // Only treat `input` as a predecessor live-in if `return_block`
                // does not write (or alias-clobber) `input` before this copy/ext;
                // otherwise the edge-bypass return skips `return_block`'s computation.
                let redefined_before_cursor = block.ops[..cursor_idx].iter().any(|prior| {
                    prior.output.as_ref().is_some_and(|prior_out| {
                        self.varnode_aliases_value(prior_out, input)
                            || self.varnode_aliases_value(input, prior_out)
                            || predicate_matching::varnodes_overlap(prior_out, input)
                    })
                });
                if redefined_before_cursor {
                    return None;
                }
                return Some(input.clone());
            }

            // Continue through a primary-return-register alias chain (for
            // example RAX <- ZExt(EAX)) by finding the preceding definition of
            // the narrower register. The current primary-return definition must
            // be examined too: a direct `RAX <- RDX` copy is the common return
            // join shape and was previously skipped by starting at `cursor_idx`.
            let (prior_idx, _) =
                block
                    .ops
                    .iter()
                    .enumerate()
                    .take(cursor_idx)
                    .rev()
                    .find(|(_, candidate)| {
                        candidate.output.as_ref().is_some_and(|candidate_output| {
                            self.varnode_aliases_value(candidate_output, input)
                        })
                    })?;
            cursor_idx = prior_idx;
            cursor_vn = input.clone();
        }
    }

    pub(in crate::midend::builder) fn return_join_has_primary_return_evidence(
        &self,
        return_idx: usize,
    ) -> bool {
        self.predecessors.get(return_idx).is_some_and(|preds| {
            preds.iter().any(|pred| {
                *pred != return_idx && self.block_has_primary_return_def_before_terminator(*pred)
            })
        })
    }

    /// True when any p-code block defines the ABI primary return register
    /// before its terminator (including loop-carried index updates). Used to
    /// distinguish void-like functions from value-returning ones when RET's
    /// p-code input is only the return address on the stack.
    pub(in crate::midend::builder) fn function_has_primary_return_def(&self) -> bool {
        (0..self.pcode.blocks.len())
            .any(|block_idx| self.block_has_primary_return_def_before_terminator(block_idx))
    }

    /// Whether the block writes the ABI return register, or calls something
    /// that does, before `end`. A write inside a guarded (cmov) skip counts:
    /// this is the "may be defined" side of [`Self::return_register_unwritten_on_a_return_path`].
    fn block_writes_primary_return_register_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        end: usize,
    ) -> bool {
        // Any write that touches a return carrier, whatever its width: a
        // 16-byte `pxor xmm0, xmm0` defines the float result as surely as a
        // `movsd`, though only the low lane is the register the ABI names.
        let carriers: Vec<Varnode> = self
            .register_namer()
            .return_registers()
            .into_iter()
            .filter(|carrier| is_register_space_id(carrier.space_id))
            .collect();
        block.ops.iter().enumerate().take(end).any(|(op_idx, op)| {
            let is_call = self.clobbers_call_registers(op)
                && !self.call_is_return_target_artifact(block, op_idx);
            is_call
                || op.output.as_ref().is_some_and(|output| {
                    (self.register_namer().is_primary_return_register(output)
                        || (is_register_space_id(output.space_id)
                            && carriers.iter().any(|carrier| {
                                // The ABI's carrier is spelled in one register
                                // space and the lifter's p-code in another
                                // (`is_register_space_id` accepts both).
                                output.offset < carrier.offset + u64::from(carrier.size)
                                    && carrier.offset < output.offset + u64::from(output.size)
                            })))
                        && !self.is_return_target_copy(op, output)
                })
        })
    }

    /// Whether the function reads or writes a floating-point return carrier.
    ///
    /// A float result lives in a register that is also an argument register
    /// (`xmm0` on SysV and Win64), so an untouched one on a path to `ret` can
    /// be the argument handed back, and a function that computes in it may
    /// return it. Only a function that never touches one can be judged by the
    /// integer return register alone.
    fn function_touches_float_return_carrier(&self) -> bool {
        let carriers: Vec<Varnode> = self
            .register_namer()
            .float_return_registers()
            .into_iter()
            .filter(|carrier| is_register_space_id(carrier.space_id))
            .collect();
        if carriers.is_empty() {
            return false;
        }
        self.pcode.blocks.iter().any(|block| {
            block.ops.iter().any(|op| {
                op.output.iter().chain(op.inputs.iter()).any(|vn| {
                    !vn.is_constant
                        && is_register_space_id(vn.space_id)
                        && carriers.iter().any(|carrier| {
                            vn.offset < carrier.offset + u64::from(carrier.size)
                                && carrier.offset < vn.offset + u64::from(vn.size)
                        })
                })
            })
        })
    }

    /// Whether some path from the function entry reaches a `ret` on which
    /// nothing wrote the ABI return register: no instruction defines it and no
    /// call (which leaves its result there) intervenes.
    ///
    /// Source code that returns a value computes it on every path to the
    /// return, so the register is written on all of them; a function with such
    /// a path leaves the register as the caller had it and returns nothing.
    /// That the other paths use the register as scratch (a loop cursor, an
    /// address) does not make it a result.
    ///
    /// Only where the entry value of the register cannot be an argument: on an
    /// ABI whose return register is also its first argument register
    /// (`x0`, `r0`) an untouched register is the argument handed back.
    pub(in crate::midend::builder) fn return_register_unwritten_on_a_return_path(&self) -> bool {
        if !self.uses_primary_return_registers() {
            return false;
        }
        let Some(ret_vn) = self
            .register_namer()
            .primary_return_registers()
            .into_iter()
            .next()
        else {
            return false;
        };
        if self
            .register_namer()
            .integer_param_slot_for_varnode(&ret_vn)
            .is_some()
        {
            return false;
        }
        if self.function_touches_float_return_carrier() {
            return false;
        }
        let mut visited = HashSet::default();
        let mut work = vec![0usize];
        while let Some(idx) = work.pop() {
            if !visited.insert(idx) {
                continue;
            }
            let Some(block) = self.pcode.blocks.get(self.pcode_block_idx(idx)) else {
                return false;
            };
            let term_idx = self.block_terminator_index(block);
            let end = term_idx.unwrap_or(block.ops.len());
            if self.block_writes_primary_return_register_before(block, end) {
                continue;
            }
            if let Some(term) =
                term_idx.filter(|&term| block.ops[term].opcode == PcodeOpcode::Return)
            {
                // A `ret` whose operand is a value, not the return address,
                // hands that value back itself.
                let carries_value = block.ops[term]
                    .inputs
                    .last()
                    .is_some_and(|input| !self.return_input_is_control_target(input));
                if !carries_value {
                    return true;
                }
                continue;
            }
            if let Some(succs) = self.successors.get(idx) {
                work.extend(succs.iter().map(|&succ| succ as usize));
            }
        }
        false
    }

    /// Strip the value from every `return` of a function that returns nothing
    /// ([`Self::return_register_unwritten_on_a_return_path`]).
    ///
    /// Done on the finished body rather than while lowering: structuring then
    /// sees the same graph a value-returning function has, and this only
    /// rewrites the `return`s it leaves. A call keeps its place as a
    /// statement, since dropping it would drop its effects.
    pub(in crate::midend::builder) fn drop_return_values(&self, body: &mut Vec<PreHirStmt>) {
        if self
            .type_context
            .is_some_and(|ctx| ctx.caller_observes_return)
        {
            return;
        }
        if self.return_register_unwritten_on_a_return_path() {
            drop_returned_values(body);
        }
    }
}

/// Rewrite `return expr;` as `return;` throughout `body`, keeping the effects
/// of `expr` as a statement when it has any.
fn drop_returned_values(body: &mut Vec<PreHirStmt>) {
    use std::rc::Rc;
    fn recurse(body: &mut Rc<Vec<PreHirStmt>>) {
        drop_returned_values(Rc::make_mut(body));
    }
    let mut index = 0;
    while index < body.len() {
        match &mut body[index] {
            PreHirStmt::Block(inner) => recurse(inner),
            PreHirStmt::While { body: inner, .. }
            | PreHirStmt::DoWhile { body: inner, .. }
            | PreHirStmt::For { body: inner, .. } => recurse(inner),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                recurse(then_body);
                recurse(else_body);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases.iter_mut() {
                    recurse(&mut case.body);
                }
                recurse(default);
            }
            PreHirStmt::Return(value @ Some(_), origin) => {
                let origin = *origin;
                let Some(expr) = value.take() else {
                    unreachable!("matched `Some` above")
                };
                if crate::midend::expr_has_side_effecting_call(&expr) {
                    body.insert(index, PreHirStmt::Expr(expr, origin));
                    index += 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
}
