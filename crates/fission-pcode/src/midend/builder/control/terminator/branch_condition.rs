use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn lower_cbranch_condition_for_block(
        &mut self,
        idx: usize,
    ) -> Option<(u64, PreHirExpr)> {
        if self.join_web.aborted.get().is_some() {
            return None;
        }
        if let Some(cached) = self.terminator_cache.get(&idx) {
            if let LoweredTerminator::Cond {
                cond, true_target, ..
            } = cached
            {
                let result = (*true_target, cond.clone());
                self.replay_terminator_web_reads(idx);
                return Some(result);
            }
        }
        let block = self.pcode.blocks.get(idx)?;
        let term_idx = self.block_terminator_index(block)?;
        let op = block.ops.get(term_idx)?;
        if op.opcode != PcodeOpcode::CBranch || op.inputs.len() < 2 {
            return None;
        }
        let true_target = self
            .resolve_branch_target_index_with_recovery(idx, op, &op.inputs[0])
            .map(|target_idx| self.block_target_key(target_idx))
            .or_else(|| self.infer_cbranch_true_target_from_successors(idx))?;
        let cond_input = op.inputs[1].clone();
        let cond = self
            .with_lowering_site(
                LoweringSite {
                    block_idx: idx,
                    op_idx: term_idx,
                },
                |this| {
                    let recovered = this
                        .try_recover_branch_condition(&cond_input)?
                        .filter(|expr| !Self::branch_cond_too_complex(expr));
                    recovered.map(Ok).unwrap_or_else(|| {
                        this.lower_wrapped_varnode(&cond_input, &mut HashSet::default())
                    })
                },
            )
            .ok()?;
        Some((true_target, cond))
    }

    pub(super) fn try_recover_branch_condition(
        &mut self,
        vn: &Varnode,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        // The flag-pattern recognizers and `lower_flag_tested_value` snapshot
        // rules describe x86 `test`/`cmp` flags. Other ABIs have direct
        // compare p-code that the ordinary expression lowering already
        // handles; running this path there bypasses reaching definitions
        // (for example a predicate-register copy into a branch condition).
        if !matches!(
            self.options.calling_convention,
            CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
                | CallingConvention::X86_32
        ) {
            return Ok(None);
        }

        let recovery_budget = BRANCH_CONDITION_RECOVERY_BUDGET_MIN
            .max(self.pcode.blocks.len() * BRANCH_CONDITION_RECOVERY_BUDGET_PER_BLOCK)
            .min(BRANCH_CONDITION_RECOVERY_BUDGET_MAX);
        if self.x86_branch_recovery_attempts >= recovery_budget {
            return Ok(None);
        }
        self.x86_branch_recovery_attempts += 1;

        let peeled = self.peel_passthrough_varnode(vn);
        let Some((_, root_op)) = self.lookup_def_site(&peeled) else {
            return Ok(None);
        };
        if !matches!(
            root_op.opcode,
            PcodeOpcode::BoolNegate
                | PcodeOpcode::BoolAnd
                | PcodeOpcode::BoolOr
                | PcodeOpcode::IntEqual
                | PcodeOpcode::IntNotEqual
                | PcodeOpcode::IntLess
                | PcodeOpcode::IntSLess
        ) {
            return Ok(None);
        }

        let predicate = self
            .match_test_branch_predicate(&peeled)
            .or_else(|| self.match_cmp_branch_predicate(&peeled))
            .filter(|predicate| {
                !self.compare_operand_overwritten_before_branch(predicate)
                    && !self.tested_value_overwritten_before_branch(predicate, &peeled)
            });
        predicate
            .map(|predicate| self.lower_x86_branch_predicate(predicate))
            .transpose()
    }

    /// Whether a register the compare read is written again between the
    /// compare and the branch that consumes its flags.
    ///
    /// A recovered predicate (`i < j`) names the operands. The machine tested
    /// their values at the compare; when the register is rewritten before the
    /// jump (`cmp rdx, rcx; mov rcx, rsi; jl`, how clang schedules the
    /// update of a loop-carried `j` after its test, #1976), the name already
    /// holds the new value at the branch. The flags were computed from the
    /// old one, so the condition is read from them instead.
    fn compare_operand_overwritten_before_branch(&self, predicate: &X86BranchPredicate) -> bool {
        use X86BranchPredicate::{Eq, Ne, SGe, SGt, SLe, SLt, UGe, UGt, ULe, ULt};
        let (Eq(operands) | Ne(operands) | ULt(operands) | ULe(operands) | UGt(operands)
        | UGe(operands) | SLt(operands) | SLe(operands) | SGt(operands) | SGe(operands)) =
            predicate
        else {
            return false;
        };
        let Some(branch) = self.current_lowering_site else {
            return false;
        };
        if branch.block_idx != operands.site.block_idx {
            return false;
        }
        // The instruction that computed the flags may write one operand
        // itself (`sub rax, rbx` -> rax): `restate_rebound_compare_inputs`
        // owns that. Only a write after it, by another instruction, counts.
        let from = operands
            .result
            .as_ref()
            .map_or(operands.site.op_idx, |result| {
                result.site.op_idx.max(operands.site.op_idx)
            });
        self.is_written_before_branch(&[&operands.lhs, &operands.rhs], from, branch)
    }

    /// The same for a `test`: `test dl, 1; mov dl, 1; jne` branches on the
    /// value `dl` had before the `mov`.
    fn tested_value_overwritten_before_branch(
        &self,
        predicate: &X86BranchPredicate,
        condition: &Varnode,
    ) -> bool {
        use X86BranchPredicate::{
            EqZero, MaskEqZero, MaskNeZero, NeZero, SGeZero, SGtZero, SLeZero, SLtZero,
        };
        let tested = match predicate {
            EqZero(value) | NeZero(value) | SLtZero(value) | SLeZero(value) | SGtZero(value)
            | SGeZero(value) => vec![value],
            MaskEqZero { value, mask } | MaskNeZero { value, mask } => vec![value, mask],
            _ => return false,
        };
        let Some(branch) = self.current_lowering_site else {
            return false;
        };
        self.flags_read_by_branch(condition, branch)
            .is_some_and(|from| self.is_written_before_branch(&tested, from, branch))
    }

    /// The first operation of the branch's block, outside the jump instruction
    /// itself, that computes a flag its `condition` reads.
    fn flags_read_by_branch(&self, condition: &Varnode, branch: LoweringSite) -> Option<usize> {
        let ops = &self.pcode.blocks.get(branch.block_idx)?.ops;
        let jump = ops.get(branch.op_idx)?.address;
        let mut pending = vec![condition.clone()];
        let mut seen = HashSet::default();
        let mut first: Option<usize> = None;
        while let Some(flag) = pending.pop() {
            let Some((site, op)) = self.lookup_def_site(&flag) else {
                continue;
            };
            if site.block_idx != branch.block_idx || !seen.insert(site.op_idx) {
                continue;
            }
            match op.address == jump {
                true => pending.extend(op.inputs.iter().cloned()),
                false => {
                    first = Some(first.map_or(site.op_idx, |first| first.min(site.op_idx)));
                }
            }
        }
        first
    }

    /// Whether an instruction after the one of operation `from` writes one of
    /// the registers `operands` before `branch`.
    fn is_written_before_branch(
        &self,
        operands: &[&Varnode],
        from: usize,
        branch: LoweringSite,
    ) -> bool {
        let Some(block) = self.pcode.blocks.get(branch.block_idx) else {
            return false;
        };
        let flags_address = block.ops.get(from).map(|op| op.address);
        let between = (block.ops)
            .get(from + 1..branch.op_idx.min(block.ops.len()))
            .unwrap_or_default();
        between
            .iter()
            .filter(|op| Some(op.address) != flags_address)
            .filter_map(|op| op.output.as_ref())
            .any(|out| {
                (operands.iter())
                    .filter(|operand| is_register_varnode(operand))
                    .any(|operand| predicate_matching::varnodes_overlap(out, operand))
            })
    }

    pub(super) fn lower_wrapped_varnode(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        const MAX_WRAPPER_PEEL_DEPTH: usize = 32;
        let mut current = vn.clone();
        let mut seen_defs: HashSet<(LoweringSite, VarnodeKey)> = HashSet::default();
        for _ in 0..MAX_WRAPPER_PEEL_DEPTH {
            match self.lower_varnode(&current, visiting) {
                Ok(expr) => return Ok(expr),
                Err(err) => {
                    // An aborted join-web rebuild or exhausted work budget is fatal:
                    // peeling wrappers cannot recover it and would spin forever when
                    // `lookup_def_site(vn)` resolves back onto a wider self-extension
                    // (e.g. `RAX = IntZExt(EAX)`).
                    if self.join_web.aborted.get().is_some()
                        || matches!(err, MlilPreviewError::BudgetExhausted(_))
                    {
                        return Err(err);
                    }
                    let Some((def_site, op)) = self.lookup_def_site(&current) else {
                        return Err(err);
                    };
                    if !seen_defs.insert((def_site, VarnodeKey::from(&current))) {
                        return Err(err);
                    }
                    let next = match op.opcode {
                        PcodeOpcode::Copy
                        | PcodeOpcode::Cast
                        | PcodeOpcode::IntZExt
                        | PcodeOpcode::IntSExt
                            if op.inputs.len() == 1 =>
                        {
                            &op.inputs[0]
                        }
                        PcodeOpcode::IntAdd | PcodeOpcode::IntSub if op.inputs.len() == 2 => {
                            if const_offset(&op.inputs[0]) == Some(0) {
                                &op.inputs[1]
                            } else if const_offset(&op.inputs[1]) == Some(0) {
                                &op.inputs[0]
                            } else {
                                return Err(err);
                            }
                        }
                        _ => return Err(err),
                    };
                    current = next.clone();
                }
            }
        }
        self.lower_varnode(&current, visiting)
    }

    pub(super) fn branch_cond_too_complex(expr: &PreHirExpr) -> bool {
        Self::expr_contains_call(expr) || Self::expr_node_count(expr) > 24
    }

    fn expr_contains_call(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Call { .. } => true,
            PreHirExpr::Const(_, _)
            | PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_) => false,
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => Self::expr_contains_call(expr),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                Self::expr_contains_call(lhs) || Self::expr_contains_call(rhs)
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::expr_contains_call(base) || Self::expr_contains_call(index)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                Self::expr_contains_call(cond)
                    || Self::expr_contains_call(then_expr)
                    || Self::expr_contains_call(else_expr)
            }
        }
    }

    fn expr_node_count(expr: &PreHirExpr) -> usize {
        match expr {
            PreHirExpr::Const(_, _)
            | PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_) => 1,
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => 1 + Self::expr_node_count(expr),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                1 + Self::expr_node_count(lhs) + Self::expr_node_count(rhs)
            }
            PreHirExpr::Call { args, .. } => {
                1 + args.iter().map(Self::expr_node_count).sum::<usize>()
            }
            PreHirExpr::Index { base, index, .. } => {
                1 + Self::expr_node_count(base) + Self::expr_node_count(index)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                1 + Self::expr_node_count(cond)
                    + Self::expr_node_count(then_expr)
                    + Self::expr_node_count(else_expr)
            }
        }
    }

    /// The name `vn` was captured under, when re-lowering its source at the
    /// use would read memory that has been written since.
    ///
    /// `vn` is a register copied from a load (`mov eax, [n]`), then tested
    /// after a store or call rewrote that memory (`lea edx, [rax-1]; mov [n],
    /// edx; test eax, eax`): it holds the value from before the store, and
    /// reading the slot again at the test sees the new one (#1976). Its
    /// latest write may be the copy itself (x86-32) or the implicit
    /// `rax = zext(eax)` view of it (x86-64), which re-reads `vn` and does
    /// not define it. The terminator is first lowered before the block's
    /// statements name the copy, so it is given the binding the statement
    /// lowering will find, keyed by the definition.
    ///
    /// Without such a write between the copy and the use, or with a register
    /// or constant source, the existing lowering is kept.
    pub(in crate::midend::builder) fn snapshot_name_for_loaded_register(
        &mut self,
        vn: &Varnode,
    ) -> Option<PreHirExpr> {
        if !is_register_varnode(vn) {
            return None;
        }
        let (site, latest) = self.lookup_def_site(vn)?;
        let is_view = matches!(
            latest.opcode,
            PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
        ) && latest.inputs.len() == 1
            && latest.inputs[0] == *vn
            && latest.output.as_ref().is_some_and(|out| out != vn);
        let defines_vn = latest.output.as_ref() == Some(vn);
        if !is_view && !defines_vn {
            return None;
        }
        let use_site = self.current_lowering_site?;
        if use_site.block_idx != site.block_idx {
            return None;
        }
        let block = self.pcode.blocks.get(site.block_idx)?;
        // The write itself, or the one the view re-reads.
        let def_idx = if defines_vn {
            site.op_idx
        } else {
            (0..site.op_idx)
                .rev()
                .find(|&idx| block.ops[idx].output.as_ref().is_some_and(|out| out == vn))?
        };
        let def_op = &block.ops[def_idx];
        // Only a copy of a load: a register or constant source is not
        // rewritten by a store, and keeps its existing lowering.
        let copies_a_load = def_op.opcode == PcodeOpcode::Copy
            && def_op.inputs.len() == 1
            && block.ops[..def_idx].iter().rev().find_map(|op| {
                (op.output.as_ref() == Some(&def_op.inputs[0])).then_some(op.opcode)
            }) == Some(PcodeOpcode::Load);
        if !copies_a_load {
            return None;
        }
        let writes_memory = block.ops[def_idx + 1..use_site.op_idx.min(block.ops.len())]
            .iter()
            .any(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Store
                        | PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::CallOther
                )
            });
        if !writes_memory {
            return None;
        }
        // Returns the binding the statement lowering already made, if any.
        let binding = self.ensure_temp_binding_for_output(def_op, vn, false);
        Some(PreHirExpr::Var(binding.name))
    }

    /// Lower a register used as a `test`/`cmp`-class flag input, freezing
    /// Copy/Cast/ZExt sources at their defining site.
    ///
    /// Without this, `mov rax, rcx; mov ecx, edx; test rax, rax` peels RAX→RCX
    /// and then reads the **redefined** RCX (param_2) instead of the snapshot
    /// captured into RAX (param_1).
    fn lower_flag_tested_value(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if let Some(name) = self.snapshot_name_for_loaded_register(vn) {
            return Ok(name);
        }
        if is_register_varnode(vn)
            && let Some((site, op)) = self.lookup_def_site(vn)
            && matches!(
                op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
            && op.inputs.len() == 1
        {
            // A register copy is a value snapshot.  Lowering its source at the
            // defining site is only sound while that source name remains live;
            // x86 commonly overwrites the source register before the later
            // `test`/`cmp` that consumes the destination.  Prefer the binding
            // established for the destination definition so the predicate reads
            // the copied value rather than a reused hardware-register name.
            if let Some(output) = op.output.as_ref()
                && VarnodeKey::from(output) == VarnodeKey::from(vn)
            {
                let key = MaterializedVarnodeKey::new(output, op);
                if let Some(name) = self.materialized_vns.get(&key) {
                    return Ok(PreHirExpr::Var(name.clone()));
                }
                // A copy of a global or a constant reads no register, so it
                // means the same at the copy as at the test, and has no
                // assignment to the register's name to fall back on: `mov
                // rdi, [g]; test rdi, rdi` printed `rdi == 0`, which
                // entry-parameter promotion then read as `param_1 == 0`. A
                // store to `g` before the test already gives the copy a
                // binding of its own. Any other source may read a register
                // written by then -- `mov rdi, [rdi + 0x30]` writes its own
                // base -- and keeps the register's name.
                let source = &op.inputs[0];
                let reads_no_register =
                    source.is_constant || self.output_is_mapped_global_memory(source);
                if !reads_no_register
                    && let Some(name) = self.sla_hw_name(output.offset, output.size)
                {
                    let name = self.ensure_live_register_binding(&name, output.size);
                    return Ok(PreHirExpr::Var(name));
                }
            }
            let src = op.inputs[0].clone();
            return self
                .with_lowering_site(site, |this| this.lower_wrapped_varnode(&src, visiting));
        }
        self.lower_wrapped_varnode(vn, visiting)
    }

    fn lower_x86_branch_predicate(
        &mut self,
        predicate: X86BranchPredicate,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let mut visiting = HashSet::default();
        // Tested values (EqZero/NeZero/…) freeze Copy sources; compare operands
        // still use ordinary lowering so both sides stay live-SSA consistent.
        let lower_tested = |this: &mut Self,
                            vn: &Varnode,
                            signed: bool,
                            visiting: &mut HashSet<VarnodeKey>| {
            let expr = this.lower_flag_tested_value(vn, visiting)?;
            Ok::<_, MlilPreviewError>(this.coerce_integer_storage_view(expr, vn.size * 8, signed))
        };
        let lower = |this: &mut Self, vn: &Varnode, visiting: &mut HashSet<VarnodeKey>| {
            this.lower_wrapped_varnode(vn, visiting)
        };
        Ok(match predicate {
            X86BranchPredicate::EqZero(value) => {
                let value = lower_tested(self, &value, false, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Eq, value.clone(), zero_like(&value))
            }
            X86BranchPredicate::NeZero(value) => {
                let value = lower_tested(self, &value, false, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Ne, value.clone(), zero_like(&value))
            }
            X86BranchPredicate::SLtZero(value) => {
                let value = lower_tested(self, &value, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLt, value.clone(), zero_like(&value))
            }
            X86BranchPredicate::SLeZero(value) => {
                let value = lower_tested(self, &value, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLe, value.clone(), zero_like(&value))
            }
            X86BranchPredicate::SGtZero(value) => {
                let value = lower_tested(self, &value, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLt, zero_like(&value), value)
            }
            X86BranchPredicate::SGeZero(value) => {
                let value = lower_tested(self, &value, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLe, zero_like(&value), value)
            }
            X86BranchPredicate::MaskEqZero { value, mask } => {
                let value = lower_tested(self, &value, false, &mut visiting)?;
                let mask = lower(self, &mask, &mut visiting)?;
                let masked = PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(value.clone()),
                    rhs: Box::new(mask),
                    ty: expr_type(&value),
                };
                bool_binary(PreHirBinaryOp::Eq, masked.clone(), zero_like(&masked))
            }
            X86BranchPredicate::MaskNeZero { value, mask } => {
                let value = lower_tested(self, &value, false, &mut visiting)?;
                let mask = lower(self, &mask, &mut visiting)?;
                let masked = PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(value.clone()),
                    rhs: Box::new(mask),
                    ty: expr_type(&value),
                };
                bool_binary(PreHirBinaryOp::Ne, masked.clone(), zero_like(&masked))
            }
            X86BranchPredicate::Eq(operands) => {
                let (lhs, rhs) = self.lower_compare_operands(&operands, false, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Eq, lhs, rhs)
            }
            X86BranchPredicate::Ne(operands) => {
                let (lhs, rhs) = self.lower_compare_operands(&operands, false, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Ne, lhs, rhs)
            }
            X86BranchPredicate::ULt(operands) => {
                let (lhs, rhs) = self.lower_unsigned_compare_operands(&operands, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Lt, lhs, rhs)
            }
            X86BranchPredicate::ULe(operands) => {
                let (lhs, rhs) = self.lower_unsigned_compare_operands(&operands, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Le, lhs, rhs)
            }
            X86BranchPredicate::UGt(operands) => {
                let (lhs, rhs) = self.lower_unsigned_compare_operands(&operands, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Lt, rhs, lhs)
            }
            X86BranchPredicate::UGe(operands) => {
                let (lhs, rhs) = self.lower_unsigned_compare_operands(&operands, &mut visiting)?;
                bool_binary(PreHirBinaryOp::Le, rhs, lhs)
            }
            X86BranchPredicate::SLt(operands) => {
                let (lhs, rhs) = self.lower_compare_operands(&operands, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLt, lhs, rhs)
            }
            X86BranchPredicate::SLe(operands) => {
                let (lhs, rhs) = self.lower_compare_operands(&operands, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLe, lhs, rhs)
            }
            X86BranchPredicate::SGt(operands) => {
                let (lhs, rhs) = self.lower_compare_operands(&operands, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLt, rhs, lhs)
            }
            X86BranchPredicate::SGe(operands) => {
                let (lhs, rhs) = self.lower_compare_operands(&operands, true, &mut visiting)?;
                bool_binary(PreHirBinaryOp::SLe, rhs, lhs)
            }
        })
    }

    /// Comparison inputs are values at the flag-producing operation, not at
    /// the later branch. This matters for two-address p-code such as
    /// `IntSub rax, rhs -> rax`: lowering `rax` at the CBranch observes the
    /// subtraction result, while lowering it at `IntSub` observes the input
    /// value whose flags the branch actually tests.
    fn lower_compare_operands(
        &mut self,
        operands: &X86CompareOperands,
        signed: bool,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<(PreHirExpr, PreHirExpr), MlilPreviewError> {
        let (lhs, rhs) = self.with_lowering_site(operands.site, |this| {
            let lhs = this.lower_wrapped_varnode(&operands.lhs, visiting)?;
            let rhs = this.lower_wrapped_varnode(&operands.rhs, visiting)?;
            Ok::<_, MlilPreviewError>((lhs, rhs))
        })?;
        let (lhs, rhs) = self.restate_rebound_compare_inputs(operands, lhs, rhs, visiting)?;
        Ok(self.with_lowering_site(operands.site, |this| {
            (
                this.coerce_varnode_storage_view(lhs, &operands.lhs, signed),
                this.coerce_varnode_storage_view(rhs, &operands.rhs, signed),
            )
        }))
    }

    /// Recover a compare input that the flag-producing subtraction overwrote.
    ///
    /// Lowering at the producer site is not enough when the subtraction's
    /// output was materialized under the same variable as its input: both
    /// then lower to one name, and the branch, printed after `x = x - b`,
    /// would read the difference instead of the operand whose flags it
    /// tests. The input is still a function of the difference, in the
    /// operand's modular width: `a = (a - b) + b` and `b = a - (a - b)`.
    ///
    /// The rewrite applies only when the input lowered at the producer is the
    /// same expression as the difference lowered right after it, which is
    /// exactly the case where the two values share one name. A read through a
    /// widening view of that name (`(uint64_t)x` for a 64-bit read of a
    /// 32-bit carrier, see `name_emitted_for_definition`) still names the same
    /// variable, so the view is looked through for the comparison.
    fn restate_rebound_compare_inputs(
        &mut self,
        operands: &X86CompareOperands,
        lhs: PreHirExpr,
        rhs: PreHirExpr,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<(PreHirExpr, PreHirExpr), MlilPreviewError> {
        let Some(difference) = operands.destructive_result() else {
            return Ok((lhs, rhs));
        };
        if operands.lhs == operands.rhs {
            // `a - a`: the flags are constant and no input is recoverable.
            return Ok((lhs, rhs));
        }
        let after = LoweringSite {
            block_idx: difference.site.block_idx,
            op_idx: difference.site.op_idx + 1,
        };
        if self
            .pcode
            .blocks
            .get(after.block_idx)
            .is_none_or(|block| after.op_idx >= block.ops.len())
        {
            return Ok((lhs, rhs));
        }
        let value = difference.value.clone();
        let post =
            self.with_lowering_site(after, |this| this.lower_wrapped_varnode(&value, visiting))?;
        // The restored input is a two-operand integer expression like any
        // lowered `IntAdd`/`IntSub`, so it takes their storage type; the
        // compare's signedness view is applied to it by the caller.
        let ty = pcode_output_type_from_size(PcodeOpcode::IntSub, value.size);
        if value == operands.lhs && self.same_rebound_name(&lhs, &post) {
            let restored = PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(post),
                rhs: Box::new(rhs.clone()),
                ty,
            };
            return Ok((restored, rhs));
        }
        if value == operands.rhs && self.same_rebound_name(&rhs, &post) {
            let restored = PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs: Box::new(lhs.clone()),
                rhs: Box::new(post),
                ty,
            };
            return Ok((lhs, restored));
        }
        Ok((lhs, rhs))
    }

    /// Whether a compare input lowered at the producer and the difference
    /// lowered after it are the same variable: equal expressions, or the
    /// input is a widening integer cast of exactly that variable.
    fn same_rebound_name(&self, input: &PreHirExpr, post: &PreHirExpr) -> bool {
        if input == post {
            return true;
        }
        let PreHirExpr::Cast {
            ty: NirType::Int {
                bits: view_bits, ..
            },
            expr,
        } = input
        else {
            return false;
        };
        let PreHirExpr::Var(name) = expr.as_ref() else {
            return false;
        };
        matches!(post, PreHirExpr::Var(post_name) if post_name == name)
            && matches!(
                self.lookup_expr_source_type(expr),
                NirType::Int { bits, .. } if bits > 0 && bits < *view_bits
            )
    }

    fn lower_unsigned_compare_operands(
        &mut self,
        operands: &X86CompareOperands,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<(PreHirExpr, PreHirExpr), MlilPreviewError> {
        let (lhs, rhs) = self.lower_compare_operands(operands, false, visiting)?;
        let bits = operands.lhs.size.saturating_mul(8);
        Ok((
            self.coerce_unsigned_compare_operand(lhs, bits),
            self.coerce_unsigned_compare_operand(rhs, bits),
        ))
    }

    fn match_test_branch_predicate(&self, vn: &Varnode) -> Option<X86BranchPredicate> {
        let peeled = self.peel_passthrough_varnode(vn);
        if let Some((value, mask)) = self.match_test_zero_flag(&peeled) {
            return Some(match mask {
                Some(mask) => X86BranchPredicate::MaskEqZero { value, mask },
                None => X86BranchPredicate::EqZero(value),
            });
        }
        if let Some(inner) = self.match_bool_negate_from_peeled(&peeled)
            && let Some((value, mask)) = self.match_test_zero_flag(&inner)
        {
            return Some(match mask {
                Some(mask) => X86BranchPredicate::MaskNeZero { value, mask },
                None => X86BranchPredicate::NeZero(value),
            });
        }
        if let Some(value) = self.match_test_sign_flag(&peeled) {
            return Some(X86BranchPredicate::SLtZero(value));
        }
        if let Some(inner) = self.match_bool_negate_from_peeled(&peeled)
            && let Some(value) = self.match_test_sign_flag(&inner)
        {
            return Some(X86BranchPredicate::SGeZero(value));
        }
        if let Some(value) = self.match_test_gt_zero(&peeled) {
            return Some(X86BranchPredicate::SGtZero(value));
        }
        if let Some(value) = self.match_test_le_zero(&peeled) {
            return Some(X86BranchPredicate::SLeZero(value));
        }
        None
    }
}

fn bool_binary(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

fn zero_like(expr: &PreHirExpr) -> PreHirExpr {
    PreHirExpr::Const(0, expr_type(expr))
}
