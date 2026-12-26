use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn call_result_is_proven_non_source(
        &self,
        target: &str,
    ) -> bool {
        self.type_context
            .and_then(|context| context.call_result_is_source_value.get(target))
            .is_some_and(|is_source_value| !is_source_value)
    }

    pub(super) fn final_call_result_is_proven_non_source(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> bool {
        let Some((call_idx, call)) =
            block
                .ops
                .iter()
                .enumerate()
                .take(term_idx)
                .rev()
                .find(|(idx, op)| {
                    matches!(
                        op.opcode,
                        PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                    ) && !self.call_is_return_target_artifact(block, *idx)
                })
        else {
            return false;
        };
        if block
            .ops
            .iter()
            .take(term_idx)
            .skip(call_idx + 1)
            .any(|op| {
                op.output.as_ref().is_some_and(|output| {
                    self.register_namer().is_primary_return_register(output)
                        && !self.is_return_target_copy(op, output)
                })
            })
        {
            return false;
        }
        super::super::super::resolve_lifted_direct_call_target(
            call,
            self.options,
            self.type_context,
        )
        .is_some_and(|target| self.call_result_is_proven_non_source(&target))
    }

    /// The last thing a path did to the primary return register before
    /// `end`. `Some(true)`: a call that leaves no source value in it -- one
    /// proven not to return a source value, or one whose result nothing
    /// observes, so no binding carries it. `Some(false)`: a write, or a call
    /// whose result is carried. `None`: nothing in this block.
    fn last_primary_return_effect(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        end: usize,
    ) -> Option<bool> {
        for (op_idx, op) in block.ops.iter().enumerate().take(end).rev() {
            if self.is_register_barrier(block, op_idx, op) {
                let Some(block_idx) = self.block_position(block) else {
                    return Some(false);
                };
                let site = LoweringSite { block_idx, op_idx };
                return Some(
                    !self.call_result_bindings.contains_key(&site)
                        || super::super::super::resolve_lifted_direct_call_target(
                            op,
                            self.options,
                            self.type_context,
                        )
                        .is_some_and(|target| self.call_result_is_proven_non_source(&target)),
                );
            }
            if op.output.as_ref().is_some_and(|output| {
                self.register_namer().is_primary_return_register(output)
                    && !self.is_return_target_copy(op, output)
            }) {
                return Some(false);
            }
        }
        None
    }

    /// Whether no path into the return at `term_idx` of block `idx` leaves a
    /// source value in the primary return register: on every one, the last
    /// thing to touch it is a call that leaves none there.
    ///
    /// A call clobbers the ABI result slot, so an earlier write of that
    /// register -- on this path, or merged with the other paths' at a join --
    /// is not the function's source return value. With the result unobserved
    /// or proven void there is no variable to return either: a `return` of
    /// the register would read one nothing assigns. A path that reaches the
    /// entry untouched, or whose last write may be a source value, settles it
    /// the other way.
    pub(super) fn return_register_left_by_calls_without_result(
        &self,
        idx: usize,
        term_idx: usize,
    ) -> bool {
        let mut saw_non_source_call = false;
        let mut visited = HashSet::default();
        let mut work = vec![(idx, term_idx)];
        while let Some((block_idx, end)) = work.pop() {
            if !visited.insert(block_idx) {
                continue;
            }
            let Some(block) = self.pcode.blocks.get(self.pcode_block_idx(block_idx)) else {
                return false;
            };
            match self.last_primary_return_effect(block, end) {
                Some(true) => saw_non_source_call = true,
                Some(false) => return false,
                None => {
                    let Some(preds) = self
                        .predecessors
                        .get(block_idx)
                        .filter(|preds| !preds.is_empty())
                    else {
                        return false;
                    };
                    for &pred in preds {
                        let Some(pred_block) = self.pcode.blocks.get(self.pcode_block_idx(pred))
                        else {
                            return false;
                        };
                        let pred_end = self
                            .block_terminator_index(pred_block)
                            .unwrap_or(pred_block.ops.len());
                        work.push((pred, pred_end));
                    }
                }
            }
        }
        saw_non_source_call
    }

    /// Whether the function leaves through a jump to the callee `call`
    /// calls. It then hands that callee's result to its own caller, so what an
    /// ordinary call to it leaves in the return register can be this
    /// function's value too, though no instruction here writes the register.
    pub(in crate::midend::builder) fn function_tail_calls_callee_of(&self, call: &PcodeOp) -> bool {
        if call.opcode != PcodeOpcode::Call {
            return false;
        }
        let Some(target) = call.inputs.first().map(|input| input.offset) else {
            return false;
        };
        // In a relocatable object the relocation names the callee and the
        // encoded target does not.
        let relocated = self.options.relocation_names.get(&call.address);
        self.pcode.blocks.iter().any(|block| {
            self.block_terminator_index(block)
                .and_then(|term_idx| block.ops.get(term_idx))
                .is_some_and(|jump| {
                    jump.opcode == PcodeOpcode::Branch
                        && match (relocated, self.options.relocation_names.get(&jump.address)) {
                            (Some(callee), Some(jumped)) => callee == jumped,
                            (None, None) => {
                                !self.address_to_index.contains_key(&target)
                                    && jump
                                        .inputs
                                        .first()
                                        .is_some_and(|input| input.offset == target)
                            }
                            _ => false,
                        }
                })
        })
    }

    /// A tail call's machine instruction is the jump that leaves the
    /// function. Recorded like an ordinary call's, so a checker can match the
    /// call to the instruction that makes it.
    fn tail_call_origin(
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<fission_midend_core::ir::CallOrigin> {
        block
            .ops
            .get(term_idx)
            .map(|op| fission_midend_core::ir::CallOrigin {
                instruction_address: op.address,
                pcode_sequence: op.seq_num,
            })
    }

    pub(super) fn recover_tail_call_expr_from_target_expr(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        target_expr: &PreHirExpr,
    ) -> Option<PreHirExpr> {
        let resolved_target = if let PreHirExpr::Var(target_name) = target_expr {
            self.resolve_address_like_call_target_name(target_name)
        } else {
            None
        };
        let target = resolved_target.or_else(|| {
            (self.options.calling_convention == CallingConvention::Arm32).then(|| {
                format!(
                    "((code *){})",
                    print_prehir_expr(&arm32_callable_target_expr(target_expr))
                )
            })
        })?;
        // Arguments are staged in the jumping block or the single predecessor
        // that falls into it -- a property of the call site, which
        // `recover_tail_call_args` checks. Gating it on the whole function
        // having two blocks or fewer dropped every argument of `jmp f` in a
        // function with a branch anywhere else.
        let args = self.recover_tail_call_args(block_idx, block, term_idx);
        Some(PreHirExpr::Call {
            origin: Self::tail_call_origin(block, term_idx),
            target,
            args,
            ty: NirType::Unknown,
        })
    }

    fn recover_tail_call_expr_from_callable_target_expr(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        target_expr: &PreHirExpr,
    ) -> PreHirExpr {
        // Prefer opaque CallInd-style rendering for register/param fps so the
        // printer emits a cast callable. Known symbols keep direct names.
        let resolved_symbol = if let PreHirExpr::Var(target_name) = target_expr {
            self.resolve_address_like_call_target_name(target_name)
        } else {
            None
        };
        // Always recover args from the BranchInd block (and single-pred chain);
        // multi-block diamonds still stage args in the arm that holds BranchInd
        // (x64 O2 apply_binop: 3 blocks, args live in the tail-call arm).
        let mut args = self.recover_tail_call_args(block_idx, block, term_idx);
        if let Some(target) = resolved_symbol {
            return PreHirExpr::Call {
                origin: Self::tail_call_origin(block, term_idx),
                target,
                args,
                ty: NirType::Unknown,
            };
        }
        // Unresolved fp: opaque form — printer casts to callable.
        args.insert(0, target_expr.clone());
        PreHirExpr::Call {
            origin: Self::tail_call_origin(block, term_idx),
            target: "__fission_callind_opaque".to_string(),
            args,
            ty: NirType::Unknown,
        }
    }

    pub(super) fn recover_tail_call_expr_from_branchind_target(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        switch_var: &Varnode,
        switch_expr: &PreHirExpr,
    ) -> Option<PreHirExpr> {
        // A jump whose target its own instruction computes from constants
        // (RISC-V `auipc` + `jr`) is a direct jump, and one out of the
        // function to a known entry is a tail call like `jmp f`.
        let jump = LoweringSite {
            block_idx: block.index as usize,
            op_idx: term_idx,
        };
        if let Some(target_addr) = self.constant_value_at(switch_var, jump)
            && let Some(expr) =
                self.recover_external_tail_call_expr_at(block_idx, block, term_idx, target_addr)
        {
            return Some(expr);
        }
        if let Some(target_expr) =
            self.recover_branchind_callable_target(block.index as usize, term_idx, switch_var)
        {
            return Some(self.recover_tail_call_expr_from_callable_target_expr(
                block_idx,
                block,
                term_idx,
                &target_expr,
            ));
        }
        self.recover_tail_call_expr_from_target_expr(block_idx, block, term_idx, switch_expr)
    }

    fn recover_branchind_callable_target(
        &mut self,
        block_idx: usize,
        term_idx: usize,
        switch_var: &Varnode,
    ) -> Option<PreHirExpr> {
        // x86/x64: `jmp rax` / `jmp r8` tail-calls through a register-held
        // function pointer (gcc -O2 apply_binop). ARM keeps the existing mask
        // and source recovery; x86 uses the same copy-chain → param/reg path.
        let allow_x86_fp_tail = matches!(
            self.options.calling_convention,
            CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
                | CallingConvention::X86_32
        );
        let allow_arm = matches!(
            self.options.calling_convention,
            CallingConvention::AArch64 | CallingConvention::Arm32
        );
        if !allow_x86_fp_tail && !allow_arm {
            return None;
        }
        let (_, op) = self.lookup_def_site(switch_var)?;
        if self.options.calling_convention == CallingConvention::Arm32
            && op.opcode == PcodeOpcode::IntAnd
            && op.inputs.len() == 2
        {
            let lhs_mask = const_offset(&op.inputs[0]).is_some_and(is_mode_bit_mask);
            let rhs_mask = const_offset(&op.inputs[1]).is_some_and(is_mode_bit_mask);
            let source = match (lhs_mask, rhs_mask) {
                (true, false) => op.inputs[1].clone(),
                (false, true) => op.inputs[0].clone(),
                _ => switch_var.clone(),
            };
            if let Some(expr) =
                self.recover_branchind_callable_source_expr(block_idx, term_idx, &source, 0)
            {
                return Some(expr);
            }
            return self
                .lower_wrapped_varnode(&source, &mut HashSet::default())
                .ok();
        }
        if let Some(expr) =
            self.recover_branchind_callable_source_expr(block_idx, term_idx, switch_var, 0)
        {
            return Some(expr);
        }
        // x86: register target with no further param alias — still a callable fp.
        if allow_x86_fp_tail && is_register_varnode(switch_var) {
            return self
                .lower_wrapped_varnode(switch_var, &mut HashSet::default())
                .ok();
        }
        None
    }

    fn recover_branchind_callable_source_expr(
        &mut self,
        block_idx: usize,
        before_op_idx: usize,
        source: &Varnode,
        depth: usize,
    ) -> Option<PreHirExpr> {
        if depth > 8 {
            return None;
        }
        if let Some((site, op)) = self.lookup_def_site(source)
            && site.block_idx == block_idx
            && site.op_idx < before_op_idx
            && matches!(
                op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
            && let Some(input) = op.inputs.first().cloned()
            && is_register_varnode(&input)
        {
            if let Some(expr) = self.recover_branchind_callable_source_expr(
                block_idx,
                site.op_idx,
                &input,
                depth + 1,
            ) {
                return Some(expr);
            }
        }
        self.register_param(source).map(PreHirExpr::Var)
    }

    pub(super) fn recover_known_external_tail_call_expr(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        target_vn: &Varnode,
    ) -> Option<PreHirExpr> {
        let target_addr = self.branch_target_address(target_vn)?;
        self.recover_external_tail_call_expr_at(block_idx, block, term_idx, target_addr)
    }

    /// A jump to `target_addr`, outside this function, as a tail call to the
    /// function there, when that address has a known identity.
    fn recover_external_tail_call_expr_at(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        target_addr: u64,
    ) -> Option<PreHirExpr> {
        if self.address_to_index.contains_key(&target_addr) {
            return None;
        }
        // The same lookup an ordinary `call` uses: an ELF PLT stub is named by
        // `call_targets` / `iat_target_refs`, not always by `call_target_refs`, so
        // asking only the latter left `jmp puts@plt` as an opaque indirect branch.
        let resolved_target = match crate::midend::support::resolve_call_target_address(
            target_addr,
            self.type_context,
        ) {
            Some(symbol) => sanitize_c_identifier(&symbol),
            None => self.unnamed_function_entry_call_target_name(target_addr)?,
        };
        // The tail call's arguments are set up before the epilogue, in this
        // block or in the single predecessor that falls into it, and
        // `recover_tail_call_args` checks for exactly that. It used to run
        // only when the whole function had two blocks or fewer, which is not
        // a property of the call site at all: `__do_global_ctors` ends in
        // `jmp atexit` and has a loop, so it printed `return atexit()` with
        // the argument dropped.
        let args = self.recover_tail_call_args(block_idx, block, term_idx);
        Some(PreHirExpr::Call {
            origin: Self::tail_call_origin(block, term_idx),
            target: resolved_target,
            args,
            ty: NirType::Unknown,
        })
    }

    /// The callee name of a jump to `target_addr` when that address is the
    /// exact entry of a function the loader knows but no symbol names: the
    /// name a direct `CALL` to the same address prints under.
    ///
    /// Function entries without a name stay out of `call_target_refs`, so a
    /// stripped binary's `jmp helper` found no identity above and fell back to
    /// the address lowered as a value. That value is the function's global
    /// name (`sub_<address>`), which no tail-call recovery reads, so the
    /// transfer left as an indirect jump through a data global: the target
    /// printed as a cast function pointer with its arguments dropped, and the
    /// function gained a bogus `sub_<address>` variable declaration. A direct
    /// jump to a proven function entry outside this function is a tail call
    /// to it, on every ISA. Ambiguous identities stay unresolved.
    fn unnamed_function_entry_call_target_name(&mut self, target_addr: u64) -> Option<String> {
        if self
            .type_context
            .is_some_and(|ctx| ctx.ambiguous_call_targets.contains(&target_addr))
        {
            return None;
        }
        self.binary?.function_at_exact(target_addr)?;
        self.telemetry
            .call_targets
            .call_target_unresolved_sub_fallback_count += 1;
        // `global_names` is where a direct call's address operand gets its
        // name, so both sites print one name; it falls back to
        // `sub_<address>` the same way.
        Some(
            self.options
                .global_names
                .get(&target_addr)
                .filter(|name| sanitize_c_identifier(name) == **name)
                .cloned()
                .unwrap_or_else(|| format!("sub_{target_addr:x}")),
        )
    }

    fn recover_tail_call_args(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Vec<PreHirExpr> {
        if let Ok(Some(args)) = self.recover_tail_call_args_from_block(block, term_idx)
            && !args.is_empty()
        {
            return args;
        }
        let Some(preds) = self.predecessors.get(block_idx) else {
            return Vec::new();
        };
        let [pred_idx] = preds.as_slice() else {
            return Vec::new();
        };
        if !self
            .successors
            .get(*pred_idx)
            .is_some_and(|succs| succs.as_slice() == [block_idx])
        {
            return Vec::new();
        }
        let pcode = self.pcode;
        let Some(pred_block) = pcode.blocks.get(*pred_idx) else {
            return Vec::new();
        };
        self.recover_tail_call_args_from_block(pred_block, pred_block.ops.len())
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// The last real call before `term_idx`: everything the ABI lets a callee
    /// clobber, the primary return register first, holds what that call left
    /// unless a later op in the block redefines it.
    pub(super) fn last_call_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<usize> {
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .rposition(|(idx, op)| self.is_real_call(block, idx, op))
    }

    fn is_real_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
    ) -> bool {
        matches!(
            op.opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
        ) && !self.call_is_return_target_artifact(block, op_idx)
    }

    /// A real call that also takes the registers' values away. A user operation
    /// that only writes memory (a masked store) is a barrier to effects, not to
    /// registers.
    fn is_register_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
    ) -> bool {
        self.is_real_call(block, op_idx, op)
            && !crate::midend::builder::init::op_is_memory_only_userop(self.options, op)
    }

    /// The last [`Self::is_register_barrier`] before `term_idx`.
    pub(super) fn last_register_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<usize> {
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .rposition(|(idx, op)| self.is_register_barrier(block, idx, op))
    }

    pub(super) fn last_primary_return_def_after_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<(usize, Varnode)> {
        let start = self
            .last_register_barrier(block, term_idx)
            .map_or(0, |idx| idx + 1);
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .skip(start)
            .rev()
            .find_map(|(op_idx, op)| {
                op.output
                    .as_ref()
                    .filter(|output| {
                        self.register_namer().is_primary_return_register(output)
                            && !self.is_return_target_copy(op, output)
                            && !self.is_unproduced_incidental_copy_register(output)
                    })
                    .map(|output| (op_idx, output.clone()))
            })
    }

    /// Last non-zeroing whole-vector write at the ABI's floating-point return
    /// slot after the last barrier. A `CallOther` whose own output is that
    /// vector register (e.g. `NEON_fpmuladd`) counts as the definition rather
    /// than hiding itself behind the barrier.
    pub(super) fn last_vector_return_def_after_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<(usize, Varnode)> {
        let start = match self.last_register_barrier(block, term_idx) {
            Some(idx)
                if block.ops[idx].opcode == PcodeOpcode::CallOther
                    && block.ops[idx].output.as_ref().is_some_and(|output| {
                        self.register_namer().is_vector_return_register(output)
                    }) =>
            {
                idx
            }
            Some(idx) => idx + 1,
            None => 0,
        };
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .skip(start)
            .rev()
            .find_map(|(op_idx, op)| {
                if Self::is_self_clearing_vector_op(op) {
                    return None;
                }
                op.output
                    .as_ref()
                    .filter(|output| self.register_namer().is_vector_return_register(output))
                    .map(|output| (op_idx, output.clone()))
            })
    }

    /// Exclude register-zeroing epilogues (`pxor xmm0, xmm0`, `Copy 0`) so
    /// `-fzero-call-used-regs`-style clears are not mistaken for vector returns.
    fn is_self_clearing_vector_op(op: &PcodeOp) -> bool {
        match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::IntXor | PcodeOpcode::IntSub, [left, right]) => left == right,
            (PcodeOpcode::Copy, [src]) => src.is_constant && src.constant_val == 0,
            _ => false,
        }
    }

    /// True when `vn` names a pspec `<incidentalcopy>` register and nothing in
    /// the function gives any such register a value of its own.
    ///
    /// Ghidra's `<incidentalcopy>` contract: a COPY into one of these registers
    /// is not evidence that the register carries a function output. x86 lists
    /// the x87 stack `ST0`..`ST7`, which the physical-stack model rotates on
    /// every push, pop, `FINCSTP` and `FNINIT`. When every write to the family
    /// is such a rotation, `ST0` at the return holds some entry value of the
    /// x87 stack, which this function did not produce and so is not its
    /// return value. One real producer anywhere (a load, an arithmetic op, a
    /// call that may leave a result) keeps today's behavior.
    pub(in crate::midend::builder) fn is_unproduced_incidental_copy_register(
        &self,
        vn: &Varnode,
    ) -> bool {
        self.names_incidental_copy_register(vn)
            && *self
                .incidental_copy_rotation_cache
                .get_or_init(|| self.incidental_copy_registers_only_rotate())
    }

    fn names_incidental_copy_register(&self, vn: &Varnode) -> bool {
        let registers = &self.options.pspec_incidental_copy_registers;
        if registers.is_empty() || !is_register_varnode(vn) {
            return false;
        }
        // `hw_name_at` lowercases; the pspec keeps the spec's case.
        self.sla_hw_name(vn.offset, vn.size)
            .is_some_and(|name| registers.iter().any(|r| r.eq_ignore_ascii_case(&name)))
    }

    /// Every write to an incidental-copy register is a COPY whose source is
    /// another one, directly or through a unique temp that is only ever such a
    /// copy, and no call can leave a value in one.
    fn incidental_copy_registers_only_rotate(&self) -> bool {
        let ops = || self.pcode.blocks.iter().flat_map(|block| block.ops.iter());
        if ops().any(|op| matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)) {
            return false;
        }
        // Storage of the family, to catch a partial write that names none of it.
        let ranges: Vec<(u64, u64)> = ops()
            .flat_map(|op| op.output.iter().chain(op.inputs.iter()))
            .filter(|vn| self.names_incidental_copy_register(vn))
            .map(|vn| (vn.offset, vn.offset + u64::from(vn.size)))
            .collect();
        if ranges.is_empty() {
            return false;
        }
        let mut rotation_temps: HashMap<(u64, u32), bool> = HashMap::default();
        for op in ops() {
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if !is_unique_space_id(output.space_id) {
                continue;
            }
            let copies_family = op.opcode == PcodeOpcode::Copy
                && op.inputs.len() == 1
                && self.names_incidental_copy_register(&op.inputs[0]);
            *rotation_temps
                .entry((output.offset, output.size))
                .or_insert(true) &= copies_family;
        }
        ops().all(|op| {
            let Some(output) = op.output.as_ref() else {
                return true;
            };
            if !is_register_varnode(output) {
                return true;
            }
            if !self.names_incidental_copy_register(output) {
                let end = output.offset + u64::from(output.size);
                return !ranges
                    .iter()
                    .any(|&(start, stop)| output.offset < stop && start < end);
            }
            op.opcode == PcodeOpcode::Copy
                && op.inputs.len() == 1
                && (self.names_incidental_copy_register(&op.inputs[0])
                    || (is_unique_space_id(op.inputs[0].space_id)
                        && rotation_temps
                            .get(&(op.inputs[0].offset, op.inputs[0].size))
                            .copied()
                            .unwrap_or(false)))
        })
    }
}

fn arm32_callable_target_expr(expr: &PreHirExpr) -> PreHirExpr {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ..
        } if matches!(
            &**rhs,
            PreHirExpr::Const(0xffff_fffe, _) | PreHirExpr::Const(-2, _)
        ) =>
        {
            (**lhs).clone()
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs,
            rhs,
            ..
        } if matches!(
            &**lhs,
            PreHirExpr::Const(0xffff_fffe, _) | PreHirExpr::Const(-2, _)
        ) =>
        {
            (**rhs).clone()
        }
        _ => expr.clone(),
    }
}

/// `~1` at 32 or 64 bits: the mask an ARM/Thumb or MIPS/microMIPS jump
/// applies to its target to clear the ISA-mode bit.
pub(super) fn is_mode_bit_mask(value: i64) -> bool {
    value == 0xffff_fffe || value == -2
}
