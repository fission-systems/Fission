use super::*;
use fission_midend_core::ir::sanitize_c_identifier;

mod predicate_matching;
mod switch_recovery;

pub(super) use super::jump_table::{
    InferredJumpTableTargets, branchind_decode_modes, decode_jump_table_target,
    extract_selector_upper_bound_from_cond, is_safe_selector_provenance_opcode,
    merge_inferred_branchind_targets, same_family_varnode,
};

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

/// `~1` at 32 or 64 bits: the mask an ARM/Thumb or MIPS/microMIPS jump
/// applies to its target to clear the ISA-mode bit.
fn is_mode_bit_mask(value: i64) -> bool {
    value == 0xffff_fffe || value == -2
}

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn call_result_is_proven_non_source(
        &self,
        target: &str,
    ) -> bool {
        self.type_context
            .and_then(|context| context.call_result_is_source_value.get(target))
            .is_some_and(|is_source_value| !is_source_value)
    }

    fn final_call_result_is_proven_non_source(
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
        super::super::resolve_lifted_direct_call_target(call, self.options, self.type_context)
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
            if matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            ) && !self.call_is_return_target_artifact(block, op_idx)
            {
                let Some(block_idx) = self.block_position(block) else {
                    return Some(false);
                };
                let site = LoweringSite { block_idx, op_idx };
                return Some(
                    !self.call_result_bindings.contains_key(&site)
                        || super::super::resolve_lifted_direct_call_target(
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
    fn return_register_left_by_calls_without_result(&self, idx: usize, term_idx: usize) -> bool {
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

    fn recover_tail_call_expr_from_target_expr(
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

    fn recover_tail_call_expr_from_branchind_target(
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

    fn recover_known_external_tail_call_expr(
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
        let Some(pred_block) = self.pcode.blocks.get(*pred_idx).cloned() else {
            return Vec::new();
        };
        self.recover_tail_call_args_from_block(&pred_block, pred_block.ops.len())
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// The last real call before `term_idx`: everything the ABI lets a callee
    /// clobber, the primary return register first, holds what that call left
    /// unless a later op in the block redefines it.
    fn last_call_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<usize> {
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .rposition(|(idx, op)| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                ) && !self.call_is_return_target_artifact(block, idx)
            })
    }

    fn last_primary_return_def_after_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<(usize, Varnode)> {
        let start = self
            .last_call_barrier(block, term_idx)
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

    fn arm32_return_pair_def_after_barrier(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Option<((usize, Varnode), (usize, Varnode))> {
        if self.options.calling_convention != CallingConvention::Arm32 {
            return None;
        }
        let start = block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .rposition(|(idx, op)| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                ) && !self.call_is_return_target_artifact(block, idx)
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
            if !is_register_space_id(output.space_id) || output.size != 4 {
                continue;
            }
            match output.offset {
                0x20 if low.is_none() && !self.is_return_target_copy(op, output) => {
                    if self.arm32_return_pair_def_materializes_address(op) {
                        return None;
                    }
                    low = Some((op_idx, output.clone()));
                }
                0x24 if high.is_none() => {
                    if self.arm32_return_pair_def_materializes_address(op) {
                        return None;
                    }
                    high = Some((op_idx, output.clone()));
                }
                _ => {}
            }
            if low.is_some() && high.is_some() {
                break;
            }
        }
        Some((low?, high?))
    }

    fn arm32_return_pair_def_materializes_address(&self, op: &PcodeOp) -> bool {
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

    fn compose_arm32_return_pair(&self, r0: PreHirExpr, r1: PreHirExpr) -> PreHirExpr {
        let (low, high) = if self.options.is_big_endian {
            (r1, r0)
        } else {
            (r0, r1)
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let shifted_high = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty.clone(),
                expr: Box::new(high),
            }),
            rhs: Box::new(PreHirExpr::Const(32, u64_ty.clone())),
            ty: u64_ty.clone(),
        };
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(shifted_high),
            rhs: Box::new(PreHirExpr::Cast {
                ty: u64_ty.clone(),
                expr: Box::new(low),
            }),
            ty: u64_ty,
        }
    }

    fn arm32_return_pair_part_is_address_like(&self, expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::Index { .. } => true,
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
                self.arm32_return_pair_part_is_address_like(expr)
            }
            PreHirExpr::FieldAccess { base, ty, .. } => {
                matches!(ty, NirType::Ptr(_)) || self.arm32_return_pair_part_is_address_like(base)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.arm32_return_pair_part_is_address_like(lhs)
                    || self.arm32_return_pair_part_is_address_like(rhs)
            }
            PreHirExpr::Load { ptr, ty } => {
                matches!(ty, NirType::Ptr(_)) || self.arm32_return_pair_part_is_address_like(ptr)
            }
            PreHirExpr::Call { ty, .. } => matches!(ty, NirType::Ptr(_)),
            PreHirExpr::AggregateCopy { src, .. } => {
                self.arm32_return_pair_part_is_address_like(src)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.arm32_return_pair_part_is_address_like(cond)
                    || self.arm32_return_pair_part_is_address_like(then_expr)
                    || self.arm32_return_pair_part_is_address_like(else_expr)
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

    /// A function returning a 64-bit pair on ARM32 defines both r0 and r1 on
    /// every return path. If some return block returns only the 32-bit r0
    /// (for example an early `return n < 0 ? 0 : ...` arm), the other paths'
    /// r1 is scratch, not a high word.
    fn arm32_function_returns_consistent_pair(&self) -> bool {
        let mut saw_return = false;
        for block in &self.pcode.blocks {
            let Some(term_idx) = self.block_terminator_index(block) else {
                continue;
            };
            if block.ops.get(term_idx).map(|op| op.opcode) != Some(PcodeOpcode::Return) {
                continue;
            }
            saw_return = true;
            if self
                .arm32_return_pair_def_after_barrier(block, term_idx)
                .is_none()
            {
                return false;
            }
        }
        saw_return
    }

    fn lower_arm32_return_pair_expr_from_block(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if !self.arm32_function_returns_consistent_pair() {
            return Ok(None);
        }
        let Some(((_low_op_idx, low_vn), (_high_op_idx, high_vn))) =
            self.arm32_return_pair_def_after_barrier(block, term_idx)
        else {
            return Ok(None);
        };
        self.with_lowering_site(
            LoweringSite {
                block_idx,
                op_idx: term_idx,
            },
            |this| {
                let low = this.lower_wrapped_varnode(&low_vn, &mut HashSet::default())?;
                let high = this.lower_wrapped_varnode(&high_vn, &mut HashSet::default())?;
                if this.arm32_return_pair_part_is_address_like(&high) {
                    return Ok(None);
                }
                if this.arm32_return_pair_part_is_address_like(&low) {
                    return Ok(None);
                }
                Ok(Some(this.compose_arm32_return_pair(low, high)))
            },
        )
    }

    fn uses_primary_return_registers(&self) -> bool {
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

    fn is_return_target_copy(&self, op: &PcodeOp, output: &Varnode) -> bool {
        op.opcode == PcodeOpcode::Copy
            && is_register_space_id(output.space_id)
            && output.offset == 0
            && op
                .inputs
                .first()
                .is_some_and(|input| self.register_namer().is_return_target_register(input))
    }

    fn lower_primary_return_expr_from_block(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if let Some(expr) =
            self.lower_arm32_return_pair_expr_from_block(block_idx, block, term_idx)?
        {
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
        let scratch_wide = self.primary_return_def_is_scratch_wide_pair(&ret_vn);
        let expr = self.with_lowering_site(
            LoweringSite {
                block_idx,
                op_idx: term_idx,
            },
            |this| this.lower_wrapped_varnode(&ret_vn, &mut HashSet::default()),
        )?;
        Ok(Some(if scratch_wide {
            self.truncate_wide_primary_return_expr(expr, &ret_vn)
        } else {
            expr
        }))
    }

    /// A register pair write (`R1R0`) at the primary return location is only
    /// a wide return if every return path defines the full pair. When some
    /// return path defines just the single-word return slot, a wider write on
    /// another path is an instruction side effect (for example a jump-table
    /// `combine` that also writes the high scratch word); the source value
    /// returned is the low word.
    fn primary_return_def_is_scratch_wide_pair(&self, ret_vn: &Varnode) -> bool {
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
    fn truncate_wide_primary_return_expr(&self, expr: PreHirExpr, ret_vn: &Varnode) -> PreHirExpr {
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

    fn narrow_zero_extended_primary_return_source(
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

    fn block_has_primary_return_def_before_terminator(&self, idx: usize) -> bool {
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

    fn is_pure_return_join_block(&self, idx: usize) -> bool {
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
    fn is_epilogue_style_return_join_block(&self, idx: usize) -> bool {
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

    fn return_join_source_register(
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
            let is_call = matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            ) && !self.call_is_return_target_artifact(block, op_idx);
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
        if self.return_register_unwritten_on_a_return_path() {
            drop_returned_values(body);
        }
    }

    fn side_effect_consumes_primary_return_register_before(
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
        // Recovering its value does not account for effects in the destination.
        if return_block.ops[return_term_idx].opcode != PcodeOpcode::Return
            || self
                .last_call_barrier(return_block, return_term_idx)
                .is_some()
            || return_block.ops[..return_term_idx].iter().any(|op| {
                op.opcode == PcodeOpcode::Store
                    || op
                        .output
                        .as_ref()
                        .is_some_and(|output| self.output_is_mapped_global_memory(output))
            })
        {
            return Ok(None);
        }
        if self.options.is_64bit
            && let Some(source_vn) = self.return_join_source_register(return_block, return_term_idx)
        {
            let pred_pcode_idx = self.pcode_block_idx(pred_idx);
            let Some(pred_block) = self.pcode.blocks.get(pred_pcode_idx).cloned() else {
                return Ok(None);
            };
            let pred_term_idx = self
                .block_terminator_index(&pred_block)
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
        let Some(pred_block) = self.pcode.blocks.get(pred_pcode_idx).cloned() else {
            return Ok(None);
        };
        let pred_term_idx = self
            .block_terminator_index(&pred_block)
            .unwrap_or(pred_block.ops.len());
        // `mov eax, edi; shr al, 2`: the last write is a part of what the join
        // returns, and the bits around it are returned with it.
        if let Some(whole) =
            self.return_value_wider_than_last_write(return_idx, &pred_block, pred_term_idx)
        {
            return self
                .with_lowering_site(
                    LoweringSite {
                        block_idx: pred_pcode_idx,
                        op_idx: pred_term_idx,
                    },
                    |this| this.lower_wrapped_varnode(&whole, &mut HashSet::default()),
                )
                .map(Some);
        }
        if let Some(expr) =
            self.lower_primary_return_expr_from_block(pred_pcode_idx, &pred_block, pred_term_idx)?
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

    /// The return value as the other ways into `return_idx` write it, when
    /// the last write in `pred` leaves some of the register as it was.
    ///
    /// `mov eax, 1` writes a part too, but its p-code extends it over the whole
    /// register right after, so that extension is the last write.
    fn return_value_wider_than_last_write(
        &self,
        return_idx: usize,
        pred: &crate::pcode::PcodeBasicBlock,
        pred_term_idx: usize,
    ) -> Option<Varnode> {
        let (_, own) = self.last_primary_return_def_after_barrier(pred, pred_term_idx)?;
        self.predecessors
            .get(return_idx)?
            .iter()
            .filter_map(|&idx| {
                let block = self.pcode.blocks.get(self.pcode_block_idx(idx))?;
                let end = self
                    .block_terminator_index(block)
                    .unwrap_or(block.ops.len());
                let (at, vn) = self.last_primary_return_def_after_barrier(block, end)?;
                (vn.size > own.size).then(|| {
                    self.narrow_zero_extended_primary_return_source(block, at, &vn)
                        .unwrap_or(vn)
                })
            })
            .filter(|vn| {
                vn.space_id == own.space_id && vn.offset == own.offset && vn.size > own.size
            })
            .max_by_key(|vn| vn.size)
    }

    fn last_def_of_varnode_before(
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

    fn conditional_return_value_source(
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
            .rposition(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::CallOther
                        | PcodeOpcode::Store
                )
            })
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

    fn predecessor_primary_return_expr(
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
            let Some(pred_block) = self.pcode.blocks.get(pred_pcode_idx).cloned() else {
                continue;
            };
            let pred_term_idx = self
                .block_terminator_index(&pred_block)
                .unwrap_or(pred_block.ops.len());
            let outer = self.join_web.returned_from.replace(pred_pcode_idx);
            let expr = self.lower_primary_return_expr_from_block(
                pred_pcode_idx,
                &pred_block,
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

    fn lower_return_terminator(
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
            && let Some(expr) =
                self.lower_arm32_return_pair_expr_from_block(idx, block, term_idx)?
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
            let scratch_wide = self.primary_return_def_is_scratch_wide_pair(&ret_vn);
            let expr = self.with_lowering_site(
                LoweringSite {
                    block_idx: idx,
                    op_idx: term_idx,
                },
                |this| this.lower_wrapped_varnode(&ret_vn, &mut HashSet::default()),
            )?;
            let expr = if scratch_wide {
                self.truncate_wide_primary_return_expr(expr, &ret_vn)
            } else {
                expr
            };
            let expr = Some(expr);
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
            && self.last_call_barrier(block, term_idx).is_none()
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

    fn live_primary_return_register_expr(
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

    fn return_input_is_control_target(&self, input: &Varnode) -> bool {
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
        let Some((_, op)) = self.lookup_def_site(input) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
            return false;
        }
        self.is_stack_pointer_operand(&op.inputs[1])
    }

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
        if !self
            .lower_block_stmts(&self.pcode.blocks[return_idx].clone())?
            .is_empty()
        {
            return Ok(None);
        }

        let tail_block = self.pcode.blocks[tail_idx].clone();
        let mut tail_body = self.lower_block_stmts(&tail_block)?;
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
        let mut lowered = if crate::midend::cfg::block_ends_in_proven_noreturn_call(
            block,
            self.options,
            self.type_context,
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
                                    let min_val = super::switch_table::recover_switch_discriminant(
                                        &switch_expr,
                                        &this.options,
                                    )
                                    .map_or(0, |recovered| recovered.min_val);
                                    this.branchind_jump_table_targets.insert(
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
                                    let min_val = super::switch_table::recover_switch_discriminant(
                                        &switch_expr,
                                        &this.options,
                                    )?
                                    .min_val;
                                    let (unique_targets, positions, cardinality, mode) =
                                        this.branchind_jump_table_targets.get(&block_key)?.clone();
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
                                && !super::switch_table::has_jump_table_surface(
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
                                super::switch_table::recover_switch_discriminant(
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
                                    super::switch_table::recover_switch_discriminant(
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
                                    && super::switch_table::has_jump_table_surface(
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
                                let recovered_selector =
                                    super::switch_table::recover_switch_discriminant(
                                        &switch_expr,
                                        &this.options,
                                    );
                                let single_target_dispatcher =
                                    super::switch_table::proves_single_target_dispatcher_surface(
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
                                            let render_expr =
                                                if Self::selector_expr_is_side_effect_free(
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
        self.terminator_cache.insert(idx, lowered.clone());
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
        let Some(placed) = self.join_web.pin.or(self.placement_site) else {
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

    fn try_recover_branch_condition(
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

    fn lower_wrapped_varnode(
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

    fn branch_cond_too_complex(expr: &PreHirExpr) -> bool {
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum X86BranchPredicate {
    EqZero(Varnode),
    NeZero(Varnode),
    SLtZero(Varnode),
    SLeZero(Varnode),
    SGtZero(Varnode),
    SGeZero(Varnode),
    MaskEqZero { value: Varnode, mask: Varnode },
    MaskNeZero { value: Varnode, mask: Varnode },
    Eq(X86CompareOperands),
    Ne(X86CompareOperands),
    ULt(X86CompareOperands),
    ULe(X86CompareOperands),
    UGt(X86CompareOperands),
    UGe(X86CompareOperands),
    SLt(X86CompareOperands),
    SLe(X86CompareOperands),
    SGt(X86CompareOperands),
    SGe(X86CompareOperands),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct X86CompareOperands {
    lhs: Varnode,
    rhs: Varnode,
    /// Operation whose flags describe `lhs op rhs`. The operands must be
    /// lowered here so destructive outputs cannot replace their input values.
    site: LoweringSite,
    /// The difference `lhs - rhs` computed by the flag-producing instruction,
    /// when it is known. When it aliases an input (two-address `IntSub a, b
    /// -> a`), a later materialized high variable may represent the
    /// post-operation value even when queried under the producer site:
    /// equality predicates then test this difference against zero, and
    /// ordered predicates recover the input from it.
    result: Option<FlagDifference>,
}

/// The output of the `IntSub` whose inputs are a compare's operands, and the
/// operation that writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlagDifference {
    value: Varnode,
    site: LoweringSite,
}

impl X86CompareOperands {
    fn destructive_result(&self) -> Option<&FlagDifference> {
        self.result
            .as_ref()
            .filter(|result| result.value == self.lhs || result.value == self.rhs)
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

fn same_cmp_pair(lhs: &X86CompareOperands, rhs: &X86CompareOperands) -> bool {
    lhs.lhs == rhs.lhs && lhs.rhs == rhs.rhs
}

#[cfg(test)]
#[path = "terminator_tests.rs"]
mod tests;
