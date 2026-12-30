use super::*;
use fission_midend_core::ir::sanitize_c_identifier;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn recover_call_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        self.recover_call_args_from_block_with_mode(block, call_idx, false)
    }

    pub(in crate::midend::builder) fn recover_tail_call_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        self.recover_call_args_from_block_with_mode(block, call_idx, true)
    }

    /// For CallInd, the register family that holds the callee pointer must not
    /// also appear as a recovered ABI argument (win64 `call r8` writes r8 and
    /// r8 is also param slot 2).
    fn callind_target_param_slot_index(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<usize> {
        let op = block.ops.get(call_idx)?;
        if op.opcode != PcodeOpcode::CallInd {
            return None;
        }
        let mut cursor = op.inputs.first()?.clone();
        // Follow a short copy/zext chain to a register-space carrier.
        for _ in 0..6 {
            if is_register_space_id(cursor.space_id) {
                return self.param_index_for_varnode(&cursor, true);
            }
            let (_site, def_op) = self.lookup_def_site(&cursor)?;
            if !matches!(
                def_op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::Cast
            ) {
                return None;
            }
            cursor = def_op.inputs.first()?.clone();
        }
        None
    }

    /// The integer argument registers an exact resolved call's declaration
    /// proves are read, as indexes into the integer parameter slots.
    ///
    /// A call's basic block may stage only a later ABI slot while an earlier
    /// slot remains live from a dominating predecessor. Ordinary recovery
    /// deliberately requires a contiguous same-block prefix because an
    /// unknown call gives us no proof that a live register is an argument.
    /// An exact prototype supplies that missing proof: every declared
    /// integer-register-backed slot is consumed at this call site.
    ///
    /// A floating-point parameter is passed in a vector register and consumes
    /// no integer slot, so the declared arity is not the integer slot count:
    /// `Circle::perimeter(double k) const` is `this` in `rdi` and `k` in
    /// `xmm0`, and counting `k` as `rsi` printed the caller's own stale `rsi`
    /// as an argument. Under Windows x64 parameters are positional, so a
    /// floating-point parameter leaves its integer slot unused; under System V
    /// x86-64 and AArch64 integer and floating-point parameters are numbered
    /// separately.
    pub(super) fn exact_call_integer_register_slots(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        param_count: usize,
    ) -> Option<ExactRegisterSlots> {
        let summary = self.exact_call_prototype_summary_at(block, call_idx)?;
        // The named parameters of a variadic declaration are as certain as an
        // exact arity: `open(const char *, int, ...)` reads `rdi` and `esi` at
        // every call, whatever follows in the variadic tail.
        // So are the slots a callee is proven to consume even when its exact
        // count is not known (its body hands further registers to a receiver
        // nobody could count): those are read, further ones observed.
        let arity = summary
            .locked_exact_arity
            .or(summary.variadic_fixed_arity)
            .or(summary.proven_min_arity)?;
        let is_float = |index: usize| {
            summary
                .param_surface_type_names
                .get(index)
                .and_then(|name| name.as_deref())
                .is_some_and(is_floating_point_surface_type)
        };
        let slots: Vec<usize> = match self.options.calling_convention {
            CallingConvention::WindowsX64 => (0..arity).filter(|&index| !is_float(index)).collect(),
            CallingConvention::SystemVAmd64 | CallingConvention::AArch64 => {
                (0..(0..arity).filter(|&index| !is_float(index)).count()).collect()
            }
            // Conventions that may pass floating point in integer registers
            // (soft-float ARM, for one) keep the declared arity.
            _ => (0..arity).collect(),
        };
        // Every declared parameter travels in a register: a locked (not
        // variadic) declaration whose integer parameters all have a slot,
        // under a convention that passes floating point in its own registers.
        // Such a call takes nothing from the stack.
        let register_only = summary.locked_exact_arity.is_some()
            && slots.iter().all(|&slot| slot < param_count)
            && matches!(
                self.options.calling_convention,
                CallingConvention::SystemVAmd64
                    | CallingConvention::AArch64
                    | CallingConvention::WindowsX64
            )
            && (self.options.calling_convention != CallingConvention::WindowsX64
                || arity <= param_count);
        Some(ExactRegisterSlots {
            slots: slots
                .into_iter()
                .filter(|&slot| slot < param_count)
                .collect(),
            register_only,
        })
    }

    /// The declared prototype of the callee of call `op`, when its target
    /// resolves to a name the type context summarises.
    pub(super) fn exact_call_prototype_summary(
        &mut self,
        op: &PcodeOp,
    ) -> Option<&'a fission_midend_core::ir::NirCallPrototypeSummary> {
        let target = match op.opcode {
            // A direct call to a function with no symbol (every internal
            // callee of a stripped binary) resolves to no name here, but its
            // body was still summarised: the facts layer keys that summary,
            // and the call is printed, as `sub_<address>`. Without this the
            // callee's proven arity never reached its callers, and a caller
            // that hands its own argument register straight on (`f(x) {
            // return g(x); }`) printed `g()` and lost the parameter.
            PcodeOpcode::Call => {
                super::super::resolve_lifted_direct_call_target(op, self.options, self.type_context)
                    .or_else(|| {
                        let address = self.branch_target_address(op.inputs.first()?)?;
                        (!self.address_to_index.contains_key(&address))
                            .then(|| format!("sub_{address:x}"))
                    })?
            }
            // Rust-Sleigh represents an IAT-backed Windows call as
            // `Copy unique <- ram:IAT_slot; CallInd unique`. The existing
            // target resolver already proves that shape and returns the
            // imported symbol; reuse it here rather than guessing the
            // prototype from the indirect opcode alone.
            PcodeOpcode::CallInd => {
                self.resolve_iat_load_call_target_without_telemetry(op.inputs.first()?)?
            }
            // `jmp f` out of the function is a tail call, named by the same
            // lookup `recover_known_external_tail_call_expr` uses.
            PcodeOpcode::Branch => {
                let address = self.branch_target_address(op.inputs.first()?)?;
                self.external_jump_target_name(address)?
            }
            _ => return None,
        };
        self.type_context?.call_prototype_summaries.get(&target)
    }

    /// [`Self::exact_call_prototype_summary`] for the op at `call_idx`, which
    /// also reads a jump whose target its own instruction computes from
    /// constants (RISC-V `auipc` + `jr`) as the tail call `jmp f` is.
    fn exact_call_prototype_summary_at(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<&'a fission_midend_core::ir::NirCallPrototypeSummary> {
        let op = block.ops.get(call_idx)?;
        if op.opcode != PcodeOpcode::BranchInd {
            return self.exact_call_prototype_summary(op);
        }
        let jump = LoweringSite {
            block_idx: block.index as usize,
            op_idx: call_idx,
        };
        let address = self.constant_value_at(op.inputs.first()?, jump)?;
        let target = self.external_jump_target_name(address)?;
        self.type_context?.call_prototype_summaries.get(&target)
    }

    /// The name of the function a jump out of this function to `address`
    /// enters, when that address has a known identity.
    fn external_jump_target_name(&self, address: u64) -> Option<String> {
        if self.address_to_index.contains_key(&address) {
            return None;
        }
        crate::midend::support::resolve_call_target_address(address, self.type_context)
            .map(|name| sanitize_c_identifier(&name))
    }

    /// An exact callee declaration can prove that an ABI register is read by
    /// the call even when the lifted function body contains no p-code use of
    /// that register.  Treat it as an entry-owned parameter only when it still
    /// holds its entry value there.
    fn entry_register_arg_at_exact_call(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        vn: &Varnode,
        param_index: usize,
    ) -> Option<PreHirExpr> {
        if self
            .declared_variadic_fixed_arity
            .is_some_and(|fixed| param_index >= fixed)
            || !self.register_holds_entry_value_at_call(block, call_idx, vn)
        {
            return None;
        }
        let name = self.ensure_register_param_binding(vn, param_index);
        Some(PreHirExpr::Var(name))
    }

    /// Whether no path from the entry to the call writes `vn` -- through any
    /// view of it -- or makes a call, which clobbers every argument register.
    ///
    /// Having no single reaching definition is not the same thing: at a join
    /// where each arm loads a different format string into `rdx`, there is
    /// none, and reading the entry `rdx` instead printed the caller's third
    /// argument where the machine passes the string.
    pub(super) fn register_holds_entry_value_at_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        vn: &Varnode,
    ) -> bool {
        let Some(call_block_idx) = self.block_position(block) else {
            return false;
        };
        let clobbers = |op: &PcodeOp| {
            op.opcode.is_call()
                || op.output.as_ref().is_some_and(|output| {
                    is_register_varnode(output)
                        && output.offset < vn.offset + u64::from(vn.size)
                        && vn.offset < output.offset + u64::from(output.size)
                })
        };
        let Some(call_block) = self.pcode.blocks.get(call_block_idx) else {
            return false;
        };
        if call_block.ops[..call_idx.min(call_block.ops.len())]
            .iter()
            .any(clobbers)
        {
            return false;
        }
        let mut seen = HashSet::default();
        let mut work = self
            .predecessors
            .get(call_block_idx)
            .cloned()
            .unwrap_or_default();
        while let Some(idx) = work.pop() {
            if !seen.insert(idx) {
                continue;
            }
            let Some(candidate) = self.pcode.blocks.get(idx) else {
                return false;
            };
            if candidate.ops.iter().any(clobbers) {
                return false;
            }
            if let Some(preds) = self.predecessors.get(idx) {
                work.extend(preds.iter().copied());
            }
        }
        true
    }

    /// Peel same-block Copy/ZExt/SExt/Cast so tail-call arg recovery sees the
    /// staged source register, not the ABI slot being written.
    ///
    /// Example (x64 O2 `jmp rax` after `mov ecx, edx; movsxd rcx, ecx`):
    /// prefer_source on the zext alone surfaces `ecx`/`param_1`; peeling reaches
    /// `edx`/`param_2`.
    ///
    /// Walks `scan_block.ops` locally (not `lookup_def_site`) so a wider zext of
    /// the same register family is not treated as the seed's own definition.
    fn peel_prefer_source_arg_varnode(
        &self,
        scan_block: &crate::pcode::PcodeBasicBlock,
        before_op_idx: usize,
        seed: &Varnode,
    ) -> (Varnode, usize) {
        let mut cursor = seed.clone();
        let mut limit = before_op_idx.min(scan_block.ops.len());
        for _ in 0..6 {
            let mut found: Option<(usize, Varnode)> = None;
            for prev_idx in (0..limit).rev() {
                let prev = &scan_block.ops[prev_idx];
                let Some(output) = prev.output.as_ref() else {
                    continue;
                };
                if !Self::varnode_covers_or_aliases_register(output, &cursor) {
                    continue;
                }
                if !matches!(
                    prev.opcode,
                    PcodeOpcode::Copy
                        | PcodeOpcode::IntZExt
                        | PcodeOpcode::IntSExt
                        | PcodeOpcode::Cast
                ) {
                    break;
                }
                let Some(input) = prev.inputs.first() else {
                    break;
                };
                found = Some((prev_idx, input.clone()));
                break;
            }
            let Some((def_idx, next)) = found else {
                break;
            };
            cursor = next;
            limit = def_idx;
            if cursor.is_constant {
                break;
            }
        }
        (cursor, limit)
    }

    /// True when `def` writes the same register family that `vn` reads
    /// (exact key or overlapping low/high view of the same offset bank).
    pub(super) fn varnode_covers_or_aliases_register(def: &Varnode, vn: &Varnode) -> bool {
        if !is_register_varnode(def) || !is_register_varnode(vn) {
            return false;
        }
        if def.offset == vn.offset && def.size == vn.size {
            return true;
        }
        // Same base offset family: e.g. rcx (8) covers ecx (4) at offset 0x8.
        if def.offset == vn.offset && def.size >= vn.size {
            return true;
        }
        // Partial write into a wider view: ecx write feeds later rcx read.
        if vn.offset == def.offset && vn.size >= def.size {
            return true;
        }
        false
    }

    fn recover_call_args_from_block_with_mode(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        prefer_source_values: bool,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        if !self.options.is_64bit
            && !self.x86_32_stack_call_args_enabled()
            && !matches!(
                self.options.calling_convention,
                CallingConvention::Arm32
                    | CallingConvention::PowerPc32
                    | CallingConvention::LoongArch32
                    | CallingConvention::Mips32
                    | CallingConvention::RiscV32
                    | CallingConvention::Generic
            )
        {
            return Ok(None);
        }

        let callee_reg_offsets: Option<Vec<u64>> = self
            .exact_call_prototype_summary_at(block, call_idx)
            .filter(|summary| !summary.param_register_offsets.is_empty())
            .map(|summary| summary.param_register_offsets.clone());
        let abi = match callee_reg_offsets.as_deref() {
            Some(offsets) => AbiState::new_with_cspec(
                self.options.calling_convention,
                self.options.is_64bit,
                self.options.pointer_size,
                self.frame.stack_frame_size,
                Some(offsets.to_vec()),
                self.options.cspec_stack_arg_base,
                self.options.cspec_extrapop,
            )
            .with_frame_pointer_established(self.frame.entry_frame_pointer_established)
            .with_big_endian(self.options.is_big_endian)
            .with_register_model(self.register_namer().model.clone()),
            None => self.abi_state(),
        };
        let param_slots = abi.effective_param_reg_slots();
        let param_count = param_slots.len();
        let mut recovered: Vec<Option<PreHirExpr>> = vec![None; param_count];
        let param_index_for = |builder: &Self, vn: &Varnode| -> Option<usize> {
            if callee_reg_offsets.is_some() {
                is_register_varnode(vn)
                    .then(|| {
                        param_slots
                            .iter()
                            .position(|&(off, sz)| vn.offset == off && vn.size <= sz)
                    })
                    .flatten()
            } else {
                builder.param_index_for_varnode(vn, true)
            }
        };
        let skip_param = self.callind_target_param_slot_index(block, call_idx);
        // Also skip BranchInd target register if it aliases a param slot (rare).
        let skip_param = skip_param.or_else(|| {
            let op = block.ops.get(call_idx)?;
            if op.opcode != PcodeOpcode::BranchInd {
                return None;
            }
            let target = op.inputs.first()?;
            param_index_for(self, target)
        });
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let has_same_instruction_callother_marker = block.ops[..scan_end].iter().any(|prev| {
            prev.opcode == PcodeOpcode::CallOther
                && prev.output.is_none()
                && Some(prev.address) == call_address
        });

        // Scan current block, then (for BranchInd/CallInd tail arms) a single
        // predecessor so args staged before the null-check arm are recovered
        // (x64 O2: rcx/rdx set in parent, jmp in child).
        let mut scan_blocks: Vec<(&crate::pcode::PcodeBasicBlock, usize)> = vec![(block, scan_end)];
        if matches!(
            block.ops.get(call_idx).map(|op| op.opcode),
            Some(PcodeOpcode::BranchInd | PcodeOpcode::CallInd)
        ) {
            if let Some(block_idx) = self.block_position(block)
                && let Some(preds) = self.predecessors.get(block_idx)
                && let [pred_idx] = preds.as_slice()
                && let Some(pred_block) = self.pcode.blocks.get(*pred_idx)
            {
                scan_blocks.push((pred_block, pred_block.ops.len()));
            }
        }

        // A call has no register operands in raw p-code, so an unchanged ABI
        // carrier can sit before an earlier call while the current call
        // stages the rest of its prefix afterwards. Keep the current call's
        // snapshot bounded: cross at most that immediately preceding call,
        // and only after at least two contiguous current-call slots already
        // provide evidence that this is a new argument tuple. Without that
        // evidence, continuing would replay a prior call's staged arguments.
        let mut crossed_intervening_call = false;
        for (scan_block, scan_limit) in scan_blocks {
            for prev_idx in (0..scan_limit).rev() {
                let prev = &scan_block.ops[prev_idx];
                if prev.opcode.is_control_flow() {
                    if prev.opcode == PcodeOpcode::CallOther
                        && prev.output.is_none()
                        && Some(prev.address) == call_address
                    {
                        continue;
                    }
                    if self.call_is_terminal_branchind_artifact(scan_block, prev_idx) {
                        continue;
                    }
                    if prev.opcode.is_call() && std::ptr::eq(scan_block, block) {
                        let current_prefix =
                            recovered.iter().take_while(|expr| expr.is_some()).count();
                        if !crossed_intervening_call && current_prefix >= 2 {
                            crossed_intervening_call = true;
                            continue;
                        }
                    }
                    // Only hard-stop control-flow inside the *call* block.
                    if std::ptr::eq(scan_block, block) {
                        break;
                    }
                    continue;
                }
                let Some(output) = &prev.output else {
                    continue;
                };
                if prefer_source_values
                    && self.op_is_terminal_branchind_target_artifact(scan_block, prev_idx)
                {
                    continue;
                }
                let Some(param_index) = param_index_for(self, output) else {
                    continue;
                };
                if skip_param == Some(param_index) {
                    continue;
                }
                if param_index >= recovered.len() || recovered[param_index].is_some() {
                    continue;
                }

                let direct_rhs = if prefer_source_values
                    || self.options.calling_convention != CallingConvention::Arm32
                    || !has_same_instruction_callother_marker
                {
                    None
                } else {
                    // `prev`'s operands are read without the lowering site
                    // moving to `prev`; the join-web repair attributes the
                    // reads to `prev` (V5).
                    let call_site = self.current_lowering_site;
                    let outer = self.join_web.operation_site.replace((
                        LoweringSite {
                            block_idx: scan_block.index as usize,
                            op_idx: prev_idx,
                        },
                        call_site,
                    ));
                    let lowered =
                        self.try_lower_materialized_output_rhs(scan_block.start_address, prev);
                    self.join_web.operation_site = outer;
                    lowered?
                };
                // A tail call prefers the register a copy reads (`mov ecx,
                // edx; jmp rax` passes `edx`, not the slot's own entry
                // value), read where the copy reads it: the register may be
                // written again before the jump (`mov rdi, rbx; pop rbx; jmp
                // f`). Only a copy has a source to prefer -- `xor edi, edi`
                // is `edi = edi ^ edi`, whose first input is not its value --
                // so any other definition is read just after itself.
                let (source, source_site) = if prefer_source_values {
                    let copies = matches!(
                        prev.opcode,
                        PcodeOpcode::Copy
                            | PcodeOpcode::Cast
                            | PcodeOpcode::IntZExt
                            | PcodeOpcode::IntSExt
                    );
                    let (source, read_at) = match prev.inputs.first() {
                        Some(seed) if copies => {
                            self.peel_prefer_source_arg_varnode(scan_block, prev_idx, seed)
                        }
                        _ => (output.clone(), prev_idx + 1),
                    };
                    let site = LoweringSite {
                        block_idx: scan_block.index as usize,
                        op_idx: read_at,
                    };
                    (source, Some(site))
                } else {
                    (output.clone(), None)
                };
                let expr = if let Some(expr) = direct_rhs {
                    expr
                } else {
                    let lowered = match source_site {
                        Some(site) => self.with_lowering_site(site, |this| {
                            this.lower_varnode(&source, &mut HashSet::default())
                        }),
                        None => self.lower_varnode(&source, &mut HashSet::default()),
                    };
                    match lowered {
                        Ok(expr) => expr,
                        Err(MlilPreviewError::UnsupportedPattern("opcode"))
                            if self.surface_call_carrier_name(output).is_some() =>
                        {
                            PreHirExpr::Var(
                                self.surface_call_carrier_name(output)
                                    .expect("surface carrier exists after guard"),
                            )
                        }
                        Err(err) => {
                            self.debug_lowering_error(
                                "call_arg_recovery",
                                scan_block.start_address,
                                u64::from(prev.seq_num),
                                prev.opcode,
                                &err,
                            );
                            if matches!(err, MlilPreviewError::UnsupportedPattern("opcode")) {
                                self.record_unsupported_inventory_event(
                                    "call_recovery",
                                    Some(output),
                                    Some(prev),
                                    Some(prev.opcode),
                                    Some(scan_block.start_address),
                                    Some(u64::from(prev.seq_num)),
                                    false,
                                    "call_arg_recovery_lowering_failed",
                                );
                            }
                            continue;
                        }
                    }
                };
                recovered[param_index] = Some(self.normalize_recovered_call_arg(expr));
            }
        }

        // A locked declaration proves that every slot below its arity is a
        // real argument. Fill holes from the existing site-sensitive def-use
        // lookup when the single realistic definition is the only write that
        // reaches the call; otherwise from the CFG-sound unclobbered reaching
        // definitions (a path-restaged register after an earlier call, or a
        // merge of several writes). Only integer-register slots are filled:
        // a floating-point parameter takes no integer slot on SysV/AArch64,
        // and Windows leaves that slot unused.
        let exact_slots = self.exact_call_integer_register_slots(block, call_idx, param_count);
        if let Some(exact) = exact_slots.as_ref() {
            for &param_index in &exact.slots {
                if skip_param == Some(param_index) || recovered[param_index].is_some() {
                    continue;
                }
                let (offset, size) = param_slots[param_index];
                let vn = Varnode {
                    space_id: REGISTER_SPACE_ID,
                    offset,
                    size,
                    is_constant: false,
                    constant_val: 0,
                };
                if let Some((site, _)) = self.lookup_def_site(&vn) {
                    let def_site = crate::midend::support::DefSite {
                        block_idx: site.block_idx,
                        op_idx: site.op_idx,
                        _marker: std::marker::PhantomData,
                    };
                    if self.check_ancestor_realistic(&vn, &def_site, block.index as usize, call_idx)
                        && !self.argument_register_merges(&vn, block.index as usize, call_idx)
                    {
                        let expr = self.lower_varnode(&vn, &mut HashSet::default())?;
                        recovered[param_index] = Some(self.normalize_recovered_call_arg(expr));
                    } else if let Some(expr) = self.recover_unclobbered_predecessor_arg(
                        &vn,
                        block.index as usize,
                        call_idx,
                    ) {
                        recovered[param_index] = Some(expr);
                    }
                } else if let Some(expr) =
                    self.recover_unclobbered_predecessor_arg(&vn, block.index as usize, call_idx)
                {
                    recovered[param_index] = Some(expr);
                } else if let Some(expr) =
                    self.entry_register_arg_at_exact_call(block, call_idx, &vn, param_index)
                {
                    recovered[param_index] = Some(expr);
                }
            }
        }

        let assignments = self.call_arg_carrier_assignments(block, call_idx, &abi);
        for assignment in assignments {
            let param_index = assignment.resource.slot;
            if skip_param == Some(param_index) {
                continue;
            }
            if recovered[param_index].is_some() {
                continue;
            }
            let (offset, size) = param_slots[param_index];

            let vn = Varnode {
                space_id: REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            };

            if let Some((site, _)) = self.lookup_def_site(&vn) {
                let def_site = crate::midend::support::DefSite {
                    block_idx: site.block_idx,
                    op_idx: site.op_idx,
                    _marker: std::marker::PhantomData,
                };
                if self.check_ancestor_realistic(&vn, &def_site, block.index as usize, call_idx)
                    && !self.argument_register_merges(&vn, block.index as usize, call_idx)
                {
                    let expr = self.lower_varnode(&vn, &mut HashSet::default())?;
                    recovered[param_index] = Some(self.normalize_recovered_call_arg(expr));
                    continue;
                }
            }
            if let Some(expr) =
                self.recover_unclobbered_predecessor_arg(&vn, block.index as usize, call_idx)
            {
                recovered[param_index] = Some(expr);
            }
        }

        if exact_slots.is_none() {
            self.fill_passed_through_slots((block, call_idx), &param_slots, &mut recovered);
        }

        // A declared parameter is read by the call whether or not the
        // recovery could name its value. `__fwritex(s, len, f)` with `s` a
        // merge of several writes the builder has no variable for dropped
        // `len` and `f` with it, and printed a spill to `[rsp]` as a stack
        // argument instead. Mark such a slot explicitly instead of dropping
        // it and what follows it (or guessing the register's entry value).
        //
        // A slot below a recovered one is an argument by contiguity. Past the
        // last recovered slot the declaration is the only evidence, and a
        // body-derived arity counts every argument register the callee reads
        // -- a variadic callee's prologue saves them all -- so a trailing
        // slot is marked only when the register carries this function's own
        // value to the call on every path, written on at least one (a merge
        // the recovery could not name: `__gconv_release_shlib` with rdi
        // loaded on two paths printed `()`, and a Thumb tail call after
        // `ittt lt; mov.lt r0, #0` its entry values). Otherwise it stays out:
        // a register a call clobbered holds no value of this function, and
        // `printf(fmt, x)` is not `printf(fmt, x, ?, ?, ?, ?)`.
        if let Some(exact) = exact_slots.as_ref() {
            let unnamed_merges: Vec<usize> = exact
                .slots
                .iter()
                .copied()
                .filter(|&slot| recovered[slot].is_none() && skip_param != Some(slot))
                .filter(|&slot| {
                    let (offset, size) = param_slots[slot];
                    let vn = Varnode {
                        space_id: REGISTER_SPACE_ID,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    };
                    // The register carries this function's own value to the
                    // call on every path -- a write, or the value it entered
                    // with -- and a write on at least one. A register some
                    // call clobbered on the way holds a leftover, what a
                    // variadic callee's prologue saves without reading.
                    self.collect_reaching_writes(&vn, block.index as usize, call_idx)
                        .is_some_and(|(writes, _)| !writes.is_empty())
                })
                .collect();
            let last = exact
                .slots
                .iter()
                .copied()
                .filter(|&slot| recovered[slot].is_some())
                .chain(unnamed_merges.iter().copied())
                .max();
            for &slot in &exact.slots {
                let marked = last.is_some_and(|last| {
                    slot < last || (slot == last && unnamed_merges.contains(&slot))
                });
                if marked && recovered[slot].is_none() && skip_param != Some(slot) {
                    let size = param_slots[slot].1;
                    recovered[slot] = Some(PreHirExpr::Call {
                        origin: None,
                        target: UNRECOVERED_ARGUMENT.to_string(),
                        args: Vec::new(),
                        ty: type_from_size(size, false),
                    });
                }
            }
        }
        let contiguous_reg_count = recovered.iter().take_while(|expr| expr.is_some()).count();
        // The cspec numbers stack slot `k` as argument `param_count + k`: a
        // stack argument follows every register slot. While one is empty,
        // a store at the call's stack pointer is a local the caller keeps
        // there (`str r3, [sp]` before `bl g_strfreev` with only `r0` set
        // printed `g_strfreev(r0, local)`), never an argument. x86-32 reads
        // its pushed arguments on its own path.
        let stack_args = if exact_slots
            .as_ref()
            .is_some_and(|exact| exact.register_only)
            || (contiguous_reg_count < param_count && !self.x86_32_stack_call_args_enabled())
        {
            Vec::new()
        } else {
            self.recover_call_stack_args_from_block(block, call_idx)?
        };
        if contiguous_reg_count == 0 {
            if !stack_args.is_empty() {
                self.debug_call_recovery(&format!("reg_args=0 total_args={}", stack_args.len()));
                return Ok(Some(stack_args));
            }
            self.debug_call_recovery("no_contiguous_reg_args");
            return Ok(None);
        }

        let mut args = recovered
            .into_iter()
            .take(contiguous_reg_count)
            .map(|expr| expr.expect("contiguous recovered reg arg"))
            .collect::<Vec<_>>();
        args.extend(stack_args);
        self.debug_call_recovery(&format!(
            "reg_args={} total_args={}",
            contiguous_reg_count,
            args.len()
        ));
        Ok(Some(args))
    }

    fn call_arg_carrier_assignments(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        abi: &AbiState,
    ) -> Vec<CarrierAssignment> {
        // An earlier call in this block clobbered every argument register, so
        // only what is written after it is staged for this call: `xor esi,
        // esi; call dup2; mov edi, ebp; jmp f` printed `f(fd, 0)` from
        // `dup2`'s second argument.
        let last_call = block.ops[..call_idx]
            .iter()
            .enumerate()
            .rposition(|(idx, op)| {
                matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    && !self.call_is_terminal_branchind_artifact(block, idx)
            });
        let same_block_carriers = block.ops[last_call.map_or(0, |idx| idx + 1)..call_idx]
            .iter()
            .filter_map(|op| op.output.as_ref())
            .collect::<Vec<_>>();
        let same_block = abi.assign_carriers(same_block_carriers.iter().copied());
        if !same_block.is_empty() || last_call.is_some() {
            return same_block;
        }

        let block_idx = block.index as usize;
        let Some(pred_indices) = self.predecessors.get(block_idx) else {
            return same_block;
        };
        let mut predecessor_carriers = Vec::new();
        for pred_idx in pred_indices {
            let pred = self.pcode_block(*pred_idx);
            let end = self.block_terminator_index(pred).unwrap_or(pred.ops.len());
            // A predecessor that ends in a call staged those registers for
            // *that* call, and every argument register is caller-saved, so
            // none of them reach this call site. Reading them anyway hands a
            // previous call's arguments to this one: `setutent()`, which takes
            // none, came out carrying the preceding `sigaction`'s.
            if pred.ops.get(end).is_some_and(|op| op.opcode.is_call())
                || pred.ops[..end].iter().any(|op| op.opcode.is_call())
            {
                continue;
            }
            predecessor_carriers.extend(pred.ops[..end].iter().filter_map(|op| op.output.as_ref()));
        }
        abi.assign_carriers(predecessor_carriers)
    }

    /// Recover the ABI argument registers for a `syscall` supervisor call
    /// (`sysno` followed by the contiguous prefix of written argument
    /// registers), querying `RegisterNamer::syscall_argument_register_names`.
    pub(in crate::midend::builder) fn recover_supervisor_call_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        let reg_names = self.register_namer().syscall_argument_register_names();
        if reg_names.is_empty() {
            return Ok(None);
        }
        let Some(reg_map) = self.options.sla_register_map.as_ref() else {
            return Ok(None);
        };
        let ptr_size = self.options.pointer_size;
        let reg_varnodes: Vec<Varnode> = reg_names
            .iter()
            .filter_map(|target| {
                reg_map
                    .iter()
                    .find(|((_off, size), name)| {
                        *size == ptr_size && name.eq_ignore_ascii_case(target)
                    })
                    .map(|((off, size), _)| Varnode {
                        space_id: self
                            .pcode_register_space_id_for_offset(*off)
                            .unwrap_or(RUST_SLEIGH_REGISTER_SPACE_ID),
                        offset: *off,
                        size: *size,
                        is_constant: false,
                        constant_val: 0,
                    })
            })
            .collect();
        if reg_varnodes.len() != reg_names.len() {
            return Ok(None);
        }

        let block_idx = self.lowering_block_index(block);
        let written_before = |vn: &Varnode| -> bool {
            if self.last_alias_def_in_block(block, call_idx, vn).is_some() {
                return true;
            }
            let mut visited = HashSet::default();
            let mut work: Vec<usize> = self
                .predecessors
                .get(block_idx)
                .map(|preds| preds.iter().copied().collect())
                .unwrap_or_default();
            while let Some(pred_idx) = work.pop() {
                if !visited.insert(pred_idx) {
                    continue;
                }
                let Some(pred_block) = self.pcode.blocks.get(pred_idx) else {
                    continue;
                };
                if self
                    .last_alias_def_in_block(pred_block, pred_block.ops.len(), vn)
                    .is_some()
                {
                    return true;
                }
                if let Some(preds) = self.predecessors.get(pred_idx) {
                    work.extend(preds.iter().copied());
                }
            }
            false
        };

        let active_regs: Vec<Varnode> = reg_varnodes
            .into_iter()
            .take_while(|vn| written_before(vn))
            .collect();
        let mut args = Vec::with_capacity(active_regs.len());
        for vn in &active_regs {
            let expr = self.with_lowering_site(
                LoweringSite {
                    block_idx,
                    op_idx: call_idx,
                },
                |this| this.lower_varnode(vn, &mut HashSet::default()),
            )?;
            args.push(expr);
        }
        Ok((!args.is_empty()).then_some(args))
    }
}

/// Whether a declared parameter type is passed in a floating-point register.
fn is_floating_point_surface_type(surface: &str) -> bool {
    let name = surface
        .split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile"))
        .collect::<Vec<_>>()
        .join(" ");
    matches!(name.as_str(), "float" | "double" | "long double")
}

/// The integer-register slots an exact callee declaration fills, and whether
/// the declaration leaves nothing to pass on the stack.
pub(super) struct ExactRegisterSlots {
    pub(super) slots: Vec<usize>,
    register_only: bool,
}
