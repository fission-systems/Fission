use super::*;
use crate::midend::builder::entry_analysis::{
    stack_pointer_constant_adjustment, x86_caller_cleanup_after,
};

impl<'a> PreviewBuilder<'a> {
    /// Lower the stores [`Self::x86_32_declared_stack_arg_stores`] chose,
    /// as far as their values still read right at the call.
    ///
    /// A value is lowered at its store, and a register it reads can come
    /// out as that register's name. The walk passed over instructions
    /// between the store and the call, and when one of them rewrites the
    /// register, the name reads the newer value: `lea eax, [ebp-8]; push
    /// eax; mov eax, [ebp+8]; mov eax, [eax]; push eax; call f` printed
    /// `f(eax, eax)` in a loop that keeps `eax` as a variable. The arguments
    /// stop before such a value; one lowered to the register's definition
    /// (`&local_8`) reads right and is kept.
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `lower_x86_32_stack_arg_stores_unwalked` (`call_recovery/unwalked.rs`).
    pub(super) fn lower_x86_32_stack_arg_stores(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        stores: &[usize],
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let mut out = Vec::with_capacity(stores.len());
        for &op_idx in stores {
            let rhs = block.ops[op_idx].inputs.last().expect("store rhs").clone();
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            // Each kind of store is lowered the way its own scan lowers it,
            // so a call keeps the argument values it had whichever scan
            // found them.
            let is_push = self.x86_32_store_is_push(block, op_idx);
            let value = self.with_lowering_site(site, |this| {
                if is_push {
                    this.lower_varnode(&rhs, &mut HashSet::default())
                } else {
                    this.lower_x86_32_staged_store_value(&rhs)
                }
            })?;
            let rewritten = self.x86_32_store_registers_rewritten_before(block, op_idx, call_idx);
            // A value computed from `esp` (`lea eax, [esp+0x1c]`, `mov eax,
            // [esp+0x30]`) is relative to the stack pointer at that point,
            // which pushes move before the call: `lea eax,[esp+0x1c]; push
            // eax; lea eax,[esp+0x1c]; push eax` passes two addresses four
            // bytes apart, which the output would show as one.
            if self.x86_32_value_reads_esp_moved_before(block, op_idx, call_idx)
                || self.x86_32_store_memory_rewritten_before(block, op_idx, call_idx)
            {
                break;
            }
            if rewritten.iter().any(|name| {
                fission_midend_structuring::guarded_tail_pure::expr_contains_var(&value, name)
            }) {
                break;
            }
            out.push(self.normalize_recovered_call_arg(value));
        }
        self.debug_call_recovery(&format!("x86_32_declared_stack_args={}", out.len()));
        Ok(out)
    }

    /// How many argument slots the direct callee of call `op` can read: its
    /// body touches no stack byte past them. The call pushed a pointer-sized
    /// return address at the callee's entry stack pointer, so argument slot
    /// `i` starts `pointer_size * (i + 1)` bytes above it.
    pub(super) fn x86_32_callee_stack_slot_bound(&self, op: &PcodeOp) -> Option<usize> {
        let extent = self.x86_32_callee_stack_frame(op)?.incoming_stack_extent?;
        let ptr_size = u64::from(self.options.pointer_size);
        if ptr_size == 0 {
            return None;
        }
        let past_return_address = extent.saturating_sub(ptr_size);
        usize::try_from(past_return_address.div_ceil(ptr_size)).ok()
    }

    /// Whether the store at `store_idx` is a `push`: a store through the bare
    /// stack pointer after the same instruction moved it down.
    pub(super) fn x86_32_store_is_push(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> bool {
        let Some(store) = block.ops.get(store_idx) else {
            return false;
        };
        if store.opcode != PcodeOpcode::Store
            || !store
                .inputs
                .get(1)
                .is_some_and(|pointer| self.is_x86_32_esp(pointer))
        {
            return false;
        }
        block.ops[..store_idx]
            .iter()
            .rev()
            .take_while(|op| op.address == store.address)
            .any(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|output| self.is_x86_32_esp(output))
                    && self
                        .x86_32_esp_constant_adjustment(op)
                        .is_some_and(|delta| delta < 0)
            })
    }

    /// `esp = esp ± c`: the signed change to the stack pointer, if `op` is one.
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_esp_constant_adjustment_unwalked` (`call_recovery/unwalked.rs`).
    pub(super) fn x86_32_esp_constant_adjustment(&self, op: &PcodeOp) -> Option<i64> {
        stack_pointer_constant_adjustment(op, |vn| self.is_x86_32_esp(vn))
    }

    /// The displacement `k` of a store to `[esp + k]`, read from the stack
    /// pointer register itself or from an address the same instruction
    /// computed from it.
    pub(super) fn x86_32_esp_relative_store_displacement(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> Option<i64> {
        let store = block.ops.get(store_idx)?;
        let pointer = store.inputs.get(1)?;
        if self.is_x86_32_esp(pointer) {
            return Some(0);
        }
        for prev in block.ops[..store_idx].iter().rev() {
            if prev.address != store.address {
                return None;
            }
            if prev.output.as_ref() == Some(pointer) {
                return self.x86_32_esp_constant_adjustment(prev);
            }
            if prev
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
            {
                return None;
            }
        }
        None
    }

    /// The bytes the caller releases right after the call at `call_idx`
    /// ([`x86_caller_cleanup_after`]).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_caller_cleanup_after_unwalked` (`call_recovery/unwalked.rs`).
    pub(super) fn x86_32_caller_cleanup_after(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<i64> {
        x86_caller_cleanup_after(
            block,
            call_idx,
            |vn| self.is_x86_32_esp(vn),
            |op| self.is_ordered_userop(op),
        )
        .map(|(released, _)| released)
    }

    /// Lower a staged store RHS to a frozen value for cdecl CallInd args.
    ///
    /// gcc-m32 -O0 stages via `mov eax, [ebp+c]; mov [esp], eax` then reloads
    /// `eax` with the function pointer. Naively lowering through live EAX (or a
    /// temp alias of EAX) lets normalize rewrite arg0 to `param_1`. Prefer the
    /// incoming stack-parameter surface reached by the Copy/Load chain at the
    /// defining site.
    pub(super) fn lower_x86_32_staged_store_value(
        &mut self,
        rhs: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if let Some((def_site, def_op)) = self.lookup_def_site(rhs)
            && matches!(
                def_op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
            && def_op.inputs.len() == 1
        {
            let src = def_op.inputs[0].clone();
            return self.with_lowering_site(def_site, |this| {
                if let Some(name) = this.try_x86_32_stack_param_snapshot(&src) {
                    return Ok(PreHirExpr::Var(name));
                }
                this.lower_varnode(&src, &mut HashSet::default())
            });
        }
        if let Some(name) = self.try_x86_32_stack_param_snapshot(rhs) {
            return Ok(PreHirExpr::Var(name));
        }
        self.lower_varnode(rhs, &mut HashSet::default())
    }

    /// If `vn` is (or Copy-reaches) a Load from an incoming stack param slot,
    /// return that formal's surface name (`param_N`).
    fn try_x86_32_stack_param_snapshot(&mut self, vn: &Varnode) -> Option<String> {
        if !self.x86_32_stack_call_args_enabled() {
            return None;
        }
        if is_register_varnode(vn) {
            return self.stack_param_name_reaching_register(vn);
        }
        // Unique temp that is a direct Load from [ebp+k], or Copy of such a load.
        if let Some((_, op)) = self.lookup_def_site(vn) {
            if op.opcode == PcodeOpcode::Load {
                return self.stack_param_name_from_load_op(op);
            }
            if matches!(
                op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            ) && op.inputs.len() == 1
            {
                let input = op.inputs.first()?.clone();
                if is_register_varnode(&input) {
                    return self.stack_param_name_reaching_register(&input);
                }
                if let Some((_, src_op)) = self.lookup_def_site(&input)
                    && src_op.opcode == PcodeOpcode::Load
                {
                    return self.stack_param_name_from_load_op(src_op);
                }
            }
        }
        None
    }

    /// Recover cdecl args staged as `mov [esp+k], val` (k ≥ 0) before CallInd.
    /// Distinct from push-below-ESP (`offset < 0`) and from frame restage (`[ebp+8]`).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `recover_x86_32_esp_staged_args_unwalked` (`call_recovery/unwalked.rs`).
    pub(in crate::midend::builder) fn recover_x86_32_esp_staged_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let stores = self.x86_32_esp_staged_arg_stores(block, call_idx);
        // Lowered latest first, the order the scan meets them in.
        let mut lowered = std::collections::BTreeMap::new();
        let mut by_position = stores.iter().copied().enumerate().collect::<Vec<_>>();
        by_position.sort_by_key(|&(_, op_idx)| std::cmp::Reverse(op_idx));
        for (slot, op_idx) in by_position {
            let rhs = block.ops[op_idx].inputs.last().expect("store rhs");
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            let value =
                self.with_lowering_site(site, |this| this.lower_x86_32_staged_store_value(rhs))?;
            lowered.insert(slot, self.normalize_recovered_call_arg(value));
        }
        let out = lowered.into_values().collect::<Vec<_>>();
        self.debug_call_recovery(&format!("x86_32_esp_staged_args={}", out.len()));
        Ok(out)
    }

    /// The stores [`Self::recover_x86_32_esp_staged_args_from_block`] reads
    /// as the call's stack arguments, in argument order: `mov [esp+k], v`
    /// staging that fills the slots from the first up, each slot counted
    /// from the stack pointer the call starts with
    /// ([`Self::call_stack_pointer_coordinate`]).
    ///
    /// A store's offset counts from the post-prologue depth, and a block
    /// that pushed before the call stands below it: `sub esp, 8; push
    /// 0x55434b4d; push esi; mov [esp+0x10], ecx; call f` spills `ecx` to
    /// the offset the call's first slot would have at that depth, and read
    /// as one it passed `f(ecx)` in place of `f(esi, 0x55434b4d)`. A slot a
    /// push wrote is the push scan's, and ends the staging here.
    pub(super) fn x86_32_esp_staged_arg_stores(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Vec<usize> {
        const MAX_STACK_ARGS: usize = 32;
        let ptr_size = i64::from(self.options.pointer_size);
        if ptr_size <= 0 {
            return Vec::new();
        }
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let call_coordinate = self.call_stack_pointer_coordinate(block, call_idx);
        // Slot -> the latest store into it, or `None` for a push.
        let mut slots = std::collections::BTreeMap::<usize, Option<usize>>::new();

        for prev_idx in (0..scan_end).rev() {
            if slots.len() >= MAX_STACK_ARGS {
                break;
            }
            let prev = &block.ops[prev_idx];
            // Call instruction may share address with retaddr push — skip those ops.
            if Some(prev.address) == call_address {
                continue;
            }
            if self.leaves_straight_line(prev) {
                if self.call_is_terminal_branchind_artifact(block, prev_idx) {
                    continue;
                }
                break;
            }
            if prev.opcode != PcodeOpcode::Store || prev.inputs.len() < 3 {
                continue;
            }
            // A push moves `esp` before it stores, so its `[esp]` is not the
            // slot a staged `mov [esp], v` names: read as one, every push of
            // `push 2; push 1; call f` was argument 0 and `f(1)` lost the 2.
            // The push scan places pushes.
            let is_push = self.x86_32_store_is_push(block, prev_idx);
            let Some((StackBase::Rsp, offset)) =
                self.resolve_call_store_stack_address(block, prev_idx)
            else {
                continue;
            };
            // Staged args sit at [esp+0], [esp+4], … before the retaddr push.
            let Some(relative) = offset
                .checked_sub(call_coordinate)
                .filter(|relative| *relative >= 0 && relative % ptr_size == 0)
            else {
                continue;
            };
            let Ok(stack_index) = usize::try_from(relative / ptr_size) else {
                continue;
            };
            slots
                .entry(stack_index)
                .or_insert((!is_push).then_some(prev_idx));
        }

        (0..)
            .map_while(|slot| slots.get(&slot).copied().flatten())
            .take(MAX_STACK_ARGS)
            .collect()
    }

    /// Recover stack args from frame-pointer-relative Stores into the incoming
    /// parameter region (`[ebp+8]`, `[ebp+c]`, …) used by cdecl tail-call
    /// restaging before `jmp reg` / `CallInd`.
    pub(super) fn recover_x86_32_frame_restaged_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        const MAX_STACK_ARGS: usize = 32;
        let abi = self.abi_state();
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let mut recovered = std::collections::BTreeMap::<usize, PreHirExpr>::new();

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

        for (scan_block, scan_limit) in scan_blocks {
            for prev_idx in (0..scan_limit).rev() {
                if recovered.len() >= MAX_STACK_ARGS {
                    break;
                }
                let prev = &scan_block.ops[prev_idx];
                if Some(prev.address) == call_address {
                    continue;
                }
                if self.leaves_straight_line(prev) {
                    if prev.opcode == PcodeOpcode::CallOther
                        && prev.output.is_none()
                        && Some(prev.address) == call_address
                    {
                        continue;
                    }
                    if self.call_is_terminal_branchind_artifact(scan_block, prev_idx) {
                        continue;
                    }
                    if std::ptr::eq(scan_block, block) {
                        break;
                    }
                    continue;
                }
                if prev.opcode != PcodeOpcode::Store || prev.inputs.len() < 3 {
                    continue;
                }
                let site = LoweringSite {
                    block_idx: scan_block.index as usize,
                    op_idx: prev_idx,
                };
                let stack_address = self.with_lowering_site(site, |this| {
                    this.resolve_call_store_stack_address(scan_block, prev_idx)
                });
                let Some((base, offset)) = stack_address else {
                    continue;
                };
                let Some(stack_index) = abi.incoming_stack_argument_index(base, offset) else {
                    continue;
                };
                if recovered.contains_key(&stack_index) {
                    continue;
                }
                let value = self.with_lowering_site(site, |this| {
                    this.lower_varnode(
                        prev.inputs.last().expect("store rhs"),
                        &mut HashSet::default(),
                    )
                })?;
                recovered.insert(stack_index, self.normalize_recovered_call_arg(value));
            }
        }

        let mut out = Vec::new();
        for idx in 0.. {
            let Some(expr) = recovered.remove(&idx) else {
                break;
            };
            out.push(expr);
            if out.len() >= MAX_STACK_ARGS {
                break;
            }
        }
        self.debug_call_recovery(&format!("x86_32_frame_restage_args={}", out.len()));
        Ok(out)
    }

    pub(super) fn x86_32_stack_push_update(&self, op: &PcodeOp) -> bool {
        op.opcode == PcodeOpcode::IntSub
            && op.inputs.len() >= 2
            && op
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
            && self.is_x86_32_esp(&op.inputs[0])
            && const_offset(&op.inputs[1]) == Some(i64::from(self.options.pointer_size))
    }

    pub(super) fn x86_32_stack_push_store(&self, op: &PcodeOp) -> bool {
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        let is_stack_ptr = self.is_x86_32_esp(&op.inputs[1])
            || self
                .resolve_stack_address_from_memory_op(op)
                .is_some_and(|(base, offset)| base == StackBase::Rsp && offset < 0);
        is_stack_ptr
            && op
                .inputs
                .last()
                .is_some_and(|value| value.size == self.options.pointer_size || value.size == 0)
    }
}
