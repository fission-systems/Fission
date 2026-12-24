//! x86-32 argument recovery and argument-store suppression as they stood
//! before the stack-pointer walk, kept verbatim for the functions that keep
//! the old reading of the stack pointer (`stack_pointer_walk_gated`: a call
//! whose pop no callee body proves reaches a stack-pointer read).
//!
//! The walk's rules (push runs past setup ops, staged slots numbered from the
//! call's coordinate, a store dropped only where the call reads it) read the
//! stack pointer where the walk proves it. Under the old reading every push
//! of a block past the entry sits at the block's start, so those rules printed
//! the pushes the old rules dropped as stores to one slot: two i386 binaries
//! wrote one local from several stack slots in 46 and 33 functions. These are
//! the old rules, unchanged, for those functions. They go with the gate when a
//! call's pop is modelled (#2178). Each walked rule in `call_recovery.rs` names
//! its copy here.

use super::*;

impl PreviewBuilder<'_> {
    pub(super) fn recover_x86_32_stack_args_unwalked(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        const MAX_STACK_ARGS: usize = 32;

        // Prefer ESP-staged [esp+k] (k≥0) for CallInd/Call: gcc -O0 writes
        // args at [esp]/[esp+4] then pushes retaddr. Push-style reverse scan
        // would see only the [esp] store and stop before [esp+4].
        let mut out = self.recover_x86_32_esp_staged_args_unwalked(block, call_idx)?;
        // A declared arity says how many slots the call reads. Where the
        // scans here come up short of them, read the slots by their place
        // relative to the stack pointer at the call instead.
        let declared = self.x86_32_declared_stack_arg_stores_unwalked(block, call_idx);
        if !out.is_empty() {
            if let Some(stores) = declared.filter(|stores| stores.len() > out.len()) {
                let lowered =
                    self.lower_x86_32_stack_arg_stores_unwalked(block, &stores, call_idx)?;
                if lowered.len() > out.len() {
                    out = lowered;
                }
            }
            self.cap_x86_32_stack_args_at_callee_reach_unwalked(block, call_idx, &mut out);
            self.debug_call_recovery(&format!("x86_32_stack_args={}", out.len()));
            return Ok(out);
        }

        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        out = Vec::new();
        let mut current_push_address = None;
        for prev_idx in (0..scan_end).rev() {
            if out.len() >= MAX_STACK_ARGS {
                break;
            }
            let prev = &block.ops[prev_idx];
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
                if self.call_is_terminal_branchind_artifact(block, prev_idx) {
                    continue;
                }
                break;
            }
            if self.x86_32_stack_push_update(prev) {
                continue;
            }
            // Any other move of `esp` (`sub esp, 0x20`, `and esp, -16`, a
            // `pop`, a caller's `add esp, k`) means a push before it is not at
            // the slot this scan would give it. `push ebx; and esp, -16; sub
            // esp, 0x20; call __main` printed `__main(ebx)`.
            if prev
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
            {
                break;
            }
            if current_push_address.is_some_and(|address| address == prev.address) {
                continue;
            }
            if !self.x86_32_stack_push_store(prev) {
                if !out.is_empty() {
                    break;
                }
                continue;
            }
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx: prev_idx,
            };
            let value = self.with_lowering_site(site, |this| {
                this.lower_varnode(
                    prev.inputs.last().expect("store rhs"),
                    &mut HashSet::default(),
                )
            })?;
            out.push(self.normalize_recovered_call_arg(value));
            current_push_address = Some(prev.address);
        }

        if out.is_empty() {
            // cdecl tail-call restage: Stores to [ebp+8+4*i] before BranchInd/CallInd
            // (gcc-m32 -O2 apply_binop) rewrite the frame's param slots in place.
            out = self.recover_x86_32_frame_restaged_args_from_block(block, call_idx)?;
        }
        if let Some(stores) = declared.filter(|stores| stores.len() > out.len()) {
            let lowered = self.lower_x86_32_stack_arg_stores_unwalked(block, &stores, call_idx)?;
            if lowered.len() > out.len() {
                out = lowered;
            }
        }
        self.cap_x86_32_stack_args_at_callee_reach_unwalked(block, call_idx, &mut out);

        self.debug_call_recovery(&format!("x86_32_stack_args={}", out.len()));
        Ok(out)
    }

    fn recover_x86_32_esp_staged_args_unwalked(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        const MAX_STACK_ARGS: usize = 32;
        let ptr_size = i64::from(self.options.pointer_size);
        if ptr_size <= 0 {
            return Ok(Vec::new());
        }
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let mut recovered = std::collections::BTreeMap::<usize, PreHirExpr>::new();

        for prev_idx in (0..scan_end).rev() {
            if recovered.len() >= MAX_STACK_ARGS {
                break;
            }
            let prev = &block.ops[prev_idx];
            // Call instruction may share address with retaddr push — skip those ops.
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
            if self.x86_32_store_is_push(block, prev_idx) {
                continue;
            }
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx: prev_idx,
            };
            let stack_address = self.with_lowering_site(site, |this| {
                this.resolve_call_store_stack_address(block, prev_idx)
            });
            let Some((StackBase::Rsp, offset)) = stack_address else {
                continue;
            };
            // Staged args sit at [esp+0], [esp+4], … before the retaddr push.
            if offset < 0 || offset % ptr_size != 0 {
                continue;
            }
            let rhs = prev.inputs.last().expect("store rhs");
            let stack_index = (offset / ptr_size) as usize;
            if recovered.contains_key(&stack_index) {
                continue;
            }
            let value =
                self.with_lowering_site(site, |this| this.lower_x86_32_staged_store_value(rhs))?;
            recovered.insert(stack_index, self.normalize_recovered_call_arg(value));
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
        self.debug_call_recovery(&format!("x86_32_esp_staged_args={}", out.len()));
        Ok(out)
    }

    fn x86_32_declared_stack_arg_stores_unwalked(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<Vec<usize>> {
        let call = block.ops.get(call_idx)?;
        if !matches!(call.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
            return None;
        }
        const MAX_STACK_ARGS: usize = 32;
        let ptr_size = i64::from(self.options.pointer_size);
        if ptr_size <= 0 {
            return None;
        }
        let summary = self.exact_call_prototype_summary(call);
        // A parameter wider than one slot (`__int64`, `double`, a by-value
        // struct) moves every later parameter past slot `i`, and its own
        // value spans two stores: neither fits a one-slot-per-parameter read.
        if summary.is_some_and(|summary| summary.param_exceeds_stack_slot.contains(&true)) {
            return None;
        }
        let declared = summary
            .and_then(|summary| summary.locked_exact_arity)
            .filter(|&arity| arity > 0);
        let (area_slots, pushes_only) = match declared {
            Some(arity) => (arity, false),
            None => {
                let released = self.x86_32_caller_cleanup_after_unwalked(block, call_idx)?;
                if released % ptr_size != 0 {
                    return None;
                }
                (usize::try_from(released / ptr_size).ok()?, true)
            }
        };
        if area_slots == 0 || area_slots > MAX_STACK_ARGS {
            return None;
        }
        let recovered = self.x86_32_argument_slot_stores(block, call_idx, area_slots)?;
        let mut arity = area_slots;
        if pushes_only && let Some(bound) = self.x86_32_callee_stack_slot_bound(call) {
            // The cleanup also releases what the caller pushed to keep the
            // stack aligned (`push esi; push a; push b; push c; call f; add
            // esp, 0x10` for a three-parameter `f`): see
            // `x86_32_trailing_pad_slots`.
            arity -= self.x86_32_trailing_pad_slots(block, &recovered, area_slots, bound, 0);
        }
        if arity == 0 {
            return None;
        }
        if pushes_only
            && !(0..arity).all(|index| {
                recovered
                    .get(&index)
                    .is_some_and(|slot| slot.is_some_and(|slot| slot.1))
            })
        {
            return None;
        }
        let mut stores = (0..arity)
            .map_while(|index| recovered.get(&index).copied().flatten().map(|slot| slot.0))
            .collect::<Vec<_>>();
        if pushes_only {
            // The cleanup also releases alignment padding, which a compiler may
            // write with a push (`push esi` in place of `sub esp, 4`). A
            // trailing push of a callee-saved register the function never
            // writes stores the caller's own value, which no C argument can
            // name. (A summary's `max_arity` is no ceiling here: a summary
            // that is not locked is a lower bound or a hint.)
            while let Some(&last) = stores.last() {
                let store = &block.ops[last];
                let site = LoweringSite {
                    block_idx: block.index as usize,
                    op_idx: last,
                };
                // Every slot here is a proven push, so only the value is in
                // question: a callee-saved register still holding the
                // caller's value is not one C source can pass.
                let padding = self.with_lowering_site(site, |this| {
                    store
                        .inputs
                        .last()
                        .and_then(|saved| this.entry_register_origin(saved))
                        .is_some_and(|origin| {
                            this.is_callee_saved_register_varnode(&origin)
                                && !this.register_written_in_function_unwalked(&origin)
                        })
                });
                if !padding {
                    break;
                }
                stores.pop();
            }
        }
        Some(stores)
    }

    fn lower_x86_32_stack_arg_stores_unwalked(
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
            // [esp+0x30]`) is relative to the stack pointer at that point, and
            // the output does not model the pushes that move it before the
            // call: `lea eax,[esp+0x1c]; push eax; lea eax,[esp+0x1c]; push
            // eax` printed one address for two that are four bytes apart.
            if self.x86_32_value_reads_esp_moved_before_unwalked(block, op_idx, call_idx) {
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

    fn cap_x86_32_stack_args_at_callee_reach_unwalked(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        args: &mut Vec<PreHirExpr>,
    ) {
        let Some(call) = block.ops.get(call_idx) else {
            return;
        };
        let Some(bound) = self.x86_32_callee_stack_slot_bound(call) else {
            return;
        };
        if args.len() <= bound {
            return;
        }
        let declared = self
            .exact_call_prototype_summary(call)
            .is_some_and(|summary| {
                summary.locked_exact_arity.is_some() || summary.variadic_fixed_arity.is_some()
            });
        if declared {
            return;
        }
        // The pads sit at the top of the area the caller releases, which may
        // reach past the printed arguments (`sub esp, 0xc; push eax; call f;
        // add esp, 0x10`): those unwritten slots are the pad, and `eax` is
        // below it.
        let ptr_size = i64::from(self.options.pointer_size);
        let released_slots = self
            .x86_32_caller_cleanup_after_unwalked(block, call_idx)
            .filter(|released| ptr_size > 0 && released % ptr_size == 0)
            .and_then(|released| usize::try_from(released / ptr_size).ok())
            .unwrap_or(0);
        let area = args
            .len()
            .max(released_slots.min(args.len() + self.max_alignment_pad_slots()));
        let Some(stores) = self.x86_32_argument_slot_stores(block, call_idx, area) else {
            return;
        };
        let pads = self.x86_32_trailing_pad_slots(block, &stores, area, bound, args.len());
        let keep_effects = args
            .iter()
            .rposition(fission_midend_prehir::util::expr::expr_has_side_effecting_call)
            .map_or(0, |last| last + 1);
        args.truncate(args.len().min(area - pads).max(keep_effects));
    }

    fn x86_32_value_reads_esp_moved_before_unwalked(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
        call_idx: usize,
    ) -> bool {
        const MAX_DEFS: usize = 16;
        let call_address = block.ops.get(call_idx).map(|call| call.address);
        let esp_moves_after = |reader_idx: usize| {
            block
                .ops
                .iter()
                .take(call_idx)
                .skip(reader_idx + 1)
                .filter(|op| Some(op.address) != call_address)
                .filter_map(|op| op.output.as_ref())
                .any(|output| self.is_x86_32_esp(output))
        };
        let Some(value) = block.ops.get(store_idx).and_then(|op| op.inputs.last()) else {
            return false;
        };
        // (varnode, index of the op that reads it)
        let mut pending = vec![(value.clone(), store_idx)];
        let mut visited = 0;
        while let Some((vn, reader_idx)) = pending.pop() {
            if vn.is_constant {
                continue;
            }
            if self.is_x86_32_esp(&vn) {
                if esp_moves_after(reader_idx) {
                    return true;
                }
                continue;
            }
            // The frame pointer is set once from `esp` (`mov ebp, esp`) and
            // stays put; what is computed from it is a frame address the
            // builder names (`&local_14`), whatever `esp` does later.
            if self.is_x86_32_frame_pointer(&vn) {
                continue;
            }
            visited += 1;
            if visited > MAX_DEFS {
                return false;
            }
            // A call in between defines the result registers without saying
            // so in p-code: what an earlier op wrote there is gone.
            let Some((def_idx, def)) = block.ops[..reader_idx]
                .iter()
                .enumerate()
                .rev()
                .take_while(|(_, op)| {
                    !matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                })
                .find(|(_, op)| op.output.as_ref() == Some(&vn))
            else {
                continue;
            };
            pending.extend(def.inputs.iter().cloned().map(|input| (input, def_idx)));
        }
        false
    }

    fn x86_32_caller_cleanup_after_unwalked(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<i64> {
        let call = block.ops.get(call_idx)?;
        let release = block
            .ops
            .iter()
            .skip(call_idx + 1)
            .filter(|op| op.address != call.address)
            .take_while(|op| !self.leaves_straight_line(op))
            .find(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|output| self.is_x86_32_esp(output))
            })?;
        let released = self
            .x86_32_esp_constant_adjustment_unwalked(release)
            .filter(|&released| released > 0)?;
        let is_pop = block
            .ops
            .iter()
            .filter(|op| op.address == release.address)
            .any(|op| op.opcode == PcodeOpcode::Load);
        (!is_pop).then_some(released)
    }

    fn register_written_in_function_unwalked(&self, register: &Varnode) -> bool {
        let end = register.offset.saturating_add(u64::from(register.size));
        self.pcode
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .any(|op| {
                op.output.as_ref().is_some_and(|output| {
                    output.space_id == register.space_id
                        && output.offset < end
                        && register.offset < output.offset.saturating_add(u64::from(output.size))
                })
            })
    }

    fn x86_32_esp_constant_adjustment_unwalked(&self, op: &PcodeOp) -> Option<i64> {
        if op.inputs.len() < 2 || !self.is_x86_32_esp(&op.inputs[0]) {
            return None;
        }
        let constant = &op.inputs[1];
        if !constant.is_constant {
            return None;
        }
        let bits = u32::from(constant.size).saturating_mul(8);
        let raw = constant.constant_val;
        let value = if (1..64).contains(&bits) {
            let shift = 64 - bits;
            (raw << shift) >> shift
        } else {
            raw
        };
        match op.opcode {
            PcodeOpcode::IntAdd => Some(value),
            PcodeOpcode::IntSub => value.checked_neg(),
            _ => None,
        }
    }

    pub(super) fn x86_32_store_is_recovered_call_arg_unwalked(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if !self.x86_32_stack_call_args_enabled() {
            return false;
        }
        // cdecl CallInd staging first: Stores to [esp+k] (k ≥ 0). Checked
        // before push-style scan so intermediate Copy/ZExt to the CallInd
        // target does not reject a legitimate staged arg store.
        if op.opcode == PcodeOpcode::Store
            && self.x86_32_store_is_esp_staged_call_arg_unwalked(block, op_idx)
        {
            return true;
        }
        // ESP push stores before Call/CallInd (offset < 0 or bare ESP push).
        if self.x86_32_stack_push_store(op) {
            for candidate in block.ops.iter().skip(op_idx + 1) {
                if candidate.address == op.address && self.x86_32_stack_push_update(candidate) {
                    continue;
                }
                if self.x86_32_stack_push_update(candidate)
                    || self.x86_32_stack_push_store(candidate)
                {
                    continue;
                }
                if self.clobbers_call_registers(candidate) {
                    return true;
                }
                // Allow pure call-setup ops between push and call (target Copy,
                // etc.), and user operations that keep the registers.
                if self.is_ordered_userop(candidate)
                    || matches!(
                        candidate.opcode,
                        PcodeOpcode::Copy
                            | PcodeOpcode::Cast
                            | PcodeOpcode::IntZExt
                            | PcodeOpcode::IntSExt
                            | PcodeOpcode::IntAdd
                            | PcodeOpcode::IntSub
                            | PcodeOpcode::Load
                    )
                {
                    continue;
                }
                return false;
            }
            return false;
        }
        // cdecl tail-call restage: Stores into [ebp+8+4*i] before BranchInd/CallInd
        // must not materialize as param reassignments (they only set up callee args).
        if op.opcode == PcodeOpcode::Store
            && self.x86_32_store_is_frame_param_restage(block, op_idx)
        {
            return true;
        }
        false
    }

    fn x86_32_store_is_esp_staged_call_arg_unwalked(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        let Some((StackBase::Rsp, offset)) =
            self.resolve_stack_address_from_memory_op(op).or_else(|| {
                let ptr = op.inputs.get(1)?;
                let store_addr = op.address;
                for prev_idx in (0..op_idx).rev() {
                    let prev = &block.ops[prev_idx];
                    if prev.address != store_addr {
                        break;
                    }
                    if prev.output.as_ref() != Some(ptr) {
                        continue;
                    }
                    if matches!(prev.opcode, PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd) {
                        return super::resolve_add_op_stack_address(self, prev);
                    }
                }
                self.resolve_stack_address(ptr)
            })
        else {
            return false;
        };
        let ptr_size = i64::from(self.options.pointer_size);
        if ptr_size <= 0 || offset < 0 || offset % ptr_size != 0 {
            return false;
        }
        for candidate in block.ops.iter().skip(op_idx + 1) {
            if matches!(
                candidate.opcode,
                PcodeOpcode::CallInd | PcodeOpcode::Call | PcodeOpcode::BranchInd
            ) {
                // Skip only the call instruction's own return-address push.
                return candidate.address != op.address;
            }
        }
        false
    }
}
