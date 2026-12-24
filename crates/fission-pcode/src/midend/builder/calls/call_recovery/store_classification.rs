use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Whether the store at `op_idx` only stages the stack arguments of a
    /// call, which the call's own arguments stand for: x86-32 pushes and
    /// `[esp+k]` staging, and on x86-64 a push below the frame
    /// ([`Self::x86_64_store_is_pushed_call_argument`]).
    ///
    /// On x86-32 a store goes unprinted where the next call's argument
    /// recovery reads it ([`Self::x86_32_call_reads_store`]), and, in a
    /// function without a frame pointer, only there: a push the recovery
    /// stops short of stays a store, so its value is not lost from both
    /// places. `push eax; push 0x2c; mov ebp, [esp+0xc]; push ebp; call f`
    /// passes `f(ebp)`, the push scan ending at the load, and the pushes of
    /// 44 and `eax`, which only call setup separates from the call, were
    /// dropped as arguments all the same.
    ///
    /// In a function that keeps the old reading of the stack pointer
    /// (`stack_pointer_walk_gated`), the rule from before the walk
    /// (`call_recovery::unwalked`).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_store_is_recovered_call_arg_unwalked` (`call_recovery/unwalked.rs`).
    pub(in crate::midend::builder) fn store_is_recovered_call_arg(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if !self.x86_32_stack_call_args_enabled() {
            return self.x86_64_store_is_pushed_call_argument(block, op_idx);
        }
        if self.stack_pointer_walk_gated {
            return self.x86_32_store_is_recovered_call_arg_unwalked(block, op_idx);
        }
        if op.opcode != PcodeOpcode::Store {
            return false;
        }
        // cdecl tail-call restage: Stores into [ebp+8+4*i] before BranchInd/CallInd
        // must not materialize as param reassignments (they only set up callee args).
        if self.x86_32_store_is_frame_param_restage(block, op_idx) {
            return true;
        }
        // Everything below stages a slot of the stack pointer's.
        if !self.x86_32_stack_push_store(op)
            && !matches!(
                self.resolve_call_store_stack_address(block, op_idx),
                Some((StackBase::Rsp, _))
            )
        {
            return false;
        }
        let Some(call_idx) = Self::x86_32_next_call_after(block, op_idx) else {
            return false;
        };
        if self.x86_32_call_reads_store(block, call_idx, op_idx) {
            // Read as an argument, the store is still the initialization of
            // memory something else reaches before the call: a load of the
            // slot, or a callee handed its address, which can read or
            // rewrite it.
            return !self.x86_32_store_slot_reached_before_call(block, op_idx, call_idx);
        }
        // A push of a callee-saved register the function never writes is
        // the caller's own value, which no C argument can name: the pad a
        // compiler pushes to align the outgoing area, which the recovery
        // trims from the arguments as such.
        if self.x86_32_store_is_push(block, op_idx) && self.x86_32_push_reaches_call(block, op_idx)
        {
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            let pad = self.with_lowering_site(site, |this| {
                this.stores_callee_saved_entry_value(block, op_idx)
            });
            if pad {
                return true;
            }
        }
        // Kept, a push below the frame binds a local by its stack-pointer
        // offset, and in a function whose prologue sets `ebp` that offset is
        // also the key of the `[ebp-k]` local with the same number, which
        // is other memory: `push 3; push 2; mov eax, [ebp-4]; push eax; call
        // [wide]` read `local_4` back as the 3 and printed `wide(3)`. Until
        // those two keys are kept apart, such a function still drops the
        // pushes that reach the call, as before.
        self.entry_frame_pointer_established
            && self.frame_pointer_holds_frame
            && (self.x86_32_stack_push_store(op) && self.x86_32_push_reaches_call(block, op_idx)
                || self.x86_32_store_feeds_call_argument_area(block, op_idx))
    }

    /// Whether lowering a recovered stack-argument store at its call would
    /// read memory after the value staged by that store was captured.
    /// Materialization uses this to keep the staged value's definition alive
    /// when the source memory is rewritten before the call.
    pub(in crate::midend::builder) fn recovered_call_arg_needs_value_snapshot(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> bool {
        if !self.x86_32_stack_call_args_enabled()
            || !self.store_is_recovered_call_arg(block, store_idx)
        {
            return false;
        }
        let Some(call_idx) = Self::x86_32_next_call_after(block, store_idx) else {
            return false;
        };
        self.x86_32_store_memory_rewritten_before(block, store_idx, call_idx)
    }

    /// Whether the slot the store at `store_idx` writes is read back by a
    /// load before the call at `call_idx`, or the call may be handed its
    /// address ([`Self::x86_32_call_seen_handed_slots`]).
    ///
    /// Compared at the coordinates the block walk proves for the ops
    /// ([`Self::proven_stack_pointer_coordinate`]), so a load that names the
    /// store's slot reads it. The call's sight is asked only where the call
    /// is proven too: it answers "may" for any address of no known place.
    /// `false` where the walk proves no coordinate for the store: it then
    /// goes as the argument it is, as before.
    fn x86_32_store_slot_reached_before_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
        call_idx: usize,
    ) -> bool {
        let Some(store) = block.ops.get(store_idx) else {
            return false;
        };
        let block_idx = self.lowering_block_index(block);
        let coordinate_at = |index: usize| {
            self.proven_stack_pointer_coordinate(LoweringSite {
                block_idx,
                op_idx: index,
            })
        };
        let Some(start) = self
            .x86_32_esp_relative_store_displacement(block, store_idx)
            .zip(coordinate_at(store_idx))
            .map(|(displacement, coordinate)| coordinate + displacement)
        else {
            return false;
        };
        let end = start + i64::from(store.inputs.last().map_or(0, |value| value.size));
        for (index, candidate) in block
            .ops
            .iter()
            .enumerate()
            .take(call_idx)
            .skip(store_idx + 1)
        {
            if candidate.opcode == PcodeOpcode::Load
                && let Some(displacement) =
                    self.x86_32_esp_relative_store_displacement(block, index)
                && let Some(coordinate) = coordinate_at(index)
            {
                let read = coordinate + displacement;
                let width = candidate.output.as_ref().map_or(0, |out| out.size);
                if read < end && start < read + i64::from(width) {
                    return true;
                }
            }
        }
        // The sight is measured from the call op's own stack pointer, the
        // callee's entry one, below the return address the call pushed.
        let Some(area) = coordinate_at(call_idx).and_then(|entry| end.checked_sub(entry)) else {
            return false;
        };
        area > 0 && self.x86_32_call_seen_handed_slots(block, call_idx, 0, area)
    }

    /// The call (or indirect tail jump) the stores before it in the block
    /// stage arguments for: the first one after `op_idx` that is not the
    /// store's own instruction.
    fn x86_32_next_call_after(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> Option<usize> {
        let address = block.ops.get(op_idx)?.address;
        block
            .ops
            .iter()
            .enumerate()
            .skip(op_idx + 1)
            .find(|(_, candidate)| {
                matches!(
                    candidate.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::BranchInd
                )
            })
            .filter(|(_, call)| call.address != address)
            .map(|(call_idx, _)| call_idx)
    }

    /// Whether the stack-argument recovery of the call at `call_idx`
    /// ([`Self::recover_x86_32_stack_args_from_block`]) reads the store at
    /// `store_idx` as one of its arguments. Staged `[esp+k]` stores where
    /// it finds any, else the run of pushes before the call; either way
    /// widened to the declared argument area
    /// ([`Self::x86_32_declared_stack_arg_stores`]) where every store up to
    /// this one lowers to a value the call still reads -- the conditions
    /// under which the recovery prefers that area. Where a register read
    /// by one of those values is rewritten before the call, the recovery
    /// may keep it or stop there; read as stopping, the store is printed,
    /// and at worst stands next to the argument that also carries it.
    fn x86_32_call_reads_store(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        store_idx: usize,
    ) -> bool {
        let staged = self.x86_32_esp_staged_arg_stores(block, call_idx);
        if staged.contains(&store_idx) {
            return true;
        }
        let found = if staged.is_empty() {
            let pushes = self.x86_32_push_arg_stores(block, call_idx);
            if let Some(position) = pushes.iter().position(|&index| index == store_idx) {
                // A push the call drops as an alignment pad is no argument
                // either (unless an effect keeps it), and the store is all
                // that is left of it.
                let kept = self.x86_32_stack_args_kept_past_pads(block, call_idx, pushes.len());
                return position < kept
                    || self.x86_32_trailing_stack_args_have_an_effect(block, &pushes[position..]);
            }
            pushes.len()
        } else {
            staged.len()
        };
        let Some(declared) = self.x86_32_declared_stack_arg_stores(block, call_idx) else {
            return false;
        };
        let Some(position) = declared.iter().position(|&index| index == store_idx) else {
            return false;
        };
        position >= found
            && position < self.x86_32_stack_args_kept_past_pads(block, call_idx, declared.len())
            && declared[..=position].iter().all(|&index| {
                !self.x86_32_value_reads_esp_moved_before(block, index, call_idx)
                    && !self.x86_32_store_memory_rewritten_before(block, index, call_idx)
                    && self
                        .x86_32_store_registers_rewritten_before(block, index, call_idx)
                        .is_empty()
            })
    }

    /// Whether only pushes and call setup lie between the push at `op_idx`
    /// and the next call in its block.
    fn x86_32_push_reaches_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        for candidate in block.ops.iter().skip(op_idx + 1) {
            if candidate.address == op.address && self.x86_32_stack_push_update(candidate) {
                continue;
            }
            if self.x86_32_stack_push_update(candidate) || self.x86_32_stack_push_store(candidate) {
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
        false
    }

    /// Whether the store at `op_idx` writes the argument area of the next
    /// call in its block: memory below the function's own frame -- under the
    /// stack pointer's post-prologue depth, where no local lives -- that is
    /// still allocated when that call runs and that nothing in the block
    /// reads before it.
    ///
    /// The push check above gives up at the first op between a `push` and
    /// its call that is not call setup, such as the flags of `add eax, [edi +
    /// 8]` in `push n; push src; mov eax, [edi]; add eax, [edi + 8]; push
    /// eax; call memcpy`, and printed `push n` and `push src` as stores to
    /// locals nothing reads next to `memcpy(dst, src, n)`. Before the stack
    /// pointer was tracked through a block those pushes looked like stores
    /// to `[esp]` and were dropped as staged arguments by that position
    /// alone.
    ///
    /// Only where the stack pointer's coordinate is proven at the store and
    /// at every load in between, and only while the stack pointer moves no
    /// higher than the store left it before the call: a `pop` or `add esp, k`
    /// in between can release the slot.
    fn x86_32_store_feeds_call_argument_area(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        let block_idx = self.lowering_block_index(block);
        let coordinate_at = |index: usize| {
            self.proven_stack_pointer_coordinate(LoweringSite {
                block_idx,
                op_idx: index,
            })
        };
        let Some(start) = self
            .x86_32_esp_relative_store_displacement(block, op_idx)
            .zip(coordinate_at(op_idx))
            .map(|(displacement, coordinate)| coordinate + displacement)
        else {
            return false;
        };
        let end = start + i64::from(op.inputs.last().map_or(0, |value| value.size));
        if end > 0 {
            return false;
        }
        for (index, candidate) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if matches!(candidate.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                if candidate.address == op.address {
                    return false;
                }
                // The call reads the slot through its argument area only if
                // it cannot reach it any other way: handed the address of
                // the slot (`lea reg, [esp+k]`, `mov ecx, esp`, an address
                // stored where it can load it), it can read or rewrite the
                // memory, and the store is its initialization. The call's
                // own stack pointer is what the sight is measured from: the
                // callee's entry stack pointer, which is what the call op
                // reads.
                let Some(call_entry) = coordinate_at(index) else {
                    return false;
                };
                let Some(area) = end.checked_sub(call_entry) else {
                    return false;
                };
                return !self.x86_32_call_may_be_handed_slots(block, index, 0, area);
            }
            if self.leaves_straight_line(candidate) {
                return false;
            }
            if candidate
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
                && !self
                    .x86_32_esp_constant_adjustment(candidate)
                    .is_some_and(|delta| delta <= 0)
            {
                return false;
            }
            // A load through `esp` that reads the slot back keeps the store.
            if candidate.opcode == PcodeOpcode::Load
                && let Some(displacement) =
                    self.x86_32_esp_relative_store_displacement(block, index)
            {
                let Some(read) = coordinate_at(index).map(|coordinate| coordinate + displacement)
                else {
                    return false;
                };
                let width = candidate.output.as_ref().map_or(0, |out| out.size);
                if read < end && start < read + i64::from(width) {
                    return false;
                }
            }
        }
        false
    }

    /// Whether the store at `op_idx` only fills the stack-argument area of the
    /// next call in its block: an x86-64 store below the function's own
    /// frame -- under the stack pointer's post-prologue depth, where no local
    /// lives -- at a slot [`Self::recover_call_stack_args_from_block`] reads,
    /// with no other reader before the call. Only the callee reads such a
    /// slot, and the call's arguments print what it reads; a callee known to
    /// take registers only reads none of it (clang's `push rax` that aligns
    /// the stack for a call). The recovery reads slots by
    /// [`AbiState::stack_argument_index`] from the call's own stack pointer
    /// and takes them in order from the first, up to the first slot nothing
    /// wrote. So the store's slot, and every slot before it,
    /// must be written between the store and the call: `push r14; push rbx;
    /// sub rsp, 8; call f` saves two registers above an empty first slot,
    /// and dropping those stores would lose the saves. A push of a preserved
    /// register's entry value is a save wherever it is, and is never
    /// dropped.
    ///
    /// Once the stack pointer was tracked through a block, `push rdi; call
    /// snprintf` stored to a proven slot below the frame instead of to the
    /// block's assumed depth. Bound as a local, that slot's key collided with
    /// the frame pointer's: in a function with an `rbp` frame, the pushed
    /// argument and the loop counter at `[rbp-0x10]` became one variable,
    /// `local_48`, written with the argument after the loop.
    ///
    /// Only where the stack pointer's coordinate is proven at the store and
    /// at the call, and only while every instruction in between uses the
    /// stack pointer for nothing but moving it down and storing through it:
    /// a load through it may read the slot back, and a copy of it (`lea rdi,
    /// [rsp]`) hands the slot to someone who can.
    fn x86_64_store_is_pushed_call_argument(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        if !self.options.is_64bit
            || !matches!(
                self.options.calling_convention,
                CallingConvention::SystemVAmd64 | CallingConvention::WindowsX64
            )
        {
            return false;
        }
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        // A preserved register's entry value is the caller's, saved here
        // and read back by a `pop` that may sit in another block; no
        // function passes it on as an argument.
        let saves_a_register = |store: &PcodeOp| {
            store
                .inputs
                .last()
                .and_then(|saved| self.entry_register_origin(saved))
                .is_some_and(|register| {
                    self.options
                        .cspec_unaffected_offsets
                        .contains(&register.offset)
                })
        };
        if saves_a_register(op) {
            return false;
        }
        let block_idx = self.lowering_block_index(block);
        let coordinate_at = |index: usize| {
            self.proven_stack_pointer_coordinate(LoweringSite {
                block_idx,
                op_idx: index,
            })
        };
        let Some(start) = self
            .x86_64_rsp_relative_store_displacement(block, op_idx)
            .zip(coordinate_at(op_idx))
            .map(|(displacement, coordinate)| coordinate + displacement)
        else {
            return false;
        };
        let width = op.inputs[2].size;
        let end = start + i64::from(width);
        if width == 0 || end > 0 {
            return false;
        }
        // Temporaries the instructions in between compute from the stack
        // pointer, such as the address of `mov [rsp+8], rax`.
        let mut derived: Vec<&Varnode> = Vec::new();
        // The stores in between: where each writes, its instruction, and
        // whether the recovery takes it as an argument.
        let mut between: Vec<(i64, u64, bool)> = Vec::new();
        for (index, candidate) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if matches!(candidate.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                if candidate.address == op.address {
                    return false;
                }
                let call_start = (op_idx + 1..=index)
                    .rev()
                    .take_while(|&i| block.ops[i].address == candidate.address)
                    .last()
                    .unwrap_or(index);
                let Some(call_coordinate) = coordinate_at(call_start) else {
                    return false;
                };
                let abi = self.abi_state();
                let slot_at = |at: i64| {
                    at.checked_sub(call_coordinate)
                        .and_then(|offset| abi.stack_argument_index(offset))
                };
                let Some(slot) = slot_at(start) else {
                    return false;
                };
                // The call instruction's own store is its return address.
                let written: HashSet<usize> = between
                    .iter()
                    .filter(|(_, address, argument)| *argument && *address != candidate.address)
                    .filter_map(|(at, _, _)| slot_at(*at))
                    .collect();
                return (0..slot).all(|earlier| written.contains(&earlier));
            }
            if self.leaves_straight_line(candidate) {
                return false;
            }
            let reads_stack_pointer =
                |value: &Varnode| self.is_x86_64_rsp(value) || derived.contains(&value);
            if !candidate
                .inputs
                .iter()
                .any(|input| reads_stack_pointer(input))
            {
                continue;
            }
            match candidate.opcode {
                PcodeOpcode::Store => {
                    if candidate.inputs.len() < 3
                        || reads_stack_pointer(&candidate.inputs[2])
                        || !reads_stack_pointer(&candidate.inputs[1])
                    {
                        return false;
                    }
                    let Some(other) = self
                        .x86_64_rsp_relative_store_displacement(block, index)
                        .zip(coordinate_at(index))
                        .map(|(displacement, coordinate)| coordinate + displacement)
                    else {
                        return false;
                    };
                    let other_end = other + i64::from(candidate.inputs[2].size);
                    if other < end && start < other_end {
                        return false;
                    }
                    between.push((other, candidate.address, !saves_a_register(candidate)));
                }
                _ => {
                    let Some(output) = candidate.output.as_ref() else {
                        return false;
                    };
                    if self.is_x86_64_rsp(output) {
                        // `sub rsp, k` and a push's own decrement only.
                        if !self
                            .x86_64_rsp_constant_adjustment(candidate)
                            .is_some_and(|delta| delta <= 0)
                        {
                            return false;
                        }
                    } else if is_unique_space_id(output.space_id)
                        && candidate.opcode != PcodeOpcode::Load
                    {
                        derived.push(output);
                    } else {
                        return false;
                    }
                }
            }
        }
        false
    }

    fn is_x86_64_rsp(&self, vn: &Varnode) -> bool {
        self.options.is_64bit
            && is_register_space_id(vn.space_id)
            && vn.size == 8
            && self
                .register_namer()
                .hw_name_at(vn.offset, vn.size)
                .is_some_and(|name| name == "rsp")
    }

    /// `rsp + k` for an `rsp`-relative add or subtract of a constant: `k`.
    pub(super) fn x86_64_rsp_constant_adjustment(&self, op: &PcodeOp) -> Option<i64> {
        if op.inputs.len() < 2 || !self.is_x86_64_rsp(&op.inputs[0]) {
            return None;
        }
        let value = signed_const_displacement(&op.inputs[1])?;
        match op.opcode {
            PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => Some(value),
            PcodeOpcode::IntSub | PcodeOpcode::PtrSub => value.checked_neg(),
            _ => None,
        }
    }

    /// The displacement from `rsp` of the address the store at `store_idx`
    /// writes, where its own instruction computes it from `rsp`: `0` for
    /// `[rsp]`, `k` for `[rsp+k]`.
    fn x86_64_rsp_relative_store_displacement(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> Option<i64> {
        let store = block.ops.get(store_idx)?;
        let pointer = store.inputs.get(1)?;
        if self.is_x86_64_rsp(pointer) {
            return Some(0);
        }
        for prev in block.ops[..store_idx].iter().rev() {
            if prev.address != store.address {
                return None;
            }
            if prev.output.as_ref() == Some(pointer) {
                return self.x86_64_rsp_constant_adjustment(prev);
            }
            if prev
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_64_rsp(output))
            {
                return None;
            }
        }
        None
    }

    /// Whether the store at `op_idx` is one of the `[esp+k]` stores the
    /// next call's staged-argument scan reads
    /// ([`Self::x86_32_esp_staged_arg_stores`]).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_store_is_esp_staged_call_arg_unwalked` (`call_recovery/unwalked.rs`).
    pub(in crate::midend::builder) fn x86_32_store_is_esp_staged_call_arg(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        let Some(call_idx) = Self::x86_32_next_call_after(block, op_idx) else {
            return false;
        };
        self.x86_32_esp_staged_arg_stores(block, call_idx)
            .contains(&op_idx)
    }

    pub(super) fn x86_32_store_is_frame_param_restage(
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
        let Some((base, offset)) = self.resolve_stack_address_from_memory_op(op).or_else(|| {
            // Same-instruction IntAdd ebp, imm → unique then Store via unique.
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
                    return resolve_add_op_stack_address(self, prev);
                }
            }
            self.resolve_stack_address(ptr)
        }) else {
            return false;
        };
        if self
            .abi_state()
            .incoming_stack_argument_index(base, offset)
            .is_none()
        {
            return false;
        }
        // Require a later CallInd/BranchInd in this block (tail-call restage).
        block.ops.iter().skip(op_idx + 1).any(|candidate| {
            matches!(
                candidate.opcode,
                PcodeOpcode::CallInd | PcodeOpcode::BranchInd | PcodeOpcode::Call
            )
        })
    }

    /// Whether `value`, through copies, is a register nothing in this
    /// function has written yet: the value it held on entry.
    pub(super) fn stores_an_entry_register_value(&self, value: &Varnode) -> bool {
        self.entry_register_origin(value).is_some()
    }

    /// Whether the store at op `store_idx` of `block` writes a callee-saved
    /// register's entry value: through copies, the value the register
    /// entered with, and nothing on a path to the store writes it first.
    /// That value is the caller's, which no C source can pass, so the store
    /// is a register save wherever it lands. Read at the store's lowering
    /// site.
    pub(super) fn stores_callee_saved_entry_value(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> bool {
        block
            .ops
            .get(store_idx)
            .and_then(|op| op.inputs.last())
            .and_then(|saved| self.entry_register_origin(saved))
            .is_some_and(|origin| {
                self.is_callee_saved_register_varnode(&origin)
                    && !self.register_written_on_a_path_to(block, store_idx, &origin)
            })
    }

    /// Whether an op on some path from the function's entry to op `op_idx` of
    /// `block` writes a byte of `register`: one before it in its block, or
    /// any op of a block that reaches that block (all of the block itself,
    /// where a loop reaches it again).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `register_written_in_function_unwalked` (`call_recovery/unwalked.rs`).
    pub(super) fn register_written_on_a_path_to(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        register: &Varnode,
    ) -> bool {
        let end = register.offset.saturating_add(u64::from(register.size));
        let writes = |op: &PcodeOp| {
            op.output.as_ref().is_some_and(|output| {
                output.space_id == register.space_id
                    && output.offset < end
                    && register.offset < output.offset.saturating_add(u64::from(output.size))
            })
        };
        if block.ops.iter().take(op_idx).any(writes) {
            return true;
        }
        let start = self.lowering_block_index(block);
        let mut visited = HashSet::default();
        let mut pending = self.predecessors.get(start).cloned().unwrap_or_default();
        while let Some(predecessor) = pending.pop() {
            let index = self.pcode_block_idx(predecessor);
            if !visited.insert(index) {
                continue;
            }
            let Some(reaching) = self.pcode.blocks.get(index) else {
                continue;
            };
            if reaching.ops.iter().any(writes) {
                return true;
            }
            pending.extend(
                self.predecessors
                    .get(predecessor)
                    .into_iter()
                    .flatten()
                    .copied(),
            );
        }
        false
    }

    /// The register whose entry value `value` is, through copies: a register
    /// with no definition reaching this use alone. Callers that need a proven
    /// entry value also check [`Self::register_written_on_a_path_to`].
    pub(super) fn entry_register_origin(&self, value: &Varnode) -> Option<Varnode> {
        let mut cursor = value.clone();
        for _ in 0..6 {
            let Some((_, def)) = self.lookup_def_site(&cursor) else {
                return is_register_varnode(&cursor).then_some(cursor);
            };
            if !matches!(
                def.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            ) {
                return None;
            }
            cursor = def.inputs.first()?.clone();
        }
        None
    }
}
