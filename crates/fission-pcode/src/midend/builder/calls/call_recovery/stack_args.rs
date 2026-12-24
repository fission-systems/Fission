use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(super) fn resolve_call_store_stack_address(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> Option<(StackBase, i64)> {
        let store = &block.ops[store_idx];
        let site = LoweringSite {
            block_idx: block.index as usize,
            op_idx: store_idx,
        };
        self.with_lowering_site(site, |this| {
            if let Some(addr) = this.resolve_stack_address_from_memory_op(store) {
                return Some(addr);
            }
            let ptr = store.inputs.get(1)?;
            let store_addr = store.address;
            for prev_idx in (0..store_idx).rev() {
                let prev = &block.ops[prev_idx];
                if prev.address != store_addr {
                    break;
                }
                if prev.output.as_ref() != Some(ptr) {
                    continue;
                }
                if matches!(prev.opcode, PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd) {
                    // Read the add's inputs where the add reads them: ARM
                    // `strd r2, r3, [sp]` stores the second word through
                    // `tmp = tmp + 4`, and at the store `tmp` already holds
                    // the sum, so resolving it there adds the 4 twice.
                    let add_site = LoweringSite {
                        block_idx: block.index as usize,
                        op_idx: prev_idx,
                    };
                    return this
                        .with_lowering_site(add_site, |at| resolve_add_op_stack_address(at, prev));
                }
            }
            this.resolve_stack_address(ptr)
        })
    }

    /// The stack pointer's coordinate where the call at `call_idx` begins,
    /// which is what its stack arguments are numbered from.
    ///
    /// A stack argument's index counts from the stack pointer the call
    /// instruction starts with, before its return-address push, while a
    /// store's resolved stack offset counts from the post-prologue depth;
    /// the two differ by whatever the caller pushed or released since:
    /// `push 3000; push 1; call f` leaves both values below that depth, at
    /// the two slots the call's own stack pointer starts at. Zero -- the
    /// offsets are used as they are -- where the coordinate at the call is
    /// not proven, which is where the stores' offsets keep the old reading
    /// too ([`Self::proven_stack_pointer_coordinate`]), and under a
    /// convention whose call pushes nothing: the
    /// caller there writes its outgoing arguments at fixed offsets from a
    /// stack pointer it does not move around a call, and the coordinate a
    /// fixed-frame table gives its calls is no argument base. Subtracted on
    /// AArch64, it read the frame record `stp x29, x30, [sp, #-16]!` saves
    /// as stack argument 0: `say("GRANT\n")` printed as `say("GRANT\n",
    /// x29)`.
    pub(in crate::midend::builder) fn call_stack_pointer_coordinate(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> i64 {
        if !self.options.calling_convention.call_pushes_return_address() {
            return 0;
        }
        let scan_end = call_idx.min(block.ops.len());
        let call_instruction_start = block.ops.get(call_idx).map_or(scan_end, |call| {
            block.ops[..scan_end]
                .iter()
                .rposition(|op| op.address != call.address)
                .map_or(0, |last_other| last_other + 1)
        });
        self.proven_stack_pointer_coordinate(LoweringSite {
            block_idx: self.lowering_block_index(block),
            op_idx: call_instruction_start,
        })
        .unwrap_or(0)
    }

    /// The lowest stack address, from the call's stack pointer, that one of
    /// the call's argument registers holds: the start of a caller object
    /// passed by address. `None` when no argument register points into the
    /// stack at or above the call's stack pointer.
    fn lowest_stack_object_passed_in_registers(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        abi: &AbiState,
        call_coordinate: i64,
    ) -> Option<i64> {
        let size = self.register_namer().param_slot_size();
        let scan_end = call_idx.min(block.ops.len());
        let mut floor: Option<i64> = None;
        for &offset in abi.effective_param_offsets() {
            let writes_register = |op: &PcodeOp| {
                op.output.as_ref().is_some_and(|out| {
                    is_register_space_id(out.space_id) && out.offset == offset && out.size == size
                })
            };
            // The register's last write before the call, in this block; an
            // earlier call or control transfer ends the search.
            let mut def_idx = None;
            for idx in (0..scan_end).rev() {
                let op = &block.ops[idx];
                if writes_register(op) {
                    def_idx = Some(idx);
                    break;
                }
                if self.leaves_straight_line(op) {
                    break;
                }
            }
            let Some(def_idx) = def_idx else {
                continue;
            };
            let def = &block.ops[def_idx];
            let def_site = LoweringSite {
                block_idx: block.index as usize,
                op_idx: def_idx,
            };
            let Some((StackBase::Rsp, address)) = self.with_lowering_site(def_site, |this| {
                this.resolve_stack_address_of_operation(def)
            }) else {
                continue;
            };
            if let Some(relative) = address.checked_sub(call_coordinate).filter(|at| *at >= 0) {
                floor = Some(floor.map_or(relative, |lowest| lowest.min(relative)));
            }
        }
        floor
    }

    /// Whether the caller, after the call at `call_idx` and in the same
    /// block, first touches the stack slot at `offset` by loading it back
    /// into `saved`.
    fn stack_slot_restored_after_call(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        offset: i64,
        saved: &Varnode,
    ) -> bool {
        for idx in call_idx + 1..block.ops.len() {
            let op = &block.ops[idx];
            if !matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store) || op.inputs.len() < 2 {
                continue;
            }
            if self.resolve_call_store_stack_address(block, idx) == Some((StackBase::Rsp, offset)) {
                return op.opcode == PcodeOpcode::Load
                    && Self::loaded_register(block, idx)
                        .is_some_and(|loaded| loaded.offset == saved.offset);
            }
        }
        false
    }

    /// The register the store at `store_idx` writes: its value input, or the
    /// register a copy at the same instruction took it from.
    fn stored_register(block: &crate::pcode::PcodeBasicBlock, store_idx: usize) -> Option<Varnode> {
        let store = &block.ops[store_idx];
        let value = store.inputs.get(2)?;
        if is_register_space_id(value.space_id) && !value.is_constant {
            return Some(value.clone());
        }
        block.ops[..store_idx]
            .iter()
            .rev()
            .take_while(|op| op.address == store.address)
            .find(|op| op.output.as_ref() == Some(value))
            .filter(|op| op.opcode == PcodeOpcode::Copy)
            .and_then(|op| op.inputs.first())
            .filter(|source| is_register_space_id(source.space_id) && !source.is_constant)
            .cloned()
    }

    /// The register the load at `load_idx` fills: its output, or the register
    /// a copy or extension at the same instruction moves it into.
    fn loaded_register(block: &crate::pcode::PcodeBasicBlock, load_idx: usize) -> Option<Varnode> {
        let load = &block.ops[load_idx];
        let output = load.output.as_ref()?;
        if is_register_space_id(output.space_id) {
            return Some(output.clone());
        }
        block.ops[load_idx + 1..]
            .iter()
            .take_while(|op| op.address == load.address)
            .find(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
                ) && op.inputs.first() == Some(output)
            })
            .and_then(|op| op.output.clone())
            .filter(|target| is_register_space_id(target.space_id))
    }

    pub(super) fn recover_call_stack_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let abi = self.abi_state();
        if !self.options.is_64bit && self.x86_32_stack_call_args_enabled() {
            return self.recover_x86_32_stack_args_from_block(block, call_idx);
        }
        // Every other convention, 32- or 64-bit, numbers its stack arguments
        // from the cspec's stack parameter base; without one, none are read.
        let call_pushes_return_address =
            self.options.calling_convention.call_pushes_return_address();

        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let call_coordinate = self.call_stack_pointer_coordinate(block, call_idx);
        let caller_object_floor =
            self.lowest_stack_object_passed_in_registers(block, call_idx, &abi, call_coordinate);
        let mut recovered = std::collections::BTreeMap::<usize, PreHirExpr>::new();
        for prev_idx in (0..scan_end).rev() {
            let prev = &block.ops[prev_idx];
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
            // A store the *call instruction itself* lowers to is its return-address
            // push, not an argument: x86's `call` is `RSP = RSP - 8; STORE ram[RSP],
            // <next instruction>; CALL target`, and that store lands at stack offset
            // zero -- exactly where the first stack argument would be. Read as one it
            // appends the return address to every call site's arguments, which the
            // arguments' own stores (always at earlier instructions) never displace.
            // The x86-32 path below already skips these; the 64-bit one did not.
            // A call that pushes nothing (ARM `bl`, MIPS `jal`) has no such
            // store, and one at its address is an argument: SLEIGH lowers a
            // MIPS delay-slot instruction inside the `jal` it follows.
            if call_pushes_return_address && Some(prev.address) == call_address {
                continue;
            }
            if prev.opcode != PcodeOpcode::Store || prev.inputs.len() < 3 {
                continue;
            }
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx: prev_idx,
            };
            // `push rbp` in the prologue saves the caller's value, which lands
            // where a first stack argument would when nothing else moves the
            // stack pointer before the call: `fcntl(fd, 3, 0)` printed with
            // the saved register appended. A save stores a preserved
            // register's entry value; an argument pushed from one stores a
            // value the function computed into it first.
            if self.with_lowering_site(site, |this| {
                this.is_callee_saved_push_store(prev)
                    && prev
                        .inputs
                        .last()
                        .is_some_and(|saved| this.stores_an_entry_register_value(saved))
            }) {
                continue;
            }
            // A save need not be a push: AArch64 `stp x29, x30, [sp]` and
            // `stp x19, x20, [sp, #0x10]` write the slots an outgoing stack
            // argument would use, and no instruction moves the stack pointer
            // by the saved width. The value still gives it away: a
            // callee-saved register's entry value is the caller's. Only the
            // cspec's preserved set says which registers those are; without
            // it the store stays a candidate argument.
            if !self.options.cspec_unaffected_offsets.is_empty()
                && self.with_lowering_site(site, |this| {
                    this.stores_callee_saved_entry_value(block, prev_idx)
                })
            {
                continue;
            }
            let stack_address = self.with_lowering_site(site, |this| {
                this.resolve_call_store_stack_address(block, prev_idx)
            });
            let Some((StackBase::Rsp, offset)) = stack_address else {
                continue;
            };
            // A register argument that points at the caller's stack hands
            // over an object that starts there (`f(&s, 1, 2, 3)` with `s` at
            // `[sp]`): its fields are not arguments.
            if caller_object_floor.is_some_and(|floor| {
                offset
                    .checked_sub(call_coordinate)
                    .is_some_and(|at| at >= floor)
            }) {
                continue;
            }
            // The callee owns its argument slots, so a caller never restores a
            // register from one after the call; a slot it restores the stored
            // register from is a save around the call (MIPS PIC's `gp` at
            // `16(sp)`, reloaded after every call). A reload into another
            // register is not one: x86's `push eax; call f; pop ecx` discards
            // an argument into a dead register.
            if Self::stored_register(block, prev_idx).is_some_and(|saved| {
                self.stack_slot_restored_after_call(block, call_idx, offset, &saved)
            }) {
                continue;
            }
            let stored_size = prev
                .inputs
                .last()
                .map_or(abi.pointer_size, |value| value.size);
            let Some(stack_index) = offset
                .checked_sub(call_coordinate)
                .and_then(|offset| abi.stack_argument_index_of_access(offset, stored_size))
            else {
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
            recovered.insert(stack_index, value);
        }

        let mut out = Vec::new();
        for idx in 0.. {
            let Some(expr) = recovered.remove(&idx) else {
                break;
            };
            out.push(expr);
        }
        self.debug_call_recovery(&format!("stack_args={}", out.len()));
        Ok(out)
    }

    pub(super) fn x86_32_stack_call_args_enabled(&self) -> bool {
        self.options.pointer_size == 4
            && self.options.calling_convention == CallingConvention::X86_32
    }

    /// Gated functions run base's copy of this rule instead:
    /// `recover_x86_32_stack_args_unwalked` (`call_recovery/unwalked.rs`).
    pub(super) fn recover_x86_32_stack_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        const MAX_STACK_ARGS: usize = 32;

        if self.stack_pointer_walk_gated {
            return self.recover_x86_32_stack_args_unwalked(block, call_idx);
        }
        // Prefer ESP-staged [esp+k] (k≥0) for CallInd/Call: gcc -O0 writes
        // args at [esp]/[esp+4] then pushes retaddr. Push-style reverse scan
        // would see only the [esp] store and stop before [esp+4].
        let mut out = self.recover_x86_32_esp_staged_args_from_block(block, call_idx)?;
        // A declared arity says how many slots the call reads. Where the
        // scans here come up short of them, read the slots by their place
        // relative to the stack pointer at the call instead.
        let declared = self.x86_32_declared_stack_arg_stores(block, call_idx);
        if !out.is_empty() {
            if let Some(stores) = declared.filter(|stores| stores.len() > out.len()) {
                let lowered = self.lower_x86_32_stack_arg_stores(block, &stores, call_idx)?;
                if lowered.len() > out.len() {
                    out = lowered;
                }
            }
            self.cap_x86_32_stack_args_at_callee_reach(block, call_idx, &mut out);
            self.debug_call_recovery(&format!("x86_32_stack_args={}", out.len()));
            return Ok(out);
        }

        out = Vec::new();
        for op_idx in self.x86_32_push_arg_stores(block, call_idx) {
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            let value = self.with_lowering_site(site, |this| {
                this.lower_varnode(
                    block.ops[op_idx].inputs.last().expect("store rhs"),
                    &mut HashSet::default(),
                )
            })?;
            out.push(self.normalize_recovered_call_arg(value));
        }

        if out.is_empty() {
            // cdecl tail-call restage: Stores to [ebp+8+4*i] before BranchInd/CallInd
            // (gcc-m32 -O2 apply_binop) rewrite the frame's param slots in place.
            out = self.recover_x86_32_frame_restaged_args_from_block(block, call_idx)?;
        }
        if let Some(stores) = declared.filter(|stores| stores.len() > out.len()) {
            let lowered = self.lower_x86_32_stack_arg_stores(block, &stores, call_idx)?;
            if lowered.len() > out.len() {
                out = lowered;
            }
        }
        self.cap_x86_32_stack_args_at_callee_reach(block, call_idx, &mut out);

        self.debug_call_recovery(&format!("x86_32_stack_args={}", out.len()));
        Ok(out)
    }

    /// The pushes [`Self::recover_x86_32_stack_args_from_block`] reads as the
    /// call's stack arguments, in argument order: the run of pushes the call
    /// follows, walked back from it. Any other move of `esp` ends the run.
    ///
    /// Compilers compute an argument between the pushes (`push 0x2c; push
    /// 0; lea edx, [esp+0x20]; push edx; call memset`, `push edi; mov ebp,
    /// [esp+0x14]; push ebp; call f`). A setup op -- one that writes no
    /// memory and no `esp` ([`Self::x86_32_push_run_setup_op`]) -- does not
    /// end the run while the call is not known to take fewer slots than it
    /// has ([`Self::x86_32_call_area_slots`]). A push past one is taken only
    /// while its value still means at the call what it meant at the push
    /// ([`Self::x86_32_pushed_value_holds_at_call`]); the first that does
    /// not ends the run.
    pub(super) fn x86_32_push_arg_stores(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Vec<usize> {
        const MAX_STACK_ARGS: usize = 32;
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let area = self.x86_32_call_area_slots(block, call_idx);
        let mut out = Vec::new();
        let mut current_push_address = None;
        let mut past_setup = false;
        for prev_idx in (0..scan_end).rev() {
            if out.len() >= MAX_STACK_ARGS {
                break;
            }
            let prev = &block.ops[prev_idx];
            if Some(prev.address) == call_address {
                continue;
            }
            if self.leaves_straight_line(prev) {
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
                if out.is_empty() {
                    continue;
                }
                let room = area.is_none_or(|slots| out.len() < slots);
                if room && self.x86_32_push_run_setup_op(prev) {
                    past_setup = true;
                    continue;
                }
                break;
            }
            if past_setup
                && (area.is_some_and(|slots| out.len() >= slots)
                    || !self.x86_32_pushed_value_holds_at_call(block, prev_idx, call_idx))
            {
                break;
            }
            out.push(prev_idx);
            current_push_address = Some(prev.address);
        }
        out
    }

    /// An op that may sit between two argument pushes without ending the
    /// run: it writes a register or temporary only (`mov`, `lea`, a load, an
    /// arithmetic op). A store, a `CALLOTHER` and control flow can write
    /// memory or leave the block, and a write of `esp` moves the slots.
    ///
    /// The output is checked, not only the opcode: SLEIGH lifts a directly
    /// addressed operand to a varnode in RAM (x86's `addr32` exports
    /// `*[const]:4`), so `mov dword [g], ecx` is a `COPY` that writes
    /// memory, and `push dword [g]` past it passed the new `g` for the old.
    fn x86_32_push_run_setup_op(&self, op: &PcodeOp) -> bool {
        op.output
            .as_ref()
            .is_some_and(|output| self.is_scratch_varnode(output))
            && !op.opcode.is_control_flow()
            && !matches!(op.opcode, PcodeOpcode::Store | PcodeOpcode::CallOther)
    }

    /// How many stack slots the call at `call_idx` is known to read, where
    /// anything says: its exact prototype, the slots its callee's body can
    /// reach, and the area the caller releases in the very next instruction.
    /// The smallest of those. `None` where nothing says.
    ///
    /// A prototype with a parameter wider than a slot says `0`: its slots
    /// are not one per parameter, so the run stays the pushes the call
    /// follows. The release counts only right after the call: GCC defers and
    /// merges releases (`call memset` taking three slots, then `add esp, 4`
    /// a dozen instructions on).
    fn x86_32_call_area_slots(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<usize> {
        let call = block.ops.get(call_idx)?;
        let ptr_size = i64::from(self.options.pointer_size);
        if ptr_size <= 0 {
            return None;
        }
        let summary = self.exact_call_prototype_summary(call);
        if summary.is_some_and(|summary| summary.param_exceeds_stack_slot.contains(&true)) {
            return Some(0);
        }
        let declared = summary.and_then(|summary| summary.locked_exact_arity);
        let reach = self.x86_32_callee_stack_slot_bound(call);
        let released = self
            .x86_32_release_right_after_call(block, call_idx)
            .and_then(|bytes| usize::try_from(bytes / ptr_size).ok());
        [declared, reach, released].into_iter().flatten().min()
    }

    /// `k` when the instruction right after the call at `call_idx` is `add
    /// esp, k` (`k > 0`, not a `pop`).
    fn x86_32_release_right_after_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<i64> {
        let call_address = block.ops.get(call_idx)?.address;
        let next_address = block
            .ops
            .iter()
            .skip(call_idx + 1)
            .find(|op| op.address != call_address)?
            .address;
        let released = self.x86_32_caller_cleanup_after(block, call_idx)?;
        let release_address = block
            .ops
            .iter()
            .skip(call_idx + 1)
            .find(|op| {
                op.address != call_address
                    && op
                        .output
                        .as_ref()
                        .is_some_and(|output| self.is_x86_32_esp(output))
            })?
            .address;
        (release_address == next_address).then_some(released)
    }

    /// Whether the value the push at `push_idx` stores still means at the
    /// call what it meant at the push, so the call can be printed reading
    /// it: no register it is named by is written in between
    /// ([`Self::x86_32_store_registers_rewritten_before`]), it is not an
    /// address computed from an `esp` that moves in between
    /// ([`Self::x86_32_value_reads_esp_moved_before`]), and it is not the
    /// caller's own value of a callee-saved register -- a save, not an
    /// argument.
    ///
    /// The save is read off the push itself: it pushes the value the register
    /// held on entry, and nothing writes the register on any path to the
    /// push. Whether the function writes it anywhere says nothing: the
    /// epilogue's `pop esi` that restores a save writes `esi`, and with that
    /// read `push esi; mov eax, [esp+8]; push eax; call [ecx+4]; pop esi`
    /// passed the caller's `esi` as an argument.
    fn x86_32_pushed_value_holds_at_call(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        push_idx: usize,
        call_idx: usize,
    ) -> bool {
        if !self
            .x86_32_store_registers_rewritten_before(block, push_idx, call_idx)
            .is_empty()
            || self.x86_32_store_memory_rewritten_before(block, push_idx, call_idx)
            || self.x86_32_value_reads_esp_moved_before(block, push_idx, call_idx)
        {
            return false;
        }
        if block
            .ops
            .get(push_idx)
            .and_then(|op| op.inputs.last())
            .is_none()
        {
            return false;
        }
        let site = LoweringSite {
            block_idx: block.index as usize,
            op_idx: push_idx,
        };
        let saved = self.with_lowering_site(site, |this| {
            this.stores_callee_saved_entry_value(block, push_idx)
        });
        !saved
    }

    /// Drop trailing alignment pads: arguments the callee's body proves it
    /// never reads, pushed from a register to round the area up.
    ///
    /// The push scans above count every consecutive push, and so take in the
    /// pad a compiler pushes to keep the stack aligned at the call (`push
    /// edx; push edx; push eax; push esi; call f; add esp, 0x10` for a
    /// two-parameter `f`). A declared prototype stays as declared, and an
    /// argument whose expression has an effect of its own (a call) is kept:
    /// dropping it would drop the effect. See `x86_32_trailing_pad_slots`.
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `cap_x86_32_stack_args_at_callee_reach_unwalked` (`call_recovery/unwalked.rs`).
    fn cap_x86_32_stack_args_at_callee_reach(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        args: &mut Vec<PreHirExpr>,
    ) {
        let kept = self.x86_32_stack_args_kept_past_pads(block, call_idx, args.len());
        if kept >= args.len() {
            return;
        }
        let keep_effects = args
            .iter()
            .rposition(fission_midend_prehir::util::expr::expr_has_side_effecting_call)
            .map_or(0, |last| last + 1);
        args.truncate(kept.max(keep_effects));
    }

    /// How many of `len` stack arguments of the call at `call_idx`
    /// [`Self::cap_x86_32_stack_args_at_callee_reach`] keeps once it drops
    /// the trailing alignment pads, before it keeps an argument back for an
    /// effect of its own. Nothing is lowered here, so the store suppression
    /// that has to agree with the final argument list can ask too.
    pub(super) fn x86_32_stack_args_kept_past_pads(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        len: usize,
    ) -> usize {
        let Some(call) = block.ops.get(call_idx) else {
            return len;
        };
        let Some(bound) = self.x86_32_callee_stack_slot_bound(call) else {
            return len;
        };
        if len <= bound {
            return len;
        }
        let declared = self
            .exact_call_prototype_summary(call)
            .is_some_and(|summary| {
                summary.locked_exact_arity.is_some() || summary.variadic_fixed_arity.is_some()
            });
        if declared {
            return len;
        }
        // The pads sit at the top of the area the caller releases, which may
        // reach past the printed arguments (`sub esp, 0xc; push eax; call f;
        // add esp, 0x10`): those unwritten slots are the pad, and `eax` is
        // below it.
        let ptr_size = i64::from(self.options.pointer_size);
        let released_slots = self
            .x86_32_caller_cleanup_after(block, call_idx)
            .filter(|released| ptr_size > 0 && released % ptr_size == 0)
            .and_then(|released| usize::try_from(released / ptr_size).ok())
            .unwrap_or(0);
        let area = len.max(released_slots.min(len + self.max_alignment_pad_slots()));
        let Some(stores) = self.x86_32_argument_slot_stores(block, call_idx, area) else {
            return len;
        };
        let pads = self.x86_32_trailing_pad_slots(block, &stores, area, bound, len);
        len.min(area - pads)
    }

    /// Whether one of the stack arguments at `stores` -- the call's trailing
    /// ones, which [`Self::x86_32_stack_args_kept_past_pads`] drops as
    /// pads -- lowers to an expression with an effect of its own, which keeps
    /// it, and every argument before it, in the call.
    pub(super) fn x86_32_trailing_stack_args_have_an_effect(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        stores: &[usize],
    ) -> bool {
        stores.iter().any(|&op_idx| {
            let Some(value) = block.ops.get(op_idx).and_then(|op| op.inputs.last()) else {
                return false;
            };
            let value = value.clone();
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            self.with_lowering_site(site, |this| {
                this.lower_varnode(&value, &mut HashSet::default())
                    .map_or(true, |expr| {
                        fission_midend_prehir::util::expr::expr_has_side_effecting_call(&expr)
                    })
            })
        })
    }

    /// An alignment pad only rounds the outgoing area up to the stack
    /// boundary the ABI keeps at calls, so it is shorter than one boundary
    /// unit: with x86-32's 16 bytes, at most three 4-byte slots. No boundary
    /// known, no pad.
    pub(super) fn max_alignment_pad_slots(&self) -> usize {
        let slot = u64::from(self.options.pointer_size);
        fission_cspec::call_stack_alignment(self.options.calling_convention)
            .filter(|_| slot > 0)
            .and_then(|boundary| usize::try_from(boundary / slot).ok())
            .map_or(0, |slots| slots.saturating_sub(1))
    }

    /// How many slots at the top of an outgoing area of `area` slots are an
    /// alignment pad, given that the callee reads only its first `bound`.
    ///
    /// A compiler rounds the area up to the stack boundary at its top: it
    /// leaves the pad unwritten (`sub esp, 0xc`) or pushes whatever a free
    /// register holds (`push esi`). Either way the pad is one run of one
    /// kind at the top, shorter than the boundary, and the callee never
    /// reads it. So the count stops at the first slot that is not of the
    /// top slot's kind: a register pushed below an unwritten pad (`sub esp,
    /// 0xc; lea eax, [name]; push eax`) is the argument the pad aligns, not
    /// more padding. A constant, an address or a value loaded from memory
    /// is something somebody chose to pass -- a declared flag the callee
    /// ignores (`push 1`) -- and is never a pad; nor is a staged `mov [esp
    /// + k]` store, which a compiler emits for arguments in an area it sized
    /// itself.
    ///
    /// A callee that reads none of its arguments (`xor eax, eax; ret`, a stub
    /// that ignores what it is given) says nothing about where its parameter
    /// list ends, so nothing is a pad there. Below `unwritten_from` an
    /// unwritten slot is not a pad either: the arguments there came from
    /// another scan, and a slot this walk did not see filled says nothing. A
    /// slot an earlier call may have rewritten is never one.
    pub(super) fn x86_32_trailing_pad_slots(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        stores: &std::collections::BTreeMap<usize, Option<(usize, bool)>>,
        area: usize,
        bound: usize,
        unwritten_from: usize,
    ) -> usize {
        #[derive(PartialEq, Eq)]
        enum Pad {
            Unwritten,
            PushedRegister,
        }
        if bound == 0 {
            return 0;
        }
        let max_pads = self.max_alignment_pad_slots();
        let mut kind = None;
        let mut pads = 0;
        while pads < max_pads && area - pads > bound {
            let slot = area - pads - 1;
            let this = match stores.get(&slot) {
                None if slot >= unwritten_from => Pad::Unwritten,
                Some(Some((store_idx, true)))
                    if self.x86_32_store_value_is_register(block, *store_idx) =>
                {
                    Pad::PushedRegister
                }
                _ => break,
            };
            if kind.as_ref().is_some_and(|kind| *kind != this) {
                break;
            }
            kind = Some(this);
            pads += 1;
        }
        pads
    }

    /// The stack arguments of a call whose argument area has a known size,
    /// each read from the slot the call actually sees.
    ///
    /// The scans above place a store by its displacement from the stack
    /// pointer *at the store*. Every `push` writes `[esp]` after moving
    /// `esp`, so two pushes land on the same apparent slot: `push name; mov
    /// ecx, [h]; push ecx; call [GetProcAddress]` kept only `ecx`, and the
    /// procedure name -- which the machine does pass -- vanished from
    /// `GetProcAddress(h)`. Here the walk back from the call keeps the
    /// distance between the stack pointer at each op and at the call, so a
    /// store to `[esp + k]` fills argument slot `(depth + k) / 4`, whatever
    /// mix of pushes, staged `mov [esp + k]` stores and unrelated
    /// instructions sits between.
    ///
    /// An earlier call is crossed only where its callee's own body proves
    /// what the call does to the stack (`NirCalleeStackFrame`): the stack
    /// pointer it returns with (`ret` or `ret n`) and how far above its entry
    /// it reaches. Without both the walk stops there: a callee that pops its
    /// own arguments moves the stack pointer by an amount no op here shows,
    /// and an `add esp, k` after it may release less than that call read
    /// (`add esp, 0xc` after five pushes) or belong to an earlier call (a
    /// deferred cleanup). With both, the walk shifts by the purge, and a
    /// store before the call to a slot within the callee's reach is not
    /// read: the callee may have rewritten it (its own arguments, its return
    /// address), so the argument list ends there.
    ///
    /// The size of the area comes from the callee's declared exact arity or,
    /// without one, from the caller's own cleanup: `push b; push a; call f;
    /// add esp, 8` releases the two slots `f` read. That count is taken only
    /// when pushes in this walk wrote every one of those slots, and it is an
    /// upper bound: the cleanup may include alignment padding, trimmed as far
    /// as the callee's body (the slots it reads, see
    /// `x86_32_trailing_pad_slots`), its summary and a pushed entry value
    /// show it. A frame that stages arguments with `mov [esp + k]` and
    /// releases itself with one `add esp, 0x1c` after its last call also
    /// adds to `esp` there, and its locals are no arguments.
    ///
    /// Returns the stores that write the leading argument slots, in argument
    /// order, or `None` when the area has no known size or its slots cannot
    /// be read as one pointer-sized value each (a wider or narrower store
    /// into it). Nothing is lowered here, so a caller that keeps another
    /// recovery pays no binding side effects for this one.
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_declared_stack_arg_stores_unwalked` (`call_recovery/unwalked.rs`).
    pub(super) fn x86_32_declared_stack_arg_stores(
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
                let released = self.x86_32_caller_cleanup_after(block, call_idx)?;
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
                let site = LoweringSite {
                    block_idx: block.index as usize,
                    op_idx: last,
                };
                // Every slot here is a proven push, so only the value is in
                // question: a callee-saved register still holding the
                // caller's value is not one C source can pass.
                let padding = self.with_lowering_site(site, |this| {
                    this.stores_callee_saved_entry_value(block, last)
                });
                if !padding {
                    break;
                }
                stores.pop();
            }
        }
        Some(stores)
    }

    /// The stores that fill the first `slots` argument slots of the call at
    /// `call_idx`, read by walking back from it with the distance between the
    /// stack pointer at each op and at the call.
    ///
    /// Slot -> `Some((store op, whether a push wrote it))`, or `None` for a
    /// slot an earlier call the walk crossed may have read or written after
    /// the store that filled it. A slot no store fills is absent. `None`
    /// overall when a slot is written by a store that is not pointer-sized.
    pub(super) fn x86_32_argument_slot_stores(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        slots: usize,
    ) -> Option<std::collections::BTreeMap<usize, Option<(usize, bool)>>> {
        let call = block.ops.get(call_idx)?;
        let ptr_size = i64::from(self.options.pointer_size);
        if ptr_size <= 0 {
            return None;
        }
        let area = ptr_size.saturating_mul(i64::try_from(slots).ok()?);
        // Argument slot -> (store op, whether a push wrote it), or `None` for a
        // slot an earlier call may have read or written after the store that
        // filled it: what the call reads there is not that store's value.
        let mut recovered = std::collections::BTreeMap::<usize, Option<(usize, bool)>>::new();
        // Slot offsets below this were within reach of an earlier call the
        // walk crossed; a store before that call does not fill them.
        let mut crossed_reach: Option<i64> = None;
        // Ops of a call instruction itself (its return-address push) do not
        // move the stack pointer the callee's arguments are measured from.
        let skipped_instruction = call.address;
        // Stack pointer at the op being visited minus stack pointer at the call.
        let mut depth: i64 = 0;
        for prev_idx in (0..call_idx.min(block.ops.len())).rev() {
            if recovered.len() >= slots {
                break;
            }
            let prev = &block.ops[prev_idx];
            if prev.address == skipped_instruction {
                continue;
            }
            if matches!(prev.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                // An earlier call is crossed only where its callee's body
                // proves what it does to the stack: the stack pointer it
                // returns with, and how far above its entry it reaches.
                let Some(frame) = self.x86_32_callee_stack_frame(prev) else {
                    break;
                };
                let (Some(return_delta), Some(extent)) =
                    (frame.return_stack_delta, frame.incoming_stack_extent)
                else {
                    break;
                };
                // `depth` is the stack pointer once that callee returned; at
                // its entry the stack pointer was `return_delta` lower.
                let Some(entry_depth) = depth.checked_sub(return_delta) else {
                    break;
                };
                let Some(reach) = i64::try_from(extent)
                    .ok()
                    .and_then(|extent| entry_depth.checked_add(extent))
                else {
                    break;
                };
                // The reach covers what the callee touches through its own
                // stack pointer. Handed a pointer into the slots read here
                // (`mov ecx, esp` for an argument built in place, or the
                // address pushed as one of its own arguments), it can
                // rewrite any of them: a store before it is not what this
                // call reads.
                if self.x86_32_call_may_be_handed_slots(block, prev_idx, entry_depth, area) {
                    break;
                }
                depth = entry_depth;
                crossed_reach = Some(crossed_reach.map_or(reach, |seen| seen.max(reach)));
                continue;
            }
            if self.leaves_straight_line(prev) {
                break;
            }
            if prev
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
            {
                let Some(delta) = self.x86_32_esp_constant_adjustment(prev) else {
                    break;
                };
                // Walking backwards: before `esp -= c` the stack pointer was
                // `c` higher.
                depth = depth.saturating_sub(delta);
                continue;
            }
            if prev.opcode != PcodeOpcode::Store || prev.inputs.len() < 3 {
                continue;
            }
            let Some(displacement) = self.x86_32_esp_relative_store_displacement(block, prev_idx)
            else {
                continue;
            };
            let slot_offset = depth.saturating_add(displacement);
            let value = prev.inputs.last().expect("store rhs");
            let width = i64::from(value.size);
            if slot_offset >= area || slot_offset.saturating_add(width) <= 0 {
                continue;
            }
            if crossed_reach.is_some_and(|reach| slot_offset < reach) {
                // A crossed call could reach this store's bytes (its own
                // arguments, its return address): every slot they touch holds
                // what that call left, unless a later store refilled it.
                let first = slot_offset.max(0) / ptr_size;
                let last = (slot_offset.saturating_add(width) - 1).min(area - 1) / ptr_size;
                for slot in first..=last {
                    recovered.entry(slot as usize).or_insert(None);
                }
                continue;
            }
            if width != ptr_size || slot_offset % ptr_size != 0 {
                return None;
            }
            // Walking backwards, the first store seen for a slot is the last
            // one executed: the value the call reads.
            let is_push = self.x86_32_store_is_push(block, prev_idx);
            recovered
                .entry((slot_offset / ptr_size) as usize)
                .or_insert(Some((prev_idx, is_push)));
        }
        Some(recovered)
    }
}
