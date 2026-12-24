use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Whether the store at `store_idx` writes a register's value as it
    /// stands (`push edx`), directly or through the temporary its own
    /// instruction copied it into.
    pub(super) fn x86_32_store_value_is_register(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> bool {
        let Some(store) = block.ops.get(store_idx) else {
            return false;
        };
        let Some(value) = store.inputs.get(2) else {
            return false;
        };
        if is_register_varnode(value) {
            return !self.is_x86_32_esp(value);
        }
        block.ops[..store_idx]
            .iter()
            .rev()
            .take_while(|op| op.address == store.address)
            .find(|op| op.output.as_ref() == Some(value))
            .is_some_and(|def| {
                def.opcode == PcodeOpcode::Copy
                    && def.inputs.first().is_some_and(|input| {
                        is_register_varnode(input) && !self.is_x86_32_esp(input)
                    })
            })
    }

    /// The names of the registers the value stored at `store_idx` is read
    /// from -- directly, or by the instruction that computed it -- that an
    /// op before `call_idx` writes again.
    pub(super) fn x86_32_store_registers_rewritten_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
        call_idx: usize,
    ) -> Vec<String> {
        let Some(store) = block.ops.get(store_idx) else {
            return Vec::new();
        };
        let Some(value) = store.inputs.last() else {
            return Vec::new();
        };
        let instruction = &block.ops[..store_idx];
        let mut pending = vec![value.clone()];
        let mut registers = Vec::new();
        while let Some(vn) = pending.pop() {
            if is_register_varnode(&vn) {
                if !self.is_x86_32_esp(&vn) {
                    registers.push(vn);
                }
                continue;
            }
            if vn.is_constant {
                continue;
            }
            // Temporaries this instruction computed: follow their inputs.
            if let Some(def) = instruction
                .iter()
                .rev()
                .take_while(|op| op.address == store.address)
                .find(|op| op.output.as_ref() == Some(&vn))
            {
                pending.extend(
                    def.inputs
                        .iter()
                        .filter(|input| !input.is_constant)
                        .cloned(),
                );
            }
        }
        let call_address = block.ops.get(call_idx).map(|call| call.address);
        let rewritten = |register: &Varnode| {
            block
                .ops
                .iter()
                .take(call_idx)
                .skip(store_idx + 1)
                .any(|op| {
                    // A call in between rewrites what it does not preserve
                    // without saying so in p-code.
                    if self.clobbers_call_registers(op) && Some(op.address) != call_address {
                        return self.call_clobbers_register_varnode(register, op);
                    }
                    op.output.as_ref().is_some_and(|output| {
                        output.space_id == register.space_id
                            && output.offset < register.offset + u64::from(register.size)
                            && register.offset < output.offset + u64::from(output.size)
                    })
                })
        };
        registers
            .iter()
            .filter(|register| rewritten(register))
            .filter_map(|register| {
                self.register_namer()
                    .hw_name_at(register.offset, register.size)
            })
            .collect()
    }

    /// Whether the value stored at `store_idx` is read from memory by its own
    /// instruction (`push dword [g]`, `push dword [ebx]`) and an op before
    /// `call_idx` may write memory: the value at the store is then not the
    /// one the memory holds at the call, and the output, which names the
    /// memory (`g`, `*ebx`), would print the newer one.
    ///
    /// A push writes below the stack pointer, where nothing the instruction
    /// read from lies, so the pushes in between do not count; any other
    /// store, a write of a directly addressed global, a `CALLOTHER` and a
    /// call do. A store into the frame (`mov [esp+0x14], ecx`, a spill)
    /// counts only where the value was read from the frame too, or where an
    /// address into the frame reaches anything but a load or store
    /// ([`Self::x86_32_frame_address_escapes`]): with none, no pointer the
    /// function holds points into its frame, and `push dword [ecx]` reads
    /// none of it. Counted anyway, a spill between the pushes cut
    /// `memcpy(dst, *src, n)` to `memcpy(dst)`. Where the value was read
    /// only from `esp`-relative slots and the store is `esp`-relative too,
    /// the block's own moves of `esp` between them say which bytes each
    /// touches ([`Self::x86_32_esp_moved_between`]), and a store to other
    /// bytes leaves the value as it was: `push [esp+0x18]; push ecx; mov
    /// [esp+0x14], ecx; push edx; call f` spills four bytes below the slot
    /// the first push read, and counting it cut `f`'s third argument.
    pub(super) fn x86_32_store_memory_rewritten_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
        call_idx: usize,
    ) -> bool {
        let Some(store) = block.ops.get(store_idx) else {
            return false;
        };
        let Some(value) = store.inputs.last() else {
            return false;
        };
        let instruction = &block.ops[..store_idx];
        let mut pending = vec![value.clone()];
        let mut reads_memory = false;
        let mut reads_frame_only = true;
        // Where each load the value came from read, as the op that read
        // `esp`, the displacement from it and the width; `None` once one is
        // not an `esp`-relative slot.
        let mut esp_reads: Option<Vec<(usize, i64, i64)>> = Some(Vec::new());
        let mut visited = 0;
        while let Some(vn) = pending.pop() {
            if vn.is_constant {
                continue;
            }
            if !self.is_scratch_varnode(&vn) {
                // A directly addressed global, not the frame.
                reads_memory = true;
                reads_frame_only = false;
                continue;
            }
            visited += 1;
            if visited > 16 {
                // Not followed to its end: take it as read from memory.
                reads_memory = true;
                break;
            }
            let Some(def) = instruction
                .iter()
                .rev()
                .take_while(|op| op.address == store.address)
                .find(|op| op.output.as_ref() == Some(&vn))
            else {
                continue;
            };
            if def.opcode == PcodeOpcode::Load {
                reads_memory = true;
                let def_idx = instruction
                    .iter()
                    .rposition(|op| std::ptr::eq(op, def))
                    .unwrap_or(store_idx);
                reads_frame_only &= def.inputs.get(1).is_some_and(|address| {
                    self.x86_32_frame_address_in_instruction(block, def_idx, address)
                });
                let slot = def.inputs.get(1).and_then(|address| {
                    self.x86_32_esp_displacement_in_instruction(block, def_idx, address)
                });
                esp_reads = match (esp_reads, slot, def.output.as_ref()) {
                    (Some(mut reads), Some((esp_at, displacement)), Some(output)) => {
                        reads.push((esp_at, displacement, i64::from(output.size)));
                        Some(reads)
                    }
                    _ => None,
                };
                continue;
            }
            pending.extend(def.inputs.iter().cloned());
        }
        if !reads_memory {
            return false;
        }
        if visited > 16 {
            esp_reads = None;
        }
        let frame_writes_count = reads_frame_only || self.x86_32_frame_address_escapes();
        // Whether the store at `op_idx` writes bytes the value was read
        // from, where both are `esp`-relative slots the block's moves of
        // `esp` relate; `true` where that cannot be told.
        let store_may_reach_read = |op_idx: usize, op: &PcodeOp| -> bool {
            let Some(reads) = esp_reads.as_ref().filter(|_| reads_frame_only) else {
                return true;
            };
            let (Some(address), Some(stored)) = (op.inputs.get(1), op.inputs.get(2)) else {
                return true;
            };
            let Some((store_esp_at, store_displacement)) =
                self.x86_32_esp_displacement_in_instruction(block, op_idx, address)
            else {
                return true;
            };
            let store_width = i64::from(stored.size);
            reads.iter().any(|&(read_esp_at, displacement, width)| {
                let Some(moved) = self.x86_32_esp_moved_between(block, read_esp_at, store_esp_at)
                else {
                    return true;
                };
                // Both in the coordinate of `esp` at the read.
                let store_start = moved + store_displacement;
                store_start < displacement + width && displacement < store_start + store_width
            })
        };
        let call_address = block.ops.get(call_idx).map(|call| call.address);
        block
            .ops
            .iter()
            .take(call_idx)
            .skip(store_idx + 1)
            .filter(|op| Some(op.address) != call_address)
            .enumerate()
            .any(|(offset, op)| {
                let op_idx = store_idx + 1 + offset;
                op.opcode.is_call()
                    || op.opcode == PcodeOpcode::Store
                        && !self.x86_32_stack_push_store(op)
                        && (!op.inputs.get(1).is_some_and(|address| {
                            self.x86_32_frame_address_in_instruction(block, op_idx, address)
                        }) || frame_writes_count && store_may_reach_read(op_idx, op))
                    || op
                        .output
                        .as_ref()
                        .is_some_and(|output| !self.is_scratch_varnode(output))
            })
    }

    /// Whether `vn`, read by the op at `op_idx`, is an address into the
    /// frame computed within that op's instruction: `esp`, the frame pointer
    /// while it holds the frame, or one of those moved by constants or by
    /// an index (`[esp+ecx*4+0x10]`, which SLEIGH lifts as an add of two
    /// values neither of which is a constant).
    fn x86_32_frame_address_in_instruction(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        vn: &Varnode,
    ) -> bool {
        let Some(address) = block.ops.get(op_idx).map(|op| op.address) else {
            return false;
        };
        let mut pending = vec![(vn.clone(), op_idx)];
        while let Some((vn, reader)) = pending.pop() {
            if self.x86_32_frame_base(&vn) {
                return true;
            }
            if vn.is_constant {
                continue;
            }
            let Some((def_idx, def)) = block.ops[..reader]
                .iter()
                .enumerate()
                .rev()
                .take_while(|(_, op)| op.address == address)
                .find(|(_, op)| op.output.as_ref() == Some(&vn))
            else {
                continue;
            };
            // The address is the base an offset or index moves: either
            // input of an add, the first of a subtraction.
            let bases: &[Varnode] = match def.opcode {
                PcodeOpcode::Copy | PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => &def.inputs,
                PcodeOpcode::IntSub | PcodeOpcode::PtrSub => &def.inputs[..def.inputs.len().min(1)],
                _ => &[],
            };
            pending.extend(bases.iter().map(|base| (base.clone(), def_idx)));
        }
        false
    }

    /// Where `vn`, read by the op at `op_idx`, points when it is `esp`
    /// moved by constants within that op's instruction: the index of the op
    /// that read `esp` and the displacement from it.
    fn x86_32_esp_displacement_in_instruction(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        vn: &Varnode,
    ) -> Option<(usize, i64)> {
        let address = block.ops.get(op_idx)?.address;
        let mut vn = vn.clone();
        let mut reader = op_idx;
        let mut displacement = 0_i64;
        loop {
            if self.is_x86_32_esp(&vn) {
                return Some((reader, displacement));
            }
            let (def_idx, def) = block.ops[..reader]
                .iter()
                .enumerate()
                .rev()
                .take_while(|(_, op)| op.address == address)
                .find(|(_, op)| op.output.as_ref() == Some(&vn))?;
            let step = match (def.opcode, def.inputs.as_slice()) {
                (PcodeOpcode::Copy, [base]) if !base.is_constant => 0,
                (PcodeOpcode::IntAdd, [base, constant])
                | (PcodeOpcode::IntAdd, [constant, base])
                    if !base.is_constant && constant.is_constant =>
                {
                    signed_const_displacement(constant)?
                }
                (PcodeOpcode::IntSub, [base, constant])
                    if !base.is_constant && constant.is_constant =>
                {
                    signed_const_displacement(constant)?.checked_neg()?
                }
                _ => return None,
            };
            displacement = displacement.checked_add(step)?;
            vn = def.inputs.iter().find(|input| !input.is_constant)?.clone();
            reader = def_idx;
        }
    }

    /// How far the ops of `block` from `from` up to `to` move `esp`, where
    /// each op among them that writes it adds or subtracts a constant.
    fn x86_32_esp_moved_between(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        from: usize,
        to: usize,
    ) -> Option<i64> {
        if to < from {
            return None;
        }
        let mut moved = 0_i64;
        for op in block.ops.get(from..to)? {
            if !op
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
            {
                continue;
            }
            let step = match (op.opcode, op.inputs.as_slice()) {
                (PcodeOpcode::IntAdd, [base, constant])
                    if self.is_x86_32_esp(base) && constant.is_constant =>
                {
                    signed_const_displacement(constant)?
                }
                (PcodeOpcode::IntSub, [base, constant])
                    if self.is_x86_32_esp(base) && constant.is_constant =>
                {
                    signed_const_displacement(constant)?.checked_neg()?
                }
                _ => return None,
            };
            moved = moved.checked_add(step)?;
        }
        Some(moved)
    }

    /// `esp`, or `ebp` while it holds the frame.
    fn x86_32_frame_base(&self, vn: &Varnode) -> bool {
        self.is_x86_32_esp(vn) || self.frame_pointer_holds_frame && self.is_x86_32_frame_pointer(vn)
    }

    /// Whether an address into the frame -- `esp` or the frame pointer, or
    /// anything an instruction computes from one -- leaves the instruction
    /// as a value: stored (`lea eax, [esp+0x1c]; push eax`), kept in a
    /// register (`mov eax, esp`, `lea eax, [esp+ecx*4+0x10]`), written to
    /// memory, or handed to a call, branch or `CALLOTHER`. Every use of one
    /// counts, unless it is proven to keep the address in: a load or store
    /// through it, a move of the stack pointer or the frame pointer's setup,
    /// and a result narrower than a pointer (the flags `add esp, 0x10`
    /// computes). What an instruction computes from one in a temporary is
    /// one too, through any op. Where none leaves, nothing the function
    /// holds points into its frame.
    fn x86_32_frame_address_escapes(&self) -> bool {
        if let Some(known) = self.x86_32_frame_address_escapes.get() {
            return known;
        }
        let pointer_size = self.options.pointer_size;
        let escapes = self.pcode.blocks.iter().any(|block| {
            let mut first = 0;
            while first < block.ops.len() {
                let address = block.ops[first].address;
                let end = first
                    + block.ops[first..]
                        .iter()
                        .take_while(|op| op.address == address)
                        .count();
                let mut derived: HashSet<Varnode> = HashSet::default();
                for op in &block.ops[first..end] {
                    let is_address =
                        |vn: &Varnode| self.x86_32_frame_base(vn) || derived.contains(vn);
                    let reads = op
                        .inputs
                        .iter()
                        .enumerate()
                        .filter(|(_, input)| !input.is_constant && is_address(input))
                        .map(|(index, _)| index)
                        .collect::<Vec<_>>();
                    if reads.is_empty() {
                        if let Some(output) = op.output.as_ref() {
                            derived.remove(output);
                        }
                        continue;
                    }
                    let leaves = match op.opcode {
                        // Read through: the address is the load's.
                        PcodeOpcode::Load => reads.iter().any(|&index| index != 1),
                        // Written through, or written as the value.
                        PcodeOpcode::Store => reads.iter().any(|&index| index != 1),
                        PcodeOpcode::CallOther => true,
                        opcode if opcode.is_control_flow() => true,
                        _ => match op.output.as_ref() {
                            None => false,
                            Some(output) if self.x86_32_frame_base(output) => false,
                            Some(output) if output.size < pointer_size => false,
                            Some(output)
                                if self.is_scratch_varnode(output)
                                    && !is_register_varnode(output) =>
                            {
                                derived.insert(output.clone());
                                false
                            }
                            Some(_) => true,
                        },
                    };
                    if leaves {
                        return true;
                    }
                }
                first = end;
            }
            false
        });
        self.x86_32_frame_address_escapes.set(Some(escapes));
        escapes
    }

    /// Whether the value stored at `store_idx` was computed, within this
    /// block, from `esp` at a point where `esp` differs from its value at the
    /// call at `call_idx`, in a way the output does not tell apart. The call
    /// instruction's own return-address push does not count.
    ///
    /// A load through `esp` (`mov ebx, [esp+0x30]`) names the slot where
    /// `esp` stood at the load when that point's stack pointer is tracked
    /// ([`Self::stack_pointer_coordinate_proven`]), so `push [esp+0x30]; mov
    /// ebx, [esp+0x30]; push ebx` passes two slots four bytes apart. Where it
    /// is not tracked, the load is named as if `esp` stood still and printed
    /// one parameter for both. An address computed from `esp` (`lea eax,
    /// [esp+0x1c]`) is a value of its own, printed as `esp + 28` when no
    /// slot covers it, and the same text then stands for two addresses.
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_value_reads_esp_moved_before_unwalked` (`call_recovery/unwalked.rs`).
    pub(super) fn x86_32_value_reads_esp_moved_before(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
        call_idx: usize,
    ) -> bool {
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
        let block_idx = self.lowering_block_index(block);
        // (varnode, index of the op that reads it, whether it reaches the
        // stored value as a load's address)
        let mut pending = vec![(value.clone(), store_idx, false)];
        // Every chain is followed to its end, each read once: a definition
        // lies before its reader, so the walk ends within the block, and the
        // set keeps a value shared down many paths (`imul`/`add` chains) from
        // being walked once per path. A bound on the definitions walked had
        // to answer for what lay past it, and either answer was wrong
        // somewhere: "no `esp`" passed a moved stack pointer as an argument,
        // and "`esp`" cut `memcpy`'s arguments at a long product.
        let mut seen = HashSet::default();
        let definitions = self.x86_32_block_definitions(block);
        while let Some((vn, reader_idx, loaded_through)) = pending.pop() {
            if vn.is_constant || !seen.insert((vn.clone(), reader_idx, loaded_through)) {
                continue;
            }
            if self.is_x86_32_esp(&vn) {
                if esp_moves_after(reader_idx)
                    && !(loaded_through
                        && self.stack_pointer_coordinate_proven(LoweringSite {
                            block_idx,
                            op_idx: reader_idx,
                        }))
                {
                    return true;
                }
                continue;
            }
            // The frame pointer is set once from `esp` (`mov ebp, esp`) and
            // stays put; what is computed from it is a frame address the
            // builder names (`&local_14`), whatever `esp` does later. Not
            // where the function uses it as an ordinary register.
            if self.frame_pointer_holds_frame && self.is_x86_32_frame_pointer(&vn) {
                continue;
            }
            // A call in between defines the result registers without saying
            // so in p-code: what an earlier op wrote there is gone.
            let Some(def_idx) = definitions.reaching(&vn, reader_idx) else {
                continue;
            };
            let def = &block.ops[def_idx];
            pending.extend(def.inputs.iter().enumerate().map(|(index, input)| {
                let address = def.opcode == PcodeOpcode::Load && index == 1;
                (input.clone(), def_idx, loaded_through || address)
            }));
        }
        false
    }

    /// The definitions of `block`, indexed once per block
    /// ([`X86BlockDefinitions`]).
    fn x86_32_block_definitions(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> std::rc::Rc<X86BlockDefinitions> {
        let key = (block.index, block.start_address, block.ops.len());
        if let Some(known) = self.x86_32_block_definitions.borrow().get(&key) {
            return known.clone();
        }
        let built = std::rc::Rc::new(X86BlockDefinitions::new(block));
        self.x86_32_block_definitions
            .borrow_mut()
            .insert(key, built.clone());
        built
    }
}
