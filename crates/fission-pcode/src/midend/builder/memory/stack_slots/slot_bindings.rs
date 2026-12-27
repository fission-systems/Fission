use super::*;

impl<'a> PreviewBuilder<'a> {
    /// The address of an already-known stack local, when `op` computes one.
    ///
    /// `lea RAX,[RBP-6]` takes the address of a local, and nothing lowered it
    /// as one: it stayed frame-pointer arithmetic and printed as `rbp - 6`,
    /// naming a register the emitted C never declares. Across ten corpus
    /// binaries the output held 235 bare `rsp`/`rbp` and not one `&local`.
    ///
    /// Only a slot the function already reaches some other way qualifies.
    /// Inventing one from the address alone would have to invent its extent
    /// too, and the address is usually taken precisely because a callee writes
    /// through it -- `char buf[32]` declared as one byte would compile and then
    /// smash the frame, which is worse than not compiling. So an offset with no
    /// known slot keeps the arithmetic it has, and says so by failing to build.
    pub(in crate::midend::builder) fn stack_local_address_expr(
        &mut self,
        op: &PcodeOp,
    ) -> Option<PreHirExpr> {
        // An address the function only ever dereferences is not a value: the
        // access resolves to the slot on its own, and lowering the arithmetic
        // as `&local` would leave a materialised assignment nothing reads.
        let is_sp_fp_copy = op.opcode == PcodeOpcode::Copy
            && op.inputs.first().is_some_and(|input| {
                self.is_stack_pointer_operand(input) || self.is_frame_pointer_operand(input)
            })
            && op.output.as_ref().is_some_and(|out| {
                is_register_space_id(out.space_id)
                    && !self.is_stack_pointer_operand(out)
                    && !self.is_frame_pointer_operand(out)
            });
        // A copy of SP may only be dereferenced, just like a zero-offset LEA.
        let copies_sp = is_sp_fp_copy && self.is_stack_pointer_operand(&op.inputs[0]);
        if (!copies_sp && !self.output_is_used_as_a_value(op))
            || (self.lowering_memory_pointer && self.stack_frame_backing.is_none())
            || (!is_sp_fp_copy
                && !matches!(
                    op.opcode,
                    PcodeOpcode::IntAdd
                        | PcodeOpcode::IntSub
                        | PcodeOpcode::PtrAdd
                        | PcodeOpcode::PtrSub
                ))
        {
            return None;
        }
        if let Some(address) = self.fixed_frame_address_for_op(op) {
            return Some(address);
        }
        let (_, offset) = self.resolve_stack_address_of_op(
            op,
            self.current_lowering_site,
            &mut HashSet::default(),
        )?;
        let (start, slot) = self.stack_slot_covering(offset)?;
        let base = PreHirExpr::AddressOfLocal(slot.name.clone());
        Some(if offset == start {
            base
        } else {
            PreHirExpr::PtrOffset {
                base: Box::new(base),
                offset: offset - start,
            }
        })
    }

    /// Whether anything reads `op`'s output for its value.
    ///
    /// The pointer operand of a `Load`/`Store` is not such a read: it names
    /// where to go, and the access itself already resolves the slot.
    pub(in crate::midend::builder) fn output_is_used_as_a_value(&mut self, op: &PcodeOp) -> bool {
        let Some(output) = op.output.as_ref() else {
            return false;
        };
        if self.value_used_varnodes.is_none() {
            let mut used = crate::midend::HashSet::default();
            for block in &self.pcode.blocks {
                for candidate in &block.ops {
                    let pointer_operand =
                        matches!(candidate.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
                            .then_some(1usize);
                    for (index, input) in candidate.inputs.iter().enumerate() {
                        if Some(index) == pointer_operand || input.is_constant {
                            continue;
                        }
                        used.insert(VarnodeKey::from(input));
                    }
                }
            }
            self.value_used_varnodes = Some(used);
        }
        self.value_used_varnodes
            .as_ref()
            .is_some_and(|used| used.contains(&VarnodeKey::from(output)))
    }

    /// Lower a scalar load that falls strictly inside a wider integer stack
    /// slot (e.g. `mov DWORD [rbp-8], 0x44332211; movzx eax, BYTE [rbp-7]`)
    /// as a shift-and-cast extract from that slot instead of inventing an
    /// unrelated, unassigned local at the interior offset.
    pub(in crate::midend::builder) fn try_covering_stack_slot_load(
        &self,
        op: &PcodeOp,
        load_ty: &NirType,
    ) -> Option<PreHirExpr> {
        let (base, offset) = self.resolve_stack_address_from_memory_op(op).or_else(|| {
            op.inputs
                .get(1)
                .and_then(|ptr| self.resolve_stack_address(ptr))
        })?;
        if self.locals.contains_key(&offset) {
            return None;
        }
        let load_bytes = stack_slot_byte_size(load_ty)?;
        if self.stack_frame_backing.is_some()
            && self
                .fixed_frame_access_offset(base, offset, load_bytes)
                .is_some()
        {
            return None;
        }
        let (slot_start, slot) = self.stack_slot_covering(offset)?;
        if slot.base != base || slot_start >= offset {
            return None;
        }
        if !matches!(slot.ty, NirType::Int { .. }) || !matches!(load_ty, NirType::Int { .. }) {
            return None;
        }
        let slot_bytes = stack_slot_byte_size(&slot.ty)?;
        if slot_bytes > 16 || load_bytes >= slot_bytes {
            return None;
        }
        let delta = offset.checked_sub(slot_start)?;
        if delta < 0 || delta.checked_add(i64::from(load_bytes))? > i64::from(slot_bytes) {
            return None;
        }
        let shift_bytes = if self.options.is_big_endian {
            i64::from(slot_bytes) - delta - i64::from(load_bytes)
        } else {
            delta
        };
        let shift_bits = shift_bytes.checked_mul(8)?;
        let unsigned_slot_ty = NirType::Int {
            bits: slot_bytes * 8,
            signed: false,
        };
        let base_expr = PreHirExpr::Cast {
            ty: unsigned_slot_ty.clone(),
            expr: Box::new(PreHirExpr::Var(slot.name.clone())),
        };
        let shifted = if shift_bits == 0 {
            base_expr
        } else {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(base_expr),
                rhs: Box::new(PreHirExpr::Const(
                    shift_bits,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )),
                ty: unsigned_slot_ty,
            }
        };
        Some(PreHirExpr::Cast {
            ty: load_ty.clone(),
            expr: Box::new(shifted),
        })
    }

    /// The known stack slot whose bytes contain `offset`, with its start.
    fn stack_slot_covering(&self, offset: i64) -> Option<(i64, &StackSlot)> {
        if let Some(slot) = self.locals.get(&offset) {
            return Some((offset, slot));
        }
        self.locals
            .range(..offset)
            .next_back()
            .filter(|(start, slot)| {
                stack_slot_byte_size(&slot.ty)
                    .is_some_and(|size| offset - **start < i64::from(size))
            })
            .map(|(start, slot)| (*start, slot))
    }

    pub(in crate::midend::builder) fn ensure_stack_slot_binding(
        &mut self,
        base: StackBase,
        offset: i64,
        ty: NirType,
    ) -> Option<(String, NirType)> {
        let origin = self.classify_stack_slot_origin(base, offset);
        if let NirBindingOrigin::ParamIndex(index) = origin {
            return Some(self.ensure_incoming_stack_param_binding(index, ty));
        }
        let kind_name = match origin {
            NirBindingOrigin::HomeSlot(home_offset) => format!("home_{home_offset:x}"),
            NirBindingOrigin::OutgoingArgSlot(arg_offset) => format!("arg_out_{arg_offset:x}"),
            NirBindingOrigin::ReturnScaffold => format!("ret_scaffold_{:x}", offset.unsigned_abs()),
            _ => match base {
                StackBase::Rbp if offset > 0 => format!("param_{:x}", offset),
                StackBase::Rbp => format!("local_{:x}", offset.unsigned_abs()),
                StackBase::Rsp => format!("local_{:x}", self.rsp_local_display_offset(offset)),
            },
        };

        if self.locals.contains_key(&offset) {
            if self.cover_proves_stack_slot_reuse_unsafe(offset) {
                // The SSA memory Cover positively proves this access belongs
                // to a different, interfering logical variable from whatever
                // already owns this offset's canonical name -- give it its
                // own one-off name instead of silently conflating the two
                // under `self.locals[offset]`'s name (the stack-slot analog
                // of the register name-collision bug fixed earlier this
                // session; see docs/proposals/2026-08-05-memory-ssa-stack-pointer-recognition-fix.md).
                // Deliberately not cached into `self.locals` or
                // `stack_slot_memory_owners`: as of this session's real-corpus
                // testing this path has never been observed to fire, so a
                // fresh name per occurrence (rather than a second persistent
                // "alternate" slot) keeps this a minimal, provably-safe
                // guard rather than a speculative redesign of `self.locals`'
                // one-name-per-offset shape.
                let name = self.next_unused_temp_binding_name(&ty);
                return Some((name, ty));
            }
            self.record_stack_slot_memory_owner(offset);
            let entry = self.locals.get_mut(&offset).expect("checked above");
            if entry.ty == NirType::Unknown {
                entry.ty = ty.clone();
            }
            if matches!(entry.origin, NirBindingOrigin::StackOffset(_))
                && !matches!(origin, NirBindingOrigin::StackOffset(_))
            {
                entry.origin = origin;
            }
            return Some((entry.name.clone(), entry.ty.clone()));
        }

        let id = self.locals_next_id;
        self.locals_next_id += 1;
        let name = self.unique_stack_slot_binding_name(&kind_name, id);
        self.used_param_local_names.insert(name.clone());
        let entry = self.locals.entry(offset).or_insert_with(|| StackSlot {
            id,
            name,
            ty: ty.clone(),
            origin,
            base,
        });
        if entry.ty == NirType::Unknown {
            entry.ty = ty.clone();
        }
        if matches!(entry.origin, NirBindingOrigin::StackOffset(_))
            && !matches!(origin, NirBindingOrigin::StackOffset(_))
        {
            entry.origin = origin;
        }
        let result = (entry.name.clone(), entry.ty.clone());
        self.record_stack_slot_memory_owner(offset);
        Some(result)
    }

    pub(in crate::midend::builder) fn ensure_incoming_stack_param_binding(
        &mut self,
        index: usize,
        ty: NirType,
    ) -> (String, NirType) {
        debug_assert!(index < crate::midend::abi::MAX_RECOVERED_STACK_PARAMS);
        let placeholder_ty = type_from_size(self.options.pointer_size, false);
        for slot in 0..=index {
            let slot_ty = if slot == index {
                ty.clone()
            } else {
                placeholder_ty.clone()
            };
            let entry = self.params.entry(slot).or_insert_with(|| PreHirBinding {
                name: format!("param_{}", slot + 1),
                ty: slot_ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(slot)),
                initializer: None,
            });
            self.used_param_local_names.insert(entry.name.clone());
        }

        let binding = self
            .params
            .get_mut(&index)
            .expect("incoming stack parameter was inserted");
        if binding.ty == NirType::Unknown || (binding.ty == placeholder_ty && ty != placeholder_ty)
        {
            binding.ty = ty;
        }
        (binding.name.clone(), binding.ty.clone())
    }

    /// Ghidra's `X86FunctionPurgeAnalyzer` scorecard item: recovers the
    /// exact stack-argument byte count a callee-cleanup x86-32 function
    /// (stdcall/fastcall/thiscall) purges via its own `RET imm16`, directly
    /// from the function's already-lifted p-code -- no cross-crate
    /// plumbing needed, since the purge amount is entirely a property of
    /// the callee's own epilogue. Used to force a minimum incoming-
    /// parameter count on the final signature: usage-based stack-slot
    /// recovery only ever sees a parameter that's actually *read*
    /// somewhere in the body, so a trailing stdcall parameter the callee
    /// never touches (dead but still part of the real signature, and
    /// still purged by the callee at return) would otherwise be silently
    /// dropped. Confirmed against a real `i686-w64-mingw32-gcc`-compiled
    /// `__stdcall` fixture with an unused third parameter (`ret $0xc`,
    /// only params 1-2 read in the body): before this, the recovered
    /// signature silently dropped to two parameters; after, it correctly
    /// shows three.
    pub(in crate::midend::builder) fn apply_x86_32_stack_purge_arity_floor(&mut self) {
        if self.options.is_64bit || self.options.calling_convention != CallingConvention::X86_32 {
            return;
        }
        let pointer_size = self.options.pointer_size;
        if pointer_size == 0 {
            return;
        }
        let purge = (0..self.pcode.blocks.len())
            .filter_map(|idx| x86_32_stack_purge_for_block(self.pcode, idx, pointer_size))
            .max();
        let Some(purge) = purge else {
            return;
        };
        let min_stack_params = (purge as u64 / u64::from(pointer_size)) as usize;
        if min_stack_params == 0
            || min_stack_params > crate::midend::abi::MAX_RECOVERED_STACK_PARAMS
        {
            return;
        }
        let placeholder_ty = type_from_size(pointer_size, false);
        self.ensure_incoming_stack_param_binding(min_stack_params - 1, placeholder_ty);
    }

    pub(in crate::midend::builder) fn unique_stack_slot_binding_name(
        &self,
        base_name: &str,
        id: StackSlotId,
    ) -> String {
        if !self.binding_name_in_use(base_name) {
            return base_name.to_string();
        }
        let mut candidate = format!("{base_name}_{id}");
        let mut suffix = id + 1;
        while self.binding_name_in_use(&candidate) {
            candidate = format!("{base_name}_{suffix}");
            suffix += 1;
        }
        candidate
    }

    fn binding_name_in_use(&self, name: &str) -> bool {
        self.used_param_local_names.contains(name)
            || self.temps.contains_key(name)
            || is_slot_param_name(name)
    }

    pub(in crate::midend::builder) fn rsp_local_display_offset(&self, offset: i64) -> i64 {
        // `local_X` names X bytes below entry-rsp, which is the same
        // coordinate the rbp-relative branch uses (`offset.unsigned_abs()` on
        // a negative displacement). An `rsp`-relative displacement is measured
        // from steady-state rsp, and steady-state rsp sits `stack_frame_size`
        // below entry-rsp, so the conversion is one subtraction -- for
        // displacements on either side of it, since a negative one simply
        // lands further below.
        //
        // This used to apply that only to `offset >= 0 && stack_frame_size >
        // offset` and fall back to `offset.unsigned_abs()` otherwise, which
        // named different storage identically: `rsp-16` and `rsp+16` are
        // thirty-two bytes apart and both displayed as `local_10`, so the
        // second slot to arrive took a `_N` suffix to avoid the collision.
        // Measured on the sample-set, 214 such suffixed duplicates across 59
        // functions.
        //
        // It is one problem with the prologue scan, not two. Every one of the
        // 63 collisions instrumented occurred while `stack_frame_size` was
        // zero -- and repairing that alone made this *worse*, 214 duplicates
        // to 243, because a real frame size started remapping the positive
        // branch into the range the fallback occupied. Both together: 7.
        let below_entry = self.stack_frame_size.saturating_sub(offset);
        if below_entry >= 0 {
            below_entry
        } else {
            // Above entry-rsp: the caller's frame, not a local of ours. Keep
            // it distinct from anything below rather than folding the sign.
            offset.saturating_add(self.stack_frame_size)
        }
    }
}

/// [`PreviewBuilder::apply_x86_32_stack_purge_arity_floor`]'s per-block
/// scan: `ret imm16` lifts as an extra `IntAdd(ESP, imm16)` sharing the
/// same originating-instruction address as the return-address-pop
/// `IntAdd(ESP, pointer_size)` and the `Return` op itself (confirmed via
/// raw p-code dump of a real `ret $0xc`: two same-address `IntAdd
/// v(ESP)` ops immediately before `Return`). Summing every constant ESP
/// adjustment that shares the `Return` op's address and subtracting the
/// pointer-size pop baseline isolates just the `RET` instruction's own
/// effect -- a plain `ret` (cdecl, caller cleanup) has only the pop, so
/// this returns `None` for it, correctly contributing no forced minimum
/// arity. Restricting to same-address ops (rather than summing every
/// ESP adjustment in the block) also means this can't be thrown off by
/// an unrelated, differently-addressed `add esp,N` used elsewhere in the
/// same block for local-variable stack cleanup.
fn x86_32_stack_purge_for_block(
    pcode: &PcodeFunction,
    block_idx: usize,
    pointer_size: u32,
) -> Option<i64> {
    let block = pcode.blocks.get(block_idx)?;
    let ret_addr = block
        .ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::Return)?
        .address;
    let mut total: i64 = 0;
    for op in &block.ops {
        if op.address != ret_addr || !matches!(op.opcode, PcodeOpcode::IntAdd | PcodeOpcode::IntSub)
        {
            continue;
        }
        let Some(out) = op.output.as_ref() else {
            continue;
        };
        if !(is_register_space_id(out.space_id) && out.offset == 0x10) {
            continue;
        }
        let Some(delta) = op.inputs.get(1).and_then(const_offset) else {
            continue;
        };
        total += if op.opcode == PcodeOpcode::IntAdd {
            delta
        } else {
            -delta
        };
    }
    let purge = total - i64::from(pointer_size);
    (purge > 0).then_some(purge)
}

/// The byte extent of a stack slot's recovered type, when it has one.
pub(super) fn stack_slot_byte_size(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } | NirType::Float { bits } => Some(bits / 8),
        NirType::Ptr(_) => Some(8),
        NirType::Aggregate { size, .. } => Some(*size),
        NirType::Vector(shape) => Some(shape.bytes() as u32),
        NirType::Unknown => None,
    }
}

/// Highest slot index whose `param_<n>` name a stack slot local must not take.
/// Parameters are named lazily, so the arity is not known when a stack slot is
/// named; a function with more than this many parameters is rare enough that a
/// remaining overlap is reported by the HIR boundary check instead of
/// renaming every hex-offset local (`param_18`, `param_20`, ...) that merely
/// reads like a large slot number.
const MAX_RESERVED_SLOT_PARAM_INDEX: u32 = 16;

/// `param_<decimal>` is the name of an incoming parameter by slot index
/// (`param_10` is the tenth). A stack slot local named from its hex offset
/// (`rbp+0x10` -> `param_10`) can be created before the parameter that later
/// takes the same name. They are different variables, so a stack slot local
/// must not take a slot-indexed name a parameter can plausibly have.
pub(super) fn is_slot_param_name(name: &str) -> bool {
    name.strip_prefix("param_")
        .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|rest| rest.parse::<u32>().ok())
        .is_some_and(|n| (1..=MAX_RESERVED_SLOT_PARAM_INDEX).contains(&n))
}
