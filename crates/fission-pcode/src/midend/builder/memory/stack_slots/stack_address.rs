use super::*;

impl<'a> PreviewBuilder<'a> {
    /// A load of some bytes from inside a wider stack store (`u.b[1]` of a
    /// stored dword): those bytes of the slot's variable. Binding a slot of
    /// its own at the load's offset would name a variable nothing assigns.
    ///
    /// Only when every store to those bytes writes the whole slot, so that
    /// the slot's variable always holds what is in memory there.
    pub(in crate::midend::builder) fn try_read_within_stack_store(
        &mut self,
        op: &PcodeOp,
        ty: &NirType,
    ) -> Option<PreHirExpr> {
        if self.options.is_big_endian
            || self.stack_frame_backing.is_some()
            || !matches!(ty, NirType::Int { .. })
        {
            return None;
        }
        let width = op.output.as_ref()?.size;
        let (base, offset) = self.stack_address_of_access(op)?;
        let end = offset.checked_add(i64::from(width))?;
        let mut whole: Option<(i64, u32)> = None;
        for &(store_base, start, size) in self.stack_store_ranges() {
            let store_end = start.saturating_add(i64::from(size));
            if store_base == base && start < offset && end <= store_end && size <= 8 {
                whole = Some((start, size));
                break;
            }
        }
        let (start, size) = whole?;
        let start_end = start + i64::from(size);
        if self
            .stack_store_ranges()
            .iter()
            .any(|&(store_base, at, len)| {
                store_base == base
                    && at < start_end
                    && start < at.saturating_add(i64::from(len))
                    && (at, len) != (start, size)
            })
        {
            return None;
        }
        let wide_ty = type_from_size(size, false);
        let (name, _) = self.ensure_stack_slot_binding(base, start, wide_ty.clone())?;
        let shifted = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Cast {
                ty: wide_ty.clone(),
                expr: Box::new(PreHirExpr::Var(name)),
            }),
            rhs: Box::new(PreHirExpr::Const((offset - start) * 8, wide_ty.clone())),
            ty: wide_ty,
        };
        Some(PreHirExpr::Cast {
            ty: ty.clone(),
            expr: Box::new(shifted),
        })
    }

    /// Where a `Load`/`Store` goes on the stack, as the instruction text or
    /// its pointer operand says.
    fn stack_address_of_access(&self, op: &PcodeOp) -> Option<(StackBase, i64)> {
        self.resolve_stack_address_from_memory_op(op)
            .or_else(|| self.resolve_stack_address(op.inputs.get(1)?))
    }

    fn stack_store_ranges(&mut self) -> &[(StackBase, i64, u32)] {
        if self.stack_store_ranges.is_none() {
            let pcode = self.pcode;
            let ranges = pcode
                .blocks
                .iter()
                .enumerate()
                .flat_map(|(block_idx, block)| {
                    let ops = block.ops.iter().enumerate();
                    ops.map(move |(op_idx, op)| (LoweringSite { block_idx, op_idx }, op))
                })
                .filter_map(|(site, op)| self.stack_range_of_store(site, op))
                .collect();
            self.stack_store_ranges = Some(ranges);
        }
        self.stack_store_ranges.as_deref().unwrap_or_default()
    }

    fn stack_range_of_store(
        &mut self,
        site: LoweringSite,
        op: &PcodeOp,
    ) -> Option<(StackBase, i64, u32)> {
        if op.opcode != PcodeOpcode::Store {
            return None;
        }
        let width = op.inputs.get(2)?.size;
        let previous = self.current_lowering_site.replace(site);
        let address = self.stack_address_of_access(op);
        self.current_lowering_site = previous;
        address.map(|(base, offset)| (base, offset, width))
    }

    pub(in crate::midend::builder) fn try_stack_slot_lvalue_for_memory_op(
        &mut self,
        op: &PcodeOp,
        ptr: &Varnode,
        ty: NirType,
    ) -> Option<(String, NirType)> {
        if let Some((base, offset)) = self.resolve_stack_address_from_memory_op(op) {
            if self.stack_frame_backing.is_some()
                && stack_slot_byte_size(&ty).is_some_and(|width| {
                    self.fixed_frame_access_offset(base, offset, width)
                        .is_some()
                })
            {
                return None;
            }
            return self.ensure_stack_slot_binding(base, offset, ty);
        }
        if let Some(slot) = self.try_stack_slot_lvalue(ptr, ty.clone()) {
            return Some(slot);
        }
        // The register table above names the stack and frame registers per
        // convention, and misses a frame pointer the prologue chose:
        // PowerPC's `r31` after `mr r31, r1`, s390x's `r11` after
        // `lgr r11, r15`. Scalar SSA's pointer provenance follows the
        // register moves, so where it proves a load through one of them
        // reads an incoming stack argument nothing in the function wrote,
        // the load is that parameter.
        let index = self.incoming_stack_parameter_read_by(op)?;
        Some(self.ensure_incoming_stack_param_binding(index, ty))
    }

    /// The incoming stack parameter `op` reads, when `op` is the load being
    /// lowered and scalar SSA proves its bytes are the caller's argument.
    ///
    /// The proof is pointer provenance, exact only over the p-code the
    /// function lifted to. A body that lost a stack adjustment (a decode
    /// that stopped early, an adjustment through a register) moves the
    /// stack pointer above its entry value, where no function's own stack
    /// pointer goes, and every address taken from it is then wrong: a `pop`
    /// through `mult_addr` after an `add sp` whose `sub` went unseen reads
    /// "above entry". Such a load is not bound.
    fn incoming_stack_parameter_read_by(&self, op: &PcodeOp) -> Option<usize> {
        let site = self.current_lowering_site?;
        let current = self
            .pcode
            .blocks
            .get(site.block_idx)?
            .ops
            .get(site.op_idx)?;
        if !std::ptr::eq(current, op) || !self.load_rests_on_stack_pointer_below_entry(site) {
            return None;
        }
        let (entry_offset, size) = self.current_load_entry_stack_access()?;
        self.abi_state()
            .incoming_stack_parameter_index_of_access(entry_offset, size)
    }

    /// Whether the load at `site` addresses memory from the stack pointer,
    /// through register moves and constant offsets, and that stack pointer
    /// is at or below its entry value.
    fn load_rests_on_stack_pointer_below_entry(&self, site: LoweringSite) -> bool {
        const MAX_STEPS: usize = 16;
        let use_value = |block: u32, op: u32, input: u32| {
            let pieces = self
                .scalar_ssa
                .operation_inputs
                .get(&SsaUseSite { block, op, input })?;
            let [piece] = pieces.as_slice() else {
                return None;
            };
            (piece.byte_offset == 0).then_some(piece.value)
        };
        let (Ok(block), Ok(op_index)) = (u32::try_from(site.block_idx), u32::try_from(site.op_idx))
        else {
            return false;
        };
        let Some(mut value_id) = use_value(block, op_index, 1) else {
            return false;
        };
        let mut pointers = PointerResolver::new(self.pcode, &self.scalar_ssa, &self.options);
        for _ in 0..MAX_STEPS {
            let Some(value) = self.scalar_ssa.value(value_id) else {
                return false;
            };
            let storage = Varnode {
                space_id: value.storage.space_id,
                offset: value.storage.offset,
                size: value.storage.size,
                is_constant: false,
                constant_val: 0,
            };
            if is_register_space_id(storage.space_id) && self.is_stack_pointer_operand(&storage) {
                return pointers.value(value_id).is_some_and(|range| {
                    range.region == SsaMemoryRegion::Stack && range.exact && range.maximum <= 0
                });
            }
            let SsaValueDefinition::Operation(definition) = value.definition else {
                return false;
            };
            let Some(def) = self
                .pcode
                .blocks
                .get(definition.block as usize)
                .and_then(|block| block.ops.get(definition.op as usize))
            else {
                return false;
            };
            let base = match (def.opcode, def.inputs.as_slice()) {
                (PcodeOpcode::Copy | PcodeOpcode::Cast, [_]) => Some(0),
                (PcodeOpcode::IntOr, _) => def.identity_copy_input(),
                (PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd | PcodeOpcode::IntSub, [_, right])
                    if right.is_constant =>
                {
                    Some(0)
                }
                (PcodeOpcode::IntAdd, [left, _]) if left.is_constant => Some(1),
                _ => None,
            };
            let Some(next) = base.and_then(|input| {
                use_value(definition.block, definition.op, u32::try_from(input).ok()?)
            }) else {
                return false;
            };
            value_id = next;
        }
        false
    }

    pub(in crate::midend::builder) fn try_stack_slot_lvalue(
        &mut self,
        ptr: &Varnode,
        ty: NirType,
    ) -> Option<(String, NirType)> {
        let (base, offset) = self.resolve_stack_address(ptr)?;
        if self.stack_frame_backing.is_some()
            && stack_slot_byte_size(&ty).is_some_and(|width| {
                self.fixed_frame_access_offset(base, offset, width)
                    .is_some()
            })
        {
            return None;
        }
        self.ensure_stack_slot_binding(base, offset, ty)
    }

    pub(in crate::midend::builder) fn resolve_stack_address(
        &self,
        ptr: &Varnode,
    ) -> Option<(StackBase, i64)> {
        if self.stack_frame_backing.is_some()
            && let Some(site) = self.current_lowering_site
        {
            return self.resolve_fixed_frame_stack_address_at(ptr, site, &mut HashSet::default());
        }
        self.resolve_stack_address_inner_at(
            ptr,
            self.current_lowering_site,
            &mut HashSet::default(),
        )
    }

    pub(in crate::midend::builder) fn resolve_stack_address_of_operation(
        &self,
        op: &PcodeOp,
    ) -> Option<(StackBase, i64)> {
        if self.stack_frame_backing.is_some()
            && let Some(site) = self.current_lowering_site
        {
            return self.resolve_fixed_frame_stack_address_of_op_at(
                op,
                site,
                &mut HashSet::default(),
            );
        }
        self.resolve_stack_address_of_op(op, self.current_lowering_site, &mut HashSet::default())
    }

    pub(in crate::midend::builder) fn resolve_stack_address_base_of_operation(
        &self,
        op: &PcodeOp,
    ) -> Option<(StackBase, i64)> {
        self.resolve_stack_address_of_operation(op).or_else(|| {
            matches!(
                op.opcode,
                PcodeOpcode::IntAdd
                    | PcodeOpcode::IntSub
                    | PcodeOpcode::PtrAdd
                    | PcodeOpcode::PtrSub
            )
            .then(|| {
                op.inputs
                    .iter()
                    .find_map(|input| self.resolve_stack_address(input))
            })
            .flatten()
        })
    }

    /// Whether p-code block `block_idx` (assumed not to be the recognized
    /// entry-block prologue, index 0) both branches back to itself and
    /// contains a direct arithmetic op (`IntAdd`/`IntSub`/`PtrAdd`/`PtrSub`)
    /// writing the bare RSP/ESP register-space varnode for the current
    /// calling convention -- the self-loop requirement is what excludes
    /// ordinary `Call`/`CallInd` ops' own implicit rsp bookkeeping in most
    /// cases, but a self-looping block that itself *contains a call* (any
    /// loop calling a function) still has that same implicit per-call rsp
    /// arithmetic, so those are excluded outright too: a real inlined
    /// stack-probe loop is pure register/memory arithmetic with no call in
    /// it at all. Scoped to x86/x86-64 (the only conventions
    /// `rsp_register_space_offset` ever calls this for) since that's the
    /// only ISA where this steady-state coordinate system applies at all.
    pub(in crate::midend::builder) fn block_writes_rsp_register(&self, block_idx: usize) -> bool {
        let rsp_offset = match self.options.calling_convention {
            CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64 => {
                if self.options.is_64bit { 0x20 } else { 0x10 }
            }
            CallingConvention::X86_32 => 0x10,
            _ => return false,
        };
        let Some(block) = self.pcode.blocks.get(block_idx) else {
            return false;
        };
        if !block.successors.contains(&block.index)
            || block.ops.iter().any(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                )
            })
        {
            return false;
        }
        block.ops.iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::IntAdd
                    | PcodeOpcode::IntSub
                    | PcodeOpcode::PtrAdd
                    | PcodeOpcode::PtrSub
            ) && op
                .output
                .as_ref()
                .is_some_and(|out| is_register_space_id(out.space_id) && out.offset == rsp_offset)
        })
    }

    fn resolve_stack_address_inner_at(
        &self,
        ptr: &Varnode,
        use_site: Option<LoweringSite>,
        visiting: &mut HashSet<(VarnodeKey, Option<LoweringSite>)>,
    ) -> Option<(StackBase, i64)> {
        if is_register_space_id(ptr.space_id) {
            // The whitelist below names the registers an ABI *guarantees* are
            // stack bases. On x86 that is the whole story: rsp and rbp are
            // architectural. On ARM the frame register is a convention, not a
            // fact -- ARM mode uses r11, Thumb uses r7 -- and the definition
            // chain already says which: `r7 = sp + 8` is right there in the
            // p-code. So a miss here falls through to the def-site recursion
            // instead of giving up, and a register that genuinely holds a
            // stack address resolves whatever its number.
            let whitelisted = match self.options.calling_convention {
                CallingConvention::Arm32 => match ptr.offset {
                    0x54 => Some((StackBase::Rsp, 0)),
                    0x4c => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::PowerPc32 => match ptr.offset {
                    0x04 => Some((StackBase::Rsp, 0)),
                    _ => None,
                },
                CallingConvention::PowerPc64 => match ptr.offset {
                    0x08 => Some((StackBase::Rsp, 0)),
                    _ => None,
                },
                CallingConvention::LoongArch32 => match ptr.offset {
                    0x10c => Some((StackBase::Rsp, 0)),
                    0x158 if self.frame_pointer_holds_frame => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::LoongArch64 => match ptr.offset {
                    0x118 => Some((StackBase::Rsp, 0)),
                    0x1b0 if self.frame_pointer_holds_frame => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::Mips32 => match ptr.offset {
                    0x74 => Some((StackBase::Rsp, 0)),
                    0x78 => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::Mips64 => match ptr.offset {
                    0xe8 => Some((StackBase::Rsp, 0)),
                    0xf0 => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::RiscV32 => match ptr.offset {
                    0x2008 => Some((StackBase::Rsp, 0)),
                    0x2020 => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::RiscV64 => match ptr.offset {
                    0x2010 => Some((StackBase::Rsp, 0)),
                    0x2040 => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::AArch64 => match ptr.offset {
                    0x08 => Some((StackBase::Rsp, 0)),
                    0x40e8 => Some((StackBase::Rbp, 0)),
                    _ => None,
                },
                CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64 => match ptr.offset
                {
                    0x20 => self
                        .rsp_register_space_offset_at(use_site)
                        .map(|off| (StackBase::Rsp, off)),
                    0x28 if self.frame_pointer_holds_frame => {
                        Some((StackBase::Rbp, self.rbp_frame_bias))
                    }
                    0x10 if !self.options.is_64bit => self
                        .rsp_register_space_offset_at(use_site)
                        .map(|off| (StackBase::Rsp, off)),
                    0x14 if !self.options.is_64bit && self.frame_pointer_holds_frame => {
                        Some((StackBase::Rbp, self.rbp_frame_bias))
                    }
                    _ => None,
                },
                CallingConvention::X86_32 => match ptr.offset {
                    0x10 => self
                        .rsp_register_space_offset_at(use_site)
                        .map(|off| (StackBase::Rsp, off)),
                    // `ebp` is a frame base only where nothing but the
                    // frame writes it; elsewhere `[ebp]` reads through an
                    // ordinary pointer.
                    0x14 if self.frame_pointer_holds_frame => {
                        Some((StackBase::Rbp, self.rbp_frame_bias))
                    }
                    _ => None,
                },
                CallingConvention::Generic => self
                    .options
                    .cspec_stack_pointer_offset
                    .filter(|&off| ptr.offset == off)
                    .map(|_| (StackBase::Rsp, 0)),
            };
            if whitelisted.is_some() {
                return whitelisted;
            }
            // Falling through to the def chain resolves any register that
            // *holds* a stack address, which on Thumb is r7 and is how most
            // ARM locals get named at all: measured on libopencm3/msc, raw
            // `*(uint *)(sp + k)` 251 -> 31 and named locals 273 -> 1,000.
            //
            // It also resolves registers that held one only once, and the
            // score says that costs more than it recovers: perfect 641 -> 605
            // and distance 7,399 -> 7,663 over 1,095 ARM rows. So it is the
            // readable layer's trade, not the scored layer's -- which is what
            // the two output modes are for. On x86 only a register the
            // whitelist leaves out reaches here: one that is not rsp, and
            // rbp where the function uses it as an ordinary register
            // (`frame_pointer_holds_frame`).
            if self.options.selection_axis != SelectionAxis::Jumps {
                return None;
            }
        }
        if ptr.space_id == UNIQUE_SPACE_ID
            && self
                .register_namer()
                .x86_unique_register_name(ptr.offset, ptr.size)
                .is_some()
        {
            return if self.is_stack_pointer_operand(ptr) {
                self.rsp_register_space_offset_at(use_site)
                    .map(|offset| (StackBase::Rsp, offset))
            } else if self.frame_pointer_holds_frame && self.is_frame_pointer_operand(ptr) {
                Some((StackBase::Rbp, 0))
            } else {
                None
            };
        }

        // Unique-space temporaries are reused by later instructions, and an
        // arithmetic update can both read and write the same unique slot.
        // Key the cycle guard by the use site as well as the varnode so the
        // previous definition of the slot is still reachable.
        let key = (VarnodeKey::from(ptr), use_site);
        if !visiting.insert(key.clone()) {
            return None;
        }
        let resolved = match self.lookup_def_site_at(ptr, use_site) {
            Some((definition_site, op)) => {
                self.resolve_stack_address_of_op(op, Some(definition_site), visiting)
            }
            None => None,
        };
        visiting.remove(&key);
        resolved
    }

    /// The stack address `op` itself computes, if it computes one.
    ///
    /// Separate from `resolve_stack_address_inner` because a varnode does not
    /// always identify the op that wrote it: SLEIGH reuses one `unique` slot
    /// for every `lea` in a function, so resolving through the varnode picks
    /// whichever definition the lookup happens to reach. `main` takes the
    /// address of the same local twice and read as two different locals until
    /// this asked the op directly.
    pub(super) fn resolve_stack_address_of_op(
        &self,
        op: &PcodeOp,
        op_site: Option<LoweringSite>,
        visiting: &mut HashSet<(VarnodeKey, Option<LoweringSite>)>,
    ) -> Option<(StackBase, i64)> {
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.resolve_stack_address_inner_at(op.inputs.first()?, op_site, visiting)
            }
            PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) =
                    self.resolve_stack_address_inner_at(&op.inputs[0], op_site, visiting)
                {
                    self.resolve_constant_operand_at(
                        &op.inputs[1],
                        op_site,
                        &mut HashSet::default(),
                    )
                    .map(|delta| (base, offset + delta))
                } else if let Some((base, offset)) =
                    self.resolve_stack_address_inner_at(&op.inputs[1], op_site, visiting)
                {
                    self.resolve_constant_operand_at(
                        &op.inputs[0],
                        op_site,
                        &mut HashSet::default(),
                    )
                    .map(|delta| (base, offset + delta))
                } else {
                    None
                }
            }
            PcodeOpcode::IntSub => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) =
                    self.resolve_stack_address_inner_at(&op.inputs[0], op_site, visiting)
                {
                    self.resolve_constant_operand_at(
                        &op.inputs[1],
                        op_site,
                        &mut HashSet::default(),
                    )
                    .map(|delta| (base, offset - delta))
                } else {
                    None
                }
            }
            PcodeOpcode::PtrSub => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) =
                    self.resolve_stack_address_inner_at(&op.inputs[0], op_site, visiting)
                {
                    self.resolve_constant_operand_at(
                        &op.inputs[1],
                        op_site,
                        &mut HashSet::default(),
                    )
                    .map(|delta| (base, offset + delta))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Resolves a p-code operand to a compile-time-known constant, either
    /// directly (a literal `const(...)` varnode) or by walking a short
    /// `Copy`/`Cast`/`IntZExt`/`IntSExt` def chain back to one -- e.g. a
    /// `mov eax, 0x2000` a few ops before a `sub rsp, rax`. Without this,
    /// `IntAdd`/`IntSub`/`PtrAdd`/`PtrSub`'s delta operand only resolves via
    /// [`const_offset`], which requires the operand to already be a literal
    /// varnode -- so any stack adjustment computed through a register
    /// (rather than encoded directly in the instruction) resolved to
    /// `None`, and every later stack-relative access whose address depended
    /// on it (transitively, since `resolve_stack_address_inner` recurses)
    /// failed to resolve to a `(StackBase, offset)` pair at all.
    ///
    /// This is exactly the shape Windows/mingw's stack-probe idiom for a
    /// large (>1 page) stack frame produces: `mov eax, SIZE` /
    /// `call __chkstk`-or-`___chkstk_ms` / `sub rsp, rax` -- on x64, the
    /// probe routine itself only touches guard pages, it does *not* adjust
    /// `rsp` (confirmed against a real `x86_64-w64-mingw32-gcc`-compiled
    /// fixture with an 8KB local array: the raw p-code `Call` op to
    /// `___chkstk_ms` has no output at all, so it doesn't shadow `eax`'s
    /// def in between); the actual subtraction is ordinary, already-lifted
    /// caller code. Confirmed the corruption this fixes is real, not
    /// theoretical: before this, every `rbp`-relative local *past* the
    /// probe in that fixture misclassified as an incoming parameter
    /// (`classify_stack_slot_origin`'s positive-rbp-offset heuristic) since
    /// `rbp = rsp(after the unresolved sub) + 0x80` couldn't resolve to a
    /// real offset at all.
    pub(super) fn resolve_constant_operand(&self, vn: &Varnode) -> Option<i64> {
        self.resolve_constant_operand_at(vn, self.current_lowering_site, &mut HashSet::default())
    }

    pub(super) fn resolve_constant_operand_at(
        &self,
        vn: &Varnode,
        use_site: Option<LoweringSite>,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<i64> {
        if let Some(value) = signed_const_displacement(vn) {
            return Some(value);
        }
        // `is_unique_space_id`, not a bare `UNIQUE_SPACE_ID` compare: the legacy
        // constant is 3 and Rust-Sleigh emits unique temps in space 2, so the
        // bare form rejected every Rust-Sleigh temp before it could be walked.
        // ARM materialises an immediate into one before adding it (`add.w
        // r3,sp,#0x6` lifts to `Copy u <- const(6)` then `IntAdd r3 <- sp, u`),
        // so the displacement never resolved and an escaping stack address
        // never recovered as `&local` -- while x86, whose `lea` carries the
        // literal inline, was unaffected and hid the asymmetry.
        if !is_register_space_id(vn.space_id) && !is_unique_space_id(vn.space_id) {
            return None;
        }
        let key = VarnodeKey::from(vn);
        if visiting.contains(&key) {
            return None;
        }
        let Some((definition_site, op)) = self.lookup_def_site_at(vn, use_site) else {
            return None;
        };
        visiting.insert(key.clone());
        let resolved = match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                op.inputs.first().and_then(|input| {
                    self.resolve_constant_operand_at(input, Some(definition_site), visiting)
                })
            }
            _ => None,
        };
        visiting.remove(&key);
        resolved
    }

    pub(in crate::midend::builder) fn resolve_stack_address_from_memory_op(
        &self,
        op: &PcodeOp,
    ) -> Option<(StackBase, i64)> {
        let asm = op.asm_mnemonic.as_deref()?.trim().to_ascii_uppercase();
        let start = asm.find('[')? + 1;
        let end = asm[start..].find(']')? + start;
        let mem = asm[start..end].replace(' ', "");

        if let Some(rest) = mem.strip_prefix("RSP") {
            return parse_stack_displacement(rest).and_then(|disp| {
                if self.stack_frame_backing.is_some() {
                    self.rsp_register_space_offset_at(self.current_lowering_site)?
                        .checked_add(disp)
                        .map(|offset| (StackBase::Rsp, offset))
                } else {
                    Some((StackBase::Rsp, disp))
                }
            });
        }
        if let Some(rest) = mem
            .strip_prefix("RBP")
            .filter(|_| self.frame_pointer_holds_frame)
        {
            return parse_stack_displacement(rest).and_then(|disp| {
                let offset = if self.stack_frame_backing.is_some() {
                    self.rbp_frame_bias.checked_add(disp)?
                } else {
                    disp
                };
                Some((StackBase::Rbp, offset))
            });
        }
        if let Some(rest) = mem.strip_prefix("ESP") {
            return parse_stack_displacement(rest).and_then(|disp| {
                if self.stack_frame_backing.is_some() {
                    self.rsp_register_space_offset_at(self.current_lowering_site)?
                        .checked_add(disp)
                        .map(|offset| (StackBase::Rsp, offset))
                } else {
                    Some((StackBase::Rsp, disp))
                }
            });
        }
        if let Some(rest) = mem
            .strip_prefix("EBP")
            .filter(|_| self.frame_pointer_holds_frame)
        {
            return parse_stack_displacement(rest).and_then(|disp| {
                let offset = if self.stack_frame_backing.is_some() {
                    self.rbp_frame_bias.checked_add(disp)?
                } else {
                    disp
                };
                Some((StackBase::Rbp, offset))
            });
        }
        None
    }
}

fn parse_stack_displacement(text: &str) -> Option<i64> {
    if text.is_empty() {
        return Some(0);
    }
    if let Some(rest) = text.strip_prefix('+') {
        return parse_stack_immediate(rest);
    }
    if let Some(rest) = text.strip_prefix('-') {
        return parse_stack_immediate(rest).map(|val| -val);
    }
    None
}

fn parse_stack_immediate(text: &str) -> Option<i64> {
    if let Some(hex) = text.strip_prefix("0X") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}
