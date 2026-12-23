use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Find a proven fixed-frame base under an unresolved dynamic memory
    /// address. Static stack slots keep their existing typed bindings; the
    /// opaque frame backing is only needed when a load/store reaches a
    /// frame-derived pointer whose byte displacement cannot be resolved.
    pub(in crate::midend::builder) fn unresolved_fixed_frame_memory_base(
        &self,
        op: &PcodeOp,
    ) -> Option<(StackBase, i64)> {
        if !matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store) {
            return None;
        }
        let ptr = op.inputs.get(1)?;
        let use_site = self.current_lowering_site?;
        if self
            .resolve_fixed_frame_stack_address_at(ptr, use_site, &mut HashSet::default())
            .is_some()
        {
            return None;
        }
        self.unresolved_dynamic_fixed_frame_base_at(ptr, use_site, &mut HashSet::default())
    }

    pub(in crate::midend::builder) fn fixed_frame_address_base_of_operation_at(
        &self,
        op: &PcodeOp,
        site: LoweringSite,
    ) -> Option<(StackBase, i64)> {
        self.resolve_fixed_frame_stack_address_of_op_at(op, site, &mut HashSet::default())
            .or_else(|| {
                matches!(
                    op.opcode,
                    PcodeOpcode::IntAdd
                        | PcodeOpcode::IntSub
                        | PcodeOpcode::PtrAdd
                        | PcodeOpcode::PtrSub
                )
                .then(|| {
                    op.inputs.iter().find_map(|input| {
                        self.resolve_fixed_frame_stack_address_at(
                            input,
                            site,
                            &mut HashSet::default(),
                        )
                    })
                })
                .flatten()
            })
    }

    /// Fixed-frame coordinates whose addresses reach an escaping use.
    ///
    /// A frame-base alias such as `rbp = rsp + K` is used by later local
    /// address calculations, but that alone does not make the frame base an
    /// escaping object. Start from actual escape sinks (ABI integer argument
    /// registers, stored pointer values, returns, and explicit call operands)
    /// and trace each pointer back to its nearest fixed-frame base instead.
    pub(in crate::midend::builder) fn escaped_fixed_frame_address_origins(&mut self) -> Vec<i64> {
        let mut origins = Vec::new();
        let argument_registers = self.register_namer().int_param_offsets.clone();

        for (block_idx, block) in self.pcode.blocks.iter().enumerate() {
            for (op_idx, op) in block.ops.iter().enumerate() {
                let site = LoweringSite { block_idx, op_idx };
                if let Some(output) = op.output.as_ref()
                    && is_register_space_id(output.space_id)
                    && argument_registers.contains(&output.offset)
                    && let Some((base, offset)) = self.fixed_frame_address_origin_of_operation_at(
                        op,
                        site,
                        &mut HashSet::default(),
                    )
                    && let Some(coordinate) = self.fixed_frame_byte_offset(base, offset)
                {
                    origins.push(coordinate);
                }

                let is_callee_saved_push = op.opcode == PcodeOpcode::Store
                    && self.with_lowering_site(site, |this| this.is_callee_saved_push_store(op));
                let is_call_return_store = op.opcode == PcodeOpcode::Store
                    && self.is_call_return_scaffold_store(block, op_idx, op);
                let escaped_inputs: Vec<&Varnode> = match op.opcode {
                    PcodeOpcode::Store if op.inputs.len() >= 3 => (!is_callee_saved_push
                        && !is_call_return_store)
                        .then(|| op.inputs.last())
                        .flatten()
                        .into_iter()
                        .collect(),
                    PcodeOpcode::Return => op.inputs.iter().collect(),
                    PcodeOpcode::Call | PcodeOpcode::CallInd if op.inputs.len() > 1 => {
                        op.inputs.iter().skip(1).collect()
                    }
                    _ => Vec::new(),
                };
                for input in escaped_inputs {
                    if let Some((base, offset)) = self.fixed_frame_address_origin_of_value_at(
                        input,
                        site,
                        &mut HashSet::default(),
                    ) && let Some(coordinate) = self.fixed_frame_byte_offset(base, offset)
                    {
                        origins.push(coordinate);
                    }
                }
            }
        }

        origins.sort_unstable();
        origins.dedup();
        origins
    }

    fn fixed_frame_address_origin_of_value_at(
        &self,
        value: &Varnode,
        use_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
    ) -> Option<(StackBase, i64)> {
        if let Some(address) =
            self.resolve_fixed_frame_stack_address_at(value, use_site, &mut HashSet::default())
        {
            return Some(address);
        }

        let visit_key = (VarnodeKey::from(value), use_site);
        if !visiting.insert(visit_key.clone()) {
            return None;
        }
        let resolved = self
            .lookup_def_site_at(value, Some(use_site))
            .and_then(|(def_site, op)| {
                self.fixed_frame_address_origin_of_operation_at(op, def_site, visiting)
            });
        visiting.remove(&visit_key);
        resolved
    }

    fn fixed_frame_address_origin_of_operation_at(
        &self,
        op: &PcodeOp,
        site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
    ) -> Option<(StackBase, i64)> {
        if let Some(address) =
            self.resolve_fixed_frame_stack_address_of_op_at(op, site, &mut HashSet::default())
        {
            return Some(address);
        }

        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.fixed_frame_address_origin_of_value_at(op.inputs.first()?, site, visiting)
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub => {
                let mut origin = None;
                for input in &op.inputs {
                    let Some(candidate) =
                        self.fixed_frame_address_origin_of_value_at(input, site, visiting)
                    else {
                        continue;
                    };
                    if origin.replace(candidate).is_some() {
                        // Multiple independently frame-derived operands do
                        // not identify which object this arithmetic addresses.
                        return None;
                    }
                }
                origin
            }
            _ => None,
        }
    }

    fn unresolved_dynamic_fixed_frame_base_at(
        &self,
        ptr: &Varnode,
        use_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
    ) -> Option<(StackBase, i64)> {
        let visit_key = (VarnodeKey::from(ptr), use_site);
        if !visiting.insert(visit_key.clone()) {
            return None;
        }
        let resolved = self
            .lookup_def_site_at(ptr, Some(use_site))
            .and_then(|(def_site, op)| match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt => self.unresolved_dynamic_fixed_frame_base_at(
                    op.inputs.first()?,
                    def_site,
                    visiting,
                ),
                PcodeOpcode::IntAdd
                | PcodeOpcode::IntSub
                | PcodeOpcode::PtrAdd
                | PcodeOpcode::PtrSub => {
                    if self
                        .resolve_fixed_frame_stack_address_of_op_at(
                            op,
                            def_site,
                            &mut HashSet::default(),
                        )
                        .is_some()
                    {
                        return None;
                    }

                    let mut fixed_base = None;
                    let mut has_dynamic_displacement = false;
                    for input in &op.inputs {
                        if let Some((base, offset)) = self.resolve_fixed_frame_stack_address_at(
                            input,
                            def_site,
                            &mut HashSet::default(),
                        ) {
                            if self.fixed_frame_byte_offset(base, offset).is_some() {
                                fixed_base = Some((base, offset));
                            }
                        } else if !input.is_constant {
                            has_dynamic_displacement = true;
                            if let Some(base) = self
                                .unresolved_dynamic_fixed_frame_base_at(input, def_site, visiting)
                            {
                                fixed_base = Some(base);
                            }
                        }
                    }
                    has_dynamic_displacement
                        .then_some(fixed_base?)
                        .filter(|(base, offset)| {
                            self.fixed_frame_byte_offset(*base, *offset).is_some()
                        })
                }
                _ => None,
            });
        visiting.remove(&visit_key);
        resolved
    }

    /// Convert a resolved stack-base offset into the proven fixed frame's
    /// byte coordinate. RBP offsets already include the prologue's frame
    /// pointer bias; the frame size and saved return word translate them to
    /// the same bottom-of-frame coordinate used for RSP.
    pub(in crate::midend::builder) fn fixed_frame_byte_offset(
        &self,
        base: StackBase,
        offset: i64,
    ) -> Option<i64> {
        if self.rsp_frame_coordinate_table.is_none() || self.stack_frame_size <= 0 {
            return None;
        }
        let coordinate = match base {
            StackBase::Rsp => offset,
            StackBase::Rbp => offset
                .checked_add(self.stack_frame_size)?
                .checked_sub(i64::from(self.options.pointer_size))?,
        };
        (0..=self.stack_frame_size)
            .contains(&coordinate)
            .then_some(coordinate)
    }

    pub(in crate::midend::builder) fn fixed_frame_access_offset(
        &self,
        base: StackBase,
        offset: i64,
        width: u32,
    ) -> Option<i64> {
        let coordinate = self.fixed_frame_byte_offset(base, offset)?;
        let end = coordinate.checked_add(i64::from(width))?;
        (width > 0 && end <= self.stack_frame_size).then_some(coordinate)
    }

    pub(in crate::midend::builder) fn fixed_frame_memory_access_range(
        &self,
        op: &PcodeOp,
        width: u32,
    ) -> Option<(i64, i64)> {
        let site = self.current_lowering_site?;
        let ptr = op.inputs.get(1)?;
        let resolved = self
            .resolve_fixed_frame_stack_address_at(ptr, site, &mut HashSet::default())
            .or_else(|| {
                let (base, displacement) = self.resolve_stack_address_from_memory_op(op)?;
                let offset = match base {
                    StackBase::Rsp => self
                        .rsp_frame_coordinate_table
                        .as_ref()?
                        .get(&site)?
                        .checked_add(displacement)?,
                    StackBase::Rbp => self.rbp_frame_bias.checked_add(displacement)?,
                };
                Some((base, offset))
            })?;
        let start = self.fixed_frame_access_offset(resolved.0, resolved.1, width)?;
        let end = start.checked_add(i64::from(width))?;
        Some((start, end))
    }

    fn fixed_frame_address_expr(&self, coordinate: i64) -> Option<PreHirExpr> {
        let frame = self.stack_frame_backing.as_ref()?;
        if !(0..=i64::from(frame.size)).contains(&coordinate) {
            return None;
        }
        let base = PreHirExpr::AddressOfLocal(frame.name.clone());
        Some(if coordinate == 0 {
            base
        } else {
            PreHirExpr::PtrOffset {
                base: Box::new(base),
                offset: coordinate,
            }
        })
    }

    pub(in crate::midend::builder) fn fixed_frame_address_for_varnode(
        &self,
        ptr: &Varnode,
    ) -> Option<PreHirExpr> {
        let (base, offset) = self.resolve_stack_address(ptr)?;
        let coordinate = self.fixed_frame_byte_offset(base, offset)?;
        self.fixed_frame_address_expr(coordinate)
    }

    pub(super) fn fixed_frame_address_for_op(&self, op: &PcodeOp) -> Option<PreHirExpr> {
        let (base, offset) = self.resolve_stack_address_of_operation(op)?;
        let coordinate = self.fixed_frame_byte_offset(base, offset)?;
        self.fixed_frame_address_expr(coordinate)
    }

    /// Resolve a stack address with the definition site of each p-code value
    /// as the scope for its inputs. Unique-space varnodes can be reused by
    /// separate instructions, so carrying only the value key can select a
    /// later definition when a call argument walks through register copies.
    pub(in crate::midend::builder) fn resolve_fixed_frame_stack_address_at(
        &self,
        ptr: &Varnode,
        use_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
    ) -> Option<(StackBase, i64)> {
        if self.is_stack_pointer_operand(ptr) {
            let offset = self.rsp_frame_coordinate_table.as_ref()?.get(&use_site)?;
            return Some((StackBase::Rsp, *offset));
        }
        // One place for the frame pointer at every use holds only where the
        // convention pushes its return address: there the prologue saves
        // the caller's frame pointer with a push the call and prologue rules
        // already drop. Elsewhere the save is an ordinary store of the
        // caller's value (`stp x29, x30, [sp, #-32]!` before `mov x29, sp`),
        // so the frame pointer's own definition places it at each use.
        if self.frame_pointer_holds_frame
            && self.options.calling_convention.call_pushes_return_address()
            && self.is_frame_pointer_operand(ptr)
        {
            return Some((StackBase::Rbp, self.rbp_frame_bias));
        }

        let visit_key = (VarnodeKey::from(ptr), use_site);
        if visiting.contains(&visit_key) {
            return None;
        }
        let Some((def_site, op)) = self.lookup_def_site_at(ptr, Some(use_site)) else {
            return None;
        };
        visiting.insert(visit_key.clone());
        let resolved = self.resolve_fixed_frame_stack_address_of_op_at(op, def_site, visiting);
        visiting.remove(&visit_key);
        resolved
    }

    pub(super) fn resolve_fixed_frame_stack_address_of_op_at(
        &self,
        op: &PcodeOp,
        op_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
    ) -> Option<(StackBase, i64)> {
        let resolve_input = |index: usize, visiting: &mut HashSet<(VarnodeKey, LoweringSite)>| {
            self.resolve_fixed_frame_stack_address_at(op.inputs.get(index)?, op_site, visiting)
        };
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                resolve_input(0, visiting)
            }
            PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) = resolve_input(0, visiting) {
                    self.resolve_constant_operand_at(
                        &op.inputs[1],
                        Some(op_site),
                        &mut HashSet::default(),
                    )
                    .and_then(|delta| offset.checked_add(delta).map(|value| (base, value)))
                } else if let Some((base, offset)) = resolve_input(1, visiting) {
                    self.resolve_constant_operand_at(
                        &op.inputs[0],
                        Some(op_site),
                        &mut HashSet::default(),
                    )
                    .and_then(|delta| offset.checked_add(delta).map(|value| (base, value)))
                } else {
                    None
                }
            }
            PcodeOpcode::IntSub => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) = resolve_input(0, visiting) {
                    self.resolve_constant_operand_at(
                        &op.inputs[1],
                        Some(op_site),
                        &mut HashSet::default(),
                    )
                    .and_then(|delta| offset.checked_sub(delta).map(|value| (base, value)))
                } else {
                    None
                }
            }
            PcodeOpcode::PtrSub => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) = resolve_input(0, visiting) {
                    self.resolve_constant_operand_at(
                        &op.inputs[1],
                        Some(op_site),
                        &mut HashSet::default(),
                    )
                    .and_then(|delta| offset.checked_add(delta).map(|value| (base, value)))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Resolves what a *bare* RSP/ESP register-space varnode's occurrence at
    /// `site` should map to in `self.locals`'
    /// steady-state-rsp-relative coordinate system (the same coordinate
    /// system `resolve_stack_address_from_memory_op`'s asm-text-parsed
    /// `[rsp+K]` displacements and `rsp_local_display_offset` already use --
    /// `0` means "current rsp equals the function's final, post-prologue
    /// steady-state depth").
    ///
    /// Outside the function's recognized entry-block prologue (i.e. no
    /// `rsp_prologue_delta_table` entry for this exact op site -- covers
    /// every access after the prologue, and any function whose prologue
    /// didn't fit the recognized push/sub pattern in the first place),
    /// takes the block to begin at that steady-state depth (`0`) and adds
    /// what the block itself has pushed or released before `site`, where
    /// that is proven (`block_stack_pointer_delta_at`): `push ebx; mov eax,
    /// [esp+8]` reads the slot `[esp+4]` named before the push.
    ///
    /// Inside the prologue (e.g. a `push reg`'s `Store` half, which reads
    /// `rsp` *after* that same push's own `IntSub` already ran), converts
    /// the table's entry-rsp-relative delta `d` (negative) into the
    /// steady-state-relative coordinate via `d + stack_frame_size`: the
    /// steady-state rsp sits at `entry_rsp - stack_frame_size`, so an
    /// address at `entry_rsp + d` sits `d + stack_frame_size` bytes above
    /// it. This is what turns a `push r14; push r13; push r12; push rbp;
    /// push rbx` chain's five `Store`s -- which previously all resolved to
    /// the identical hardcoded `(StackBase::Rsp, 0)` and got silently
    /// collapsed onto one `self.locals` entry -- into five distinct,
    /// correctly-ordered offsets instead.
    /// `None` when a bare RSP read can't be trusted to sit at the function's
    /// single post-prologue steady-state depth -- specifically, when the
    /// current op's own block (anything but the recognized entry-block
    /// prologue at index 0) *itself* writes to RSP. Ordinary functions never
    /// trip this (a normal epilogue's `add rsp, N` has no further
    /// rsp-relative access after it in the same block to resolve), but an
    /// inlined stack-probe loop -- GCC/Linux's `lea r11,[rsp-N]; loop: sub
    /// rsp,0x1000; or [rsp],0; cmp rsp,r11; jnz loop` for a >1-page frame --
    /// repeats `sub rsp` on every iteration, so treating a bare RSP read
    /// inside that same block as "still at steady state" silently aliased
    /// the probe's `or [rsp],0` touch onto whatever real local happens to
    /// sit at offset 0, and (since nothing here modeled the loop condition's
    /// own `rsp` read either) rendered the whole loop as an empty,
    /// meaningless `while (rsp != r11) {}` -- confirmed on a real
    /// GCC-compiled >16KB-local fixture. `None` here makes the caller treat
    /// the access as an ordinary (non-stack-slot) pointer dereference
    /// instead, same as Ghidra's own spacebase heuristic silently declining
    /// to fire when RSP's SSA value isn't provably a prologue-constant
    /// offset (falls back to raw pointer arithmetic on a normal local
    /// rather than fabricating a wrong stack-slot name).
    pub(super) fn rsp_register_space_offset_at(&self, site: Option<LoweringSite>) -> Option<i64> {
        if let Some(site) = site {
            if self.stack_frame_backing.is_some()
                && let Some(offsets) = &self.rsp_frame_coordinate_table
            {
                return offsets.get(&site).copied();
            }
            if let Some(delta) = self.rsp_prologue_delta_table.get(&site) {
                return Some(delta + self.stack_frame_size);
            }
            if site.block_idx != 0 && self.block_writes_rsp_register(site.block_idx) {
                return None;
            }
            // A block two predecessors reach at different proven depths, or
            // one past it before the stack pointer is known again, has no one
            // coordinate, and its start is not one of them: taken for it, two
            // pushes there printed as one `local_0`. Such a site has none.
            if self.options.calling_convention.call_pushes_return_address()
                && self.stack_pointer_join_conflicts.contains(&site.block_idx)
                && !self.stack_pointer_coordinate_proven(site)
            {
                return None;
            }
        }
        Some(self.block_stack_pointer_delta_at(site))
    }

    /// Whether the bare stack pointer's coordinate at `site` is tracked from
    /// its block's start rather than assumed to be that start: whether two
    /// `esp`-relative addresses taken at different points of one block name
    /// their slots consistently. Nowhere in a function where a call whose
    /// pop is not proven reaches a stack-pointer read
    /// (`stack_pointer_walk_gated`): every site there keeps the old reading.
    pub(in crate::midend::builder) fn stack_pointer_coordinate_proven(
        &self,
        site: LoweringSite,
    ) -> bool {
        if self.stack_pointer_walk_gated {
            return false;
        }
        if self.stack_frame_backing.is_some()
            && let Some(offsets) = &self.rsp_frame_coordinate_table
        {
            return offsets.contains_key(&site);
        }
        if site.block_idx == 0 {
            return self.rsp_prologue_delta_table.contains_key(&site);
        }
        !self.block_writes_rsp_register(site.block_idx)
            && self.block_stack_pointer_deltas.contains_key(&site)
    }

    /// The bare stack pointer's coordinate at `site` where
    /// [`Self::stack_pointer_coordinate_proven`] holds, and `None` elsewhere.
    pub(in crate::midend::builder) fn proven_stack_pointer_coordinate(
        &self,
        site: LoweringSite,
    ) -> Option<i64> {
        if !self.stack_pointer_coordinate_proven(site) {
            return None;
        }
        self.rsp_register_space_offset_at(Some(site))
    }

    /// The bare stack pointer's coordinate at `site` as the block walk
    /// proves it: where its block begins, moved by what the block has pushed
    /// or released before `site`. Zero -- the post-prologue depth -- where
    /// the walk has none.
    fn block_stack_pointer_delta_at(&self, site: Option<LoweringSite>) -> i64 {
        site.and_then(|site| self.block_stack_pointer_deltas.get(&site))
            .copied()
            .unwrap_or(0)
    }
}
