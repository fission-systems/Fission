use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Number of entry-register slots that may be named as source parameters.
    ///
    /// Entry-use inference still tracks every ABI input register, including
    /// unnamed variadic values saved by a prologue. Only the declared fixed
    /// prefix may become a formal binding in the rendered function.
    pub(in crate::midend::builder) fn named_entry_param_arity(&self) -> usize {
        self.declared_variadic_fixed_arity
            .map_or(self.entry_arity, |fixed| self.entry_arity.min(fixed))
    }

    /// Entry-SP-relative offset for a load whose reaching memory value is
    /// proven to come from function entry rather than a store in this
    /// function. This is the ownership proof required before an ABI stack
    /// access may become a formal parameter.
    /// The entry-stack offset the current load reads, and its width.
    pub(super) fn current_load_entry_stack_access(&self) -> Option<(i64, u32)> {
        let offset = self.current_load_entry_stack_value_offset()?;
        let site = self.current_lowering_site?;
        let size = self
            .pcode
            .blocks
            .get(site.block_idx)?
            .ops
            .get(site.op_idx)?
            .output
            .as_ref()?
            .size;
        Some((offset, size))
    }

    fn current_load_entry_stack_value_offset(&self) -> Option<i64> {
        let site = self.current_lowering_site?;
        let op = self
            .pcode
            .blocks
            .get(site.block_idx)?
            .ops
            .get(site.op_idx)?;
        if op.opcode != PcodeOpcode::Load {
            return None;
        }
        let ssa_site = SsaOpSite {
            block: u32::try_from(site.block_idx).ok()?,
            op: u32::try_from(site.op_idx).ok()?,
        };
        let guard = self.scalar_ssa.dynamic_guards.get(&ssa_site)?;
        if guard.region != Some(SsaMemoryRegion::Stack)
            || guard.precision != SsaGuardRangePrecision::Exact
        {
            return None;
        }
        let pieces = self.scalar_ssa.memory_operation_inputs.get(&ssa_site)?;
        let piece = pieces.iter().find(|piece| piece.byte_offset == 0)?;
        let value = self.scalar_ssa.memory_value(piece.value)?;
        if value.storage.region != SsaMemoryRegion::Stack
            || !self.memory_value_is_entry_owned(piece.value, &mut BTreeSet::new(), 64)
        {
            return None;
        }
        i64::try_from(value.storage.offset).ok()
    }

    fn memory_value_is_entry_owned(
        &self,
        value_id: SsaMemoryValueId,
        visiting: &mut BTreeSet<SsaMemoryValueId>,
        budget: usize,
    ) -> bool {
        if budget == 0 || !visiting.insert(value_id) {
            return false;
        }
        let Some(value) = self.scalar_ssa.memory_value(value_id) else {
            visiting.remove(&value_id);
            return false;
        };
        let result = match value.definition {
            SsaValueDefinition::Input => true,
            SsaValueDefinition::Operation(_) => false,
            SsaValueDefinition::Phi { block } => self
                .scalar_ssa
                .memory_phis
                .get(&block)
                .and_then(|phis| phis.iter().find(|phi| phi.output == value_id))
                .is_some_and(|phi| {
                    !phi.operands.is_empty()
                        && phi.operands.iter().all(|operand| {
                            self.memory_value_is_entry_owned(operand.value, visiting, budget - 1)
                        })
                }),
        };
        visiting.remove(&value_id);
        result
    }

    /// Mark the register-parameter width state so a speculative lowering can
    /// be undone with [`Self::rollback_register_param_widths`].
    pub(in crate::midend::builder) fn register_param_width_checkpoint(&self) -> usize {
        self.register_param_width_undo.len()
    }

    /// Undo every register-parameter width change recorded since `mark`:
    /// both the width evidence and the binding type it produced. Restoring
    /// only the evidence would leave a speculative read's retyping in
    /// `binding.ty` while the evidence says it never happened.
    pub(in crate::midend::builder) fn rollback_register_param_widths(&mut self, mark: usize) {
        while self.register_param_width_undo.len() > mark {
            let Some(undo) = self.register_param_width_undo.pop() else {
                break;
            };
            match undo.evidence_before {
                Some(evidence) => {
                    self.register_param_width_evidence
                        .insert(undo.param_index, evidence);
                }
                None => {
                    self.register_param_width_evidence.remove(&undo.param_index);
                }
            }
            if let Some(ty) = undo.ty_before
                && let Some(binding) = self.params.get_mut(&undo.param_index)
            {
                binding.ty = ty;
            }
        }
    }

    /// Reverse def-use over `scalar_ssa`, built on first use. The scalar SSA
    /// is fixed for the builder's lifetime, so the builder and its forks share
    /// one index, whichever of them asks first.
    pub(in crate::midend::builder) fn ssa_use_index(
        &self,
    ) -> &std::rc::Rc<param_width_evidence::SsaUseIndex> {
        self.register_param_use_index.get_or_init(|| {
            std::rc::Rc::new(param_width_evidence::SsaUseIndex::build(&self.scalar_ssa))
        })
    }

    /// Whether the entry value of the upper lane `value` of a parameter
    /// register is consumed (see `upper_lane_value_is_consumed`).
    pub(in crate::midend::builder) fn register_upper_lane_is_consumed(
        &self,
        value: SsaValueId,
    ) -> bool {
        let index = self.ssa_use_index();
        param_width_evidence::upper_lane_value_is_consumed(
            self.pcode,
            &self.scalar_ssa,
            index,
            &self.register_param_walk_budget,
            value,
        )
    }

    /// Whether the upper 32 bits of the register read `vn`, being lowered at
    /// the current site, are consumed. See `param_width_evidence`.
    ///
    /// The answer is a pure function of the read's site and varnode, and the
    /// same read is lowered many times (speculative lowering, inlining), so it
    /// is computed once.
    fn register_read_upper_half_is_consumed(&self, vn: &Varnode) -> bool {
        let Some(site) = self.current_lowering_site else {
            return false;
        };
        let key = (site.block_idx, site.op_idx, vn.space_id, vn.offset, vn.size);
        if let Some(&known) = self.register_param_consumed_cache.borrow().get(&key) {
            return known;
        }
        let index = self.ssa_use_index();
        let consumed = param_width_evidence::upper_half_of_read_is_consumed(
            self.pcode,
            &self.scalar_ssa,
            index,
            &self.register_param_walk_budget,
            site,
            vn,
        );
        self.register_param_consumed_cache
            .borrow_mut()
            .insert(key, consumed);
        consumed
    }

    /// Fold one entry-register read into the parameter's width.
    ///
    /// A read is *evidence* of its own width when it is at most 32 bits, or
    /// when it is wider and its upper 32 bits are consumed. A wider read that
    /// is not proved to use them is no evidence at all: `lea eax, [rdi + 1]`
    /// reads all of `rdi` for an `int` parameter, and counting it retyped
    /// `int` parameters as `long long`. The parameter is as wide as the
    /// widest evidence, so a later `dil` read never narrows a parameter an
    /// `edi` read already sized. With no evidence yet the binding keeps the
    /// type it was created with (the first read's own width); the first
    /// evidence replaces it -- narrowing it too, as an `edi` read after an
    /// unproven `rdi` read always did, and replacing the unconfirmed
    /// `pointer_size` placeholder from `ensure_incoming_stack_param_binding`.
    fn refine_register_param_type_from_varnode(&mut self, param_index: usize, vn: &Varnode) {
        let read_bits = vn.size.saturating_mul(8);
        if read_bits == 0 {
            return;
        }
        let before = self
            .register_param_width_evidence
            .get(&param_index)
            .copied();
        // A read no wider than what is already proved cannot add evidence;
        // skip the SSA walk for it.
        if before.is_some_and(|known| read_bits <= known) {
            return;
        }
        if read_bits > 32 && !self.register_read_upper_half_is_consumed(vn) {
            return;
        }
        self.record_register_param_width_evidence(param_index, read_bits);
    }

    /// Record that the entry value of parameter `param_index` is observed up
    /// to `target_bits` wide, without the upper-half walk that
    /// `refine_register_param_type_from_varnode` needs for a bare wide read.
    /// The caller owns the proof: an emitted lane of the register above bit 32
    /// is such a proof, because the lane exists only as an observed value.
    pub(in crate::midend::builder) fn record_register_param_width_evidence(
        &mut self,
        param_index: usize,
        target_bits: u32,
    ) {
        let before = self
            .register_param_width_evidence
            .get(&param_index)
            .copied();
        if before.is_some_and(|known| target_bits <= known) {
            return;
        }
        self.register_param_width_undo.push(RegisterParamWidthUndo {
            param_index,
            evidence_before: before,
            ty_before: self
                .params
                .get(&param_index)
                .map(|binding| binding.ty.clone()),
        });
        self.register_param_width_evidence
            .insert(param_index, target_bits);
        let Some(binding) = self.params.get_mut(&param_index) else {
            return;
        };
        if binding.surface_type_name.is_some() {
            return;
        }
        if let NirType::Int { signed, .. } = binding.ty {
            binding.ty = NirType::Int {
                bits: target_bits,
                signed,
            };
        }
    }

    pub(in crate::midend::builder) fn classify_stack_slot_origin(
        &self,
        base: StackBase,
        offset: i64,
    ) -> NirBindingOrigin {
        let abi = self.abi_state();
        if let Some((entry_offset, size)) = self.current_load_entry_stack_access()
            && let Some(index) = abi.incoming_stack_parameter_index_of_access(entry_offset, size)
        {
            return NirBindingOrigin::ParamIndex(index);
        }
        abi.classify_stack_slot_origin(base, offset)
    }

    /// The parameter name for a *read* of an ABI register. The read is also
    /// width evidence for the parameter.
    pub(in crate::midend::builder) fn register_param(&mut self, vn: &Varnode) -> Option<String> {
        self.register_param_with_evidence(vn, true)
    }

    /// The parameter name for a *write target* in the parameter's register
    /// family. A write is not a read of the entry value, so it is no width
    /// evidence: `mov eax, ...` into the alias of an `edi`-sized parameter
    /// says nothing about how wide the incoming value is.
    pub(in crate::midend::builder) fn register_param_for_write(
        &mut self,
        vn: &Varnode,
    ) -> Option<String> {
        self.register_param_with_evidence(vn, false)
    }

    fn register_param_with_evidence(&mut self, vn: &Varnode, is_read: bool) -> Option<String> {
        if !self.options.is_64bit
            && !(self.options.calling_convention == CallingConvention::X86_32
                && self
                    .options
                    .cspec_param_offsets
                    .as_deref()
                    .is_some_and(|offsets| !offsets.is_empty()))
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
            return None;
        }
        if self.suppress_entry_register_params {
            if !is_register_space_id(vn.space_id) {
                return None;
            }
            return Some(
                self.sla_hw_name(vn.offset, vn.size)
                    .unwrap_or_else(|| "reg".to_string())
                    .to_string(),
            );
        }
        let abi = self.abi_state();
        let entry_arity = self.named_entry_param_arity();
        if is_register_varnode(vn)
            && let Some(param_index) = self.register_param_aliases.get(&vn.offset).copied()
        {
            if param_index >= entry_arity {
                return None;
            }
            let alias_name = abi.param_name(param_index);
            self.params
                .entry(param_index)
                .or_insert_with(|| PreHirBinding {
                    name: alias_name.clone(),
                    ty: type_from_size(vn.size, false),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::ParamIndex(param_index)),
                    initializer: None,
                });
            self.used_param_local_names.insert(alias_name.clone());
            if is_read {
                self.refine_register_param_type_from_varnode(param_index, vn);
            }
            return Some(alias_name);
        }
        let Some(index) = abi.param_slot_for_varnode(vn) else {
            return None;
        };
        if index >= entry_arity {
            return None;
        }
        Some(self.ensure_register_param_binding_with(vn, index, is_read))
    }

    /// Register an ABI parameter slot as a binding after an owner has proved
    /// that the slot is consumed, even when ordinary entry-use inference did
    /// not see the register in the p-code.  This is intentionally separate
    /// from `register_param`: a resolved exact callee prototype can provide
    /// the missing use evidence for an entry-owned register, but callers must
    /// establish that proof before using this helper.
    pub(in crate::midend::builder) fn ensure_register_param_binding(
        &mut self,
        vn: &Varnode,
        param_index: usize,
    ) -> String {
        self.ensure_register_param_binding_with(vn, param_index, true)
    }

    pub(in crate::midend::builder) fn ensure_register_param_binding_with(
        &mut self,
        vn: &Varnode,
        param_index: usize,
        is_read: bool,
    ) -> String {
        let abi = self.abi_state();
        debug_assert_eq!(abi.param_slot_for_varnode(vn), Some(param_index));
        let name = abi.param_name(param_index);
        // Evidence can come before the first read.
        let known_bits = self.register_param_width_evidence.get(&param_index);
        let size = known_bits.map_or(vn.size, |bits| vn.size.max(bits / 8));
        self.params
            .entry(param_index)
            .or_insert_with(|| PreHirBinding {
                name: name.clone(),
                ty: type_from_size(size, false),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(param_index)),
                initializer: None,
            });
        self.used_param_local_names.insert(name.clone());
        if is_read {
            self.refine_register_param_type_from_varnode(param_index, vn);
        }
        name
    }
}
