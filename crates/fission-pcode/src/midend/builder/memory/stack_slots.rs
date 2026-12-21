use super::*;
use fission_midend_core::ir::{
    FormatFamily, SelectionAxis, StringLiteralWidth, Utf16LiteralPrefix, narrow_string_literal,
    sanitize_c_identifier, string_literal_width, utf16_string_literal,
};
use fission_midend_core::ir::{
    SsaGuardRangePrecision, SsaMemoryRegion, SsaMemoryValueId, SsaOpSite, SsaValueDefinition,
};
use fission_pcode_ir::block_cfg::signed_const_displacement;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::midend::builder) struct ResolvedGlobalPointer {
    pub name: String,
    pub byte_offset: i64,
    pub global_size: Option<u64>,
}

/// Answers shared by the fixed-frame address walks of one scan.
///
/// Each walk cuts a path that comes back to a value it is still resolving,
/// so an answer can depend on the path that reached it. An answer whose own
/// walk met no cut does not: no value it visited was on the path, so the walk
/// would have run the same from anywhere. Only those answers are kept.
///
/// Reusing one is exact from any later path. Every value a kept walk visited
/// has a kept answer of its own, so a walk that reaches such a value takes
/// the answer and never puts the value on its path; a value that is on the
/// path therefore is not one the kept walk visited, and the walk being
/// replaced would have met no cut either.
///
/// The memo holds for as long as the builder state the walks read does not
/// change, which is one scan.
#[derive(Debug, Default)]
pub(in crate::midend::builder) struct FixedFrameWalkMemo {
    enabled: bool,
    resolved: HashMap<(VarnodeKey, LoweringSite), Option<(StackBase, i64)>>,
    origins: HashMap<(VarnodeKey, LoweringSite), Option<(StackBase, i64)>>,
    constants: HashMap<(VarnodeKey, LoweringSite), Option<i64>>,
    resolve_cuts: u64,
    origin_cuts: u64,
    /// Values and operands whose answer was computed rather than reused.
    steps: u64,
}

impl FixedFrameWalkMemo {
    /// Keeps answers for the walks of one scan.
    pub(in crate::midend::builder) fn for_one_scan() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Keeps nothing: every walk runs in full.
    pub(in crate::midend::builder) fn off() -> Self {
        Self::default()
    }

    /// How many values and operands the walks had to compute.
    #[cfg(test)]
    pub(in crate::midend::builder) fn steps(&self) -> u64 {
        self.steps
    }
}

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
    /// is fixed for the builder's lifetime, so a fork made after that reads
    /// the same index.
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
        if let Some(entry_offset) = self.current_load_entry_stack_value_offset()
            && let Some(index) = abi.incoming_stack_parameter_index_from_entry_offset(entry_offset)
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

    fn ensure_register_param_binding_with(
        &mut self,
        vn: &Varnode,
        param_index: usize,
        is_read: bool,
    ) -> String {
        let abi = self.abi_state();
        debug_assert_eq!(abi.param_slot_for_varnode(vn), Some(param_index));
        let name = abi.param_name(param_index);
        self.params
            .entry(param_index)
            .or_insert_with(|| PreHirBinding {
                name: name.clone(),
                ty: type_from_size(vn.size, false),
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
        self.try_stack_slot_lvalue(ptr, ty)
    }

    pub(in crate::midend::builder) fn try_global_lvalue(
        &self,
        op: &PcodeOp,
        ptr: &Varnode,
    ) -> Option<String> {
        if let Some(name) = self.relocation_name_for_pcode_op(op.address) {
            return Some(name);
        }
        if let Some(name) = self.resolve_relocated_pointer_symbol(ptr, 16) {
            return Some(name);
        }
        let addr = self.resolve_global_address(ptr, 16)?;
        self.options.global_names.get(&addr).cloned()
    }

    fn nir_type_byte_size(&self, ty: &NirType) -> Option<u64> {
        match ty {
            NirType::Bool => Some(1),
            NirType::Int { bits, .. } | NirType::Float { bits } => {
                (bits % 8 == 0).then(|| u64::from(*bits / 8))
            }
            NirType::Ptr(_) => Some(u64::from(self.options.pointer_size)),
            NirType::Aggregate { size, .. } => Some(u64::from(*size)),
            NirType::Vector(shape) => Some(shape.bytes() as u64),
            NirType::Unknown => None,
        }
    }

    fn global_lvalue_at_zero_offset(
        &self,
        name: String,
        global_size: Option<u64>,
        ty: NirType,
    ) -> PreHirLValue {
        // When the backing global has a known size that differs from the
        // store width (e.g. a 4-byte `str w0` into a 16-byte array), keep a
        // typed dereference of `&global` rather than assigning the whole
        // object and corrupting trailing bytes.
        if global_size.is_some_and(|size| {
            size > 0
                && self
                    .nir_type_byte_size(&ty)
                    .is_some_and(|store_bytes| store_bytes != size)
        }) {
            PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::AddressOfGlobal(name)),
                ty,
            }
        } else {
            PreHirLValue::Var(name)
        }
    }

    pub(in crate::midend::builder) fn try_global_memory_lvalue(
        &self,
        op: &PcodeOp,
        ptr: &Varnode,
        ty: NirType,
    ) -> Option<PreHirLValue> {
        if let Some(name) = self.relocation_name_for_pcode_op(op.address) {
            let global_size = self
                .resolve_global_address(ptr, 16)
                .and_then(|addr| self.options.global_sizes.get(&addr).copied());
            return Some(self.global_lvalue_at_zero_offset(name, global_size, ty));
        }
        if let Some(global) = self.resolve_relocated_pointer(ptr, 16) {
            return Some(if global.byte_offset == 0 {
                self.global_lvalue_at_zero_offset(global.name, global.global_size, ty)
            } else {
                PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::AddressOfGlobal(global.name)),
                        offset: global.byte_offset,
                    }),
                    ty,
                }
            });
        }
        let addr = self.resolve_global_address(ptr, 16)?;
        let global_size = self.options.global_sizes.get(&addr).copied();
        self.options
            .global_names
            .get(&addr)
            .cloned()
            .map(|name| self.global_lvalue_at_zero_offset(name, global_size, ty))
    }

    fn resolve_relocated_pointer_symbol(&self, ptr: &Varnode, budget: usize) -> Option<String> {
        self.resolve_relocated_pointer(ptr, budget)
            .filter(|global| global.byte_offset == 0)
            .map(|global| global.name)
    }

    pub(in crate::midend::builder) fn relocation_name_for_pcode_op(
        &self,
        address: u64,
    ) -> Option<String> {
        // PE base-relocation and MinGW pseudo-relocation use-sites may be
        // retained with an empty value when no symbol identity is available.
        // They remain useful through `contains_key` for relocation presence,
        // but an empty marker is not a valid C identifier or global pointer
        // name and must never become `AddressOfGlobal("")`.
        if let Some(name) = self.options.relocation_names.get(&address) {
            return (!name.is_empty()).then(|| sanitize_c_identifier(name));
        }
        let max_inline_reloc_delta = u64::from(self.options.pointer_size.min(4));
        self.options
            .relocation_names
            .iter()
            .filter_map(|(&reloc_addr, name)| {
                if name.is_empty() {
                    return None;
                }
                let delta = reloc_addr.checked_sub(address)?;
                (delta > 0 && delta <= max_inline_reloc_delta).then_some((delta, reloc_addr, name))
            })
            .min_by_key(|(delta, reloc_addr, _)| (*delta, *reloc_addr))
            .map(|(_, _, name)| sanitize_c_identifier(name))
    }

    fn resolve_relocated_pointer(
        &self,
        ptr: &Varnode,
        budget: usize,
    ) -> Option<ResolvedGlobalPointer> {
        if budget == 0 {
            return None;
        }
        if ptr.is_constant
            && let Some(name) = self
                .options
                .relocation_names
                .get(&ptr.offset)
                .filter(|name| !name.is_empty())
        {
            return Some(ResolvedGlobalPointer {
                name: sanitize_c_identifier(name),
                byte_offset: 0,
                global_size: self.options.global_sizes.get(&ptr.offset).copied(),
            });
        }
        let (_, op) = self.lookup_def_site(ptr)?;
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)
            }
            PcodeOpcode::Load => self.resolve_relocated_load_pointer(op, budget - 1),
            PcodeOpcode::IntAdd | PcodeOpcode::PtrSub => {
                let mut base = self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                base.byte_offset = base.byte_offset.checked_add(delta)?;
                Some(base)
            }
            PcodeOpcode::IntSub => {
                let mut base = self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                base.byte_offset = base.byte_offset.checked_sub(delta)?;
                Some(base)
            }
            PcodeOpcode::PtrAdd => {
                let mut base = self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)?;
                let index = signed_const_displacement(op.inputs.get(1)?)?;
                let scale = const_offset(op.inputs.get(2)?)?;
                let delta = index.checked_mul(scale)?;
                base.byte_offset = base.byte_offset.checked_add(delta)?;
                Some(base)
            }
            _ => {
                let addr = self.resolve_global_address(ptr, budget)?;
                let (&base_addr, name) = self
                    .options
                    .global_names
                    .iter()
                    .filter(|(base_addr, _)| **base_addr <= addr)
                    .max_by_key(|(base_addr, _)| **base_addr)?;
                let size = self
                    .options
                    .global_sizes
                    .get(&base_addr)
                    .copied()
                    .unwrap_or(0);
                let byte_offset = addr.checked_sub(base_addr)?;
                if size != 0 && byte_offset < size {
                    Some(ResolvedGlobalPointer {
                        name: name.clone(),
                        byte_offset: i64::try_from(byte_offset).ok()?,
                        global_size: Some(size),
                    })
                } else {
                    None
                }
            }
        }
    }

    pub(in crate::midend::builder) fn resolve_relocated_load_pointer(
        &self,
        op: &PcodeOp,
        budget: usize,
    ) -> Option<ResolvedGlobalPointer> {
        if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
            return None;
        }
        if let Some(name) = self.relocation_name_for_pcode_op(op.address) {
            return Some(ResolvedGlobalPointer {
                name,
                byte_offset: 0,
                global_size: None,
            });
        }
        let literal_addr = self.resolve_global_address(op.inputs.get(1)?, budget)?;
        if let Some(name) = self
            .options
            .relocation_names
            .get(&literal_addr)
            .filter(|name| !name.is_empty())
        {
            return Some(ResolvedGlobalPointer {
                name: sanitize_c_identifier(name),
                byte_offset: 0,
                global_size: None,
            });
        }
        let target_addr = self.read_pointer_from_binary(literal_addr)?;
        self.options
            .global_names
            .get(&target_addr)
            .cloned()
            .map(|name| ResolvedGlobalPointer {
                name,
                byte_offset: 0,
                global_size: self.options.global_sizes.get(&target_addr).copied(),
            })
    }

    pub(in crate::midend::builder) fn read_readonly_scalar_from_binary(
        &self,
        address: u64,
        size: u32,
    ) -> Option<u64> {
        if self.options.relocation_names.contains_key(&address)
            || self.options.global_names.contains_key(&address)
        {
            return None;
        }
        self.read_scalar_from_binary(address, size, true)
    }

    /// The string literal at `address`, spelled as the name it prints as,
    /// when the bytes there are one.
    ///
    /// Strings are scanned blindly at load time, and that scan has to keep a
    /// minimum length: across twenty test binaries a data section holds 9,120
    /// null-delimited runs of three bytes or fewer, nearly all of them halves
    /// of pointers in a jump table. Below the minimum the scan cannot tell
    /// `"ol"` from `pI`.
    ///
    /// Here it can, because the question is different: this is a constant the
    /// code itself uses, so the only candidates are addresses something
    /// actually points at. `find_substring(str, "ol")` printed as
    /// `find_substring(&local_6, 5368725504)` and `printf("%d\n", x)` as
    /// `FUN_0x140002700(5368725523, x)` -- both are two- and three-byte
    /// strings the blind scan is right to skip and this is right to read.
    ///
    /// Deliberately strict: read-only storage and printable characters all the
    /// way to a NUL terminator. The address may be inside a longer literal:
    /// compilers merge strings and reuse their NUL-terminated suffixes.
    ///
    /// The same bytes can also be UTF-16. `L"path"` is `70 00 61 00 ...`, and
    /// read a byte at a time it stops after one character: the call printed
    /// as `GetEnvironmentVariableW("p")`. A byte string of two or more
    /// characters cannot also be UTF-16 text (its first code unit would have
    /// a printable high byte, which no accepted unit has), so the UTF-16
    /// reading is only consulted when the byte reading is one character or
    /// none. It is taken when it is a whole UTF-16 string of at least two
    /// code units from the printable set the `strings` extractor reports wide
    /// text with, ended by a zero code unit (see `read_utf16le_string` for
    /// what counts as whole). A lone `70 00 00 00` stays `"p"`:
    /// the bytes cannot say which it is -- see
    /// [`Self::read_string_literal_with_width`] for when a prototype can.
    pub(in crate::midend::builder) fn read_string_literal_from_binary(
        &self,
        address: u64,
    ) -> Option<String> {
        let readings = self.string_literal_readings(address)?;
        let narrow = readings.narrow.as_ref();
        if narrow.is_some_and(|text| text.len() >= 2) {
            return narrow.map(|text| narrow_string_literal(text));
        }
        // From the bytes alone, only where `wchar_t` is 16 bits (the Windows
        // ABI), which is where UTF-16 strings are everyday data. Elsewhere a
        // run of one-character byte strings (`"A" "B"` is `41 00 42 00 00`)
        // is the likelier reading of the same bytes, and only a prototype is
        // evidence for UTF-16.
        if let Some((text, prefix)) = &readings.utf16
            && *prefix == Utf16LiteralPrefix::WideChar
            && text.chars().count() >= MIN_UTF16_UNITS_FROM_BYTES
        {
            return Some(utf16_string_literal(text, *prefix));
        }
        narrow.map(|text| narrow_string_literal(text))
    }

    /// The string literal at `address` read with characters of `width`, when
    /// the bytes there are one: what a callee whose prototype reads that
    /// width sees. Unlike [`Self::read_string_literal_from_binary`] a single
    /// UTF-16 character is accepted, since the evidence for the width comes
    /// from the prototype rather than from the bytes.
    pub(in crate::midend::builder) fn read_string_literal_with_width(
        &self,
        address: u64,
        width: StringLiteralWidth,
    ) -> Option<String> {
        let readings = self.string_literal_readings(address)?;
        match width {
            StringLiteralWidth::Narrow => readings.narrow.map(|text| narrow_string_literal(&text)),
            StringLiteralWidth::Utf16 => readings
                .utf16
                .map(|(text, prefix)| utf16_string_literal(&text, prefix)),
        }
    }

    /// Every literal this function read whose bytes are also a string of the
    /// other width, mapped to that other spelling: `";"` -> `L";"` for
    /// `3b 00 00 00`, and `L"AB"` -> `"A"` for `41 00 42 00 00 00`. Only
    /// literals read from a single address: a text read from two no longer
    /// names one set of bytes. Normalize re-spells one where a prototype
    /// reads the argument with the other width.
    pub(in crate::midend) fn string_literal_alternates(
        &self,
    ) -> std::collections::HashMap<String, String> {
        self.string_literal_addresses
            .iter()
            .filter_map(|(name, address)| {
                let other = match string_literal_width(name)? {
                    StringLiteralWidth::Narrow => StringLiteralWidth::Utf16,
                    StringLiteralWidth::Utf16 => StringLiteralWidth::Narrow,
                };
                let alternate = self.read_string_literal_with_width((*address)?, other)?;
                Some((name.clone(), alternate))
            })
            .collect()
    }

    /// Both readings of the bytes at `address`: as a byte string and as
    /// UTF-16LE (one code unit or more).
    fn string_literal_readings(&self, address: u64) -> Option<StringLiteralReadings> {
        const MAX_INLINE_STRING_LEN: usize = 512;
        let binary = self.binary?;
        let inner = binary.inner();
        let section = inner.sections.iter().find(|section| {
            let start = section.virtual_address;
            start
                .checked_add(section.file_size.min(section.virtual_size))
                .is_some_and(|end| (start..end).contains(&address))
        })?;
        // Allocated and read-only. Testing only "not writable, not executable"
        // admits a section with no permissions at all, and an ELF's
        // `.shstrtab`/`.strtab`/`.comment` are exactly that -- never mapped,
        // and every one of them reports a virtual address of zero. Any small
        // integer therefore "lands" in whichever comes first: the constant 11
        // (SIGSEGV, to `raise`) read back as `".interp"`, which is the section
        // name sitting at offset 11 of the section-name table.
        if !section.is_readable || section.is_writable || section.is_executable {
            return None;
        }
        let offset_in_section = address.checked_sub(section.virtual_address)?;
        let file_offset = section.file_offset.checked_add(offset_in_section)? as usize;
        let section_end = (section.file_offset + section.file_size) as usize;
        let data = inner.data.as_slice();
        let bytes = data.get(..section_end.min(data.len()))?;
        let narrow = read_narrow_string(bytes, file_offset, MAX_INLINE_STRING_LEN);
        // A UTF-16 string is an array of 16-bit units, aligned to 2 like any
        // `wchar_t` / `char16_t` array; an odd address is a byte string's.
        let utf16 = (binary.is_little_endian() && address % 2 == 0)
            .then(|| read_utf16le_string(bytes, file_offset, MAX_INLINE_STRING_LEN))
            .flatten()
            .map(|text| {
                // `wchar_t` is 16 bits only under the Windows ABI.
                let prefix = if inner.format.starts_with("PE") || inner.format.contains("COFF") {
                    Utf16LiteralPrefix::WideChar
                } else {
                    Utf16LiteralPrefix::Char16
                };
                (text, prefix)
            });
        Some(StringLiteralReadings { narrow, utf16 })
    }

    fn read_pointer_from_binary(&self, address: u64) -> Option<u64> {
        self.read_scalar_from_binary(address, self.options.pointer_size, false)
    }

    fn read_scalar_from_binary(
        &self,
        address: u64,
        size: u32,
        require_readonly: bool,
    ) -> Option<u64> {
        let binary = self.binary?;
        let size = size as usize;
        let section = binary.inner().sections.iter().find(|section| {
            let start = section.virtual_address;
            start
                .checked_add(section.file_size.min(section.virtual_size))
                .is_some_and(|end| (start..end).contains(&address))
        })?;
        // Same exposure as `read_string_literal_from_binary`: an unmapped section
        // reports virtual address zero, so a small constant resolves into it.
        if !section.is_readable {
            return None;
        }
        if require_readonly && section.is_writable {
            return None;
        }
        let offset_in_section = address.checked_sub(section.virtual_address)?;
        let file_offset = section.file_offset.checked_add(offset_in_section)? as usize;
        let bytes = binary.inner().data.as_slice();
        let raw = bytes.get(file_offset..file_offset.checked_add(size)?)?;
        let is_big_endian = !binary.is_little_endian();
        match size {
            1 => raw.first().copied().map(u64::from),
            2 => {
                let arr: [u8; 2] = raw.try_into().ok()?;
                Some(if is_big_endian {
                    u16::from_be_bytes(arr)
                } else {
                    u16::from_le_bytes(arr)
                } as u64)
            }
            4 => {
                let arr: [u8; 4] = raw.try_into().ok()?;
                Some(if is_big_endian {
                    u32::from_be_bytes(arr)
                } else {
                    u32::from_le_bytes(arr)
                } as u64)
            }
            8 => {
                let arr: [u8; 8] = raw.try_into().ok()?;
                Some(if is_big_endian {
                    u64::from_be_bytes(arr)
                } else {
                    u64::from_le_bytes(arr)
                })
            }
            _ => None,
        }
    }

    pub(in crate::midend::builder) fn resolve_global_address(
        &self,
        ptr: &Varnode,
        budget: usize,
    ) -> Option<u64> {
        self.resolve_global_address_at(ptr, budget, self.current_lowering_site)
    }

    /// Resolve definitions at their use sites so an in-place register update
    /// reads the prior value instead of recursively selecting itself.
    fn resolve_global_address_at(
        &self,
        ptr: &Varnode,
        budget: usize,
        use_site: Option<LoweringSite>,
    ) -> Option<u64> {
        if ptr.is_constant {
            return if ptr.offset != 0 {
                Some(ptr.offset)
            } else if ptr.constant_val >= 0 {
                Some(ptr.constant_val as u64)
            } else {
                None
            };
        }
        if budget == 0 {
            return None;
        }
        let (site, op) = self.lookup_def_site_at(ptr, use_site)?;
        let input_use_site = Some(site);
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)
            }
            PcodeOpcode::IntAdd | PcodeOpcode::PtrSub => {
                let base =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                if delta >= 0 {
                    base.checked_add(delta as u64)
                } else {
                    base.checked_sub(delta.unsigned_abs())
                }
            }
            PcodeOpcode::IntSub => {
                let base =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                if delta >= 0 {
                    base.checked_sub(delta as u64)
                } else {
                    base.checked_add(delta.unsigned_abs())
                }
            }
            PcodeOpcode::IntOr => {
                let lhs =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let rhs =
                    self.resolve_global_address_at(op.inputs.get(1)?, budget - 1, input_use_site)?;
                Some(lhs | rhs)
            }
            PcodeOpcode::IntAnd => {
                let lhs =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let rhs =
                    self.resolve_global_address_at(op.inputs.get(1)?, budget - 1, input_use_site)?;
                Some(lhs & rhs)
            }
            PcodeOpcode::IntXor => {
                let lhs =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let rhs =
                    self.resolve_global_address_at(op.inputs.get(1)?, budget - 1, input_use_site)?;
                Some(lhs ^ rhs)
            }
            PcodeOpcode::IntLeft => {
                let value =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let shift = const_offset(op.inputs.get(1)?)?;
                u32::try_from(shift)
                    .ok()
                    .map(|shift| value.checked_shl(shift).unwrap_or(0))
            }
            PcodeOpcode::IntRight => {
                let value =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let shift = const_offset(op.inputs.get(1)?)?;
                u32::try_from(shift)
                    .ok()
                    .map(|shift| value.checked_shr(shift).unwrap_or(0))
            }
            PcodeOpcode::PtrAdd => {
                let base =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let index = signed_const_displacement(op.inputs.get(1)?)?;
                let scale = const_offset(op.inputs.get(2)?)?;
                let delta = index.checked_mul(scale)?;
                if delta >= 0 {
                    base.checked_add(delta as u64)
                } else {
                    base.checked_sub(delta.unsigned_abs())
                }
            }
            _ => None,
        }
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
        self.escaped_fixed_frame_address_origins_with(&mut FixedFrameWalkMemo::for_one_scan())
    }

    /// [`Self::escaped_fixed_frame_address_origins`] with the caller's memo.
    ///
    /// Between two walks the scan runs only `&self` queries, and
    /// `with_lowering_site` puts back the site it sets, so every walk sees
    /// the same builder and one memo serves them all.
    pub(in crate::midend::builder) fn escaped_fixed_frame_address_origins_with(
        &mut self,
        memo: &mut FixedFrameWalkMemo,
    ) -> Vec<i64> {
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
                        memo,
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
                        memo,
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

    /// The two walks of the escape scan from `value`, each started with
    /// `on_path` already being resolved: what a walk meets when a path comes
    /// back to a value. Returns the frame address and the origin found.
    #[cfg(test)]
    pub(in crate::midend::builder) fn fixed_frame_walks_with_path(
        &self,
        value: &Varnode,
        use_site: LoweringSite,
        on_path: &[(Varnode, LoweringSite)],
        memo: &mut FixedFrameWalkMemo,
    ) -> (Option<(StackBase, i64)>, Option<(StackBase, i64)>) {
        let path = || -> HashSet<(VarnodeKey, LoweringSite)> {
            on_path
                .iter()
                .map(|(value, site)| (VarnodeKey::from(value), *site))
                .collect()
        };
        let address = self.resolve_fixed_frame_stack_address_in(value, use_site, &mut path(), memo);
        let origin =
            self.fixed_frame_address_origin_of_value_at(value, use_site, &mut path(), memo);
        (address, origin)
    }

    fn fixed_frame_address_origin_of_value_at(
        &self,
        value: &Varnode,
        use_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
        memo: &mut FixedFrameWalkMemo,
    ) -> Option<(StackBase, i64)> {
        if let Some(address) = self.resolve_fixed_frame_stack_address_in(
            value,
            use_site,
            &mut HashSet::default(),
            memo,
        ) {
            return Some(address);
        }

        let visit_key = (VarnodeKey::from(value), use_site);
        if visiting.contains(&visit_key) {
            memo.origin_cuts += 1;
            return None;
        }
        if let Some(known) = memo.origins.get(&visit_key) {
            return *known;
        }
        memo.steps += 1;
        let cuts_before = memo.origin_cuts;
        visiting.insert(visit_key.clone());
        let resolved = self
            .lookup_def_site_at(value, Some(use_site))
            .and_then(|(def_site, op)| {
                self.fixed_frame_address_origin_of_operation_at(op, def_site, visiting, memo)
            });
        visiting.remove(&visit_key);
        if memo.enabled && memo.origin_cuts == cuts_before {
            memo.origins.insert(visit_key, resolved);
        }
        resolved
    }

    fn fixed_frame_address_origin_of_operation_at(
        &self,
        op: &PcodeOp,
        site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
        memo: &mut FixedFrameWalkMemo,
    ) -> Option<(StackBase, i64)> {
        if let Some(address) =
            self.resolve_fixed_frame_stack_address_of_op_in(op, site, &mut HashSet::default(), memo)
        {
            return Some(address);
        }

        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.fixed_frame_address_origin_of_value_at(
                    op.inputs.first()?,
                    site,
                    visiting,
                    memo,
                )
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub => {
                let mut origin = None;
                for input in &op.inputs {
                    let Some(candidate) =
                        self.fixed_frame_address_origin_of_value_at(input, site, visiting, memo)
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

    fn fixed_frame_address_for_op(&self, op: &PcodeOp) -> Option<PreHirExpr> {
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
        self.resolve_fixed_frame_stack_address_in(
            ptr,
            use_site,
            visiting,
            &mut FixedFrameWalkMemo::off(),
        )
    }

    fn resolve_fixed_frame_stack_address_in(
        &self,
        ptr: &Varnode,
        use_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
        memo: &mut FixedFrameWalkMemo,
    ) -> Option<(StackBase, i64)> {
        if let Some(name) = self.stack_pointer_register_name(ptr) {
            match name.as_str() {
                "rsp" | "esp" | "sp" => {
                    let offset = self.rsp_frame_coordinate_table.as_ref()?.get(&use_site)?;
                    return Some((StackBase::Rsp, *offset));
                }
                "rbp" | "ebp" | "fp" if self.frame_pointer_holds_frame => {
                    return Some((StackBase::Rbp, self.rbp_frame_bias));
                }
                _ => {}
            }
        }

        let visit_key = (VarnodeKey::from(ptr), use_site);
        if visiting.contains(&visit_key) {
            memo.resolve_cuts += 1;
            return None;
        }
        if let Some(known) = memo.resolved.get(&visit_key) {
            return *known;
        }
        memo.steps += 1;
        let Some((def_site, op)) = self.lookup_def_site_at(ptr, Some(use_site)) else {
            if memo.enabled {
                memo.resolved.insert(visit_key, None);
            }
            return None;
        };
        let cuts_before = memo.resolve_cuts;
        visiting.insert(visit_key.clone());
        let resolved =
            self.resolve_fixed_frame_stack_address_of_op_in(op, def_site, visiting, memo);
        visiting.remove(&visit_key);
        if memo.enabled && memo.resolve_cuts == cuts_before {
            memo.resolved.insert(visit_key, resolved);
        }
        resolved
    }

    fn resolve_fixed_frame_stack_address_of_op_at(
        &self,
        op: &PcodeOp,
        op_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
    ) -> Option<(StackBase, i64)> {
        self.resolve_fixed_frame_stack_address_of_op_in(
            op,
            op_site,
            visiting,
            &mut FixedFrameWalkMemo::off(),
        )
    }

    fn resolve_fixed_frame_stack_address_of_op_in(
        &self,
        op: &PcodeOp,
        op_site: LoweringSite,
        visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
        memo: &mut FixedFrameWalkMemo,
    ) -> Option<(StackBase, i64)> {
        let resolve_input = |index: usize,
                             visiting: &mut HashSet<(VarnodeKey, LoweringSite)>,
                             memo: &mut FixedFrameWalkMemo| {
            self.resolve_fixed_frame_stack_address_in(
                op.inputs.get(index)?,
                op_site,
                visiting,
                memo,
            )
        };
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                resolve_input(0, visiting, memo)
            }
            PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) = resolve_input(0, visiting, memo) {
                    self.fixed_frame_constant_operand(&op.inputs[1], op_site, memo)
                        .and_then(|delta| offset.checked_add(delta).map(|value| (base, value)))
                } else if let Some((base, offset)) = resolve_input(1, visiting, memo) {
                    self.fixed_frame_constant_operand(&op.inputs[0], op_site, memo)
                        .and_then(|delta| offset.checked_add(delta).map(|value| (base, value)))
                } else {
                    None
                }
            }
            PcodeOpcode::IntSub => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) = resolve_input(0, visiting, memo) {
                    self.fixed_frame_constant_operand(&op.inputs[1], op_site, memo)
                        .and_then(|delta| offset.checked_sub(delta).map(|value| (base, value)))
                } else {
                    None
                }
            }
            PcodeOpcode::PtrSub => {
                if op.inputs.len() < 2 {
                    None
                } else if let Some((base, offset)) = resolve_input(0, visiting, memo) {
                    self.fixed_frame_constant_operand(&op.inputs[1], op_site, memo)
                        .and_then(|delta| offset.checked_add(delta).map(|value| (base, value)))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// A constant displacement operand of a fixed-frame address computation.
    ///
    /// The copy chain it walks starts from nothing but the operand and its
    /// site, so the answer is kept per operand for the scan.
    fn fixed_frame_constant_operand(
        &self,
        operand: &Varnode,
        site: LoweringSite,
        memo: &mut FixedFrameWalkMemo,
    ) -> Option<i64> {
        if operand.is_constant || !memo.enabled {
            return self.resolve_constant_operand_at(operand, Some(site), &mut HashSet::default());
        }
        let key = (VarnodeKey::from(operand), site);
        if let Some(known) = memo.constants.get(&key) {
            return *known;
        }
        memo.steps += 1;
        let value = self.resolve_constant_operand_at(operand, Some(site), &mut HashSet::default());
        memo.constants.insert(key, value);
        value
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
    fn rsp_register_space_offset_at(&self, site: Option<LoweringSite>) -> Option<i64> {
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
            && let Some(name) = crate::arch::x86::unique_x86_register_name(ptr.offset, ptr.size)
        {
            return match name {
                "rsp" | "esp" => self
                    .rsp_register_space_offset_at(use_site)
                    .map(|offset| (StackBase::Rsp, offset)),
                "rbp" | "ebp" if self.frame_pointer_holds_frame => Some((StackBase::Rbp, 0)),
                _ => None,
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
    fn resolve_stack_address_of_op(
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

    /// Resolves a pointer to a byte offset from the x86 `FS_OFFSET`/
    /// `GS_OFFSET` pseudo-register -- the Windows Thread Environment
    /// Block (TEB) segment base (`fs:` on 32-bit, `gs:` on 64-bit) --
    /// when it's computed as `(FS_OFFSET|GS_OFFSET) + K` for a compile-
    /// time-constant `K`, mirroring `resolve_stack_address_inner`'s own
    /// recursive `Copy`/`Cast`/`IntZExt`/`IntSExt`/`IntAdd`/`PtrAdd`
    /// structure. The register model selects the Windows ABI's exact
    /// segment base, and the target must support that storage contract.
    pub(in crate::midend::builder) fn resolve_teb_field_offset(
        &self,
        ptr: &Varnode,
    ) -> Option<i64> {
        if self.options.target_profile().format_family != FormatFamily::Pe {
            return None;
        }
        self.resolve_teb_field_offset_inner(ptr, &mut HashSet::default())
    }

    /// [`resolve_teb_field_offset`] plus [`teb_field_name`]'s lookup, for
    /// the direct "does this pointer resolve to a *known, named* TEB
    /// field" query the `Load`-lowering path needs. Returns the name
    /// wrapped in a `Cast` to the field's real type -- a bare, type-less
    /// `PreHirExpr::Var` (matching the untyped `DAT_XXXXXXXX` convention)
    /// left downstream return-type inference with nothing to work with
    /// (`undefined is_debugged(void)` on a real fixture); registering a
    /// full `self.temps`/`self.locals` binding instead (mirroring how a
    /// stack slot's `Var` is backed by one) was tried and rejected -- it
    /// makes the renderer treat the name as a genuine local needing a
    /// declaration + initializer, which it isn't (there's no assigning
    /// `PreHirStmt` for it anywhere in the body, since it's a read from a
    /// fixed location, not a computed value), producing a *worse*,
    /// uninitialized-looking declaration. A `Cast` gives the use site a
    /// real type without implying local storage that needs to exist.
    pub(in crate::midend::builder) fn try_teb_field_var(
        &self,
        ptr: &Varnode,
    ) -> Option<PreHirExpr> {
        let offset = self.resolve_teb_field_offset(ptr)?;
        let (name, is_pointer) = teb_field_name(offset, self.options.is_64bit)?;
        let ty = if is_pointer {
            type_from_size(self.options.pointer_size, false)
        } else {
            type_from_size(4, false)
        };
        Some(PreHirExpr::Cast {
            ty,
            expr: Box::new(PreHirExpr::Var(name.to_string())),
        })
    }

    fn resolve_teb_field_offset_inner(
        &self,
        ptr: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<i64> {
        if self.register_namer().is_windows_teb_base(ptr) {
            return Some(0);
        }

        let key = VarnodeKey::from(ptr);
        if !visiting.insert(key.clone()) {
            return None;
        }
        let resolved = match self.lookup_def_site(ptr).map(|(_, op)| op) {
            Some(op) => match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt => {
                    self.resolve_teb_field_offset_inner(&op.inputs[0], visiting)
                }
                PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => {
                    if op.inputs.len() < 2 {
                        None
                    } else if let Some(offset) =
                        self.resolve_teb_field_offset_inner(&op.inputs[0], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[1])
                            .map(|delta| offset + delta)
                    } else if let Some(offset) =
                        self.resolve_teb_field_offset_inner(&op.inputs[1], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[0])
                            .map(|delta| offset + delta)
                    } else {
                        None
                    }
                }
                _ => None,
            },
            None => None,
        };
        visiting.remove(&key);
        resolved
    }

    /// Second hop past [`resolve_teb_field_offset`]/[`try_teb_field_var`]:
    /// the classic anti-debug check doesn't stop at
    /// `TEB.ProcessEnvironmentBlock` -- it dereferences that pointer and
    /// reads `PEB.BeingDebugged` two bytes in. Recognizes a pointer built
    /// as `Load(teb_ProcessEnvironmentBlock_address) + K` for a compile-
    /// time-constant `K`, i.e. the *value* loaded from the TEB field
    /// (not its address) used as a base for further arithmetic. Reuses
    /// [`resolve_teb_field_offset_inner`] to identify the inner `Load`'s
    /// address as specifically the `ProcessEnvironmentBlock` field
    /// (rather than some other pointer-typed TEB field) so this doesn't
    /// misfire on arithmetic over `teb_StackBase`/`teb_Self`/etc, which
    /// have no well-known fields of their own worth naming here.
    pub(in crate::midend::builder) fn resolve_peb_field_offset(
        &self,
        ptr: &Varnode,
    ) -> Option<i64> {
        if self.options.target_profile().format_family != FormatFamily::Pe {
            return None;
        }
        self.resolve_peb_field_offset_inner(ptr, &mut HashSet::default())
    }

    /// [`resolve_peb_field_offset`] plus [`peb_field_name`]'s lookup,
    /// mirroring [`try_teb_field_var`]'s `Cast`-wrapping approach (same
    /// rationale: a real type at the use site without implying a local
    /// declaration that doesn't exist).
    pub(in crate::midend::builder) fn try_peb_field_var(
        &self,
        ptr: &Varnode,
    ) -> Option<PreHirExpr> {
        let offset = self.resolve_peb_field_offset(ptr)?;
        let (name, is_pointer) = peb_field_name(offset)?;
        let ty = if is_pointer {
            type_from_size(self.options.pointer_size, false)
        } else {
            type_from_size(1, false)
        };
        Some(PreHirExpr::Cast {
            ty,
            expr: Box::new(PreHirExpr::Var(name.to_string())),
        })
    }

    fn resolve_peb_field_offset_inner(
        &self,
        ptr: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<i64> {
        let key = VarnodeKey::from(ptr);
        if !visiting.insert(key.clone()) {
            return None;
        }
        let resolved = match self.lookup_def_site(ptr).map(|(_, op)| op) {
            Some(op) => match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt => {
                    self.resolve_peb_field_offset_inner(&op.inputs[0], visiting)
                }
                PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => {
                    if op.inputs.len() < 2 {
                        None
                    } else if let Some(offset) =
                        self.resolve_peb_field_offset_inner(&op.inputs[0], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[1])
                            .map(|delta| offset + delta)
                    } else if let Some(offset) =
                        self.resolve_peb_field_offset_inner(&op.inputs[1], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[0])
                            .map(|delta| offset + delta)
                    } else {
                        None
                    }
                }
                PcodeOpcode::Load if op.inputs.len() >= 2 => {
                    let teb_offset = self
                        .resolve_teb_field_offset_inner(&op.inputs[1], &mut HashSet::default())?;
                    let (name, _) = teb_field_name(teb_offset, self.options.is_64bit)?;
                    if name == "teb_ProcessEnvironmentBlock" {
                        Some(0)
                    } else {
                        None
                    }
                }
                _ => None,
            },
            None => None,
        };
        visiting.remove(&key);
        resolved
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
    fn resolve_constant_operand(&self, vn: &Varnode) -> Option<i64> {
        self.resolve_constant_operand_at(vn, self.current_lowering_site, &mut HashSet::default())
    }

    fn resolve_constant_operand_at(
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
        if !self.output_is_used_as_a_value(op)
            || (self.lowering_memory_pointer && self.stack_frame_backing.is_none())
            || !matches!(
                op.opcode,
                PcodeOpcode::IntAdd
                    | PcodeOpcode::IntSub
                    | PcodeOpcode::PtrAdd
                    | PcodeOpcode::PtrSub
            )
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

/// Name for a well-known Windows TEB field at the given `FS_OFFSET`/
/// `GS_OFFSET`-relative byte offset, if any -- `None` for anything else
/// (still renders as a plain, correct `PreHirExpr::Load`, just without a
/// descriptive name; this table isn't meant to be exhaustive, only to
/// cover the handful of fields that come up often enough in practice to
/// be worth naming, especially the classic `PEB.BeingDebugged` anti-debug
/// check chain: `TEB.ProcessEnvironmentBlock` then `+0x2`). Offsets are
/// part of the stable, publicly-documented (if unofficial) portion of the
/// TEB/TIB layout that hasn't changed across Windows versions; x86 and
/// x64 have different offsets for the same field throughout, purely from
/// every preceding pointer-sized field differing in size.
fn teb_field_name(offset: i64, is_64bit: bool) -> Option<(&'static str, bool)> {
    // (name, is_pointer) -- `is_pointer` picks the `Cast` type
    // `try_teb_field_var` wraps the name in: most TEB fields worth
    // naming are themselves pointers (`ExceptionList`,
    // `StackBase`/`StackLimit`, `Self`, `ThreadLocalStoragePointer`,
    // `ProcessEnvironmentBlock`); `ClientId`'s two fields are `HANDLE`s
    // (pointer-sized but not really pointers) and `LastErrorValue` is a
    // plain `DWORD` -- both rendered as a 4-byte unsigned int rather than
    // a pointer type.
    Some(if is_64bit {
        match offset {
            0x00 => ("teb_ExceptionList", true),
            0x08 => ("teb_StackBase", true),
            0x10 => ("teb_StackLimit", true),
            0x30 => ("teb_Self", true),
            0x40 => ("teb_ClientId_ProcessId", false),
            0x48 => ("teb_ClientId_ThreadId", false),
            0x58 => ("teb_ThreadLocalStoragePointer", true),
            0x60 => ("teb_ProcessEnvironmentBlock", true),
            0x68 => ("teb_LastErrorValue", false),
            _ => return None,
        }
    } else {
        match offset {
            0x00 => ("teb_ExceptionList", true),
            0x04 => ("teb_StackBase", true),
            0x08 => ("teb_StackLimit", true),
            0x18 => ("teb_Self", true),
            0x20 => ("teb_ClientId_ProcessId", false),
            0x24 => ("teb_ClientId_ThreadId", false),
            0x2c => ("teb_ThreadLocalStoragePointer", true),
            0x30 => ("teb_ProcessEnvironmentBlock", true),
            0x34 => ("teb_LastErrorValue", false),
            _ => return None,
        }
    })
}

/// Name for a well-known field of the Process Environment Block (PEB),
/// reached via `TEB.ProcessEnvironmentBlock` (see [`teb_field_name`]), at
/// the given byte offset -- currently just `BeingDebugged`, the field the
/// classic `fs:/gs: -> TEB.ProcessEnvironmentBlock -> PEB+0x2` anti-debug
/// check chain reads. Unlike [`teb_field_name`], the offset is the same
/// on x86 and x64: `InheritedAddressSpace` and `ReadImageFileExecOptions`
/// are both single bytes at offsets 0x0/0x1 ahead of it, and neither
/// field's size depends on pointer width.
fn peb_field_name(offset: i64) -> Option<(&'static str, bool)> {
    match offset {
        0x02 => Some(("peb_BeingDebugged", false)),
        _ => None,
    }
}

fn parse_stack_immediate(text: &str) -> Option<i64> {
    if let Some(hex) = text.strip_prefix("0X") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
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
fn stack_slot_byte_size(ty: &NirType) -> Option<u32> {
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
fn is_slot_param_name(name: &str) -> bool {
    name.strip_prefix("param_")
        .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|rest| rest.parse::<u32>().ok())
        .is_some_and(|n| (1..=MAX_RESERVED_SLOT_PARAM_INDEX).contains(&n))
}

#[cfg(test)]
mod thread_context_tests {
    use super::*;
    use crate::pcode::PcodeFunction;

    #[test]
    fn teb_fields_require_the_windows_segment_base() {
        let pcode = PcodeFunction { blocks: vec![] };
        for (format, abi, size, expected) in [
            ("ELF64", CallingConvention::SystemVAmd64, 8, [false, false]),
            ("ELF32", CallingConvention::X86_32, 4, [false, false]),
            ("PE", CallingConvention::WindowsX64, 8, [false, true]),
            ("PE", CallingConvention::X86_32, 4, [true, false]),
        ] {
            let fs = 0x110;
            let gs = fs + u64::from(size);
            let options = NirRenderOptions {
                format: format.into(),
                calling_convention: abi,
                pointer_size: size,
                is_64bit: size == 8,
                sla_register_map: Some(
                    [
                        ((fs, size), "FS_OFFSET".into()),
                        ((gs, size), "GS_OFFSET".into()),
                    ]
                    .into_iter()
                    .collect(),
                ),
                ..NirRenderOptions::default()
            };
            let builder = PreviewBuilder::new(&pcode, &options, None);
            let actual = [fs, gs].map(|offset| {
                builder
                    .try_teb_field_var(&Varnode {
                        space_id: fission_pcode_ir::space::REGISTER_SPACE_ID,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    })
                    .is_some()
            });
            assert_eq!(actual, expected, "{format} / {abi:?}");
        }
    }
}

#[cfg(test)]
mod slot_param_name_tests {
    use super::is_slot_param_name;

    #[test]
    fn only_decimal_param_names_are_slot_indexed() {
        assert!(is_slot_param_name("param_10"));
        assert!(is_slot_param_name("param_1"));
        assert!(!is_slot_param_name("param_18"));
        assert!(!is_slot_param_name("param_0"));
        assert!(!is_slot_param_name("param_1c"));
        assert!(!is_slot_param_name("param_10_3"));
        assert!(!is_slot_param_name("param_"));
        assert!(!is_slot_param_name("local_10"));
    }

    /// The builder, not just the helper: a stack slot local at hex offset
    /// 0x10 (`rbp+0x10`, no parameter classification) must never be named
    /// `param_10`, which is the tenth parameter's name. Without the
    /// reservation both exist in one function and the body redeclares it.
    #[test]
    fn builder_never_names_a_slot_local_after_a_slot_indexed_param() {
        use crate::midend::builder::*;
        use crate::pcode::PcodeFunction;
        let pcode = PcodeFunction { blocks: vec![] };
        let options = NirRenderOptions::default();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let (name, _) = builder
            .ensure_stack_slot_binding(StackBase::Rbp, 0x10, NirType::Unknown)
            .expect("slot binding");
        assert_ne!(name, "param_10", "slot local took a parameter's name");
        assert!(name.starts_with("param_10_"), "unexpected name {name}");
    }
}

/// The NUL-terminated byte string starting at `start`: printable ASCII (and
/// tab/newline/return) up to a terminator within `max_len` bytes. `start` may
/// point into a longer literal when the suffix is independently NUL-terminated.
fn read_narrow_string(bytes: &[u8], start: usize, max_len: usize) -> Option<String> {
    let limit = bytes.len().min(start.saturating_add(max_len));
    let mut end = start;
    while end < limit {
        match bytes[end] {
            0 => break,
            byte if matches!(byte, 0x09 | 0x0a | 0x0d) || (0x20..0x7f).contains(&byte) => end += 1,
            _ => return None,
        }
    }
    if end == start || bytes.get(end) != Some(&0) {
        return None;
    }
    std::str::from_utf8(&bytes[start..end])
        .ok()
        .map(str::to_string)
}

/// Code units a UTF-16 reading needs before the bytes alone make it the
/// literal: the `strings` extractor's minimum for wide text.
const MIN_UTF16_UNITS_FROM_BYTES: usize = 2;

/// The two ways the bytes at one address can be a string.
struct StringLiteralReadings {
    narrow: Option<String>,
    utf16: Option<(String, Utf16LiteralPrefix)>,
}

/// A UTF-16 code unit of text: printable ASCII, Latin-1 or Latin Extended-A,
/// the set the `strings` extractor accepts for wide text
/// (`fission_static::analysis::strings`). Every such unit has a high byte of
/// 0 or 1, so a pair of printable ASCII bytes is never one.
fn is_utf16_text_unit(unit: u16) -> bool {
    matches!(unit, 0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0xa0..=0x17f)
}

/// The UTF-16LE string starting at `start`: text code units
/// ([`is_utf16_text_unit`]) ended by a zero code unit within `max_units`.
/// At least one unit must be ASCII. One unit is enough here; how many make
/// the bytes alone sufficient evidence is the caller's
/// [`MIN_UTF16_UNITS_FROM_BYTES`].
///
/// It must also be a whole string, not the tail of a longer one, and the
/// byte before it has to be zero either way. A string after a UTF-16 one
/// follows its zero code unit. One after a byte string follows that string's
/// NUL with no padding, so the code unit straddling the boundary is text
/// (`... 'W' 00 | 'U' 00 'S' 00 ...`, `L"USER32.DLL"` right after
/// `"...ExW"`). The two differ further back: a tail of `L"xpath"` reaches the
/// zero unit before `x` through text units only, while the units before a
/// byte string's last character pair printable ASCII bytes, which are never
/// text units.
fn read_utf16le_string(bytes: &[u8], start: usize, max_units: usize) -> Option<String> {
    const MIN_UNITS: usize = 1;
    let unit_at = |offset: usize| -> Option<u16> {
        let pair = bytes.get(offset..offset.checked_add(2)?)?;
        Some(u16::from_le_bytes([pair[0], pair[1]]))
    };
    if bytes.get(start.checked_sub(1)?) != Some(&0) {
        return None;
    }
    let mut cursor = start;
    for walked in 0..=max_units {
        let Some(unit) = cursor.checked_sub(2).and_then(unit_at) else {
            break;
        };
        if unit == 0 {
            if walked == 0 {
                break;
            }
            return None;
        }
        if !is_utf16_text_unit(unit) {
            break;
        }
        cursor -= 2;
    }
    let mut units = Vec::new();
    loop {
        let unit = unit_at(start + 2 * units.len())?;
        if unit == 0 {
            break;
        }
        if units.len() == max_units || !is_utf16_text_unit(unit) {
            return None;
        }
        units.push(unit);
    }
    // Text has an ASCII character somewhere. A run of only Latin-1 and
    // Latin Extended-A units is what byte data reads as -- `01 01 01 01` is
    // `U+0101 U+0101` -- and a table of small integers became
    // `L"\u{101}\u{101}\u{101}\u{101}\u{101}"` without this.
    if units.len() < MIN_UNITS || !units.iter().any(|&unit| unit < 0x80) {
        return None;
    }
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod incoming_stack_param_bounds_tests {
    use super::*;

    #[test]
    fn large_aligned_frame_access_does_not_allocate_formal_parameter_holes() {
        let pcode = PcodeFunction { blocks: vec![] };
        let options = MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            calling_convention: CallingConvention::X86_32,
            ..Default::default()
        };
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.entry_frame_pointer_established = true;
        let ty = type_from_size(4, false);
        let offset = 0x1_0008;
        let binding = builder.ensure_stack_slot_binding(StackBase::Rbp, offset, ty);
        assert!(binding.is_some());
        assert!(builder.params.is_empty());
        assert!(builder.locals.contains_key(&offset));
    }
}

#[cfg(test)]
mod signed_global_displacement_tests {
    use super::*;

    fn resolve_global(opcode: PcodeOpcode, inputs: Vec<Varnode>) -> Option<u64> {
        let target = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x1000,
                    output: Some(target.clone()),
                    inputs,
                    asm_mnemonic: None,
                }],
            }],
        };
        let options = MlilPreviewOptions::default();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        builder.resolve_global_address(&target, 16)
    }

    #[test]
    fn global_address_arithmetic_sign_extends_width_four_offsets() {
        let base = Varnode::constant(0x4000_0000, 4);
        let negative = Varnode::constant(0xffff_fbd4, 4);
        assert_eq!(
            resolve_global(PcodeOpcode::IntAdd, vec![base.clone(), negative.clone()]),
            Some(0x3fff_fbd4)
        );
        assert_eq!(
            resolve_global(PcodeOpcode::IntSub, vec![base.clone(), negative]),
            Some(0x4000_042c)
        );
        assert_eq!(
            resolve_global(
                PcodeOpcode::PtrAdd,
                vec![base, Varnode::constant(-1, 4), Varnode::constant(4, 4)],
            ),
            Some(0x3fff_fffc)
        );
    }

    #[test]
    fn relocated_pointer_retains_negative_width_four_byte_offset() {
        let base = 0x0040_1000_u64;
        let target = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let pcode = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x1000,
                    output: Some(target.clone()),
                    inputs: vec![
                        Varnode::constant(base as i64, 4),
                        Varnode::constant(0xffff_fbd4, 4),
                    ],
                    asm_mnemonic: None,
                }],
            }],
        };
        let mut options = MlilPreviewOptions::default();
        options
            .relocation_names
            .insert(base, "global_object".to_string());
        let builder = PreviewBuilder::new(&pcode, &options, None);

        assert_eq!(
            builder.resolve_relocated_pointer(&target, 16),
            Some(ResolvedGlobalPointer {
                name: "global_object".to_string(),
                byte_offset: -0x42c,
                global_size: None,
            })
        );
    }

    #[test]
    fn relocated_pointer_signed_displacements_cover_sub_and_scaled_add() {
        fn resolve(opcode: PcodeOpcode, inputs: Vec<Varnode>, base: u64) -> Option<i64> {
            let target = Varnode {
                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                offset: 0x100,
                size: 4,
                is_constant: false,
                constant_val: 0,
            };
            let pcode = PcodeFunction {
                blocks: vec![crate::pcode::PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: Vec::new(),
                    ops: vec![PcodeOp {
                        seq_num: 0,
                        opcode,
                        address: 0x1000,
                        output: Some(target.clone()),
                        inputs,
                        asm_mnemonic: None,
                    }],
                }],
            };
            let mut options = MlilPreviewOptions::default();
            options
                .relocation_names
                .insert(base, "global_object".to_string());
            let builder = PreviewBuilder::new(&pcode, &options, None);
            builder
                .resolve_relocated_pointer(&target, 16)
                .map(|pointer| pointer.byte_offset)
        }

        let base = 0x0040_1000_u64;
        let negative = Varnode::constant(0xffff_fbd4, 4);
        assert_eq!(
            resolve(
                PcodeOpcode::IntSub,
                vec![Varnode::constant(base as i64, 4), negative.clone()],
                base,
            ),
            Some(0x42c)
        );
        assert_eq!(
            resolve(
                PcodeOpcode::PtrSub,
                vec![Varnode::constant(base as i64, 4), negative],
                base,
            ),
            Some(-0x42c)
        );
        assert_eq!(
            resolve(
                PcodeOpcode::PtrAdd,
                vec![
                    Varnode::constant(base as i64, 4),
                    Varnode::constant(-1, 4),
                    Varnode::constant(16, 4),
                ],
                base,
            ),
            Some(-16)
        );
    }

    #[test]
    fn global_ptr_sub_sign_extends_width_four_negative_displacement() {
        assert_eq!(
            resolve_global(
                PcodeOpcode::PtrSub,
                vec![
                    Varnode::constant(0x4000_0000, 4),
                    Varnode::constant(0xffff_fbd4, 4),
                ],
            ),
            Some(0x3fff_fbd4)
        );
    }
}
