use super::lower_expr::constant_value;
use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn register_key_covers(
        candidate: &VarnodeKey,
        requested: &VarnodeKey,
    ) -> bool {
        if candidate.is_constant
            || requested.is_constant
            || candidate.space_id != requested.space_id
            || !is_register_space_id(candidate.space_id)
            || candidate.size < requested.size
        {
            return false;
        }
        let candidate_start = candidate.offset;
        let requested_start = requested.offset;
        let Some(candidate_end) = candidate_start.checked_add(u64::from(candidate.size)) else {
            return false;
        };
        let Some(requested_end) = requested_start.checked_add(u64::from(requested.size)) else {
            return false;
        };
        candidate_start <= requested_start && candidate_end >= requested_end
    }

    pub(in crate::midend::builder) fn register_key_zero_extends(
        &self,
        candidate: &VarnodeKey,
        requested: &VarnodeKey,
    ) -> bool {
        self.options.is_64bit
            && !candidate.is_constant
            && !requested.is_constant
            && candidate.space_id == requested.space_id
            && is_register_space_id(candidate.space_id)
            && candidate.offset == requested.offset
            && candidate.size == 4
            && requested.size == 8
            && self
                .register_namer()
                .hw_name_at(candidate.offset, candidate.size)
                .is_some()
    }

    pub(in crate::midend::builder) fn register_key_cross_space_covers(
        &self,
        candidate: &VarnodeKey,
        requested: &VarnodeKey,
    ) -> bool {
        if !self.options.is_64bit
            || candidate.is_constant
            || requested.is_constant
            || candidate.space_id == requested.space_id
            || candidate.size < requested.size
        {
            return false;
        }
        let Some(candidate_family) = self.gpr_family_index_for_key(candidate) else {
            return false;
        };
        self.gpr_family_index_for_key(requested) == Some(candidate_family)
    }

    pub(in crate::midend::builder) fn register_key_cross_space_zero_extends(
        &self,
        candidate: &VarnodeKey,
        requested: &VarnodeKey,
    ) -> bool {
        if !self.options.is_64bit
            || candidate.is_constant
            || requested.is_constant
            || candidate.space_id == requested.space_id
            || candidate.size != 4
            || requested.size != 8
        {
            return false;
        }
        let Some(candidate_family) = self.gpr_family_index_for_key(candidate) else {
            return false;
        };
        self.gpr_family_index_for_key(requested) == Some(candidate_family)
    }

    pub(in crate::midend::builder) fn gpr_family_index_for_key(
        &self,
        key: &VarnodeKey,
    ) -> Option<usize> {
        if key.is_constant {
            return None;
        }
        if let Some(cached) = self.gpr_family_cache.borrow().get(key).copied() {
            return cached;
        }
        let answer = self.gpr_family_index_for_key_uncached(key);
        self.gpr_family_cache
            .borrow_mut()
            .insert(key.clone(), answer);
        answer
    }

    /// The answer itself. `gpr_family_index_at` allocates a `String` for the
    /// register's hardware name before looking it up, and expression lowering
    /// asks this per operand, so the caller above remembers it per key.
    fn gpr_family_index_for_key_uncached(&self, key: &VarnodeKey) -> Option<usize> {
        if is_register_space_id(key.space_id) {
            return self
                .register_namer()
                .gpr_family_index_at(key.offset, key.size);
        }
        if is_unique_space_id(key.space_id) {
            let name = self
                .register_namer()
                .x86_unique_register_name(key.offset, key.size)?;
            return crate::arch::x86::x86_gpr_family_index(name);
        }
        None
    }

    pub(in crate::midend::builder) fn varnode_covers(
        candidate: &Varnode,
        requested: &Varnode,
    ) -> bool {
        let candidate_key = VarnodeKey::from(candidate);
        let requested_key = VarnodeKey::from(requested);
        Self::register_key_covers(&candidate_key, &requested_key)
            || Self::unique_key_covers(&candidate_key, &requested_key)
    }

    pub(super) fn unique_key_covers(candidate: &VarnodeKey, requested: &VarnodeKey) -> bool {
        if candidate.is_constant
            || requested.is_constant
            || !is_unique_space_id(candidate.space_id)
            || !is_unique_space_id(requested.space_id)
            || candidate.space_id != requested.space_id
            || candidate.size < requested.size
        {
            return false;
        }
        let candidate_start = candidate.offset;
        let requested_start = requested.offset;
        let Some(candidate_end) = candidate_start.checked_add(u64::from(candidate.size)) else {
            return false;
        };
        let Some(requested_end) = requested_start.checked_add(u64::from(requested.size)) else {
            return false;
        };
        candidate_start <= requested_start && candidate_end >= requested_end
    }

    pub(in crate::midend::builder) fn varnode_aliases_value(
        &self,
        candidate: &Varnode,
        requested: &Varnode,
    ) -> bool {
        if candidate.is_constant || requested.is_constant {
            return false;
        }
        let candidate_key = VarnodeKey::from(candidate);
        let requested_key = VarnodeKey::from(requested);
        if candidate.space_id == requested.space_id {
            return Self::register_key_covers(&candidate_key, &requested_key)
                || Self::unique_key_covers(&candidate_key, &requested_key)
                || self.register_key_zero_extends(&candidate_key, &requested_key);
        }
        if !self.options.is_64bit
            || (candidate.size < requested.size && !(candidate.size == 4 && requested.size == 8))
        {
            return false;
        }
        let Some(candidate_family) = self.gpr_family_index_for_key(&candidate_key) else {
            return false;
        };
        self.gpr_family_index_for_key(&requested_key) == Some(candidate_family)
    }

    pub(super) fn project_alias_def_expr(
        &self,
        requested: &Varnode,
        op: &PcodeOp,
        expr: PreHirExpr,
    ) -> PreHirExpr {
        let Some(output) = op.output.as_ref() else {
            return expr;
        };
        let output_key = VarnodeKey::from(output);
        let requested_key = VarnodeKey::from(requested);
        if output_key == requested_key {
            return expr;
        }
        if self.register_key_zero_extends(&output_key, &requested_key)
            || self.register_key_cross_space_zero_extends(&output_key, &requested_key)
            || self.register_key_cross_space_covers(&output_key, &requested_key)
            || self.aarch64_gpr_low_view_alias(output, requested)
        {
            return PreHirExpr::Cast {
                ty: type_from_size(requested.size, false),
                expr: Box::new(expr),
            };
        }
        if !(Self::register_key_covers(&output_key, &requested_key)
            || Self::unique_key_covers(&output_key, &requested_key))
        {
            return expr;
        }
        let byte_offset = self.projection_shift_bytes(output, requested);
        let shifted = if byte_offset == 0 {
            expr
        } else {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(expr),
                rhs: Box::new(PreHirExpr::Const(
                    (byte_offset * 8) as i64,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: type_from_size(output.size, false),
            }
        };
        PreHirExpr::Cast {
            ty: type_from_size(requested.size, false),
            expr: Box::new(shifted),
        }
    }

    pub(in crate::midend) fn lower_covering_passthrough_register_lane(
        &mut self,
        requested: &Varnode,
        def_site: LoweringSite,
        def: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if requested.is_constant
            || !is_register_space_id(requested.space_id)
            || !matches!(
                def.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
        {
            return Ok(None);
        }
        let Some(output) = def.output.as_ref() else {
            return Ok(None);
        };
        let requested_key = VarnodeKey::from(requested);
        let output_key = VarnodeKey::from(output);
        if output.size < 16
            || output.size <= requested.size
            || !Self::register_key_covers(&output_key, &requested_key)
        {
            return Ok(None);
        }
        let Some(input) = def.inputs.first() else {
            return Ok(None);
        };
        let output_end = output.offset.saturating_add(u64::from(output.size));
        let requested_end = requested.offset.saturating_add(u64::from(requested.size));
        let relative_lsb_offset = if self.options.is_big_endian {
            output_end.saturating_sub(requested_end)
        } else {
            requested.offset.saturating_sub(output.offset)
        };
        let requested_size = u64::from(requested.size);
        let input_size = u64::from(input.size);
        let Some(input_lane_end) = relative_lsb_offset.checked_add(requested_size) else {
            return Ok(None);
        };
        if input_lane_end > input_size {
            return Ok(None);
        }
        if input.is_constant {
            let shift = relative_lsb_offset.saturating_mul(8);
            if shift >= 64 {
                return Ok(None);
            }
            let bits = requested.size.saturating_mul(8);
            let mask = if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            let value = ((input.constant_val as u64) >> shift) & mask;
            return Ok(Some(constant_value(&Varnode::constant(
                value as i64,
                requested.size,
            ))));
        }
        let input_storage_offset = if self.options.is_big_endian {
            input_size - input_lane_end
        } else {
            relative_lsb_offset
        };
        let input_lane = Varnode {
            space_id: input.space_id,
            offset: input.offset.saturating_add(input_storage_offset),
            size: requested.size,
            is_constant: false,
            constant_val: 0,
        };
        self.with_lowering_site(def_site, |this| {
            this.lower_varnode(&input_lane, visiting).map(Some)
        })
    }

    fn projection_shift_bytes(&self, output: &Varnode, requested: &Varnode) -> u64 {
        if self.options.is_big_endian {
            let output_end = output.offset.saturating_add(u64::from(output.size));
            let requested_end = requested.offset.saturating_add(u64::from(requested.size));
            return output_end.saturating_sub(requested_end);
        }
        requested.offset.saturating_sub(output.offset)
    }

    fn aarch64_gpr_low_view_alias(&self, output: &Varnode, requested: &Varnode) -> bool {
        self.options.calling_convention == CallingConvention::AArch64
            && !output.is_constant
            && !requested.is_constant
            && output.space_id == requested.space_id
            && is_register_space_id(output.space_id)
            && output.size == 8
            && requested.size == 4
            && self
                .register_namer()
                .gpr_family_index_at(output.offset, output.size)
                .is_some_and(|output_family| {
                    self.register_namer()
                        .gpr_family_index_at(requested.offset, requested.size)
                        == Some(output_family)
                })
    }

    fn find_loop_carried_variable_for_register(
        &self,
        vn: &Varnode,
        loop_body: &crate::midend::structuring::loop_analysis::LoopBody,
    ) -> Option<String> {
        let output_key = VarnodeKey::from(vn);
        let mut candidates = std::collections::BTreeSet::new();
        for (mkey, name) in &self.materialized_vns {
            if !Self::varnode_key_may_alias_output(&mkey.varnode, &output_key)
                || mkey.varnode.size != output_key.size
                || name.starts_with("param_")
            {
                continue;
            }
            if let Some(sites) = self.def_sites.get(&mkey.varnode) {
                for site in sites {
                    if loop_body.body.contains(&site.block_idx) {
                        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
                        if op.address == mkey.def_addr && op.seq_num == mkey.def_seq {
                            candidates.insert(name.clone());
                        }
                    }
                }
            }
        }
        if candidates.len() == 1 {
            candidates.into_iter().next()
        } else {
            None
        }
    }

    pub(in crate::midend::builder) fn loop_exit_materialized_register_binding(
        &mut self,
        vn: &Varnode,
    ) -> Option<PreHirExpr> {
        if vn.is_constant || !is_register_space_id(vn.space_id) || vn.size < 4 {
            return None;
        }
        let site = self.current_lowering_site?;
        if self.has_prior_local_def_for_varnode(vn, site) {
            return None;
        }
        let predecessor_idxs = self.predecessors.get(site.block_idx)?.clone();

        // Single predecessor path: check if predecessor is inside a loop, and we are exiting it.
        if predecessor_idxs.len() == 1 {
            let pred_idx = predecessor_idxs[0];
            if pred_idx != site.block_idx {
                for loop_body in &self.loop_bodies {
                    if loop_body.body.contains(&pred_idx)
                        && !loop_body.body.contains(&site.block_idx)
                    {
                        if let Some(name) =
                            self.find_loop_carried_variable_for_register(vn, loop_body)
                        {
                            return Some(PreHirExpr::Var(name));
                        }
                        if let Some((def_block_idx, def_block, def_idx, def_op)) =
                            self.reaching_register_redefinition(pred_idx, site.block_idx, vn)
                        {
                            let mut carriers = self.predecessor_emitted_register_carriers(
                                def_block_idx,
                                def_block,
                                def_idx,
                                def_op,
                                vn,
                            );
                            carriers.retain(|(name, width)| {
                                *width <= vn.size && self.is_known_carrier_binding(name)
                            });
                            carriers.sort();
                            carriers.dedup();
                            if carriers.len() == 1 {
                                let (name, width) = carriers.into_iter().next()?;
                                return Some(Self::carrier_expr_for_width(name, width, vn.size));
                            }
                        }
                    }
                }
            }
        }

        // A loop tail may join an entry bypass at a shared return block.  If
        // the tail copies this register into an entry-owned register alias,
        // that alias is the same logical value on both incoming paths: the
        // bypass still has the entry seed, while the loop path has the
        // carried update.  Prefer the alias carrier instead of selecting the
        // entry formal for every path (which drops the final loop value).
        if let Some(name) = self.loop_exit_entry_alias_binding(vn, &predecessor_idxs) {
            return Some(PreHirExpr::Var(name));
        }

        if let Some(expr) =
            self.resolve_common_loop_exit_carrier(site.block_idx, &predecessor_idxs, vn)
        {
            return Some(expr);
        }

        if predecessor_idxs.len() < 2 || predecessor_idxs.contains(&site.block_idx) {
            return None;
        }

        let mut materialized_name = None;
        let mut materialized_expr = None;
        let mut zero_incoming = false;
        let mut entry_param_incoming = false;
        let mut bypass_preds = Vec::new();
        for pred_idx in predecessor_idxs {
            let pred_block = self.pcode.blocks.get(pred_idx)?;
            if self.predecessor_edge_forces_register_zero(pred_idx, site.block_idx, vn) {
                zero_incoming = true;
                continue;
            }
            let term_idx = self
                .block_terminator_index(pred_block)
                .unwrap_or(pred_block.ops.len());
            let redef = self
                .last_register_redefinition_before(pred_block, term_idx, vn)
                .map(|(op_idx, op)| (pred_block, op_idx, op))
                .or_else(|| {
                    self.reaching_register_redefinition(pred_idx, site.block_idx, vn)
                        .map(|(_, blk, op_idx, op)| (blk, op_idx, op))
                });
            let Some((def_block, pred_op_idx, pred_op)) = redef else {
                let mut visiting = HashSet::default();
                if self.predecessor_path_has_zero_register_seed(
                    pred_idx,
                    site.block_idx,
                    vn,
                    0,
                    &mut visiting,
                ) {
                    zero_incoming = true;
                    continue;
                }
                if self.predecessor_path_is_register_untouched_from_entry(
                    pred_idx,
                    site.block_idx,
                    vn,
                ) {
                    entry_param_incoming = true;
                    bypass_preds.push(pred_idx);
                    continue;
                }
                return None;
            };
            let def_term_idx = self
                .block_terminator_index(def_block)
                .unwrap_or(def_block.ops.len());
            if self.register_redefinition_is_zero(def_block, def_term_idx, pred_op) {
                zero_incoming = true;
                continue;
            }
            if let Some((name, resolved_op)) =
                self.materialized_carrier_for_redefinition(def_block, pred_op_idx, pred_op, vn)
            {
                match &materialized_name {
                    Some(existing) if existing != &name => return None,
                    None => {
                        materialized_expr = Some(self.project_alias_def_expr(
                            vn,
                            resolved_op,
                            PreHirExpr::Var(name.clone()),
                        ));
                        materialized_name = Some(name);
                    }
                    _ => {}
                }
                continue;
            }
            return None;
        }

        let name = materialized_name?;
        if zero_incoming && !entry_param_incoming {
            if let Some(binding) = self.temps.get_mut(&name)
                && binding.initializer.is_none()
            {
                binding.initializer = Some(PreHirExpr::Const(0, type_from_size(vn.size, false)));
            }
            return materialized_expr;
        }
        if entry_param_incoming && !zero_incoming {
            if self.loop_bodies.iter().any(|lb| {
                lb.body.contains(&site.block_idx)
                    || bypass_preds.iter().any(|p| lb.body.contains(p))
            }) {
                return None;
            }
            if bypass_preds
                .iter()
                .any(|&p| self.binding_assigned_on_entry_path(p, &name))
            {
                return None;
            }
            let param_name = self.register_param_covering(vn)?;
            if param_name == name {
                return materialized_expr;
            }
            if self.used_param_local_names.contains(&name) {
                return None;
            }
            if !self.temps.contains_key(&name) {
                self.ensure_live_register_binding(&name, vn.size);
            }
            let param_ty = self
                .params
                .values()
                .find(|p| p.name == param_name)
                .map(|p| p.ty.clone())
                .unwrap_or_else(|| type_from_size(vn.size, false));
            let Some(binding) = self.temps.get_mut(&name) else {
                return None;
            };
            let param_expr = PreHirExpr::Var(param_name.clone());
            let expected_init = if binding.ty == param_ty {
                param_expr
            } else {
                PreHirExpr::Cast {
                    ty: binding.ty.clone(),
                    expr: Box::new(param_expr),
                }
            };
            match &binding.initializer {
                None => {
                    binding.initializer = Some(expected_init);
                }
                Some(existing) if *existing == expected_init => {}
                Some(_) => return None,
            }
            return materialized_expr;
        }
        None
    }

    pub(in crate::midend::builder) fn pcode_register_space_id_for_offset(
        &self,
        offset: u64,
    ) -> Option<u64> {
        let mut fallback: Option<u64> = None;
        for block in &self.pcode.blocks {
            for op in &block.ops {
                for vn in op.output.iter().chain(op.inputs.iter()) {
                    if !vn.is_constant && is_register_space_id(vn.space_id) {
                        if vn.offset == offset {
                            return Some(vn.space_id);
                        }
                        if fallback.is_none() {
                            fallback = Some(vn.space_id);
                        }
                    }
                }
            }
        }
        fallback
    }

    /// A read of a sub-register lane covered by an entry parameter's slot
    /// (for example SPARC64 `%o0`'s low 32-bit half at offset +4 in a
    /// big-endian 8-byte register). The lane keeps the parameter as its
    /// source instead of becoming an uninitialized hardware-named local.
    pub(in crate::midend::builder) fn partial_register_param_expr(
        &mut self,
        vn: &Varnode,
    ) -> Option<PreHirExpr> {
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return None;
        }
        let slot_size = self.register_namer().param_slot_size().max(vn.size);
        let entry_arity = self.named_entry_param_arity();
        let vn_end = vn.offset.checked_add(u64::from(vn.size))?;
        let slot_offset = self
            .abi_state()
            .effective_param_offsets()
            .iter()
            .take(entry_arity)
            .copied()
            .find(|&slot_off| {
                slot_off
                    .checked_add(u64::from(slot_size))
                    .is_some_and(|slot_end| slot_off <= vn.offset && vn_end <= slot_end)
            })?;
        if vn.offset == slot_offset && vn.size == slot_size {
            return None;
        }
        let full_vn = Varnode {
            space_id: vn.space_id,
            offset: slot_offset,
            size: slot_size,
            is_constant: false,
            constant_val: 0,
        };
        let name = self.register_param(&full_vn)?;
        let full = PreHirExpr::Var(name);
        let offset_in_slot = vn.offset.checked_sub(slot_offset)?;
        let shift_bytes = if self.options.is_big_endian {
            u64::from(slot_size)
                .checked_sub(offset_in_slot)?
                .checked_sub(u64::from(vn.size))?
        } else {
            offset_in_slot
        };
        let lane = if shift_bytes == 0 {
            full
        } else {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(full),
                rhs: Box::new(PreHirExpr::Const(
                    i64::try_from(shift_bytes.checked_mul(8)?).ok()?,
                    NirType::Int {
                        bits: slot_size.saturating_mul(8),
                        signed: false,
                    },
                )),
                ty: type_from_size(slot_size, false),
            }
        };
        Some(PreHirExpr::Cast {
            ty: type_from_size(vn.size, false),
            expr: Box::new(lane),
        })
    }

    fn register_param_covering(&mut self, vn: &Varnode) -> Option<String> {
        if let Some(name) = self.register_param(vn) {
            return Some(name);
        }
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return None;
        }
        let slot_size = self.register_namer().param_slot_size().max(vn.size);
        let entry_arity = self.named_entry_param_arity();
        let vn_end = vn.offset.checked_add(u64::from(vn.size))?;
        let slot_offset = self
            .abi_state()
            .effective_param_offsets()
            .iter()
            .take(entry_arity)
            .copied()
            .find(|&slot_off| {
                slot_off
                    .checked_add(u64::from(slot_size))
                    .is_some_and(|slot_end| slot_off <= vn.offset && vn_end <= slot_end)
            })?;
        let full_vn = Varnode {
            space_id: vn.space_id,
            offset: slot_offset,
            size: slot_size,
            is_constant: false,
            constant_val: 0,
        };
        self.register_param(&full_vn)
    }

    fn materialized_carrier_for_redefinition<'b>(
        &self,
        pred_block: &'b crate::pcode::PcodeBasicBlock,
        pred_op_idx: usize,
        pred_op: &'b PcodeOp,
        vn: &Varnode,
    ) -> Option<(String, &'b PcodeOp)> {
        if let Some(output) = pred_op.output.as_ref()
            && self.varnode_aliases_value(output, vn)
            && let Some(name) = self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(output, pred_op))
        {
            return Some((name.clone(), pred_op));
        }
        // A widening op (`IntSExt`/`IntZExt`/`Copy`/`Cast`) on the same storage
        // (e.g. MIPS64 `IntSExt a0(8) <- a0(4)`) is often inlined while its
        // narrow producer holds the materialized carrier binding.
        if matches!(
            pred_op.opcode,
            PcodeOpcode::IntSExt | PcodeOpcode::IntZExt | PcodeOpcode::Copy | PcodeOpcode::Cast
        ) && let Some(output) = pred_op.output.as_ref()
            && let Some(inp) = pred_op.inputs.first()
            && !inp.is_constant
            && inp.space_id == output.space_id
            && inp.offset == output.offset
            && inp.size <= output.size
            && self.varnode_aliases_value(inp, vn)
        {
            let inp_key = VarnodeKey::from(inp);
            if let Some((_, narrow_op)) = pred_block.ops[..pred_op_idx]
                .iter()
                .enumerate()
                .rev()
                .find(|(_, cand)| {
                    cand.output
                        .as_ref()
                        .is_some_and(|out| VarnodeKey::from(out) == inp_key)
                })
                && let Some(narrow_out) = narrow_op.output.as_ref()
                && let Some(name) = self
                    .materialized_vns
                    .get(&MaterializedVarnodeKey::new(narrow_out, narrow_op))
            {
                return Some((name.clone(), narrow_op));
            }
        }
        None
    }

    fn predecessor_path_is_register_untouched_from_entry(
        &self,
        pred_idx: usize,
        stop_block_idx: usize,
        vn: &Varnode,
    ) -> bool {
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return false;
        }
        let requested = VarnodeKey::from(vn);
        let mut visited = HashSet::default();
        let mut queue = std::collections::VecDeque::from([pred_idx]);
        let mut saw_entry = false;
        while let Some(block_idx) = queue.pop_front() {
            if block_idx == stop_block_idx || !visited.insert(block_idx) {
                continue;
            }
            let pcode_idx = self.pcode_block_idx(block_idx);
            let Some(block) = self.pcode.blocks.get(pcode_idx) else {
                return false;
            };
            let term_idx = self
                .block_terminator_index(block)
                .unwrap_or(block.ops.len());
            let touched = block.ops[..term_idx].iter().any(|op| {
                (op.opcode == PcodeOpcode::CallOther && self.clobbers_call_registers(op))
                    || self.call_clobbers_register_varnode(vn, op)
                    || op.output.as_ref().is_some_and(|out| {
                        let cand = VarnodeKey::from(out);
                        !cand.is_constant
                            && is_register_space_id(cand.space_id)
                            && Self::register_key_ranges_overlap_for_lookup(&cand, &requested)
                    })
            });
            if touched {
                return false;
            }
            let preds = self
                .predecessors
                .get(block_idx)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if preds.is_empty() {
                if block_idx == 0 {
                    saw_entry = true;
                } else {
                    return false;
                }
            } else {
                queue.extend(preds.iter().copied());
            }
        }
        saw_entry
    }

    fn binding_assigned_on_entry_path(&self, pred_idx: usize, name: &str) -> bool {
        let mut visited = HashSet::default();
        let mut queue = std::collections::VecDeque::from([pred_idx]);
        while let Some(block_idx) = queue.pop_front() {
            if !visited.insert(block_idx) {
                continue;
            }
            let pcode_idx = self.pcode_block_idx(block_idx);
            if let Some(block) = self.pcode.blocks.get(pcode_idx)
                && block.ops.iter().any(|op| {
                    op.output.as_ref().is_some_and(|out| {
                        self.materialized_vns
                            .get(&MaterializedVarnodeKey::new(out, op))
                            .is_some_and(|bound| bound == name)
                    })
                })
            {
                return true;
            }
            if let Some(preds) = self.predecessors.get(block_idx) {
                queue.extend(preds.iter().copied());
            }
        }
        false
    }

    fn is_known_carrier_binding(&self, name: &str) -> bool {
        self.temps.contains_key(name)
            || self
                .ssa_emission
                .bindings
                .values()
                .any(|bound| bound == name)
    }

    fn carrier_expr_for_width(name: String, width: u32, target_size: u32) -> PreHirExpr {
        let var = PreHirExpr::Var(name);
        if width < target_size {
            PreHirExpr::Cast {
                ty: type_from_size(target_size, false),
                expr: Box::new(var),
            }
        } else {
            var
        }
    }

    fn is_low_lane_piece_in_output(
        &self,
        output: &Varnode,
        piece_byte_offset: u32,
        piece_size: u32,
    ) -> bool {
        if self.options.is_big_endian {
            piece_byte_offset.checked_add(piece_size) == Some(output.size)
        } else {
            piece_byte_offset == 0
        }
    }

    fn is_low_lane_varnode_in_target(&self, lane: &Varnode, target: &Varnode) -> bool {
        if lane.is_constant
            || target.is_constant
            || !is_register_space_id(lane.space_id)
            || !is_register_space_id(target.space_id)
            || lane.size == 0
            || lane.size > target.size
        {
            return false;
        }
        if self.options.is_big_endian {
            lane.offset.checked_add(u64::from(lane.size))
                == target.offset.checked_add(u64::from(target.size))
        } else {
            lane.offset == target.offset
        }
    }

    fn low_lane_def_proves_zero_upper_bits(
        &self,
        def_op: &PcodeOp,
        output: &Varnode,
        lane_size: u32,
    ) -> bool {
        if lane_size == 0 || lane_size >= output.size {
            return lane_size == output.size;
        }
        match def_op.opcode {
            PcodeOpcode::Copy => def_op.inputs.first().is_some_and(|c| {
                if !c.is_constant || output.size == 0 || output.size > 8 || lane_size >= 8 {
                    return false;
                }
                let mask = if output.size == 8 {
                    u64::MAX
                } else {
                    (1u64 << (output.size * 8)) - 1
                };
                let full = (c.constant_val as u64) & mask;
                (full >> (lane_size * 8)) == 0
            }),
            PcodeOpcode::IntZExt => def_op
                .inputs
                .first()
                .is_some_and(|inp| inp.size <= lane_size),
            _ => false,
        }
    }

    fn collect_direct_op_carriers(
        &self,
        pcode_block_idx: usize,
        op_idx: usize,
        op: &PcodeOp,
        width: u32,
        out: &mut Vec<(String, u32)>,
    ) {
        if let Some(output) = op.output.as_ref()
            && let Some(name) = self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(output, op))
        {
            out.push((name.clone(), width));
        }
        if let Some(name) = self.ssa_emitted_definition(pcode_block_idx, op_idx) {
            out.push((name, width));
        }
    }

    fn predecessor_emitted_register_carriers(
        &self,
        pcode_block_idx: usize,
        pred_block: &crate::pcode::PcodeBasicBlock,
        def_idx: usize,
        def_op: &PcodeOp,
        vn: &Varnode,
    ) -> Vec<(String, u32)> {
        let mut carriers = Vec::new();
        let Some(output) = def_op.output.as_ref() else {
            return carriers;
        };

        // 1. Direct materialized or single-piece SSA definition aliasing `vn`.
        if self.varnode_aliases_value(output, vn) && output.size <= vn.size {
            self.collect_direct_op_carriers(
                pcode_block_idx,
                def_idx,
                def_op,
                output.size,
                &mut carriers,
            );
        }

        // 2. Multi-piece SSA low-lane binding when upper bits of `output` are proven zero.
        if is_register_space_id(output.space_id)
            && is_register_space_id(vn.space_id)
            && output.offset == vn.offset
            && output.size == vn.size
        {
            let site = SsaOpSite {
                block: pcode_block_idx as u32,
                op: def_idx as u32,
            };
            if let Some(pieces) = self.scalar_ssa.operation_outputs.get(&site) {
                // A write that is a lane web's assignment carries the whole
                // output under the web's one binding.
                if let Some(name) = self.ssa_lane_web_write_name(pieces) {
                    carriers.push((name, vn.size));
                    return carriers;
                }
                for piece in pieces {
                    let Some(value) = self.scalar_ssa.value(piece.value) else {
                        continue;
                    };
                    let Some(name) = self.ssa_emission.bindings.get(&piece.value) else {
                        continue;
                    };
                    let piece_size = value.storage.size;
                    if piece_size == 0 || piece_size > vn.size {
                        continue;
                    }
                    if piece.byte_offset == 0 && piece_size == vn.size {
                        carriers.push((name.clone(), vn.size));
                    } else if self.is_low_lane_piece_in_output(
                        output,
                        piece.byte_offset,
                        piece_size,
                    ) && self
                        .low_lane_def_proves_zero_upper_bits(def_op, output, piece_size)
                    {
                        carriers.push((name.clone(), piece_size));
                    }
                }
            }
        }

        // 3. Same-block widening passthrough (`IntZExt` / `Copy` / `Cast`) from a
        // low-lane narrow register whose most recent overlapping def in this block
        // matches that narrow lane.
        let is_widening_passthrough = match def_op.opcode {
            PcodeOpcode::IntZExt => def_op.inputs.first().is_some_and(|inp| {
                inp.size <= vn.size && self.is_low_lane_varnode_in_target(inp, vn)
            }),
            PcodeOpcode::Copy | PcodeOpcode::Cast => def_op.inputs.first().is_some_and(|inp| {
                inp.size == vn.size && self.is_low_lane_varnode_in_target(inp, vn)
            }),
            _ => false,
        };
        if is_widening_passthrough && let Some(input) = def_op.inputs.first() {
            let input_key = VarnodeKey::from(input);
            if let Some((narrow_idx, narrow_op)) = pred_block
                .ops
                .iter()
                .enumerate()
                .take(def_idx)
                .rev()
                .find(|(_, cand)| {
                    cand.output.as_ref().is_some_and(|cand_out| {
                        let cand_key = VarnodeKey::from(cand_out);
                        cand_key.space_id == input_key.space_id
                            && Self::register_key_ranges_overlap_for_lookup(&cand_key, &input_key)
                    })
                })
                && narrow_op
                    .output
                    .as_ref()
                    .is_some_and(|narrow_out| VarnodeKey::from(narrow_out) == input_key)
            {
                self.collect_direct_op_carriers(
                    pcode_block_idx,
                    narrow_idx,
                    narrow_op,
                    input.size,
                    &mut carriers,
                );
            }
        }

        carriers
    }

    fn reaching_register_redefinition<'b>(
        &'b self,
        start_block_idx: usize,
        stop_block_idx: usize,
        vn: &Varnode,
    ) -> Option<(usize, &'b crate::pcode::PcodeBasicBlock, usize, &'b PcodeOp)> {
        let mut cursor_block_idx = start_block_idx;
        let mut visiting = HashSet::default();
        for _ in 0..=4 {
            if !visiting.insert(cursor_block_idx) {
                return None;
            }
            let pcode_idx = self.pcode_block_idx(cursor_block_idx);
            let block = self.pcode.blocks.get(pcode_idx)?;
            let term_idx = self
                .block_terminator_index(block)
                .unwrap_or(block.ops.len());
            if let Some((def_idx, def_op)) =
                self.last_register_redefinition_before(block, term_idx, vn)
            {
                return Some((pcode_idx, block, def_idx, def_op));
            }
            if Self::block_has_aliasing_side_effect_range(block, 0, term_idx) {
                return None;
            }
            let preds: Vec<usize> = self
                .predecessors
                .get(cursor_block_idx)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&p| p != cursor_block_idx && p != stop_block_idx)
                .collect();
            if preds.len() != 1 {
                return None;
            }
            cursor_block_idx = preds[0];
        }
        None
    }

    fn resolve_common_loop_exit_carrier(
        &self,
        exit_block_idx: usize,
        predecessor_idxs: &[usize],
        vn: &Varnode,
    ) -> Option<PreHirExpr> {
        if predecessor_idxs.len() < 2 || predecessor_idxs.contains(&exit_block_idx) {
            return None;
        }
        let has_loop_predecessor = self.loop_bodies.iter().any(|loop_body| {
            !loop_body.body.contains(&exit_block_idx)
                && predecessor_idxs
                    .iter()
                    .any(|pred_idx| loop_body.body.contains(pred_idx))
        });
        if !has_loop_predecessor {
            return None;
        }

        let mut common: Option<std::collections::BTreeMap<String, Option<u32>>> = None;
        for &pred_idx in predecessor_idxs {
            let (def_block_idx, def_block, def_idx, def_op) =
                self.reaching_register_redefinition(pred_idx, exit_block_idx, vn)?;
            let mut per_pred: std::collections::BTreeMap<String, Option<u32>> =
                std::collections::BTreeMap::new();
            for (name, width) in self.predecessor_emitted_register_carriers(
                def_block_idx,
                def_block,
                def_idx,
                def_op,
                vn,
            ) {
                if width > vn.size || !self.is_known_carrier_binding(&name) {
                    continue;
                }
                per_pred
                    .entry(name)
                    .and_modify(|existing| {
                        if *existing != Some(width) {
                            *existing = None;
                        }
                    })
                    .or_insert(Some(width));
            }
            if per_pred.is_empty() {
                return None;
            }
            common = Some(match common {
                None => per_pred,
                Some(prev) => prev
                    .into_iter()
                    .filter_map(|(name, prev_w)| {
                        let next_w = per_pred.get(&name).copied()?;
                        let agreed = match (prev_w, next_w) {
                            (Some(a), Some(b)) if a == b => Some(a),
                            _ => None,
                        };
                        agreed.map(|w| (name, Some(w)))
                    })
                    .collect(),
            });
            if common.as_ref().is_some_and(|m| m.is_empty()) {
                return None;
            }
        }

        let mut candidates: Vec<(String, u32)> = common?
            .into_iter()
            .filter_map(|(name, w)| w.map(|width| (name, width)))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        // Every candidate names the value each path left in the register, so
        // the choice is only which name to print. Take the register's own
        // binding at that lane -- the slot's canonical name -- over a
        // temporary that merely aliases it, then break ties by name and
        // width so the choice does not depend on map order.
        let is_slot_binding = |name: &str, width: u32| {
            self.sla_hw_name(vn.offset, width)
                .is_some_and(|slot_name| slot_name == name)
        };
        candidates.sort_by(|(a_name, a_w), (b_name, b_w)| {
            is_slot_binding(b_name, *b_w)
                .cmp(&is_slot_binding(a_name, *a_w))
                .then_with(|| a_name.cmp(b_name))
                .then_with(|| b_w.cmp(a_w))
        });
        let (name, width) = candidates.into_iter().next()?;
        Some(Self::carrier_expr_for_width(name, width, vn.size))
    }

    fn loop_exit_entry_alias_binding(
        &mut self,
        vn: &Varnode,
        predecessor_idxs: &[usize],
    ) -> Option<String> {
        let loop_tail_blocks: Vec<usize> = self
            .loop_bodies
            .iter()
            .filter(|loop_body| {
                predecessor_idxs
                    .iter()
                    .any(|pred_idx| loop_body.body.contains(pred_idx))
            })
            .flat_map(|loop_body| loop_body.body.iter().copied())
            .filter(|block_idx| predecessor_idxs.contains(block_idx))
            .collect();
        let mut candidate_sites = Vec::new();
        for block_idx in loop_tail_blocks {
            let Some(block) = self.pcode.blocks.get(block_idx) else {
                continue;
            };
            for (op_idx, op) in block.ops.iter().enumerate() {
                if !matches!(
                    op.opcode,
                    PcodeOpcode::Copy
                        | PcodeOpcode::Cast
                        | PcodeOpcode::IntZExt
                        | PcodeOpcode::IntSExt
                ) || op.inputs.len() != 1
                {
                    continue;
                }
                let Some(output) = op.output.as_ref() else {
                    continue;
                };
                let Some(input) = op.inputs.first() else {
                    continue;
                };
                if is_register_space_id(output.space_id)
                    && self.register_param_aliases.contains_key(&output.offset)
                    && self.varnode_aliases_value(input, vn)
                    // A copy its instruction can skip (`movne r12, r0`) leaves
                    // the alias holding another value on the other path.
                    && !self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
                {
                    candidate_sites.push((block_idx, op_idx));
                }
            }
        }

        for (block_idx, op_idx) in candidate_sites {
            let Some(name) = self.with_lowering_site(LoweringSite { block_idx, op_idx }, |this| {
                let block = this.pcode.blocks.get(block_idx)?;
                let op = block.ops.get(op_idx)?;
                let output = op.output.as_ref()?;
                let output_key = VarnodeKey::from(output);
                if block
                    .ops
                    .iter()
                    .skip(op_idx + 1)
                    .any(|candidate| Self::op_kills_varnode_definition(candidate, &output_key))
                {
                    return None;
                }
                let name = this.prior_materialized_same_register_output_name(output)?;
                this.temps.contains_key(&name).then_some(name)
            }) else {
                continue;
            };

            return Some(name);
        }
        None
    }

    fn predecessor_path_has_zero_register_seed(
        &self,
        pred_idx: usize,
        succ_idx: usize,
        vn: &Varnode,
        depth: usize,
        visiting: &mut HashSet<usize>,
    ) -> bool {
        if depth > 8 || pred_idx == succ_idx || !visiting.insert(pred_idx) {
            return false;
        }
        let result = self.pcode.blocks.get(pred_idx).is_some_and(|block| {
            let term_idx = self
                .block_terminator_index(block)
                .unwrap_or(block.ops.len());
            if let Some((def_idx, def_op)) =
                self.last_register_redefinition_before(block, term_idx, vn)
            {
                return self.register_redefinition_is_zero(block, term_idx, def_op)
                    && !Self::block_has_aliasing_side_effect_range(block, def_idx + 1, term_idx);
            }
            if Self::block_has_aliasing_side_effect_range(block, 0, term_idx) {
                return false;
            }
            let incoming = self
                .predecessors
                .get(pred_idx)
                .into_iter()
                .flatten()
                .copied()
                .filter(|incoming_idx| *incoming_idx != succ_idx)
                .collect::<Vec<_>>();
            !incoming.is_empty()
                && incoming.into_iter().all(|incoming_idx| {
                    self.predecessor_path_has_zero_register_seed(
                        incoming_idx,
                        pred_idx,
                        vn,
                        depth + 1,
                        visiting,
                    )
                })
        });
        visiting.remove(&pred_idx);
        result
    }

    pub(in crate::midend::builder) fn block_has_aliasing_side_effect_range(
        block: &crate::pcode::PcodeBasicBlock,
        start: usize,
        end: usize,
    ) -> bool {
        block.ops[start..end.min(block.ops.len())].iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Load
                    | PcodeOpcode::Store
                    | PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::CallOther
            )
        })
    }

    pub(in crate::midend::builder) fn predecessor_edge_forces_register_zero(
        &self,
        pred_idx: usize,
        succ_idx: usize,
        vn: &Varnode,
    ) -> bool {
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return false;
        }
        let Some(pred_block) = self.pcode.blocks.get(pred_idx) else {
            return false;
        };
        let Some(term_idx) = self.block_terminator_index(pred_block) else {
            return false;
        };
        let Some(term) = pred_block.ops.get(term_idx) else {
            return false;
        };
        if term.opcode != PcodeOpcode::CBranch || term.inputs.len() < 2 {
            return false;
        }
        let Some(edge_is_taken) = self.cbranch_successor_is_taken_edge(pred_block, succ_idx) else {
            return false;
        };
        let predicate = &term.inputs[1];
        self.predicate_edge_forces_register_zero(pred_block, term_idx, predicate, vn, edge_is_taken)
    }

    fn cbranch_successor_is_taken_edge(
        &self,
        pred_block: &crate::pcode::PcodeBasicBlock,
        succ_idx: usize,
    ) -> Option<bool> {
        let succ_idx = u32::try_from(succ_idx).ok()?;
        let first = pred_block.successors.first().copied()?;
        if first == succ_idx {
            return Some(true);
        }
        if pred_block.successors.get(1).copied() == Some(succ_idx) {
            return Some(false);
        }
        None
    }

    fn predicate_edge_forces_register_zero(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        before_idx: usize,
        predicate: &Varnode,
        vn: &Varnode,
        predicate_value: bool,
    ) -> bool {
        if predicate.is_constant {
            return false;
        }
        let key = VarnodeKey::from(predicate);
        let Some(pred_op) = block.ops.iter().take(before_idx).rev().find(|op| {
            op.output
                .as_ref()
                .is_some_and(|output| VarnodeKey::from(output) == key)
        }) else {
            return false;
        };
        match pred_op.opcode {
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual if pred_op.inputs.len() == 2 => {
                let forces_equal = match pred_op.opcode {
                    PcodeOpcode::IntEqual => predicate_value,
                    PcodeOpcode::IntNotEqual => !predicate_value,
                    _ => false,
                };
                forces_equal && self.compare_predicate_tests_register_against_zero(pred_op, vn)
            }
            _ => false,
        }
    }

    fn compare_predicate_tests_register_against_zero(&self, op: &PcodeOp, vn: &Varnode) -> bool {
        let [left, right] = op.inputs.as_slice() else {
            return false;
        };
        (self.varnode_aliases_value(left, vn) && self.varnode_is_const_zero(right))
            || (self.varnode_aliases_value(right, vn) && self.varnode_is_const_zero(left))
    }

    fn varnode_is_const_zero(&self, vn: &Varnode) -> bool {
        vn.is_constant && vn.constant_val == 0
    }

    pub(in crate::midend::builder) fn last_register_redefinition_before<'b>(
        &self,
        block: &'b crate::pcode::PcodeBasicBlock,
        before_idx: usize,
        vn: &Varnode,
    ) -> Option<(usize, &'b PcodeOp)> {
        let requested = VarnodeKey::from(vn);
        block
            .ops
            .iter()
            .enumerate()
            .take(before_idx)
            .rev()
            .find(|(_, op)| {
                // A call overwrites every register its convention does not
                // preserve, though its p-code names no output. It is the last
                // redefinition of such a register: a write before it is not
                // the value read after it.
                (!requested.is_constant
                    && is_register_space_id(requested.space_id)
                    && self.call_clobbers_register_varnode(vn, op))
                    || op.output.as_ref().is_some_and(|output| {
                        let candidate = VarnodeKey::from(output);
                        !candidate.is_constant
                            && is_register_space_id(candidate.space_id)
                            && is_register_space_id(requested.space_id)
                            && Self::register_key_ranges_overlap_for_lookup(&candidate, &requested)
                    })
            })
    }

    fn register_key_ranges_overlap_for_lookup(lhs: &VarnodeKey, rhs: &VarnodeKey) -> bool {
        let Some(lhs_end) = lhs.offset.checked_add(u64::from(lhs.size)) else {
            return false;
        };
        let Some(rhs_end) = rhs.offset.checked_add(u64::from(rhs.size)) else {
            return false;
        };
        lhs.offset < rhs_end && rhs.offset < lhs_end
    }

    pub(in crate::midend::builder) fn register_redefinition_is_zero(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        before_idx: usize,
        op: &PcodeOp,
    ) -> bool {
        match op.opcode {
            PcodeOpcode::Copy => op
                .inputs
                .first()
                .is_some_and(|input| input.is_constant && input.constant_val == 0),
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::Cast => op
                .inputs
                .first()
                .is_some_and(|input| self.varnode_is_same_block_zero(block, before_idx, input)),
            _ => false,
        }
    }

    fn varnode_is_same_block_zero(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        before_idx: usize,
        vn: &Varnode,
    ) -> bool {
        if vn.is_constant && vn.constant_val == 0 {
            return true;
        }
        let key = VarnodeKey::from(vn);
        block
            .ops
            .iter()
            .take(before_idx)
            .rev()
            .find(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|output| VarnodeKey::from(output) == key)
            })
            .is_some_and(|op| {
                op.opcode == PcodeOpcode::Copy
                    && op
                        .inputs
                        .first()
                        .is_some_and(|input| input.is_constant && input.constant_val == 0)
            })
    }
}

#[cfg(test)]
mod register_alias_perf_tests {
    use super::*;
    use crate::pcode::PcodeFunction;

    #[test]
    fn varnode_aliases_value_handles_constants_same_space_and_cross_space_gpr() {
        let pcode = PcodeFunction { blocks: Vec::new() };
        let mut options = MlilPreviewOptions::default();
        options.calling_convention = CallingConvention::SystemVAmd64;
        options.is_64bit = true;
        let builder = PreviewBuilder::new(&pcode, &options, None);

        let vn = |space_id, offset, size| Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let c0 = Varnode::constant(0, 8);
        let rax_reg = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
        let eax_reg = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 4);
        let rbx_reg = vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);

        assert!(!builder.varnode_aliases_value(&c0, &rax_reg));
        assert!(!builder.varnode_aliases_value(&rax_reg, &c0));
        assert!(builder.varnode_aliases_value(&rax_reg, &eax_reg));
        assert!(builder.varnode_aliases_value(&eax_reg, &rax_reg));
        assert!(!builder.varnode_aliases_value(&rax_reg, &rbx_reg));
    }
}
