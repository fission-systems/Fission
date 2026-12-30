mod alias;
mod binding;
mod phi_latch;
mod provenance;
mod register_web;
mod seed;
mod shape;
mod web;
pub(in crate::midend::builder) use register_web::RegisterWebs;
pub(in crate::midend::builder) use web::PhiFlow;

pub(in crate::midend::builder) use shape::{BlockKeyScan, LoopCarriedDefinitionProof};

#[cfg(test)]
mod tests;

use super::*;
use std::collections::BTreeSet;

impl<'a> PreviewBuilder<'a> {
    pub(super) fn loop_carried_output_binding_name(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
    ) -> Option<String> {
        let is_candidate = Self::is_loop_carried_register_update_candidate(output);
        let block_idx = self.block_position(block);

        if !is_candidate {
            return None;
        }
        let block_idx = block_idx?;
        // A guarded update carries the name of the value it replaces, which
        // is the loop's own variable when that value is the loop seed
        // (`guarded_write_carried_name`). Every rule below picks a name for
        // a value instead, and the hardware name some of them fall back to
        // is not assigned before the loop.
        if let Ok((name, None)) = self.guarded_write_carried_name(block_idx, op_idx) {
            return Some(name);
        }
        // ABI slot membership alone is not formal-parameter evidence.  When
        // entry-use inference proved that this slot is not an input, let the
        // scalar-SSA phi/latch proof claim the shared loop binding before the
        // fallback hardware name does.  This matters when the latch is
        // lowered before its preheader definition has been materialized.
        let is_unproven_entry_slot = self
            .abi_state()
            .param_slot_for_varnode(output)
            .is_some_and(|index| index >= self.entry_arity);
        if is_unproven_entry_slot
            && let Some(name) = self.loop_head_phi_latch_binding_name(block, op_idx, output)
        {
            return Some(name);
        }
        if is_unproven_entry_slot
            && let Some(name) =
                self.loop_head_phi_latch_binding_name_for_widened_alias(block, op_idx, output)
        {
            return Some(name);
        }
        let proof = self.prove_loop_carried_register_update(block_idx, op_idx, output)?;
        debug_assert_eq!(proof.definition_site(), (block_idx, op_idx));
        let loop_head = proof.loop_head();

        // A reaching definition outside the current update is the first
        // iteration's seed, even when it occupies an ABI-capable register
        // slot. Reserve its normal carrier before the latch is materialized so
        // a later formal-parameter fallback cannot split the loop state. The
        // seed helper also projects a narrow update onto a wider same-storage
        // definition (for example a SIMD zero followed by a scalar lane add).
        let seed_name = self.loop_carried_seed_binding_name(output, loop_head);
        if let Some(seed_name) = seed_name {
            // A post-loop join has its own definition-scoped carrier. Let the
            // merge owner publish that binding after the seed is reserved;
            // otherwise an order-independent seed reservation can return early
            // and leave the join without the mapping its reader requires.
            if let Some(name) =
                self.merge_binding_name_for_loop_carried_output(block, op_idx, op, output)
            {
                return Some(name);
            }
            return Some(seed_name);
        }

        // Non-anonymous merge / prior bindings keep their stable names first
        // (e.g. cursor register `edx` seeded from a pointer param must stay `edx`,
        // not be rewritten to `param_1++` while `*edx` still reads `edx`).
        if let Some(name) = self.loop_header_explicit_merge_binding_name(loop_head, output) {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
            // Anonymous merge temps lose to stack-param / hardware identity below.
        }
        if let Some(name) = self.prior_materialized_loop_carried_output_name(output, proof) {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
            // Anonymous preheader seed: keep for non-primary-return GPRs so the
            // stride update reuses the seeded binding. Primary-return full
            // registers may still prefer stack-param identity below.
            let may_prefer_stack =
                output.size >= 4 && self.register_namer().is_primary_return_register(output);
            if !may_prefer_stack {
                return Some(name);
            }
        }
        if let Some(name) = self.prior_materialized_loop_carried_input_name(op, output, proof) {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
            let may_prefer_stack =
                output.size >= 4 && self.register_namer().is_primary_return_register(output);
            if !may_prefer_stack {
                return Some(name);
            }
        }
        if let Some(name) =
            self.loop_header_external_seed_binding_name_for_update(block_idx, output)
        {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        if let Some(name) = self.prior_materialized_same_register_output_name(output) {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        if let Some(name) = self.prior_materialized_local_wide_alias_name(block_idx, op_idx, output)
        {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        // An entry-owned ABI register is also the seed of the loop carrier.
        // Choose the formal before merge-binding fallback can mint or reuse a
        // hardware name; otherwise a latch-first read observes an uninitialized
        // `rdx`/equivalent even though the entry path proved the slot live.
        if self
            .abi_state()
            .param_slot_for_varnode(output)
            .is_some_and(|index| index < self.named_entry_param_arity())
            && !self.loop_carried_output_has_prior_definition(output)
            && let Some(name) = self.register_param_for_write(output)
        {
            return Some(name);
        }
        if let Some(name) =
            self.merge_binding_name_for_loop_carried_output(block, op_idx, op, output)
        {
            return Some(name);
        }
        // Resolve stack-param seed vs hardware name when both exist:
        // - Primary return *full* register (x86 EAX holding a scalar stack arg
        //   that is also the induction, e.g. count_bits `shr`): prefer `param_N`
        //   so the entry test and `>>=` share one binding (anonymous `uVar` loses).
        // - Other GPRs (checksum cursor `edx++` seeded from a pointer param):
        //   prefer the hardware name so we do not emit `param_1++` while
        //   `*edx` still reads a distinct copy.
        // Partial primary-return lanes (AL): prefer an existing wide same-family
        // binding (xor-zero on EAX as `uVar1`/`eax`) over bare `al`, so the
        // accumulator reuses the zero seed (`sum += *p` not bare `al += *p`).
        //
        // Bare hardware must lose to a preheader-materialized seed (including
        // anonymous) so pointer-scan loops keep `seed = base; *seed; seed += n`
        // rather than an unbound `reg += n` after the seed binding was dropped.
        if output.size < 4 && self.register_namer().is_primary_return_register(output) {
            if let Some(wide) =
                self.prior_materialized_local_wide_alias_name(block_idx, op_idx, output)
            {
                return Some(wide);
            }
            if let Some(wide) = self.wide_primary_return_materialized_name(output) {
                return Some(wide);
            }
        }
        let stack_seed = self.loop_carried_stack_param_seed_name(block_idx, output);
        let hw_name = self.loop_carried_hardware_register_name(output);
        let prefer_stack_over_hw =
            output.size >= 4 && self.register_namer().is_primary_return_register(output);
        match (stack_seed, hw_name) {
            (Some(stack), Some(hw)) if stack != hw && prefer_stack_over_hw => {
                return Some(stack);
            }
            (Some(_), Some(hw)) if !prefer_stack_over_hw => {
                // Prefer preheader seed (incl. anonymous) over bare hw.
                if let Some(name) = self.prior_materialized_loop_carried_output_name(output, proof)
                {
                    return Some(name);
                }
                if let Some(name) =
                    self.prior_materialized_loop_carried_input_name(op, output, proof)
                {
                    return Some(name);
                }
                return Some(hw);
            }
            (Some(stack), _) => return Some(stack),
            (None, Some(hw)) => {
                // Same: seeded binding beats unbound hardware identity.
                if let Some(name) = self.prior_materialized_loop_carried_output_name(output, proof)
                {
                    return Some(name);
                }
                if let Some(name) =
                    self.prior_materialized_loop_carried_input_name(op, output, proof)
                {
                    return Some(name);
                }
                return Some(hw);
            }
            (None, None) => {}
        }
        // Last resort: keep anonymous merge/prior temp if that is all we have.
        if let Some(name) = self.loop_header_explicit_merge_binding_name(loop_head, output) {
            return Some(name);
        }
        if let Some(name) = self.prior_materialized_loop_carried_output_name(output, proof) {
            return Some(name);
        }
        if let Some(name) = self.prior_materialized_loop_carried_input_name(op, output, proof) {
            return Some(name);
        }
        None
    }

    fn is_anonymous_temp_binding_name(name: &str) -> bool {
        name.starts_with("uVar")
            || name.starts_with("xVar")
            || name.starts_with("iVar")
            || name.starts_with("bVar")
            || name.starts_with("tmp_")
    }

    /// Find a materialized name for a wider view of the primary return register
    /// (e.g. EAX after `xor eax,eax` when materializing an AL self-update).
    fn wide_primary_return_materialized_name(&self, output: &Varnode) -> Option<String> {
        if output.size >= 4 || !self.register_namer().is_primary_return_register(output) {
            return None;
        }
        let mut best: Option<(u32, String)> = None;
        for (key, name) in &self.materialized_vns {
            let vn = &key.varnode;
            if vn.is_constant || !is_register_space_id(vn.space_id) {
                continue;
            }
            if vn.space_id != output.space_id || vn.offset != output.offset {
                continue;
            }
            if vn.size <= output.size {
                continue;
            }
            // Same storage family as the primary return (offset match + register space).
            if name.starts_with("param_") {
                continue;
            }
            match &best {
                Some((sz, _)) if *sz >= vn.size => {}
                _ => best = Some((vn.size, name.clone())),
            }
        }
        best.map(|(_, name)| name)
    }

    /// Every op of the function whose output is `vn`'s storage or aliases it
    /// (`varnode_aliases_value`), in `(block, op)` order.
    ///
    /// Both the p-code and the alias relation are fixed for the builder's
    /// lifetime, so the list is built once per storage key and shared with
    /// every fork. A caller that wants the writers of one block takes them
    /// with `SpaceOpIndex::candidates_in_block`.
    pub(in crate::midend::builder) fn alias_writers(
        &self,
        vn: &Varnode,
    ) -> std::rc::Rc<[(usize, usize)]> {
        let key = VarnodeKey::from(vn);
        if let Some(found) = self.alias_writer_index.borrow().get(&key) {
            return std::rc::Rc::clone(found);
        }
        let mut writers = Vec::new();
        for (block_idx, block) in self.pcode.blocks.iter().enumerate() {
            for (op_idx, op) in block.ops.iter().enumerate() {
                if op.output.as_ref().is_some_and(|out| {
                    self.varnode_aliases_value(out, vn) || VarnodeKey::from(out) == key
                }) {
                    writers.push((block_idx, op_idx));
                }
            }
        }
        let writers: std::rc::Rc<[(usize, usize)]> = writers.into();
        self.alias_writer_index
            .borrow_mut()
            .insert(key, std::rc::Rc::clone(&writers));
        writers
    }

    /// When **reading** a register inside a natural loop that also **updates**
    /// that register on a backedge (pointer-scan / induction), use the same
    /// binding name the update will use.
    ///
    /// Without this, LOAD often resolves the preheader seed (`uVar = base`)
    /// while INT_ADD prefers a bare hardware register name, producing a frozen
    /// load base plus a distinct unbound cursor update (`*uVar` / `reg += n`).
    pub(in crate::midend::builder) fn loop_body_carried_register_read_name(
        &mut self,
        vn: &Varnode,
    ) -> Option<String> {
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return None;
        }
        if !Self::is_loop_carried_register_update_candidate(vn) {
            return None;
        }
        let site = self.current_lowering_site?;
        let site_block = self.pcode.blocks.get(site.block_idx)?;

        // A direct loop-body passthrough can read the incoming value of an ABI
        // register before the loop's later write establishes the carried
        // state. Keep that read on the formal parameter; otherwise the
        // materializer sees the future backedge definition and falls back to
        // a bare hardware name (for example `rdx`) for the first iteration.
        if self
            .loop_bodies
            .iter()
            .any(|loop_body| loop_body.body.contains(&site.block_idx))
            && !self.has_prior_local_def_for_varnode(vn, site)
            && let Some(op) = site_block.ops.get(site.op_idx)
            && matches!(
                op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
            && op.inputs.len() == 1
            && op
                .inputs
                .first()
                .is_some_and(|input| self.varnode_aliases_value(input, vn))
            // An ABI slot only identifies the register's entry ownership.  A
            // dominating definition in the external path means the value at
            // this loop-body read is already a transformed loop seed (for
            // example `hi = n - 1`), not the caller's original parameter.
            // Reusing `register_param` in that case drops the seed and makes
            // the loop recompute from the immutable argument on every
            // iteration.
            && self.lookup_dominating_def_site(vn).is_none()
            // An entry alias (for example RAX seeded from the first argument's
            // RCX slot) already has a materialized carrier binding. Reusing
            // `register_param` here would replace that carrier with the
            // formal on every loop read and make the backedge write appear
            // dead. Only native ABI register slots use this direct seed path.
            && !self.register_param_aliases.contains_key(&vn.offset)
            && let Some(name) = self.register_param(vn)
        {
            return Some(name);
        }

        // Prefer the name of a loop-carried self-update when we are reading that
        // register as an input of the update op itself (eax = eax + 4).
        // current_lowering_site already matches the update definition site.
        if let Some(op) = site_block.ops.get(site.op_idx)
            && let Some(out) = op.output.as_ref()
            && (self.varnode_aliases_value(out, vn)
                || VarnodeKey::from(out) == VarnodeKey::from(vn))
            && self
                .prove_loop_carried_register_update(site.block_idx, site.op_idx, out)
                .is_some()
        {
            if let Some(name) =
                self.loop_carried_output_binding_name(site_block, site.op_idx, op, out)
            {
                return Some(name);
            }
        }

        // Otherwise, if some op in the same loop body updates `vn`, use that
        // update's binding for this read (LOAD [eax] before ADD eax, 4).
        self.loop_writer_binding_name(vn, site)
    }

    /// The variable of the first loop-carried write of `vn` in the smallest
    /// loop around `site`, other than the one at `site`: the variable reads of
    /// `vn` in that loop resolve to.
    fn loop_writer_binding_name(
        &mut self,
        vn: &Varnode,
        site: crate::midend::builder::LoweringSite,
    ) -> Option<String> {
        // Must temporarily set current_lowering_site to the update op — binding
        // helpers debug_assert that site matches the carried definition.
        let loop_body_idxs: Vec<usize> = self
            .loop_bodies
            .iter()
            .filter(|lb| lb.body.contains(&site.block_idx))
            .min_by_key(|lb| lb.body.len())
            .map(|lb| lb.body.iter().copied().collect())
            .unwrap_or_default();
        if loop_body_idxs.is_empty() {
            return None;
        }

        // Only an op whose output aliases `vn` can carry the update, and which
        // ops those are never changes, so they come from the per-key index
        // instead of a walk over every op of the body for every read.
        let writers = self.alias_writers(vn);
        let pcode = self.pcode;
        for &bidx in &loop_body_idxs {
            for &(_, op_idx) in SpaceOpIndex::candidates_in_block(&writers, bidx) {
                if bidx == site.block_idx && op_idx == site.op_idx {
                    continue;
                }
                let block = &pcode.blocks[bidx];
                if self.op_is_inside_same_block_forward_cmov_body(block, op_idx) {
                    continue;
                }
                let op = &block.ops[op_idx];
                let Some(out) = op.output.as_ref() else {
                    continue;
                };
                // The name is selected under the update's own site.
                let name = self.with_lowering_site(
                    crate::midend::builder::LoweringSite {
                        block_idx: bidx,
                        op_idx,
                    },
                    |this| {
                        if this
                            .prove_loop_carried_register_update(bidx, op_idx, out)
                            .is_none()
                        {
                            return None;
                        }
                        this.loop_carried_output_binding_name(block, op_idx, op, out)
                    },
                );
                if let Some(name) = name {
                    return Some(name);
                }
            }
        }
        None
    }

    pub(super) fn loop_carried_passthrough_output_binding_name(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
    ) -> Option<String> {
        if !Self::is_loop_carried_register_update_candidate(output)
            || !matches!(
                op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
        {
            return None;
        }
        let input = op.inputs.first()?;
        let input_key = VarnodeKey::from(input);
        let output_key = VarnodeKey::from(output);
        let block_idx = self.block_position(block)?;
        let input_def_idx = block.ops.iter().take(op_idx).position(|candidate| {
            candidate
                .output
                .as_ref()
                .is_some_and(|candidate_output| VarnodeKey::from(candidate_output) == input_key)
        })?;
        let input_def = block.ops.get(input_def_idx)?;
        if !Self::op_reads_varnode_key(input_def, &output_key) {
            return None;
        }
        let proof = self.prove_loop_carried_register_update(block_idx, op_idx, output)?;
        debug_assert_eq!(proof.definition_site(), (block_idx, op_idx));
        if let Some(name) = self.prior_materialized_loop_carried_output_name(output, proof) {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        if let Some(name) = self.prior_materialized_loop_carried_input_name(op, output, proof) {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        if let Some(name) =
            self.loop_header_external_seed_binding_name_for_update(block_idx, output)
        {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        if let Some(name) = self.prior_materialized_same_register_output_name(output) {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        if let Some(name) = self.prior_materialized_local_wide_alias_name(block_idx, op_idx, output)
        {
            if !Self::is_anonymous_temp_binding_name(&name) {
                return Some(name);
            }
        }
        if self.abi_state().param_slot_for_varnode(output).is_some()
            && !self.loop_carried_output_has_prior_definition(output)
        {
            return self.register_param_for_write(output);
        }
        let stack_seed = self.loop_carried_stack_param_seed_name(block_idx, output);
        let hw_name = self.loop_carried_hardware_register_name(output);
        let prefer_stack_over_hw = self.register_namer().is_primary_return_register(output);
        match (stack_seed, hw_name) {
            (Some(stack), Some(hw)) if stack != hw && prefer_stack_over_hw => {
                return Some(stack);
            }
            (Some(_), Some(hw)) if !prefer_stack_over_hw => return Some(hw),
            (Some(stack), _) => return Some(stack),
            (None, Some(hw)) => return Some(hw),
            (None, None) => {}
        }
        None
    }

    fn loop_carried_output_has_prior_definition(&self, output: &Varnode) -> bool {
        let Some((_, op)) = self.lookup_dominating_def_site(output) else {
            return false;
        };
        let Some(prior_output) = op.output.as_ref() else {
            return false;
        };
        // `lookup_def_site` may select a wider register view (for example the
        // entry `IntZExt RDX:u32 -> RDX:u64`) when the carried definition is
        // the narrow view.  That is still a dominating seed definition: ABI
        // slot identity must not make the later loop update look like the
        // original parameter.
        VarnodeKey::from(prior_output) == VarnodeKey::from(output)
            || self.varnode_aliases_value(prior_output, output)
    }

    /// Prefer the formal parameter name when a loop-carried register is seeded by
    /// loading an incoming stack argument (x86-32 cdecl/stdcall).
    fn loop_carried_stack_param_seed_name(
        &mut self,
        block_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        if !is_register_space_id(output.space_id) || output.is_constant {
            return None;
        }
        let loop_body = self
            .loop_bodies
            .iter()
            .find(|body| body.body.contains(&block_idx))?;
        let header_preds = self.predecessors.get(loop_body.head)?;
        let external_preds = header_preds
            .iter()
            .copied()
            .filter(|pred_idx| !loop_body.body.contains(pred_idx))
            .collect::<Vec<_>>();
        if external_preds.is_empty() {
            return None;
        }

        let mut names = BTreeSet::new();
        for pred_idx in external_preds {
            let Some(pred_block) = self.pcode.blocks.get(pred_idx) else {
                return None;
            };
            let term_idx = self
                .block_terminator_index(pred_block)
                .unwrap_or(pred_block.ops.len());
            let Some((_, pred_op)) =
                self.last_register_redefinition_before(pred_block, term_idx, output)
            else {
                // No redefinition on this external edge: try the entry-block load that
                // originally fed the register (common when a nop/align block sits
                // between the load and the loop head).
                if let Some(name) = self.stack_param_name_reaching_register(output) {
                    names.insert(name);
                    continue;
                }
                return None;
            };
            if let Some(name) = self.stack_param_name_from_register_defining_op(pred_op, output) {
                names.insert(name);
            } else if let Some(name) = self.stack_param_name_reaching_register(output) {
                names.insert(name);
            } else {
                return None;
            }
        }
        if names.len() == 1 {
            names.into_iter().next()
        } else {
            None
        }
    }

    /// Walk a short Copy/ZExt chain to an incoming stack-parameter Load.
    /// Used by loop-carried seeds and by x86_32 CallInd staged-arg recovery so
    /// later redefs of EAX cannot rewrite a frozen param snapshot.
    pub(in crate::midend::builder) fn stack_param_name_reaching_register(
        &mut self,
        output: &Varnode,
    ) -> Option<String> {
        // Walk a short chain of register-defining ops outside the current site to
        // find a stack-parameter load that feeds this register at function entry.
        let mut current = output.clone();
        for _ in 0..6 {
            let Some((site, op)) = self.lookup_dominating_def_site(&current) else {
                return None;
            };
            if let Some(name) = self.stack_param_name_from_register_defining_op(op, &current) {
                return Some(name);
            }
            match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt => {
                    let input = op.inputs.first()?.clone();
                    if input.is_constant || input == current {
                        return None;
                    }
                    // Only continue if the def is not the loop-carried update itself.
                    if let Some(lowering) = self.current_lowering_site
                        && site.block_idx == lowering.block_idx
                        && site.op_idx >= lowering.op_idx
                    {
                        return None;
                    }
                    current = input;
                }
                _ => return None,
            }
        }
        None
    }

    fn stack_param_name_from_register_defining_op(
        &mut self,
        op: &PcodeOp,
        expected_output: &Varnode,
    ) -> Option<String> {
        let produced = op.output.as_ref()?;
        if !self.varnode_aliases_value(produced, expected_output)
            && VarnodeKey::from(produced) != VarnodeKey::from(expected_output)
        {
            return None;
        }
        match op.opcode {
            PcodeOpcode::Load => self.stack_param_name_from_load_op(op),
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                let input = op.inputs.first()?;
                let (_, src_op) = self.lookup_dominating_def_site(input)?;
                if src_op.opcode == PcodeOpcode::Load {
                    self.stack_param_name_from_load_op(src_op)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub(in crate::midend::builder) fn stack_param_name_from_load_op(
        &mut self,
        op: &PcodeOp,
    ) -> Option<String> {
        if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
            return None;
        }
        let addr = &op.inputs[1];
        let (base, offset) = self.resolve_stack_address(addr)?;
        let origin = self.classify_stack_slot_origin(base, offset);
        let NirBindingOrigin::ParamIndex(index) = origin else {
            return None;
        };
        let ty = op
            .output
            .as_ref()
            .map(|out| type_from_size(out.size, false))
            .unwrap_or_else(|| type_from_size(self.options.pointer_size, false));
        Some(self.ensure_incoming_stack_param_binding(index, ty).0)
    }

    fn loop_carried_hardware_register_name(&self, output: &Varnode) -> Option<String> {
        if output.is_constant || !is_register_space_id(output.space_id) {
            return None;
        }
        // Do not steal ABI register-parameter names; those are handled above.
        if self
            .abi_state()
            .param_slot_for_varnode(output)
            .is_some_and(|index| index < self.named_entry_param_arity())
        {
            return None;
        }
        let name = self.sla_hw_name(output.offset, output.size)?;
        // Avoid colliding with an existing formal parameter binding that happens
        // to share a hardware name (should not occur for GPRs, but stay safe).
        if self.used_param_local_names.contains(&name) {
            return None;
        }
        Some(name)
    }

    /// Whether `op` is `output = zext(lane)` where `lane` is the low part of
    /// the same register storage and fits in `bits`.
    fn zero_extends_own_lane_within(op: &PcodeOp, output: &Varnode, bits: u32) -> bool {
        op.opcode == PcodeOpcode::IntZExt
            && op.inputs.first().is_some_and(|lane| {
                !lane.is_constant
                    && lane.space_id == output.space_id
                    && is_register_space_id(lane.space_id)
                    && lane.offset == output.offset
                    && lane.size < output.size
                    && lane.size.saturating_mul(8) <= bits
            })
    }

    pub(in crate::midend::builder) fn bind_materialized_output_to_existing_name(
        &mut self,
        op: &PcodeOp,
        output: &Varnode,
        name: &str,
        preserve_materialization: bool,
    ) {
        self.materialized_vns
            .insert(MaterializedVarnodeKey::new(output, op), name.to_string());
        self.invalidate_materialization_dependent_caches();
        // The declaration holds every definition that binds the name: the
        // evaluator truncates an assignment to the declared type, so a wider
        // definition of a shared name needs a wider declaration. Unsigned,
        // like a register-sized carrier (`ssa_piece_type`). A zero extension
        // of the register's own narrower lane (`rcx = zext(ecx)`, which x86
        // writes after every 32-bit definition) adds no bits the declaration
        // does not already hold: the value is the lane, read back
        // zero-extended. Widening on it would make the name look like a
        // computed wider value to a guarded write that follows
        // (`xor ecx, ecx; cmovb ecx, edi`), which then refuses to share the
        // name with its default and drops the default.
        if let Some(binding) = self.temps.get_mut(name)
            && let NirType::Int { bits, .. } = &binding.ty
            && *bits < output.size.saturating_mul(8)
            && !Self::zero_extends_own_lane_within(op, output, *bits)
        {
            binding.ty = NirType::Int {
                bits: output.size.saturating_mul(8),
                signed: false,
            };
        }
        if preserve_materialization
            && let Some(binding) = self.temps.get_mut(name)
            && !binding.preserves_materialization()
            && binding.is_temp_like()
        {
            binding.origin = Some(NirBindingOrigin::TempPreserved);
            self.telemetry
                .materialization
                .materialization_stabilized_count += 1;
        }
    }
}
