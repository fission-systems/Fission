use super::*;
use crate::midend::builder::entry_float_reads::is_float_operation;

impl<'a> PreviewBuilder<'a> {
    /// Reuse a prior materialization of the same register in this block.
    ///
    /// Critical for x86 cmov: the default `eax = hi` and the guarded
    /// `eax = value` / `eax = lo` overrides must share one C variable so
    /// `return eax` sees the composed result.
    pub(super) fn same_block_prior_register_binding_name(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        let proof = self.prove_same_block_register_join(block, op_idx, output)?;
        debug_assert!(proof.prior_op_idx < op_idx);
        Some(proof.binding_name)
    }

    /// Reuse an entry-owned register parameter as the carrier for a guarded
    /// same-block cmov write when the register has no earlier definition in the
    /// block.
    ///
    /// A same-block-forward CBranch is not represented as a CFG join, so the
    /// ordinary same-block register-join proof can only see prior *writes*.
    /// For a conditional write to an incoming register, the prior value is the
    /// ABI entry value instead. Keeping the parameter name makes both arms of
    /// the conditional write the same sequential C carrier, and later reads of
    /// the register therefore observe the selected value.
    pub(super) fn same_block_cmov_entry_register_binding_name(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        self.same_block_cmov_entry_register_binding_name_at(
            self.lowering_block_index(block),
            op_idx,
            output,
        )
    }

    /// The def-site form of [`Self::same_block_cmov_entry_register_binding_name`].
    ///
    /// Cross-block lowering can reach a definition before its block is being
    /// materialized, so callers there have a block index rather than a borrowed
    /// block. Keeping the proof here makes both paths use the same cmov and
    /// entry-register conditions.
    pub(in crate::midend::builder) fn same_block_cmov_entry_register_binding_name_at(
        &mut self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        if output.is_constant
            || !is_register_space_id(output.space_id)
            || !self
                .pcode
                .blocks
                .get(block_idx)
                .is_some_and(|block| self.op_is_inside_same_block_forward_cmov_body(block, op_idx))
        {
            return None;
        }
        // If this register was already written in the block, its current value
        // is not the entry parameter. A prior same-block materialization should
        // have claimed that value; do not alias an unrelated rewrite to the
        // formal parameter as a fallback.
        if self.pcode.blocks[block_idx].ops[..op_idx]
            .iter()
            .any(|prior_op| {
                prior_op
                    .output
                    .as_ref()
                    .is_some_and(|prior_output| self.varnode_aliases_value(prior_output, output))
            })
        {
            return None;
        }
        // No earlier write in this block is not enough: the value the guarded
        // write replaces is whatever reaches the block's entry. At a loop
        // header or any other join that value is the merge's carrier, not the
        // formal parameter; naming the guarded write after the parameter gives
        // its two paths two variables, and a read after the skip sees the
        // wrong one on the path that skipped the write. The guarded write
        // instead takes the name of the value it replaces.
        let reaching = self.register_value_reaching_block_entry(block_idx, output)?;
        // Only a register that can carry a formal parameter was ever handed
        // one here. Any other register keeps the later naming steps, such as
        // the primary-return surface, exactly as before.
        if !matches!(reaching, ReachingRegisterCarrier::Entry)
            && !self
                .register_namer()
                .register_name_with_param_owned(output.offset, output.size)
                .is_some_and(|(_, index)| index.is_some())
        {
            return None;
        }
        match reaching {
            ReachingRegisterCarrier::Entry => self.register_param_for_write(output),
            ReachingRegisterCarrier::Merge(merge_block) => self
                .explicit_merge_bindings
                .get(&(merge_block, VarnodeKey::from(output)))
                .cloned()
                .or_else(|| self.dominating_register_write_name(block_idx, op_idx, output))
                .or_else(|| {
                    let name = self.merged_register_read_name(merge_block, output)?;
                    // The register's own name is a local's from here on. The
                    // parameter it carried on entry is still declared: without
                    // it the ones after it would move down one register.
                    self.register_param_for_write(output);
                    // The writes lowered after this one feed the same reads.
                    if self.register_web_can_be_kept_in(block_idx, op_idx, output, &name) {
                        self.keep_register_web_in(block_idx, op_idx, output, &name);
                    }
                    Some(name)
                }),
            ReachingRegisterCarrier::DominatingWrite => {
                self.dominating_register_write_name(block_idx, op_idx, output)
            }
        }
    }

    /// When this unconditional write to an entry-owned register flows directly
    /// into a multi-predecessor merge block whose sibling predecessor updates
    /// the same register via a guarded same-block cmov (bound to its entry
    /// parameter carrier), reuse that same parameter carrier here so the merge
    /// block observes this arm's write instead of dropping it.
    pub(super) fn merge_sibling_cmov_entry_register_binding_name(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        if output.is_constant || !is_register_space_id(output.space_id) {
            return None;
        }
        if !self
            .register_namer()
            .register_name_with_param_owned(output.offset, output.size)
            .is_some_and(|(_, index)| index.is_some())
        {
            return None;
        }
        let block_idx = self.lowering_block_index(block);
        let term_idx = self
            .block_terminator_index(block)
            .unwrap_or(block.ops.len());
        if self.last_alias_def_in_block(block, term_idx, output) != Some(op_idx) {
            return None;
        }
        if !matches!(
            self.register_value_reaching_block_entry(block_idx, output),
            Some(ReachingRegisterCarrier::Entry)
        ) {
            return None;
        }
        let succs = self.heritage_successors.get(block_idx)?;
        if succs.len() != 1 {
            return None;
        }
        let merge_idx = succs[0];
        let preds = self.predecessors.get(merge_idx)?;
        if preds.len() < 2 {
            return None;
        }
        let has_cmov_entry_sibling = preds.iter().copied().any(|pred_idx| {
            if pred_idx == block_idx {
                return false;
            }
            let Some(pred_block) = self.pcode.blocks.get(pred_idx) else {
                return false;
            };
            let pred_term = self
                .block_terminator_index(pred_block)
                .unwrap_or(pred_block.ops.len());
            let Some(def_idx) = self.last_alias_def_in_block(pred_block, pred_term, output) else {
                return false;
            };
            if !self.op_is_inside_same_block_forward_cmov_body(pred_block, def_idx) {
                return false;
            }
            let Some(pred_out) = pred_block.ops[def_idx].output.as_ref() else {
                return false;
            };
            if pred_out.offset != output.offset || pred_out.size != output.size {
                return false;
            }
            // No earlier write to `output` in the sibling: its cmov carrier
            // is the same entry parameter.
            !pred_block.ops[..def_idx].iter().any(|prior_op| {
                prior_op
                    .output
                    .as_ref()
                    .is_some_and(|prior_out| self.varnode_aliases_value(prior_out, output))
            }) && matches!(
                self.register_value_reaching_block_entry(pred_idx, output),
                Some(ReachingRegisterCarrier::Entry)
            )
        });
        if !has_cmov_entry_sibling {
            return None;
        }
        self.register_param_for_write(output)
    }

    /// The parameter variable the write at `def_idx` shares with a guarded
    /// write in a sibling of its block
    /// (`merge_sibling_cmov_entry_register_binding_name`), for a read at their
    /// merge. The statement has updated the parameter by then, so the read is
    /// the variable; expanding the write again would apply `c -= a` twice.
    ///
    /// The merge can be lowered before the write. The write is then given the
    /// name here, which its statement takes.
    pub(in crate::midend::builder) fn entry_carrier_shared_at_merge(
        &mut self,
        block_idx: usize,
        def_idx: usize,
    ) -> Option<String> {
        let pcode = self.pcode;
        let block = pcode.blocks.get(block_idx)?;
        let op = block.ops.get(def_idx)?;
        let output = op.output.as_ref()?;
        // Only a write some read takes through the merge is sure to keep its
        // statement.
        if !self.output_is_read_by_phi(Some(block_idx), def_idx)
            || self.ssa_emitted_definition(block_idx, def_idx).is_some()
        {
            return None;
        }
        let carrier =
            self.merge_sibling_cmov_entry_register_binding_name(block, def_idx, output)?;
        let key = MaterializedVarnodeKey::new(output, op);
        if let Some(name) = self.materialized_vns.get(&key) {
            return (*name == carrier).then_some(carrier);
        }
        if self
            .merged_read_name_claims
            .get(&key)
            .is_some_and(|claimed| *claimed != carrier)
            || self
                .cover_proves_existing_name_claim_interferes(block_idx, def_idx, output, &carrier)
        {
            return None;
        }
        self.bind_materialized_output_to_existing_name(op, output, &carrier, true);
        self.early_named_definitions.insert(key);
        Some(carrier)
    }

    /// The variables `expr` reads.
    pub(in crate::midend::builder) fn variables_read_by(expr: &PreHirExpr) -> HashSet<String> {
        let mut read = HashSet::default();
        Self::collect_var_names_in_expr(expr, &mut read);
        read
    }

    /// Those of `variables` that are parameters. Guarded writes and the arms
    /// beside them update a parameter in place, so its variable still holds the
    /// register at the merge; no other variable is known to.
    pub(in crate::midend::builder) fn parameters_among(
        &self,
        mut variables: HashSet<String>,
    ) -> HashSet<String> {
        variables.retain(|name| self.params.values().any(|param| param.name == *name));
        variables
    }

    /// Whether a write in `span` of the block assigns one of `variables`. A
    /// write not lowered yet counts when it is known to update a parameter in
    /// place: under a guard, or as the other arm of one
    /// (`entry_carrier_shared_at_merge`).
    pub(in crate::midend::builder) fn assigns_one_of(
        &mut self,
        block_idx: usize,
        span: std::ops::Range<usize>,
        variables: &HashSet<String>,
    ) -> bool {
        let pcode = self.pcode;
        let Some(block) = pcode.blocks.get(block_idx) else {
            return false;
        };
        (span.start..span.end.min(block.ops.len())).any(|op_idx| {
            let op = &block.ops[op_idx];
            let Some(output) = op.output.as_ref() else {
                return false;
            };
            if let Some(name) = self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(output, op))
            {
                return variables.contains(name);
            }
            let updates_parameter = self
                .register_namer()
                .register_name_with_param_owned(output.offset, output.size)
                .is_some_and(|(name, index)| index.is_some() && variables.contains(&name))
                && is_register_space_id(output.space_id);
            updates_parameter
                && (self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
                    || self
                        .entry_carrier_shared_at_merge(block_idx, op_idx)
                        .is_some_and(|carrier| variables.contains(&carrier)))
        })
    }

    /// The materialized name of the nearest write of `output` that dominates
    /// the op at `block_idx`/`op_idx`.
    ///
    /// A read is named after that write: every write reaching a merge is
    /// emitted under one name, so whichever dominates the site carries it.
    /// `None` until that write has been materialized, or when the nearest
    /// write is of a different piece of the register.
    fn dominating_register_write_name(
        &mut self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        let saved_site = self
            .current_lowering_site
            .replace(LoweringSite { block_idx, op_idx });
        let dominating = self.lookup_dominating_def_site(output);
        self.current_lowering_site = saved_site;
        let (_, def_op) = dominating?;
        let def_output = def_op.output.as_ref()?;
        if VarnodeKey::from(def_output) != VarnodeKey::from(output) {
            return None;
        }
        self.materialized_vns
            .get(&MaterializedVarnodeKey::new(def_output, def_op))
            .cloned()
    }

    /// Where the value of `output`'s register that reaches the entry of
    /// `block_idx` comes from, or `None` when a partial or wider merge leaves
    /// it unknown.
    ///
    /// Scalar SSA places a phi wherever writes of a storage merge, and its phi
    /// placement is not pruned by liveness. So walking the dominator chain
    /// from the block upward, the first block that merges the register or
    /// the first strict dominator that writes it owns the reaching value;
    /// with neither, the function's entry value reaches the block.
    fn register_value_reaching_block_entry(
        &self,
        block_idx: usize,
        output: &Varnode,
    ) -> Option<ReachingRegisterCarrier> {
        let output_end = output.offset.saturating_add(u64::from(output.size));
        // `Some(true)`: a phi for exactly this storage; `Some(false)`: a phi
        // that only overlaps it.
        let merge_here = |block: usize| {
            let phis = u32::try_from(block)
                .ok()
                .and_then(|block| self.scalar_ssa.phis.get(&block))?;
            phis.iter()
                .filter(|phi| {
                    phi.storage.space_id == output.space_id
                        && phi.storage.offset < output_end
                        && output.offset
                            < phi
                                .storage
                                .offset
                                .saturating_add(u64::from(phi.storage.size))
                })
                .map(|phi| phi.storage.offset == output.offset && phi.storage.size == output.size)
                .reduce(|exact, other| exact && other)
        };
        let mut block = block_idx;
        loop {
            match merge_here(block) {
                Some(true) => return Some(ReachingRegisterCarrier::Merge(block)),
                Some(false) => return None,
                None => {}
            }
            match self.heritage_idom.get(block).copied().flatten() {
                Some(parent) => {
                    let writes_register = self.pcode.blocks.get(parent).is_some_and(|parent| {
                        parent.ops.iter().any(|op| {
                            op.output.as_ref().is_some_and(|written| {
                                self.varnode_aliases_value(written, output)
                                    || (written.space_id == output.space_id
                                        && written.offset < output_end
                                        && output.offset
                                            < written
                                                .offset
                                                .saturating_add(u64::from(written.size)))
                            })
                        })
                    });
                    if writes_register {
                        return Some(ReachingRegisterCarrier::DominatingWrite);
                    }
                    block = parent;
                }
                None => return (block == 0).then_some(ReachingRegisterCarrier::Entry),
            }
        }
    }

    /// The name of a call result that reaches a merge together with this
    /// definition of the call-result register.
    ///
    /// Every write reaching a merge is emitted under one name, so a read
    /// there names the value by any of them. A call result is bound before
    /// lowering begins (`prime_call_result_bindings`), so when a call on one
    /// path and this write on another both reach a block, this write is
    /// the one that must take the call's name: `eax = 0; if (c) eax = f();
    /// return eax` under two names returns 0 whatever `f` returned. Calls
    /// that would hand this write more than one name settle nothing.
    pub(super) fn call_result_name_merging_with_definition(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        if !self.register_namer().is_primary_return_register(output) {
            return None;
        }
        let call_sites = self
            .lookup_candidate_def_keys(&VarnodeKey::from(output))
            .iter()
            .filter_map(|candidate| self.def_sites.get(candidate))
            .flatten()
            .filter(|site| {
                self.pcode
                    .blocks
                    .get(site.block_idx)
                    .and_then(|block| block.ops.get(site.op_idx))
                    .is_some_and(|op| {
                        op.output.is_none()
                            && (matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                                || crate::midend::builder::init::op_is_supervisor_call(
                                    self.options,
                                    op,
                                ))
                    })
            })
            .map(|site| (site.block_idx, site.op_idx))
            .collect::<HashSet<_>>();
        if call_sites.is_empty() {
            return None;
        }
        // Blocks whose entry the write starting after `(block, op)` reaches.
        let entries_reached = |block_idx: usize, op_idx: usize| {
            let mut reached = HashSet::default();
            let mut pending = vec![(block_idx, op_idx + 1)];
            while let Some((block_idx, start)) = pending.pop() {
                let Some(block) = self.pcode.blocks.get(block_idx) else {
                    continue;
                };
                if start == 0 && !reached.insert(block_idx) {
                    continue;
                }
                let killed = block.ops.iter().enumerate().skip(start).any(|(idx, op)| {
                    call_sites.contains(&(block_idx, idx))
                        || op
                            .output
                            .as_ref()
                            .is_some_and(|written| self.varnode_aliases_value(written, output))
                });
                if killed {
                    continue;
                }
                if let Some(successors) = self.heritage_successors.get(block_idx) {
                    pending.extend(successors.iter().map(|successor| (*successor, 0)));
                }
            }
            reached
        };
        let reached_by_definition = entries_reached(block_idx, op_idx);
        if reached_by_definition.is_empty() {
            return None;
        }
        let mut names = call_sites.iter().filter_map(|&(call_block, call_op)| {
            let name = self.call_result_bindings.get(&LoweringSite {
                block_idx: call_block,
                op_idx: call_op,
            })?;
            entries_reached(call_block, call_op)
                .iter()
                .any(|block| reached_by_definition.contains(block))
                .then_some(name)
        });
        let name = names.next()?;
        names.all(|other| other == name).then(|| name.clone())
    }

    pub(super) fn primary_return_name_from_live_out_proof(
        &self,
        output: &Varnode,
        definition_block_idx: usize,
        definition_op_idx: usize,
        proof: DefinitionReachesReturnProof,
    ) -> Option<String> {
        if !self.register_namer().is_primary_return_register(output)
            || proof.definition_site() != (definition_block_idx, definition_op_idx)
        {
            return None;
        }
        // Size-exact HW name (eax for size-4). On x64, full-width RAX writes use
        // `full_width_primary_return_surface_name` so cmov can family-join onto
        // `rax`; forcing every live-out EAX onto `rax` collapses
        // `mov eax, imm; zext rax` into identity `rax = rax` and blocks
        // `return 7` narrowing.
        self.sla_hw_name(output.offset, output.size)
    }

    /// Freeze a primary-return low half into the full register when the full
    /// surface is required by a later same-block cmov body or by a
    /// cross-block use after an observed call carrier was overwritten.
    ///
    /// Shape: `IntZExt`/`IntSExt` writing pointer-size primary return from a
    /// narrower same-offset input (`IntZExt rax ← eax`), and a later op inside
    /// a same-block-forward CBranch skip that writes the primary return family
    /// (cmovl into EAX). That freeze must bind as `rax` so the cmov body
    /// family-joins onto the surface used by epilogue `return rax`.
    ///
    /// The latter case is deliberately limited to an observed call carrier and
    /// a non-local use. A local extension such as the RC4 index's freeze then
    /// `movzx al` keeps its temporary/low-byte identity.
    pub(super) fn full_width_primary_return_surface_name(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
    ) -> Option<String> {
        if !self.options.is_64bit || self.options.pointer_size < 8 {
            return None;
        }
        if output.is_constant
            || !is_register_space_id(output.space_id)
            || output.size != self.options.pointer_size
            || !self.register_namer().is_primary_return_register(output)
        {
            return None;
        }
        if !matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt) {
            return None;
        }
        let input = op.inputs.first()?;
        if input.is_constant
            || !is_register_space_id(input.space_id)
            || input.offset != output.offset
            || input.size >= output.size
            || !self.register_namer().is_primary_return_register(input)
        {
            return None;
        }
        if self
            .register_namer()
            .register_name_with_param_owned(output.offset, output.size)
            .is_some_and(|(_, idx)| idx.is_some())
        {
            return None;
        }
        if !self.later_same_block_cmov_writes_primary_return_family(block, op_idx, output)
            && !self.full_width_return_extension_overwrites_observed_call(block, op_idx, output)
        {
            return None;
        }
        self.sla_hw_name(output.offset, self.options.pointer_size)
            .or_else(|| self.sla_hw_name(output.offset, output.size))
    }

    /// A call's result is represented by the primary-return surface until a
    /// later definition proves otherwise. A narrower write followed by a
    /// widening extension is such a definition, but reusing the narrow
    /// materialization name does not update the full-width call carrier. If
    /// that extended value crosses a block boundary, preserve the full-width
    /// ABI surface so successor reads cannot recover the stale call result.
    fn full_width_return_extension_overwrites_observed_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> bool {
        if !self.output_has_nonlocal_use(block, op_idx, output) {
            return false;
        }
        let block_idx = self.lowering_block_index(block);
        let mut saw_partial_redefinition = false;
        for prior_idx in (0..op_idx).rev() {
            let prior_op = &block.ops[prior_idx];
            if let Some(prior_output) = prior_op.output.as_ref()
                && self.varnode_aliases_value(prior_output, output)
            {
                if prior_output.size >= output.size {
                    return false;
                }
                saw_partial_redefinition = true;
            }
            if saw_partial_redefinition
                && (matches!(prior_op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    || crate::midend::builder::init::op_is_supervisor_call(self.options, prior_op))
                && self.call_result_bindings.contains_key(&LoweringSite {
                    block_idx,
                    op_idx: prior_idx,
                })
            {
                return true;
            }
        }
        false
    }

    /// True when some later op in this block is inside a same-block-forward
    /// cmov body and writes the primary-return register family of `output`.
    fn later_same_block_cmov_writes_primary_return_family(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> bool {
        // Built once. `register_namer()` reconstructs the whole register
        // model on every call -- two fresh hash maps of every register in the
        // architecture -- and this loop used to ask for a new one per op. A
        // `sample` profile of `bzip2`'s `sendMTFValues` (112 blocks) put
        // essentially all of that function's 55 seconds inside this method.
        let namer = self.register_namer();
        if !namer.is_primary_return_register(output) {
            return false;
        }
        for later_idx in (op_idx + 1)..block.ops.len() {
            if !self.op_is_inside_same_block_forward_cmov_body(block, later_idx) {
                continue;
            }
            let Some(later_out) = block.ops[later_idx].output.as_ref() else {
                continue;
            };
            if later_out.offset == output.offset && namer.is_primary_return_register(later_out) {
                return true;
            }
        }
        false
    }

    /// True when the definition at `op_idx` is a bit-field insert into the
    /// previous value of `output`'s own storage: the new value contains
    /// old-value bits that this write did not overwrite.
    ///
    /// The shape recognised is exactly the one ARM `movt` lifts to
    /// (`movt rd, #imm` keeps the low half of `rd`):
    /// `t = reg & <non-zero constant mask>; ...; reg = u | t`. The final op
    /// names no register input, yet the old bits survive in it. It is checked
    /// at full register width: the final op is an `IntOr` combining a unique
    /// temp of the register's size that is `old & mask`, `old` being the
    /// register itself at the same size, with no narrowing between the old
    /// value and the result.
    ///
    /// Deliberately narrower than "keeps old bits": a write whose result is
    /// `zext(subpiece(old) & m)` (an AArch64 `w` write) replaces the whole
    /// register, so it is excluded. Real inserts whose lift differs are not
    /// recognised either, and keep their own names: ARM/Thumb `bfi` with a
    /// mask computed in uniques (`IntNegate`), and AArch64 64-bit `bfm`/`bfxil`
    /// where the destination is first copied to a unique. Those are not
    /// regressions; they were never shared. x86 sub-register writes (`mov ah,..`)
    /// are direct writes of a narrower register, not this shape.
    fn definition_keeps_unwritten_bits_of_prior_value(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> bool {
        let op = &block.ops[op_idx];
        if op.opcode != PcodeOpcode::IntOr {
            return false;
        }
        for input in &op.inputs {
            if input.is_constant || !is_unique_space_id(input.space_id) || input.size != output.size
            {
                continue;
            }
            let key = VarnodeKey::from(input);
            let Some(def_idx) = block.ops[..op_idx].iter().rposition(|candidate| {
                candidate
                    .output
                    .as_ref()
                    .is_some_and(|out| VarnodeKey::from(out) == key)
            }) else {
                continue;
            };
            let def = &block.ops[def_idx];
            if def.opcode != PcodeOpcode::IntAnd || def.inputs.len() != 2 {
                continue;
            }
            let keeps_old = def.inputs.iter().enumerate().any(|(i, old)| {
                let mask = &def.inputs[1 - i];
                !old.is_constant
                    && old.size == output.size
                    && self.varnode_aliases_value(old, output)
                    && mask.is_constant
                    && mask.offset != 0
            });
            if keeps_old {
                return true;
            }
        }
        false
    }

    pub(super) fn prove_same_block_register_join(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<SameBlockRegisterJoinProof> {
        self.prove_same_block_register_join_inner(block, op_idx, output, true)
    }

    /// The same proof, for a read that arrives before the default has a name
    /// (a terminator is lowered ahead of its block's statements): the proof
    /// then names the default's op and leaves `binding_name` empty.
    pub(in crate::midend::builder) fn prove_same_block_register_join_unnamed(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<SameBlockRegisterJoinProof> {
        self.prove_same_block_register_join_inner(block, op_idx, output, false)
    }

    fn prove_same_block_register_join_inner(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        require_name: bool,
    ) -> Option<SameBlockRegisterJoinProof> {
        if output.is_constant || !is_register_space_id(output.space_id) {
            return None;
        }
        // A bit-field update through temps shares the register's name only
        // when another block reads the result by that name: such a reader
        // cannot see this block's temporaries. A value consumed only inside
        // the block keeps its own name, so constant folding still composes
        // the two halves (`return 0x64104`, not `0x4104`-then-merge).
        let current_definition_reads_prior_value = block.ops[op_idx]
            .inputs
            .iter()
            .any(|input| self.varnode_aliases_value(input, output))
            || (self
                .first_output_use_site_outside_block_by_index(
                    self.lowering_block_index(block),
                    op_idx,
                    output,
                )
                .is_some()
                // Cross-block lowering can materialize this definition before
                // its own block is lowered, when the reader in the other
                // block asks for it. That reader has then already been given
                // this definition's name; renaming it to the prior
                // definition's name now would leave the reader naming a
                // variable nothing assigns. A definition that already carries
                // a name keeps it.
                && !self
                    .materialized_vns
                    .contains_key(&MaterializedVarnodeKey::new(output, &block.ops[op_idx]))
                && self.definition_keeps_unwritten_bits_of_prior_value(block, op_idx, output));
        // A plain same-block register rewrite is not a value join. In
        // particular, call argument registers are consumed by the ABI even
        // though the P-code CALL itself does not list those registers as
        // inputs. Reusing the prior binding across such a rewrite aliases
        // independent call carriers. The join proof is still valid for an
        // explicit self-update and for a write inside the guarded body of a
        // same-block cmov, where the two definitions represent one logical
        // value.
        if !current_definition_reads_prior_value
            && !self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
        {
            return None;
        }
        // A write inside a cmov body is conditional: it is one half of a
        // select with the reaching prior definition, whether or not its value
        // is consumed and the register redefined later in the block (a chain
        // of cmovs, or `cmov` then `dec`). The consumed-interval refusal is
        // for independent rewrites, which a guarded write never is.
        let consumed_then_redefined =
            Self::output_has_consumed_interval_before_redefinition(block, op_idx, output)
                && !current_definition_reads_prior_value;
        let guarded_write = self.op_is_inside_same_block_forward_cmov_body(block, op_idx);
        if consumed_then_redefined && !guarded_write {
            return None;
        }
        // A guarded write that is consumed and then redefined is joined only
        // with a prior of its own width: see below.
        let require_same_width = consumed_then_redefined && guarded_write;
        let block_idx = self.lowering_block_index(block);
        let output_key = VarnodeKey::from(output);
        for prior_idx in (0..op_idx).rev() {
            let prior_op = &block.ops[prior_idx];
            // An op that lists no output but defines registers its p-code
            // never names ends the search: a call destroys the registers the
            // ABI does not preserve, and a user-defined op (a syscall,
            // `int 0x80`) leaves its result in the return register. Nothing
            // before it is the default the guarded write selects against. A
            // write that reads the register is not such a select: its p-code
            // names the value it updates, and ending the search at an ISA-mode
            // switch left ARM's `pc = load; setISAMode; pc &= ~1` with two
            // names and `pc` undeclared.
            if !current_definition_reads_prior_value
                && prior_op.output.is_none()
                && ((prior_op.opcode == PcodeOpcode::CallOther
                    && self.clobbers_call_registers(prior_op))
                    || self.call_clobbers_register_varnode(output, prior_op))
            {
                return None;
            }
            let Some(prior_out) = prior_op.output.as_ref() else {
                continue;
            };
            let prior_key = VarnodeKey::from(prior_out);
            if prior_key != output_key
                && !Self::varnode_key_may_alias_output(&prior_key, &output_key)
                && !self.varnode_aliases_value(prior_out, output)
            {
                continue;
            }
            // A guarded write is one half of a select with the value the
            // register held before it. When the prior is wider than the write,
            // one name stands for both only if nothing observes the bytes the
            // write does not cover: a shared 64-bit variable written by a
            // 32-bit guarded move would sign-extend (or truncate) where the
            // machine zero-extends. A pure widening of the same storage
            // (`rax = zext(eax)`) says nothing new about the written bytes and
            // is skipped; any other prior of another width is a default only
            // when no read before the register is fully redefined is wider
            // than the write.
            if require_same_width
                && prior_out.size != output.size
                && Self::is_widening_of_same_storage(prior_op, prior_out, output)
            {
                continue;
            }
            // This heuristic exists for cmov-style same-block register
            // redefinition chains (a default value, then a conditional
            // override -- both representing one logical value). Without a
            // Cover check it also fires when a register is simply reused as
            // an unrelated scratch value later in the same block (e.g.
            // three sequential, independent lookup-table reads that each
            // pass through EAX for a different purpose). Ghidra's Cover
            // system would never merge those into one HighVariable; skip
            // this candidate the same way when the already-computed SSA
            // Cover positively proves the two definitions' live ranges
            // interfere, and keep searching further back for one that
            // doesn't.
            //
            // None of that applies to a guarded write. When the guard is
            // false the register still holds its reaching definition,
            // whatever that value was computed for, so the two meet at the
            // join by construction. The cover reads the instruction-local
            // branch as straight-line code and can call them interfering
            // (`lea rdi,[r9-16]; cmovb rdi,r9`); skipping the reaching
            // definition then lost the default, or picked an older one that
            // does not reach.
            if !guarded_write
                && self.cover_proves_distinct_and_interfering(
                    block_idx, op_idx, output, prior_idx, prior_out,
                )
            {
                continue;
            }
            let name = match self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(prior_out, prior_op))
                .cloned()
            {
                Some(name) => name,
                None if !require_name => String::new(),
                None => return None,
            };
            // A non-guarded narrow write (`sar ax, 0xf`, `xor al, bl`) leaves
            // the uncovered upper bytes of `prior_out` intact. Joining it onto
            // the wider variable would overwrite those bytes with the narrow
            // result unless the architecture zero-extends the write (e.g.
            // 32-bit writes to 64-bit GPRs on x86-64).
            if !guarded_write
                && prior_out.size > output.size
                && !self.register_key_zero_extends(&output_key, &prior_key)
            {
                return None;
            }
            let mut widen_to_bytes = None;
            if require_same_width {
                // The width that matters is the one the variable is declared
                // at as well as the writing varnode's: a 64-bit write into a
                // 32-bit variable truncates it, and a 32-bit write into a
                // 64-bit one extends it (sign-extends where the machine
                // zero-extends).
                let binding_width = match self.temps.get(&name).map(|binding| &binding.ty) {
                    Some(NirType::Int { bits, .. }) => Some(bits / 8),
                    _ => None,
                };
                if binding_width.is_some_and(|width| width < output.size)
                    || prior_out.size < output.size
                {
                    return None;
                }
                let prior_width = binding_width.unwrap_or(0).max(prior_out.size);
                if prior_width > output.size {
                    // A wider default is the select's other half only when it
                    // is a constant: the constant can be read at the guarded
                    // write's width, and nothing may observe the bytes above
                    // it. A computed wider value carries bits (and a type) the
                    // narrow write does not, and sharing one variable with it
                    // changed the type of unrelated later definitions.
                    let constant_default = prior_op.opcode == PcodeOpcode::Copy
                        && prior_op
                            .inputs
                            .first()
                            .is_some_and(|input| input.is_constant);
                    if !constant_default
                        || prior_out.offset != output.offset
                        || !self.guarded_write_observed_only_at_its_own_width(
                            block,
                            op_idx,
                            output,
                            output.offset,
                            prior_width,
                        )
                    {
                        return None;
                    }
                    widen_to_bytes = Some(prior_width);
                } else if prior_width != output.size {
                    return None;
                }
            }
            return Some(SameBlockRegisterJoinProof {
                binding_name: name,
                prior_op_idx: prior_idx,
                widen_to_bytes,
            });
        }
        None
    }

    /// Where the guarded write at `op_idx` lies in the wider variable `name` it
    /// joins, as `(bytes of the variable, bits below the write)`, when the
    /// variable's other bytes have to survive the write: `cmovg dx, ax` keeps
    /// bits 16..63 of `rdx`.
    ///
    /// Splicing the write in takes integer masks and casts, so `None` when the
    /// variable, the written value or the register may hold a floating-point
    /// number (`vmovgt.f32 s2, s0` over a `d1`): there the masks do not type
    /// and a cast converts the value instead of moving its bits. `None` also
    /// when nothing reads the bytes the write leaves alone.
    pub(super) fn guarded_write_lane_of_wider_variable(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        name: &str,
        rhs: &PreHirExpr,
    ) -> Option<(u32, u32)> {
        if !is_register_varnode(output)
            || !matches!(output.size, 1 | 2 | 4)
            || !self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
        {
            return None;
        }
        // The nearest write that covers more than this one. Another guarded
        // write of the same lane (a chain of cmovs) leaves the variable as
        // wide as it was; any other write of the register ends the search.
        let mut wide = None;
        for (prior_idx, prior_op) in block.ops[..op_idx].iter().enumerate().rev() {
            let Some(prior_out) = prior_op.output.as_ref() else {
                if self.call_clobbers_register_varnode(output, prior_op) {
                    return None;
                }
                continue;
            };
            if prior_out.space_id != output.space_id
                || prior_out.offset >= output.offset + u64::from(output.size)
                || output.offset >= prior_out.offset + u64::from(prior_out.size)
            {
                continue;
            }
            if prior_out.size > output.size && Self::varnode_covers(prior_out, output) {
                wide = Some((prior_op, prior_out));
                break;
            }
            if VarnodeKey::from(prior_out) != VarnodeKey::from(output)
                || !self.op_is_inside_same_block_forward_cmov_body(block, prior_idx)
            {
                return None;
            }
        }
        let (wide_op, wide_out) = wide?;
        if self.register_key_zero_extends(&VarnodeKey::from(output), &VarnodeKey::from(wide_out))
            || self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(wide_out, wide_op))
                .is_none_or(|bound| bound != name)
        {
            return None;
        }
        let wide_bytes = match self.lookup_expr_source_type(&PreHirExpr::Var(name.to_string())) {
            NirType::Int { bits, .. } => bits / 8,
            _ => return None,
        };
        let below = u32::try_from(output.offset - wide_out.offset).ok()?;
        let shift = self.ssa_piece_shift(wide_out.size, below, output.size);
        if !matches!(wide_bytes, 2 | 4 | 8)
            || output.size >= wide_bytes
            || shift + output.size * 8 > wide_bytes * 8
            || !matches!(
                self.lookup_expr_source_type(rhs),
                NirType::Int { .. } | NirType::Bool | NirType::Ptr(_)
            )
            || self.guarded_write_observed_only_at_its_own_width(
                block,
                op_idx,
                output,
                wide_out.offset,
                wide_out.size,
            )
            || self.register_may_hold_float(wide_out)
        {
            return None;
        }
        Some((wide_bytes, shift))
    }

    /// Whether `register` belongs to the floating-point file, or any operation
    /// of the function uses part of it as a floating-point number. A register's
    /// variable can still be typed as an integer when its writes are lowered
    /// (a load, a vector operation), so its type alone does not tell.
    fn register_may_hold_float(&self, register: &Varnode) -> bool {
        let overlaps = |vn: &Varnode| {
            !vn.is_constant
                && vn.space_id == register.space_id
                && vn.offset < register.offset + u64::from(register.size)
                && register.offset < vn.offset + u64::from(vn.size)
        };
        let namer = self.register_namer();
        self.sla_hw_name(register.offset, register.size)
            .is_some_and(|name| self.float_bank_abi().is_float_register(&name))
            || (namer.float_return_registers().iter().any(overlaps)
                && !namer.primary_return_registers().iter().any(overlaps))
            || self
                .pcode
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .any(|op| {
                    let (reads_float, writes_float) = match op.opcode {
                        PcodeOpcode::FloatInt2Float => (false, true),
                        PcodeOpcode::FloatEqual
                        | PcodeOpcode::FloatNotEqual
                        | PcodeOpcode::FloatLess
                        | PcodeOpcode::FloatLessEqual
                        | PcodeOpcode::FloatNan
                        | PcodeOpcode::FloatTrunc => (true, false),
                        opcode => {
                            let float = is_float_operation(opcode);
                            (float, float)
                        }
                    };
                    (reads_float && op.inputs.iter().any(overlaps))
                        || (writes_float && op.output.as_ref().is_some_and(overlaps))
                })
    }

    /// Every read of the register after the guarded write at `op_idx` and
    /// before an unconditional redefinition of the wider storage the write is
    /// part of (`wide_offset`, `wide_size`) reads no more than the
    /// `output.size` bytes the write covers, so the bytes around them are never
    /// observed. A call, return or branch (an implicit reader), or the end of
    /// the block without such a redefinition, answers `false`.
    fn guarded_write_observed_only_at_its_own_width(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        wide_offset: u64,
        wide_size: u32,
    ) -> bool {
        let overlaps = |vn: &Varnode| {
            !vn.is_constant
                && vn.space_id == output.space_id
                && vn.offset < wide_offset + u64::from(wide_size)
                && wide_offset < vn.offset + u64::from(vn.size)
        };
        for (idx, op) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if matches!(
                op.opcode,
                PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::Return
                    | PcodeOpcode::Branch
                    | PcodeOpcode::BranchInd
            ) {
                return false;
            }
            if op.inputs.iter().any(|input| {
                overlaps(input) && (input.offset != output.offset || input.size > output.size)
            }) {
                return false;
            }
            if let Some(written) = op.output.as_ref()
                && overlaps(written)
                && written.offset == wide_offset
                && written.size >= wide_size
                && !self.op_is_inside_same_block_forward_cmov_body(block, idx)
            {
                return true;
            }
        }
        false
    }

    /// `prior_out = zext/sext(input)` where `input` is the same register
    /// storage as `output`: it widens the register without changing the bytes
    /// `output` names.
    fn is_widening_of_same_storage(
        prior_op: &PcodeOp,
        prior_out: &Varnode,
        output: &Varnode,
    ) -> bool {
        matches!(prior_op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt)
            && prior_out.size > output.size
            && prior_out.offset == output.offset
            && prior_op.inputs.first().is_some_and(|input| {
                !input.is_constant
                    && is_register_space_id(input.space_id)
                    && input.offset == output.offset
                    && input.size == output.size
            })
    }

    /// The binding of the default half when `op_idx` is the guarded half of
    /// one instruction's select: SLEIGH lowers `csel`/`cinc` to
    /// `tmp = a; if (cond) goto L; tmp = b; L:`, all at one machine address.
    pub(super) fn instruction_select_half_binding_name(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        if output.is_constant || !Self::op_is_inside_instruction_local_skip(block, op_idx) {
            return None;
        }
        let output_key = VarnodeKey::from(output);
        let address = block.ops.get(op_idx)?.address;
        let (prior_idx, prior_op, prior_out) = block.ops[..op_idx]
            .iter()
            .enumerate()
            .rev()
            .take_while(|(_, op)| op.address == address)
            .find_map(|(idx, op)| {
                op.output
                    .as_ref()
                    .filter(|out| VarnodeKey::from(*out) == output_key)
                    .map(|out| (idx, op, out))
            })?;
        if Self::op_is_inside_instruction_local_skip(block, prior_idx)
            || !Self::is_overwritten_only_inside_instruction_local_skip(block, prior_idx, prior_out)
        {
            return None;
        }
        self.materialized_vns
            .get(&MaterializedVarnodeKey::new(prior_out, prior_op))
            .cloned()
    }

    pub(super) fn output_has_consumed_interval_before_redefinition(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> bool {
        !Self::collect_output_use_sites_in_block(block, op_idx, output).is_empty()
            && Self::first_output_redefinition_in_block(block, op_idx, output).is_some()
    }

    pub(super) fn live_register_lhs_name_for_passthrough_join_store_producer(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
        rhs: &PreHirExpr,
    ) -> Option<(String, u32)> {
        if output.is_constant
            || !is_unique_space_id(output.space_id)
            || !Self::rhs_is_safe_scalar_live_register_merge(rhs)
        {
            return None;
        }
        for (consumer_idx, consumer_op) in self.output_use_sites_in_block(block, op_idx, output) {
            if !matches!(
                consumer_op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::Cast
            ) {
                continue;
            }
            if !consumer_op
                .inputs
                .iter()
                .any(|input| self.varnode_aliases_value(input, output))
            {
                continue;
            }
            let Some(consumer_output) = consumer_op.output.as_ref() else {
                continue;
            };
            let consumer_rhs = PreHirExpr::Var("producer".to_string());
            let Some((name, binding_size)) = self.live_register_lhs_name_for_safe_missing_merge(
                block,
                consumer_idx,
                consumer_op,
                consumer_output,
                &consumer_rhs,
                ReplacementValuePlan::incomplete(
                    ReplacementReadClass::Merge,
                    MaterializationRejectionReason::MissingMergeBinding,
                ),
            ) else {
                continue;
            };
            return Some((name, binding_size.min(output.size)));
        }
        None
    }

    pub(super) fn live_register_lhs_name_for_safe_missing_merge(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        output: &Varnode,
        rhs: &PreHirExpr,
        replacement_plan: ReplacementValuePlan,
    ) -> Option<(String, u32)> {
        if replacement_plan.rejection_reason()
            != Some(MaterializationRejectionReason::MissingMergeBinding)
            || output.is_constant
            || !is_register_space_id(output.space_id)
            || !Self::rhs_is_safe_scalar_live_register_merge(rhs)
        {
            if is_register_space_id(output.space_id) {}
            return None;
        }
        let proof = self.describe_missing_merge_binding_proof(block, op_idx, output, rhs)?;
        let live_register_join = proof.relation
            == MissingMergeBindingRelation::PredicateMergeMissing
            || (proof.consumer_kind == DisallowedSingleConsumerConsumerKind::StoreValue
                && proof.relation == MissingMergeBindingRelation::JoinMergeMissing);
        let live_register_loop_carried = proof.relation
            == MissingMergeBindingRelation::LoopHeaderMergeMissing
            && matches!(
                proof.consumer_kind,
                DisallowedSingleConsumerConsumerKind::OtherData
                    | DisallowedSingleConsumerConsumerKind::Predicate
                    | DisallowedSingleConsumerConsumerKind::StoreValue
            );
        if !live_register_join && !live_register_loop_carried {
            return None;
        }
        let definition_block_idx = self.lowering_block_index(block);
        let merge_block_idx = self.address_to_index.get(&proof.merge_block).copied()?;
        let reach_proof = self.prove_definition_reaches_block_entry(
            definition_block_idx,
            op_idx,
            output,
            merge_block_idx,
        )?;
        debug_assert_eq!(
            reach_proof.definition_site(),
            (definition_block_idx, op_idx)
        );
        debug_assert_eq!(reach_proof.target_block(), merge_block_idx);
        let output_key = VarnodeKey::from(output);
        if !live_register_loop_carried {
            self.gpr_family_index_for_key(&output_key)?;
        }
        if self.options.calling_convention == CallingConvention::AArch64
            && output.size == 8
            && matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::Cast)
            && op.inputs.first().is_some_and(|input| input.size <= 4)
        {
            return self.sla_hw_name(output.offset, 4).map(|name| (name, 4));
        }
        let safe_non_loop_register_copy_join = live_register_join
            && !live_register_loop_carried
            && op.opcode == PcodeOpcode::Copy
            && matches!(rhs, PreHirExpr::Var(_))
            && output.size == self.options.pointer_size
            && !self.register_namer().is_primary_return_register(output)
            && !self
                .abi_state()
                .param_slot_for_varnode(output)
                .is_some_and(|slot| slot < self.named_entry_param_arity())
            && !self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
            && !self.previous_value_computed_again_after(
                LoweringSite {
                    block_idx: definition_block_idx,
                    op_idx,
                },
                output,
            )
            && !self
                .dom_tree
                .dominates(definition_block_idx, merge_block_idx)
            && !self.block_can_reach(merge_block_idx, definition_block_idx, merge_block_idx);
        if live_register_loop_carried || safe_non_loop_register_copy_join {
            // A missing loop-header incoming value can be the ABI-owned entry
            // state rather than an unowned scratch register. When entry-use
            // inference has already proved this slot is a formal parameter,
            // keep the carrier on that formal so the first loop iteration is
            // initialized from the caller's value. Unproven slots continue to
            // use their hardware identity below; prior-definition cases are
            // likewise handled by the existing loop-carrier proof before this
            // missing-merge fallback.
            if live_register_loop_carried
                && let Some(param_index) = self.abi_state().param_slot_for_varnode(output)
                && param_index < self.named_entry_param_arity()
            {
                let name = self.abi_state().param_name(param_index);
                self.trace_path_sensitive_register_merge(
                    block.start_address,
                    op.seq_num,
                    output,
                    proof.relation,
                    proof.consumer_kind,
                    name.as_str(),
                );
                return Some((name, output.size));
            }
            let name = self.sla_hw_name(output.offset, output.size)?;
            if crate::arch::x86::x86_gpr_family_index(name.as_str()).is_none()
                && self.gpr_family_index_for_key(&output_key).is_none()
            {
                return None;
            }
            if self.cover_proves_block_entry_reuse_unsafe(
                definition_block_idx,
                op_idx,
                output,
                merge_block_idx,
            ) {
                return None;
            }
            self.trace_path_sensitive_register_merge(
                block.start_address,
                op.seq_num,
                output,
                proof.relation,
                proof.consumer_kind,
                name.as_str(),
            );
            return Some((name, output.size));
        }
        None
    }

    pub(super) fn rhs_is_safe_scalar_live_register_merge(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => true,
            PreHirExpr::Cast { ty, expr } | PreHirExpr::Unary { ty, expr, .. } => {
                Self::type_is_scalar_live_register_merge(ty)
                    && Self::rhs_is_safe_scalar_live_register_merge(expr)
            }
            PreHirExpr::Binary { ty, lhs, rhs, .. } => {
                Self::type_is_scalar_live_register_merge(ty)
                    && Self::rhs_is_safe_scalar_live_register_merge(lhs)
                    && Self::rhs_is_safe_scalar_live_register_merge(rhs)
            }
            PreHirExpr::Call { .. }
            | PreHirExpr::Load { .. }
            | PreHirExpr::PtrOffset { .. }
            | PreHirExpr::Index { .. }
            | PreHirExpr::AggregateCopy { .. }
            | PreHirExpr::FieldAccess { .. }
            | PreHirExpr::Select { .. } => false,
        }
    }

    fn type_is_scalar_live_register_merge(ty: &NirType) -> bool {
        matches!(ty, NirType::Bool | NirType::Int { .. })
    }
}

/// Where the value of a register that reaches a block's entry lives.
enum ReachingRegisterCarrier {
    /// The function's entry value, carried by the ABI parameter.
    Entry,
    /// The phi of the register at this block, carried by its merge binding.
    Merge(usize),
    /// A write in a strict dominator, with no merge in between.
    DominatingWrite,
}
