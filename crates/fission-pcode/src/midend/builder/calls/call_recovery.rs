use super::state::CallArgumentMergePlan;
use super::*;
use crate::midend::builder::entry_analysis::{
    stack_pointer_constant_adjustment, x86_caller_cleanup_after,
};
use crate::midend::builder::merge_selects::MergeSelect;
use fission_midend_core::ir::sanitize_c_identifier;
use fission_pcode_ir::block_cfg::signed_const_displacement;

mod unwalked;

fn resolve_add_op_stack_address(
    builder: &PreviewBuilder<'_>,
    add: &PcodeOp,
) -> Option<(StackBase, i64)> {
    if add.inputs.len() < 2 {
        return None;
    }
    if let Some((base, offset)) = builder.resolve_stack_address(&add.inputs[0]) {
        return signed_const_displacement(&add.inputs[1])
            .and_then(|delta| offset.checked_add(delta).map(|sum| (base, sum)));
    }
    if let Some((base, offset)) = builder.resolve_stack_address(&add.inputs[1]) {
        return signed_const_displacement(&add.inputs[0])
            .and_then(|delta| offset.checked_add(delta).map(|sum| (base, sum)));
    }
    None
}

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn abi_state(&self) -> AbiState {
        AbiState::new_with_cspec(
            self.options.calling_convention,
            self.options.is_64bit,
            self.options.pointer_size,
            self.stack_frame_size,
            self.options.cspec_param_offsets.clone(),
            self.options.cspec_stack_arg_base,
            self.options.cspec_extrapop,
        )
        .with_frame_pointer_established(self.entry_frame_pointer_established)
        .with_big_endian(self.options.is_big_endian)
        .with_register_model(self.register_namer().model.clone())
    }

    fn surface_call_carrier_name(&mut self, vn: &Varnode) -> Option<String> {
        if let Some(param) = self.register_param(vn) {
            return Some(param);
        }
        if vn.space_id == UNIQUE_SPACE_ID {
            return self
                .register_namer()
                .x86_unique_register_name(vn.offset, vn.size)
                .map(str::to_string);
        }
        if is_register_varnode(vn) {
            return Some(
                self.sla_hw_name(vn.offset, vn.size)
                    .unwrap_or_else(|| "reg".to_string())
                    .to_string(),
            );
        }
        None
    }

    fn param_index_for_varnode(
        &self,
        vn: &Varnode,
        include_rust_sleigh_space: bool,
    ) -> Option<usize> {
        if include_rust_sleigh_space {
            if !is_register_varnode(vn) {
                return None;
            }
        } else if vn.space_id != REGISTER_SPACE_ID {
            return None;
        }
        self.abi_state().param_slot_for_varnode(vn)
    }

    fn debug_call_recovery(&self, message: &str) {
        if preview_debug_enabled() {
            eprintln!("[mlil-preview] stage=call_arg_recovery {message}");
        }
    }

    fn normalize_recovered_call_arg(&self, expr: PreHirExpr) -> PreHirExpr {
        let (value, fallback) = match expr {
            PreHirExpr::Const(value, ty) => (value, PreHirExpr::Const(value, ty)),
            PreHirExpr::Cast { ty, expr } => {
                let PreHirExpr::Const(value, _) = *expr else {
                    return PreHirExpr::Cast { ty, expr };
                };
                (value, PreHirExpr::Const(value, ty))
            }
            expr => return expr,
        };
        if value <= 0 {
            return fallback;
        }
        let Some(ctx) = self.type_context else {
            return fallback;
        };
        ctx.call_target_refs
            .get(&(value as u64))
            .map(|target_ref| PreHirExpr::Var(sanitize_c_identifier(&target_ref.symbol)))
            .unwrap_or(fallback)
    }

    pub(in crate::midend::builder) fn is_callee_saved_register_varnode(
        &self,
        vn: &Varnode,
    ) -> bool {
        is_callee_saved_register(self.options, self.register_namer(), vn)
    }

    fn call_preserves_argument_register(&self, vn: &Varnode, call: &PcodeOp) -> bool {
        let Some(param_slot) = self.param_index_for_varnode(vn, true) else {
            return false;
        };
        let written_slots = match super::super::resolve_lifted_direct_call_target(
            call,
            self.options,
            self.type_context,
        ) {
            Some(symbol) => self
                .type_context
                .and_then(|context| context.call_effect_summaries.get(&symbol))
                .and_then(|summary| summary.modified_argument_register_slots.as_ref()),
            // A local callee with no symbol: its proven writes by address.
            None => (call.opcode == PcodeOpcode::Call)
                .then(|| call.inputs.first())
                .flatten()
                .and_then(|target| {
                    self.type_context.and_then(|context| {
                        context.callee_argument_register_writes.get(&target.offset)
                    })
                }),
        };
        let Some(written_slots) = written_slots else {
            return false;
        };
        !written_slots.contains(&param_slot)
    }

    pub(in crate::midend) fn call_clobbers_register_varnode(
        &self,
        vn: &Varnode,
        op: &PcodeOp,
    ) -> bool {
        op.opcode.is_call()
            && !self.is_callee_saved_register_varnode(vn)
            && !self.call_preserves_argument_register(vn, op)
    }

    fn check_ancestor_realistic(
        &self,
        vn: &Varnode,
        def_site: &crate::midend::builder::DefSite,
        call_block_idx: usize,
        call_op_idx: usize,
    ) -> bool {
        // Every argument register is caller-saved, so a call anywhere on the
        // path from the definition to this call site destroys the value. The
        // intermediate-block sweep below is Ghidra's; it misses the two ends
        // of the path, and a call sits at one of them more often than in the
        // middle -- a block that *ends* in a call, with the next block
        // starting at the call site, is the ordinary shape of two calls in a
        // row. Missing it let a previous call's staged arguments be recovered
        // as this call's: `setutent()`, which takes none, came out as
        // `setutent(14, __act, 0, xVar25)` -- the preceding `sigaction`'s.
        let clobbered_in = |block_idx: usize, range: std::ops::Range<usize>| {
            self.pcode.blocks[block_idx].ops[range]
                .iter()
                .any(|op| self.call_clobbers_register_varnode(vn, op))
        };
        if def_site.block_idx == call_block_idx {
            return def_site.op_idx < call_op_idx
                && !clobbered_in(
                    call_block_idx,
                    def_site.op_idx + 1
                        ..call_op_idx.min(self.pcode.blocks[call_block_idx].ops.len()),
                );
        }

        if !self.dom_tree.dominates(def_site.block_idx, call_block_idx) {
            return false;
        }

        let def_block_len = self.pcode.blocks[def_site.block_idx].ops.len();
        if clobbered_in(
            def_site.block_idx,
            (def_site.op_idx + 1).min(def_block_len)..def_block_len,
        ) || clobbered_in(
            call_block_idx,
            0..call_op_idx.min(self.pcode.blocks[call_block_idx].ops.len()),
        ) {
            return false;
        }

        // According to Ghidra 11.4.2 AncestorRealistic:
        for intermediate_idx in def_site.block_idx + 1..call_block_idx {
            if !self
                .dom_tree
                .dominates(def_site.block_idx, intermediate_idx)
            {
                continue;
            }
            if !self.dom_tree.dominates(intermediate_idx, call_block_idx) {
                continue;
            }
            let inter_block = &self.pcode.blocks[intermediate_idx];
            for op in &inter_block.ops {
                if self.call_clobbers_register_varnode(vn, op) {
                    return false;
                }
            }
        }

        true
    }

    /// The writes of `vn` that reach the call with no call clobbering it on
    /// the way, and whether some path reaches the function's entry with no
    /// write at all (the register's entry value reaches the call too). None
    /// when a call clobbers it on some path, or the search gives up.
    fn collect_reaching_writes(
        &self,
        vn: &Varnode,
        call_block_idx: usize,
        call_idx: usize,
    ) -> Option<(Vec<LoweringSite>, bool)> {
        const MAX_PREDECESSOR_BLOCKS: usize = 64;
        let call_block = self.pcode.blocks.get(call_block_idx)?;
        for (op_idx, op) in call_block
            .ops
            .iter()
            .enumerate()
            .take(call_idx.min(call_block.ops.len()))
            .rev()
        {
            if Self::is_identity_copy_def(op) {
                continue;
            }
            if op
                .output
                .as_ref()
                .is_some_and(|out| Self::varnode_covers_or_aliases_register(out, vn))
            {
                return Some((
                    vec![LoweringSite {
                        block_idx: call_block_idx,
                        op_idx,
                    }],
                    false,
                ));
            }
            if self.call_clobbers_register_varnode(vn, op) {
                return None;
            }
        }

        let initial_preds = self.predecessors.get(call_block_idx)?;
        if initial_preds.is_empty() {
            return Some((Vec::new(), true));
        }
        let mut reaches_entry = false;
        let mut queue: std::collections::VecDeque<usize> = initial_preds.iter().copied().collect();
        let mut visited = HashSet::default();
        let mut reached_defs: Vec<LoweringSite> = Vec::new();

        while let Some(pred_idx) = queue.pop_front() {
            if !visited.insert(pred_idx) {
                continue;
            }
            if visited.len() > MAX_PREDECESSOR_BLOCKS {
                return None;
            }
            let pred_pcode_idx = self.pcode_block_idx(pred_idx);
            let pred_block = self.pcode.blocks.get(pred_pcode_idx)?;
            let mut defined = false;
            for (op_idx, op) in pred_block.ops.iter().enumerate().rev() {
                if Self::is_identity_copy_def(op) {
                    continue;
                }
                if self.call_clobbers_register_varnode(vn, op) {
                    return None;
                }
                if op
                    .output
                    .as_ref()
                    .is_some_and(|out| Self::varnode_covers_or_aliases_register(out, vn))
                {
                    reached_defs.push(LoweringSite {
                        block_idx: pred_pcode_idx,
                        op_idx,
                    });
                    // A write a same-block forward branch can skip (`cmovz
                    // rdi, rax`) is not the last write on the path that
                    // skips it: that path carries the write before it.
                    // Stopping here lost `mov edi, msg` ahead of the cmov,
                    // and a merge variable assigned only by the cmov and the
                    // other paths was read unassigned when the cmov did not
                    // fire.
                    if self.op_is_inside_same_block_forward_cmov_body(pred_block, op_idx) {
                        continue;
                    }
                    defined = true;
                    break;
                }
            }
            if !defined {
                let preds = self.predecessors.get(pred_idx)?;
                if preds.is_empty() {
                    reaches_entry = true;
                }
                queue.extend(preds.iter().copied());
            }
        }

        reached_defs.sort_by_key(|site| (site.block_idx, site.op_idx));
        reached_defs.dedup_by_key(|site| (site.block_idx, site.op_idx));
        Some((reached_defs, reaches_entry))
    }

    /// The writes of `vn` that reach the call, when every path to it ends at
    /// one with no call clobbering the register on the way.
    fn collect_unclobbered_reaching_defs(
        &self,
        vn: &Varnode,
        call_block_idx: usize,
        call_idx: usize,
    ) -> Option<Vec<LoweringSite>> {
        let (writes, reaches_entry) = self.collect_reaching_writes(vn, call_block_idx, call_idx)?;
        (!reaches_entry && !writes.is_empty()).then_some(writes)
    }

    /// The parameter variable that holds `vn` at the call when its entry
    /// value merges there with writes, every one of which was emitted under
    /// that variable: `if (c) param_1 = 0;` ahead of `f(param_1)` (Thumb
    /// `ittt lt; mov.lt r0, #0` before a tail call). The variable holds the
    /// entry value until one of those writes, so it is the merge.
    fn entry_merge_parameter_arg(
        &self,
        vn: &Varnode,
        call_block_idx: usize,
        call_idx: usize,
    ) -> Option<PreHirExpr> {
        let (writes, true) = self.collect_reaching_writes(vn, call_block_idx, call_idx)? else {
            return None;
        };
        if writes.is_empty() {
            return None;
        }
        let slot = self.abi_state().param_slot_for_varnode(vn)?;
        let name = self.params.get(&slot)?.name.clone();
        writes
            .iter()
            .all(|site| {
                self.pcode
                    .blocks
                    .get(site.block_idx)
                    .and_then(|block| block.ops.get(site.op_idx))
                    .and_then(|op| {
                        self.materialized_vns
                            .get(&MaterializedVarnodeKey::new(op.output.as_ref()?, op))
                    })
                    == Some(&name)
            })
            .then_some(PreHirExpr::Var(name))
    }

    pub(in crate::midend::builder) fn recover_unclobbered_predecessor_arg(
        &mut self,
        vn: &Varnode,
        call_block_idx: usize,
        call_idx: usize,
    ) -> Option<PreHirExpr> {
        if let Some(expr) = self.entry_merge_parameter_arg(vn, call_block_idx, call_idx) {
            return Some(expr);
        }
        let reached_defs = self.collect_unclobbered_reaching_defs(vn, call_block_idx, call_idx)?;
        if let Some(expr) = self.ssa_emitted_read(vn) {
            return Some(self.normalize_recovered_call_arg(expr));
        }
        if let Some(name) = self.promise_call_argument_merge(&reached_defs) {
            return Some(PreHirExpr::Var(name));
        }

        let mut shared_name: Option<String> = None;
        for &site in &reached_defs {
            let def_op = self
                .pcode
                .blocks
                .get(site.block_idx)?
                .ops
                .get(site.op_idx)?;
            let out = def_op.output.as_ref()?;
            let key = MaterializedVarnodeKey::new(out, def_op);
            let Some(name) = self.materialized_vns.get(&key) else {
                shared_name = None;
                break;
            };
            match &shared_name {
                None => shared_name = Some(name.clone()),
                Some(existing) if existing == name => {}
                Some(_) => {
                    shared_name = None;
                    break;
                }
            }
        }
        if let Some(name) = shared_name {
            return Some(PreHirExpr::Var(name));
        }

        let mut path_values: Vec<PreHirExpr> = Vec::with_capacity(reached_defs.len());
        for &site in &reached_defs {
            let def_op = self
                .pcode
                .blocks
                .get(site.block_idx)?
                .ops
                .get(site.op_idx)?
                .clone();
            let expr = self
                .lower_def_op_at(site, &def_op, &mut HashSet::default())
                .ok()?;
            if !path_values.contains(&expr) {
                path_values.push(expr);
            }
        }
        if path_values.len() > 1
            && let Some(expr) = self.triangle_select_arg(&reached_defs, call_block_idx)
        {
            return Some(self.normalize_recovered_call_arg(expr));
        }
        let merged = writes_merge_at_call(reached_defs.len(), &path_values);
        if merged {
            // Every incoming path defines the register and no call clobbers
            // it between that definition and this call (proved above), so the
            // argument is the register's merged value at the call site: one
            // value per path, joined. `lea rsi, msg_k; jmp join` on each edge
            // into `join: call dcgettext` is the ordinary shape; dropping the
            // slot printed `dcgettext(0)` and lost every message.
            //
            // The merged read must come from those definitions. A read equal
            // to one path's value is that path alone, and a read of the
            // register's entry value (its parameter) is a parameter the
            // caller never received: the lowering found no definition at the
            // call even though every path has one. Neither is the join, so
            // the slot stays empty -- and a parameter binding the rejected
            // read created is withdrawn with it. A read of the bare register
            // (`rdx`) is the same entry value before parameter naming.
            let live_in_name = if is_register_varnode(vn) {
                self.sla_hw_name(vn.offset, vn.size)
            } else {
                None
            };
            let had_live_in = live_in_name
                .as_ref()
                .is_some_and(|name| self.temps.contains_key(name));
            let entry_param = {
                let abi = self.abi_state();
                abi.param_slot_for_varnode(vn)
                    .map(|slot| (slot, abi.param_name(slot)))
            };
            let had_binding = entry_param
                .as_ref()
                .is_some_and(|(slot, _)| self.params.contains_key(slot));
            let had_name = entry_param
                .as_ref()
                .is_some_and(|(_, name)| self.used_param_local_names.contains(name));
            let expr = self.lower_varnode(vn, &mut HashSet::default()).ok()?;
            let mut bare = &expr;
            while let PreHirExpr::Cast { expr: inner, .. } = bare {
                bare = inner;
            }
            let reads_entry_value = matches!(bare, PreHirExpr::Var(var)
                if entry_param.as_ref().is_some_and(|(_, name)| var == name)
                    || live_in_name.as_ref().is_some_and(|name| var.eq_ignore_ascii_case(name)));
            self.debug_call_recovery(&format!(
                "join_arg vn=0x{:x}/{} merged={} entry={:?} rejected={}",
                vn.offset,
                vn.size,
                print_prehir_expr(&expr),
                entry_param,
                reads_entry_value || path_values.contains(&expr)
            ));
            // A merged variable that is the emitted name of some of the
            // writes reaching the call but not of the others stands for those
            // writes only: the other paths' values never reach it
            // (`target3(17, ...)` for a three-way merge whose only named
            // write is 17). A name no reaching write owns -- a stack slot or
            // join variable the merge itself is stored in -- is the merge.
            //
            // A write is looked up by the varnode it writes: `vn` is the slot
            // in the canonical register space, the lifted write is in the
            // lifter's (and may be a narrower view), and a name filed under
            // one is not found under the other -- every write then looked
            // unnamed, and a variable only the first path assigns was taken
            // for the merge (`release(5)` for writes of 5 and 7).
            let owners = reached_defs
                .iter()
                .map(|&site| {
                    self.pcode
                        .blocks
                        .get(site.block_idx)
                        .and_then(|block| block.ops.get(site.op_idx))
                        .and_then(|op| {
                            self.name_emitted_for_definition(
                                op.output.as_ref().unwrap_or(vn),
                                site,
                                op,
                            )
                        })
                })
                .collect::<Vec<_>>();
            let named_by_some_paths_only = matches!(bare, PreHirExpr::Var(var)
                if owners.iter().any(|owner| matches!(owner, Some(PreHirExpr::Var(name)) if name == var))
                    && owners.iter().any(|owner| !matches!(owner, Some(PreHirExpr::Var(name)) if name == var)));
            // A read rebuilt from the CFG's shape (a select over the arms of
            // a diamond) takes each arm's last write for that arm's value,
            // which a write a same-block forward branch can skip (a cmov) is
            // not; only a variable every reaching write is emitted under
            // spells such a merge.
            let conditional_write = !matches!(bare, PreHirExpr::Var(_))
                && reached_defs.iter().any(|site| {
                    self.pcode.blocks.get(site.block_idx).is_some_and(|block| {
                        self.op_is_inside_same_block_forward_cmov_body(block, site.op_idx)
                    })
                });
            let rejected = reads_entry_value
                || path_values.contains(&expr)
                || named_by_some_paths_only
                || conditional_write;
            self.debug_call_recovery(&format!(
                "join_arg named_by_some_paths_only={named_by_some_paths_only}"
            ));
            if rejected {
                if let Some(name) = live_in_name
                    && !had_live_in
                {
                    self.temps.remove(&name);
                }
                if let Some((slot, name)) = entry_param {
                    if !had_binding {
                        self.params.remove(&slot);
                    }
                    if !had_name {
                        self.used_param_local_names.remove(&name);
                    }
                }
                return None;
            }
            return Some(self.normalize_recovered_call_arg(expr));
        }
        path_values
            .pop()
            .map(|expr| self.normalize_recovered_call_arg(expr))
    }

    /// Group the writes that reach an exact call's argument register
    /// together with other writes, so that each group is emitted under one
    /// variable (see [`CallArgumentMergePlan`]).
    ///
    /// Invariant: a call whose callee is proven to read a register slot reads
    /// it however many writes reach it. One write is that write's value. For
    /// several, the register's value at the call is whichever ran last, and
    /// no single write's expression is it; dropping the slot instead printed
    /// `__gconv_release_shlib()` for a callee that reads `rdi`, after
    /// `mov rdi, [rdi]` on one path and `call *rax; mov rdi, [rbx]` on the
    /// other.
    ///
    /// One variable written at every member of a group is the register at
    /// the call: the writes that reach the call are the last writes of the
    /// register on their paths (no call or other write of it in between,
    /// which `collect_unclobbered_reaching_defs` proves), so the last write
    /// of the variable before the call is the last write of the register.
    /// Groups that share a write share a variable, which keeps that true at
    /// each of their calls.
    ///
    /// Left out: writes of a different width than the slot (a partial write
    /// leaves the rest of the register, which the variable would not hold),
    /// writes that are one value on every path (a constant the existing
    /// recovery prints as itself), and the conditional overwrite the existing
    /// recovery prints as a select.
    pub(in crate::midend::builder) fn plan_exact_call_argument_merges(&mut self) {
        self.call_argument_merges = CallArgumentMergePlan::default();
        if !self.virtual_block_map.is_empty() {
            if super::super::debug::preview_builder_diag_enabled() {
                eprintln!("[DIAG] call-arg merge plan: skipped, virtual blocks");
            }
            return;
        }
        let pcode = self.pcode;
        let param_slots = self.abi_state().effective_param_reg_slots();
        let mut groups: Vec<Vec<LoweringSite>> = Vec::new();
        for (block_idx, block) in pcode.blocks.iter().enumerate() {
            if block.index as usize != block_idx {
                continue;
            }
            for (call_idx, op) in block.ops.iter().enumerate() {
                if !matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::Branch
                ) {
                    continue;
                }
                let Some(exact) =
                    self.exact_call_integer_register_slots(block, call_idx, param_slots.len())
                else {
                    continue;
                };
                for &slot in &exact.slots {
                    let (offset, size) = param_slots[slot];
                    let vn = Varnode {
                        space_id: REGISTER_SPACE_ID,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    };
                    let defs = self.collect_unclobbered_reaching_defs(&vn, block_idx, call_idx);
                    let planned = defs.as_ref().is_some_and(|defs| {
                        defs.len() >= 2
                            && self.reaching_writes_need_a_merge_variable(&vn, defs, block_idx)
                    });
                    if super::super::debug::preview_builder_diag_enabled() {
                        eprintln!(
                            "[DIAG] call-arg merge plan: call=0x{:x} slot={} defs={:?} planned={}",
                            op.address,
                            slot,
                            defs.as_ref().map(|defs| defs
                                .iter()
                                .map(|site| (site.block_idx, site.op_idx))
                                .collect::<Vec<_>>()),
                            planned
                        );
                    }
                    if let Some(defs) = defs.filter(|_| planned) {
                        groups.push(defs);
                    }
                }
            }
        }
        // Groups sharing a write become one group.
        let mut group_of: HashMap<(usize, usize), usize> = HashMap::default();
        for (id, defs) in groups.iter().enumerate() {
            let joined: Vec<usize> = defs
                .iter()
                .filter_map(|site| group_of.get(&(site.block_idx, site.op_idx)).copied())
                .collect();
            let target = joined.iter().copied().min().unwrap_or(id);
            for site in defs {
                group_of.insert((site.block_idx, site.op_idx), target);
            }
            if !joined.is_empty() {
                for group in group_of.values_mut() {
                    if joined.contains(group) {
                        *group = target;
                    }
                }
            }
        }
        self.call_argument_merges.groups = group_of;
    }

    /// Whether the writes reaching a call in `vn` carry a value no single
    /// one of them spells, and none of the existing spellings applies.
    fn reaching_writes_need_a_merge_variable(
        &self,
        vn: &Varnode,
        defs: &[LoweringSite],
        call_block_idx: usize,
    ) -> bool {
        let mut constant: Option<Option<i64>> = None;
        for site in defs {
            let Some(op) = self
                .pcode
                .blocks
                .get(site.block_idx)
                .and_then(|block| block.ops.get(site.op_idx))
            else {
                return false;
            };
            let Some(output) = op.output.as_ref() else {
                return false;
            };
            // Compare the register, not the space: the slot is named in the
            // canonical register space and the lifted write in the lifter's.
            // A storage the SSA emission plan names already carries every
            // write reaching a merge under one name.
            if !is_register_varnode(output)
                || output.offset != vn.offset
                || output.size != vn.size
                || self.ssa_emission_owns(output)
                || matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                )
            {
                return false;
            }
            let value = (op.opcode == PcodeOpcode::Copy)
                .then(|| op.inputs.first())
                .flatten()
                .filter(|input| input.is_constant)
                .map(|input| input.constant_val);
            constant = match constant {
                None => Some(value),
                Some(previous) if previous == value => Some(previous),
                Some(_) => Some(None),
            };
        }
        !matches!(constant, Some(Some(_)))
            && self
                .conditional_overwrite_shapes(defs, call_block_idx)
                .is_empty()
    }

    /// The variable the write at `(block_idx, op_idx)` is emitted under, when
    /// it is planned into a call argument merge; whichever of the group's
    /// writes or calls asks first names it.
    pub(in crate::midend::builder) fn call_argument_merge_name(
        &mut self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        let group = *self.call_argument_merges.groups.get(&(block_idx, op_idx))?;
        if let Some(name) = self.call_argument_merges.names.get(&group) {
            return Some(name.clone());
        }
        let ty = type_from_size(output.size, false);
        let name = self.next_unused_temp_binding_name(&ty);
        if is_register_space_id(output.space_id) {
            record_register_origin(&name, output.offset, output.size);
        }
        self.temps.insert(
            name.clone(),
            PreHirBinding {
                name: name.clone(),
                ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::TempPreserved),
                initializer: None,
            },
        );
        self.call_argument_merges.names.insert(group, name.clone());
        Some(name)
    }

    /// The copy into its merge group's variable that a planned write needs
    /// when it is emitted under another name -- a loop-carried update or a
    /// select half keeps the name its own rule gives it, and the group's
    /// variable is assigned its value right after, where the register is.
    pub(in crate::midend::builder) fn call_argument_merge_copy(
        &mut self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        emitted_as: &str,
    ) -> Option<PreHirStmt> {
        let name = self.call_argument_merge_name(block_idx, op_idx, output)?;
        if name == emitted_as {
            return None;
        }
        self.call_argument_merges.copied.insert((block_idx, op_idx));
        Some(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name),
            rhs: PreHirExpr::Var(emitted_as.to_string()),
        })
    }

    /// The variable of the merge group every one of `reached_defs` belongs
    /// to, promised to the call that reads it: each write of the group must
    /// be emitted under it, which is checked once the body is lowered.
    fn promise_call_argument_merge(&mut self, reached_defs: &[LoweringSite]) -> Option<String> {
        if !self.call_argument_merges.promises_allowed || reached_defs.len() < 2 {
            return None;
        }
        let mut groups = reached_defs.iter().map(|site| {
            self.call_argument_merges
                .groups
                .get(&(site.block_idx, site.op_idx))
                .copied()
        });
        let group = groups.next()??;
        if !groups.all(|other| other == Some(group)) {
            return None;
        }
        let first = reached_defs[0];
        let output = self
            .pcode
            .blocks
            .get(first.block_idx)?
            .ops
            .get(first.op_idx)?
            .output
            .clone()?;
        let name = self.call_argument_merge_name(first.block_idx, first.op_idx, &output)?;
        self.call_argument_merges.promised.insert(group);
        Some(name)
    }

    /// Promised groups with a write that was not emitted under the group's
    /// variable: a call reads that variable on a path where it was never
    /// assigned the register's value.
    fn broken_call_argument_promises(&self) -> std::collections::BTreeSet<usize> {
        let plan = &self.call_argument_merges;
        plan.promised
            .iter()
            .copied()
            .filter(|group| {
                let name = plan.names.get(group);
                plan.groups
                    .iter()
                    .filter(|(_, member)| *member == group)
                    .any(|(&(block_idx, op_idx), _)| {
                        let Some(op) = self
                            .pcode
                            .blocks
                            .get(block_idx)
                            .and_then(|block| block.ops.get(op_idx))
                        else {
                            return true;
                        };
                        let Some(output) = op.output.as_ref() else {
                            return true;
                        };
                        self.materialized_vns
                            .get(&MaterializedVarnodeKey::new(output, op))
                            != name
                            && !plan.copied.contains(&(block_idx, op_idx))
                    })
            })
            .collect()
    }

    /// Lower the function body so that every call reading a merge group's
    /// variable sees it assigned on every path.
    ///
    /// Each attempt lowers from the state before lowering. A promise one
    /// attempt breaks -- a write of the group emitted under another name, or
    /// not at all -- drops that group from the plan for the next, whose calls
    /// then take the recovery's other answers. After a few attempts the body
    /// is lowered once more with no promises at all, which has none to break.
    pub(in crate::midend::builder) fn lower_body_keeping_call_argument_promises(
        &mut self,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        const PROMISING_ATTEMPTS: usize = 3;
        if self.call_argument_merges.groups.is_empty() {
            return self.lower_function_body();
        }
        let checkpoint = self.clone();
        let mut dropped = std::collections::BTreeSet::new();
        for attempt in 0..PROMISING_ATTEMPTS {
            if attempt > 0 {
                *self = checkpoint.clone();
                self.call_argument_merges
                    .groups
                    .retain(|_, group| !dropped.contains(group));
            }
            let lowered = super::super::with_isolated_register_origins(|| {
                let body = self.lower_function_body()?;
                let broken = self.broken_call_argument_promises();
                if broken.is_empty() {
                    return Ok(Some(body));
                }
                if super::super::debug::preview_builder_diag_enabled() {
                    let plan = &self.call_argument_merges;
                    let named = |site: &(usize, usize)| {
                        let op = &self.pcode.blocks[site.0].ops[site.1];
                        op.output.as_ref().and_then(|output| {
                            self.materialized_vns
                                .get(&MaterializedVarnodeKey::new(output, op))
                                .cloned()
                        })
                    };
                    let members = plan
                        .groups
                        .iter()
                        .filter(|(_, group)| broken.contains(group))
                        .map(|(site, group)| (*group, *site, plan.names.get(group), named(site)))
                        .collect::<Vec<_>>();
                    eprintln!(
                        "[DIAG] call-arg merge plan: attempt={attempt} broken (group, site, \
                         variable, emitted as)={members:?}"
                    );
                }
                dropped.extend(broken);
                Ok(None)
            })?;
            if let Some(body) = lowered {
                return Ok(body);
            }
        }
        *self = checkpoint;
        self.call_argument_merges
            .groups
            .retain(|_, group| !dropped.contains(group));
        self.call_argument_merges.promises_allowed = false;
        self.lower_function_body()
    }

    /// Whether more than one write reaches the call with `vn` intact: the
    /// argument is then a merge, and any single write's value is the value on
    /// its own paths only.
    fn argument_register_merges(
        &self,
        vn: &Varnode,
        call_block_idx: usize,
        call_idx: usize,
    ) -> bool {
        self.collect_unclobbered_reaching_defs(vn, call_block_idx, call_idx)
            .is_some_and(|defs| defs.len() > 1)
    }

    /// The `(branch write, arm write)` pairs for which two writes reaching a
    /// call have the shape of a conditional overwrite: one write in the
    /// branch block before its conditional branch, the other in the arm that
    /// branch enters, the arm entered only from the branch and leaving only
    /// to the call's block, which the branch's other edge also reaches.
    pub(in crate::midend::builder) fn conditional_overwrite_shapes(
        &self,
        reached_defs: &[LoweringSite],
        call_block_idx: usize,
    ) -> Vec<(LoweringSite, LoweringSite)> {
        let [first, second] = reached_defs else {
            return Vec::new();
        };
        let original_count = self.pcode.blocks.len();
        if first.block_idx >= original_count
            || second.block_idx >= original_count
            || call_block_idx >= original_count
            || !self.virtual_block_map.is_empty()
        {
            return Vec::new();
        }
        [(*first, *second), (*second, *first)]
            .into_iter()
            .filter(|&(branch_def, arm_def)| {
                let branch_idx = branch_def.block_idx;
                let arm_idx = arm_def.block_idx;
                let Some(branch_succs) = self.successors.get(branch_idx) else {
                    return false;
                };
                if branch_succs.len() != 2
                    || !branch_succs.contains(&arm_idx)
                    || !branch_succs.contains(&call_block_idx)
                    || self.predecessors.get(arm_idx).map(Vec::as_slice) != Some(&[branch_idx])
                    || self.successors.get(arm_idx).map(Vec::as_slice) != Some(&[call_block_idx])
                {
                    return false;
                }
                let branch_block = &self.pcode.blocks[branch_idx];
                self.block_terminator_index(branch_block)
                    .and_then(|term_idx| Some((term_idx, branch_block.ops.get(term_idx)?)))
                    .is_some_and(|(term_idx, term_op)| {
                        term_op.opcode == PcodeOpcode::CBranch
                            && term_op.inputs.len() >= 2
                            && branch_def.op_idx < term_idx
                    })
            })
            .collect()
    }

    /// The merged argument of a conditional overwrite -- `x = a; if (c)
    /// x = b; call(x)`, the shape of a predicated or conditional move -- as
    /// `c ? b : a`.
    ///
    /// Exactly two writes reach the call: one in the branch block before its
    /// conditional branch, one in the arm that branch enters. The arm is
    /// entered only from the branch and leaves only to the call's block, which
    /// the branch's other edge also reaches directly, so the branch condition
    /// decides which write the call sees.
    pub(in crate::midend::builder) fn triangle_select_arg(
        &mut self,
        reached_defs: &[LoweringSite],
        call_block_idx: usize,
    ) -> Option<PreHirExpr> {
        for (branch_def, arm_def) in self.conditional_overwrite_shapes(reached_defs, call_block_idx)
        {
            let branch_idx = branch_def.block_idx;
            let arm_idx = arm_def.block_idx;
            // The branch's own recovered condition, as the printed `if` uses
            // it: lowering the raw flag operand instead made every flag the
            // condition reads a live variable (`cf = ...; zf = ...;`).
            let LoweredTerminator::Cond {
                cond, true_target, ..
            } = self.lower_block_terminator(branch_idx).ok()?
            else {
                continue;
            };
            let arm_on_true = if true_target == self.block_target_key(arm_idx) {
                true
            } else if true_target == self.block_target_key(call_block_idx) {
                false
            } else {
                continue;
            };
            let lower_def = |this: &mut Self, site: LoweringSite| -> Option<PreHirExpr> {
                let def_op = this
                    .pcode
                    .blocks
                    .get(site.block_idx)?
                    .ops
                    .get(site.op_idx)?
                    .clone();
                this.lower_def_op_at(site, &def_op, &mut HashSet::default())
                    .ok()
            };
            let branch_value = lower_def(self, branch_def)?;
            let arm_value = lower_def(self, arm_def)?;
            let incoming = vec![
                (branch_idx, branch_value.clone()),
                (arm_idx, arm_value.clone()),
            ];
            let (then_expr, else_expr) = if arm_on_true {
                (arm_value, branch_value)
            } else {
                (branch_value, arm_value)
            };
            let def_out = self
                .pcode
                .blocks
                .get(arm_def.block_idx)?
                .ops
                .get(arm_def.op_idx)?
                .output
                .clone()?;
            let ty = type_from_size(def_out.size, false);
            let select = MergeSelect {
                name: String::new(),
                storage: def_out,
                branch: branch_idx,
                incoming,
                select: PreHirExpr::Select {
                    cond: Box::new(cond),
                    then_expr: Box::new(then_expr),
                    else_expr: Box::new(else_expr),
                    ty,
                },
            };
            return Some(self.inline_select_value(call_block_idx, select));
        }
        None
    }

    fn resolve_call_store_stack_address(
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
                if op.opcode.is_control_flow() {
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

    fn recover_call_stack_args_from_block(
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
            if prev.opcode.is_control_flow() {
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

    fn x86_32_stack_call_args_enabled(&self) -> bool {
        self.options.pointer_size == 4
            && self.options.calling_convention == CallingConvention::X86_32
    }

    /// Gated functions run base's copy of this rule instead:
    /// `recover_x86_32_stack_args_unwalked` (`call_recovery/unwalked.rs`).
    fn recover_x86_32_stack_args_from_block(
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
    fn x86_32_push_arg_stores(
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
            if prev.opcode.is_control_flow() {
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
    fn x86_32_stack_args_kept_past_pads(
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
    fn x86_32_trailing_stack_args_have_an_effect(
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
    fn max_alignment_pad_slots(&self) -> usize {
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
    fn x86_32_trailing_pad_slots(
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
    fn x86_32_declared_stack_arg_stores(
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
    fn x86_32_argument_slot_stores(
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
            if prev.opcode.is_control_flow() {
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

    /// Whether the store at `store_idx` writes a register's value as it
    /// stands (`push edx`), directly or through the temporary its own
    /// instruction copied it into.
    fn x86_32_store_value_is_register(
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
    fn x86_32_store_registers_rewritten_before(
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
                    if op.opcode.is_call() && Some(op.address) != call_address {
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
    fn x86_32_store_memory_rewritten_before(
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
    fn x86_32_value_reads_esp_moved_before(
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

    /// Lower the stores [`Self::x86_32_declared_stack_arg_stores`] chose,
    /// as far as their values still read right at the call.
    ///
    /// A value is lowered at its store, and a register it reads can come
    /// out as that register's name. The walk passed over instructions
    /// between the store and the call, and when one of them rewrites the
    /// register, the name reads the newer value: `lea eax, [ebp-8]; push
    /// eax; mov eax, [ebp+8]; mov eax, [eax]; push eax; call f` printed
    /// `f(eax, eax)` in a loop that keeps `eax` as a variable. The arguments
    /// stop before such a value; one lowered to the register's definition
    /// (`&local_8`) reads right and is kept.
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `lower_x86_32_stack_arg_stores_unwalked` (`call_recovery/unwalked.rs`).
    fn lower_x86_32_stack_arg_stores(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        stores: &[usize],
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let mut out = Vec::with_capacity(stores.len());
        for &op_idx in stores {
            let rhs = block.ops[op_idx].inputs.last().expect("store rhs").clone();
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            // Each kind of store is lowered the way its own scan lowers it,
            // so a call keeps the argument values it had whichever scan
            // found them.
            let is_push = self.x86_32_store_is_push(block, op_idx);
            let value = self.with_lowering_site(site, |this| {
                if is_push {
                    this.lower_varnode(&rhs, &mut HashSet::default())
                } else {
                    this.lower_x86_32_staged_store_value(&rhs)
                }
            })?;
            let rewritten = self.x86_32_store_registers_rewritten_before(block, op_idx, call_idx);
            // A value computed from `esp` (`lea eax, [esp+0x1c]`, `mov eax,
            // [esp+0x30]`) is relative to the stack pointer at that point,
            // which pushes move before the call: `lea eax,[esp+0x1c]; push
            // eax; lea eax,[esp+0x1c]; push eax` passes two addresses four
            // bytes apart, which the output would show as one.
            if self.x86_32_value_reads_esp_moved_before(block, op_idx, call_idx)
                || self.x86_32_store_memory_rewritten_before(block, op_idx, call_idx)
            {
                break;
            }
            if rewritten.iter().any(|name| {
                fission_midend_structuring::guarded_tail_pure::expr_contains_var(&value, name)
            }) {
                break;
            }
            out.push(self.normalize_recovered_call_arg(value));
        }
        self.debug_call_recovery(&format!("x86_32_declared_stack_args={}", out.len()));
        Ok(out)
    }

    /// The stack facts of the direct callee of call `op`, read off its body.
    pub(super) fn x86_32_callee_stack_frame(
        &self,
        op: &PcodeOp,
    ) -> Option<fission_midend_core::ir::NirCalleeStackFrame> {
        super::callee_stack_frame_of_call(self.type_context, op, self.pcode_space_numbering)
    }

    /// How many argument slots the direct callee of call `op` can read: its
    /// body touches no stack byte past them. The call pushed a pointer-sized
    /// return address at the callee's entry stack pointer, so argument slot
    /// `i` starts `pointer_size * (i + 1)` bytes above it.
    fn x86_32_callee_stack_slot_bound(&self, op: &PcodeOp) -> Option<usize> {
        let extent = self.x86_32_callee_stack_frame(op)?.incoming_stack_extent?;
        let ptr_size = u64::from(self.options.pointer_size);
        if ptr_size == 0 {
            return None;
        }
        let past_return_address = extent.saturating_sub(ptr_size);
        usize::try_from(past_return_address.div_ceil(ptr_size)).ok()
    }

    /// Whether the store at `store_idx` is a `push`: a store through the bare
    /// stack pointer after the same instruction moved it down.
    fn x86_32_store_is_push(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> bool {
        let Some(store) = block.ops.get(store_idx) else {
            return false;
        };
        if store.opcode != PcodeOpcode::Store
            || !store
                .inputs
                .get(1)
                .is_some_and(|pointer| self.is_x86_32_esp(pointer))
        {
            return false;
        }
        block.ops[..store_idx]
            .iter()
            .rev()
            .take_while(|op| op.address == store.address)
            .any(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|output| self.is_x86_32_esp(output))
                    && self
                        .x86_32_esp_constant_adjustment(op)
                        .is_some_and(|delta| delta < 0)
            })
    }

    /// `esp = esp ± c`: the signed change to the stack pointer, if `op` is one.
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_esp_constant_adjustment_unwalked` (`call_recovery/unwalked.rs`).
    fn x86_32_esp_constant_adjustment(&self, op: &PcodeOp) -> Option<i64> {
        stack_pointer_constant_adjustment(op, |vn| self.is_x86_32_esp(vn))
    }

    /// The displacement `k` of a store to `[esp + k]`, read from the stack
    /// pointer register itself or from an address the same instruction
    /// computed from it.
    fn x86_32_esp_relative_store_displacement(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> Option<i64> {
        let store = block.ops.get(store_idx)?;
        let pointer = store.inputs.get(1)?;
        if self.is_x86_32_esp(pointer) {
            return Some(0);
        }
        for prev in block.ops[..store_idx].iter().rev() {
            if prev.address != store.address {
                return None;
            }
            if prev.output.as_ref() == Some(pointer) {
                return self.x86_32_esp_constant_adjustment(prev);
            }
            if prev
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
            {
                return None;
            }
        }
        None
    }

    /// The bytes the caller releases right after the call at `call_idx`
    /// ([`x86_caller_cleanup_after`]).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_caller_cleanup_after_unwalked` (`call_recovery/unwalked.rs`).
    fn x86_32_caller_cleanup_after(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<i64> {
        x86_caller_cleanup_after(block, call_idx, |vn| self.is_x86_32_esp(vn))
            .map(|(released, _)| released)
    }

    /// Lower a staged store RHS to a frozen value for cdecl CallInd args.
    ///
    /// gcc-m32 -O0 stages via `mov eax, [ebp+c]; mov [esp], eax` then reloads
    /// `eax` with the function pointer. Naively lowering through live EAX (or a
    /// temp alias of EAX) lets normalize rewrite arg0 to `param_1`. Prefer the
    /// incoming stack-parameter surface reached by the Copy/Load chain at the
    /// defining site.
    fn lower_x86_32_staged_store_value(
        &mut self,
        rhs: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if let Some((def_site, def_op)) = self.lookup_def_site(rhs)
            && matches!(
                def_op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            )
            && def_op.inputs.len() == 1
        {
            let src = def_op.inputs[0].clone();
            return self.with_lowering_site(def_site, |this| {
                if let Some(name) = this.try_x86_32_stack_param_snapshot(&src) {
                    return Ok(PreHirExpr::Var(name));
                }
                this.lower_varnode(&src, &mut HashSet::default())
            });
        }
        if let Some(name) = self.try_x86_32_stack_param_snapshot(rhs) {
            return Ok(PreHirExpr::Var(name));
        }
        self.lower_varnode(rhs, &mut HashSet::default())
    }

    /// If `vn` is (or Copy-reaches) a Load from an incoming stack param slot,
    /// return that formal's surface name (`param_N`).
    fn try_x86_32_stack_param_snapshot(&mut self, vn: &Varnode) -> Option<String> {
        if !self.x86_32_stack_call_args_enabled() {
            return None;
        }
        if is_register_varnode(vn) {
            return self.stack_param_name_reaching_register(vn);
        }
        // Unique temp that is a direct Load from [ebp+k], or Copy of such a load.
        if let Some((_, op)) = self.lookup_def_site(vn) {
            if op.opcode == PcodeOpcode::Load {
                return self.stack_param_name_from_load_op(op);
            }
            if matches!(
                op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            ) && op.inputs.len() == 1
            {
                let input = op.inputs.first()?.clone();
                if is_register_varnode(&input) {
                    return self.stack_param_name_reaching_register(&input);
                }
                if let Some((_, src_op)) = self.lookup_def_site(&input)
                    && src_op.opcode == PcodeOpcode::Load
                {
                    return self.stack_param_name_from_load_op(src_op);
                }
            }
        }
        None
    }

    /// Recover cdecl args staged as `mov [esp+k], val` (k ≥ 0) before CallInd.
    /// Distinct from push-below-ESP (`offset < 0`) and from frame restage (`[ebp+8]`).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `recover_x86_32_esp_staged_args_unwalked` (`call_recovery/unwalked.rs`).
    pub(in crate::midend::builder) fn recover_x86_32_esp_staged_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let stores = self.x86_32_esp_staged_arg_stores(block, call_idx);
        // Lowered latest first, the order the scan meets them in.
        let mut lowered = std::collections::BTreeMap::new();
        let mut by_position = stores.iter().copied().enumerate().collect::<Vec<_>>();
        by_position.sort_by_key(|&(_, op_idx)| std::cmp::Reverse(op_idx));
        for (slot, op_idx) in by_position {
            let rhs = block.ops[op_idx].inputs.last().expect("store rhs");
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            let value =
                self.with_lowering_site(site, |this| this.lower_x86_32_staged_store_value(rhs))?;
            lowered.insert(slot, self.normalize_recovered_call_arg(value));
        }
        let out = lowered.into_values().collect::<Vec<_>>();
        self.debug_call_recovery(&format!("x86_32_esp_staged_args={}", out.len()));
        Ok(out)
    }

    /// The stores [`Self::recover_x86_32_esp_staged_args_from_block`] reads
    /// as the call's stack arguments, in argument order: `mov [esp+k], v`
    /// staging that fills the slots from the first up, each slot counted
    /// from the stack pointer the call starts with
    /// ([`Self::call_stack_pointer_coordinate`]).
    ///
    /// A store's offset counts from the post-prologue depth, and a block
    /// that pushed before the call stands below it: `sub esp, 8; push
    /// 0x55434b4d; push esi; mov [esp+0x10], ecx; call f` spills `ecx` to
    /// the offset the call's first slot would have at that depth, and read
    /// as one it passed `f(ecx)` in place of `f(esi, 0x55434b4d)`. A slot a
    /// push wrote is the push scan's, and ends the staging here.
    fn x86_32_esp_staged_arg_stores(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Vec<usize> {
        const MAX_STACK_ARGS: usize = 32;
        let ptr_size = i64::from(self.options.pointer_size);
        if ptr_size <= 0 {
            return Vec::new();
        }
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let call_coordinate = self.call_stack_pointer_coordinate(block, call_idx);
        // Slot -> the latest store into it, or `None` for a push.
        let mut slots = std::collections::BTreeMap::<usize, Option<usize>>::new();

        for prev_idx in (0..scan_end).rev() {
            if slots.len() >= MAX_STACK_ARGS {
                break;
            }
            let prev = &block.ops[prev_idx];
            // Call instruction may share address with retaddr push — skip those ops.
            if Some(prev.address) == call_address {
                continue;
            }
            if prev.opcode.is_control_flow() {
                if self.call_is_terminal_branchind_artifact(block, prev_idx) {
                    continue;
                }
                break;
            }
            if prev.opcode != PcodeOpcode::Store || prev.inputs.len() < 3 {
                continue;
            }
            // A push moves `esp` before it stores, so its `[esp]` is not the
            // slot a staged `mov [esp], v` names: read as one, every push of
            // `push 2; push 1; call f` was argument 0 and `f(1)` lost the 2.
            // The push scan places pushes.
            let is_push = self.x86_32_store_is_push(block, prev_idx);
            let Some((StackBase::Rsp, offset)) =
                self.resolve_call_store_stack_address(block, prev_idx)
            else {
                continue;
            };
            // Staged args sit at [esp+0], [esp+4], … before the retaddr push.
            let Some(relative) = offset
                .checked_sub(call_coordinate)
                .filter(|relative| *relative >= 0 && relative % ptr_size == 0)
            else {
                continue;
            };
            let Ok(stack_index) = usize::try_from(relative / ptr_size) else {
                continue;
            };
            slots
                .entry(stack_index)
                .or_insert((!is_push).then_some(prev_idx));
        }

        (0..)
            .map_while(|slot| slots.get(&slot).copied().flatten())
            .take(MAX_STACK_ARGS)
            .collect()
    }

    /// Recover stack args from frame-pointer-relative Stores into the incoming
    /// parameter region (`[ebp+8]`, `[ebp+c]`, …) used by cdecl tail-call
    /// restaging before `jmp reg` / `CallInd`.
    fn recover_x86_32_frame_restaged_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        const MAX_STACK_ARGS: usize = 32;
        let abi = self.abi_state();
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let mut recovered = std::collections::BTreeMap::<usize, PreHirExpr>::new();

        let mut scan_blocks: Vec<(&crate::pcode::PcodeBasicBlock, usize)> = vec![(block, scan_end)];
        if matches!(
            block.ops.get(call_idx).map(|op| op.opcode),
            Some(PcodeOpcode::BranchInd | PcodeOpcode::CallInd)
        ) {
            if let Some(block_idx) = self.block_position(block)
                && let Some(preds) = self.predecessors.get(block_idx)
                && let [pred_idx] = preds.as_slice()
                && let Some(pred_block) = self.pcode.blocks.get(*pred_idx)
            {
                scan_blocks.push((pred_block, pred_block.ops.len()));
            }
        }

        for (scan_block, scan_limit) in scan_blocks {
            for prev_idx in (0..scan_limit).rev() {
                if recovered.len() >= MAX_STACK_ARGS {
                    break;
                }
                let prev = &scan_block.ops[prev_idx];
                if Some(prev.address) == call_address {
                    continue;
                }
                if prev.opcode.is_control_flow() {
                    if prev.opcode == PcodeOpcode::CallOther
                        && prev.output.is_none()
                        && Some(prev.address) == call_address
                    {
                        continue;
                    }
                    if self.call_is_terminal_branchind_artifact(scan_block, prev_idx) {
                        continue;
                    }
                    if std::ptr::eq(scan_block, block) {
                        break;
                    }
                    continue;
                }
                if prev.opcode != PcodeOpcode::Store || prev.inputs.len() < 3 {
                    continue;
                }
                let site = LoweringSite {
                    block_idx: scan_block.index as usize,
                    op_idx: prev_idx,
                };
                let stack_address = self.with_lowering_site(site, |this| {
                    this.resolve_call_store_stack_address(scan_block, prev_idx)
                });
                let Some((base, offset)) = stack_address else {
                    continue;
                };
                let Some(stack_index) = abi.incoming_stack_argument_index(base, offset) else {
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
                recovered.insert(stack_index, self.normalize_recovered_call_arg(value));
            }
        }

        let mut out = Vec::new();
        for idx in 0.. {
            let Some(expr) = recovered.remove(&idx) else {
                break;
            };
            out.push(expr);
            if out.len() >= MAX_STACK_ARGS {
                break;
            }
        }
        self.debug_call_recovery(&format!("x86_32_frame_restage_args={}", out.len()));
        Ok(out)
    }

    fn x86_32_stack_push_update(&self, op: &PcodeOp) -> bool {
        op.opcode == PcodeOpcode::IntSub
            && op.inputs.len() >= 2
            && op
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
            && self.is_x86_32_esp(&op.inputs[0])
            && const_offset(&op.inputs[1]) == Some(i64::from(self.options.pointer_size))
    }

    fn x86_32_stack_push_store(&self, op: &PcodeOp) -> bool {
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        let is_stack_ptr = self.is_x86_32_esp(&op.inputs[1])
            || self
                .resolve_stack_address_from_memory_op(op)
                .is_some_and(|(base, offset)| base == StackBase::Rsp && offset < 0);
        is_stack_ptr
            && op
                .inputs
                .last()
                .is_some_and(|value| value.size == self.options.pointer_size || value.size == 0)
    }

    /// Whether the store at `op_idx` only stages the stack arguments of a
    /// call, which the call's own arguments stand for: x86-32 pushes and
    /// `[esp+k]` staging, and on x86-64 a push below the frame
    /// ([`Self::x86_64_store_is_pushed_call_argument`]).
    ///
    /// On x86-32 a store goes unprinted where the next call's argument
    /// recovery reads it ([`Self::x86_32_call_reads_store`]), and, in a
    /// function without a frame pointer, only there: a push the recovery
    /// stops short of stays a store, so its value is not lost from both
    /// places. `push eax; push 0x2c; mov ebp, [esp+0xc]; push ebp; call f`
    /// passes `f(ebp)`, the push scan ending at the load, and the pushes of
    /// 44 and `eax`, which only call setup separates from the call, were
    /// dropped as arguments all the same.
    ///
    /// In a function that keeps the old reading of the stack pointer
    /// (`stack_pointer_walk_gated`), the rule from before the walk
    /// (`call_recovery::unwalked`).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_store_is_recovered_call_arg_unwalked` (`call_recovery/unwalked.rs`).
    pub(in crate::midend::builder) fn store_is_recovered_call_arg(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if !self.x86_32_stack_call_args_enabled() {
            return self.x86_64_store_is_pushed_call_argument(block, op_idx);
        }
        if self.stack_pointer_walk_gated {
            return self.x86_32_store_is_recovered_call_arg_unwalked(block, op_idx);
        }
        if op.opcode != PcodeOpcode::Store {
            return false;
        }
        // cdecl tail-call restage: Stores into [ebp+8+4*i] before BranchInd/CallInd
        // must not materialize as param reassignments (they only set up callee args).
        if self.x86_32_store_is_frame_param_restage(block, op_idx) {
            return true;
        }
        // Everything below stages a slot of the stack pointer's.
        if !self.x86_32_stack_push_store(op)
            && !matches!(
                self.resolve_call_store_stack_address(block, op_idx),
                Some((StackBase::Rsp, _))
            )
        {
            return false;
        }
        let Some(call_idx) = Self::x86_32_next_call_after(block, op_idx) else {
            return false;
        };
        if self.x86_32_call_reads_store(block, call_idx, op_idx) {
            // Read as an argument, the store is still the initialization of
            // memory something else reaches before the call: a load of the
            // slot, or a callee handed its address, which can read or
            // rewrite it.
            return !self.x86_32_store_slot_reached_before_call(block, op_idx, call_idx);
        }
        // A push of a callee-saved register the function never writes is
        // the caller's own value, which no C argument can name: the pad a
        // compiler pushes to align the outgoing area, which the recovery
        // trims from the arguments as such.
        if self.x86_32_store_is_push(block, op_idx) && self.x86_32_push_reaches_call(block, op_idx)
        {
            let site = LoweringSite {
                block_idx: block.index as usize,
                op_idx,
            };
            let pad = self.with_lowering_site(site, |this| {
                this.stores_callee_saved_entry_value(block, op_idx)
            });
            if pad {
                return true;
            }
        }
        // Kept, a push below the frame binds a local by its stack-pointer
        // offset, and in a function whose prologue sets `ebp` that offset is
        // also the key of the `[ebp-k]` local with the same number, which
        // is other memory: `push 3; push 2; mov eax, [ebp-4]; push eax; call
        // [wide]` read `local_4` back as the 3 and printed `wide(3)`. Until
        // those two keys are kept apart, such a function still drops the
        // pushes that reach the call, as before.
        self.entry_frame_pointer_established
            && self.frame_pointer_holds_frame
            && (self.x86_32_stack_push_store(op) && self.x86_32_push_reaches_call(block, op_idx)
                || self.x86_32_store_feeds_call_argument_area(block, op_idx))
    }

    /// Whether lowering a recovered stack-argument store at its call would
    /// read memory after the value staged by that store was captured.
    /// Materialization uses this to keep the staged value's definition alive
    /// when the source memory is rewritten before the call.
    pub(in crate::midend::builder) fn recovered_call_arg_needs_value_snapshot(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> bool {
        if !self.x86_32_stack_call_args_enabled()
            || !self.store_is_recovered_call_arg(block, store_idx)
        {
            return false;
        }
        let Some(call_idx) = Self::x86_32_next_call_after(block, store_idx) else {
            return false;
        };
        self.x86_32_store_memory_rewritten_before(block, store_idx, call_idx)
    }

    /// Whether the slot the store at `store_idx` writes is read back by a
    /// load before the call at `call_idx`, or the call may be handed its
    /// address ([`Self::x86_32_call_seen_handed_slots`]).
    ///
    /// Compared at the coordinates the block walk proves for the ops
    /// ([`Self::proven_stack_pointer_coordinate`]), so a load that names the
    /// store's slot reads it. The call's sight is asked only where the call
    /// is proven too: it answers "may" for any address of no known place.
    /// `false` where the walk proves no coordinate for the store: it then
    /// goes as the argument it is, as before.
    fn x86_32_store_slot_reached_before_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
        call_idx: usize,
    ) -> bool {
        let Some(store) = block.ops.get(store_idx) else {
            return false;
        };
        let block_idx = self.lowering_block_index(block);
        let coordinate_at = |index: usize| {
            self.proven_stack_pointer_coordinate(LoweringSite {
                block_idx,
                op_idx: index,
            })
        };
        let Some(start) = self
            .x86_32_esp_relative_store_displacement(block, store_idx)
            .zip(coordinate_at(store_idx))
            .map(|(displacement, coordinate)| coordinate + displacement)
        else {
            return false;
        };
        let end = start + i64::from(store.inputs.last().map_or(0, |value| value.size));
        for (index, candidate) in block
            .ops
            .iter()
            .enumerate()
            .take(call_idx)
            .skip(store_idx + 1)
        {
            if candidate.opcode == PcodeOpcode::Load
                && let Some(displacement) =
                    self.x86_32_esp_relative_store_displacement(block, index)
                && let Some(coordinate) = coordinate_at(index)
            {
                let read = coordinate + displacement;
                let width = candidate.output.as_ref().map_or(0, |out| out.size);
                if read < end && start < read + i64::from(width) {
                    return true;
                }
            }
        }
        // The sight is measured from the call op's own stack pointer, the
        // callee's entry one, below the return address the call pushed.
        let Some(area) = coordinate_at(call_idx).and_then(|entry| end.checked_sub(entry)) else {
            return false;
        };
        area > 0 && self.x86_32_call_seen_handed_slots(block, call_idx, 0, area)
    }

    /// The call (or indirect tail jump) the stores before it in the block
    /// stage arguments for: the first one after `op_idx` that is not the
    /// store's own instruction.
    fn x86_32_next_call_after(
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> Option<usize> {
        let address = block.ops.get(op_idx)?.address;
        block
            .ops
            .iter()
            .enumerate()
            .skip(op_idx + 1)
            .find(|(_, candidate)| {
                matches!(
                    candidate.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::BranchInd
                )
            })
            .filter(|(_, call)| call.address != address)
            .map(|(call_idx, _)| call_idx)
    }

    /// Whether the stack-argument recovery of the call at `call_idx`
    /// ([`Self::recover_x86_32_stack_args_from_block`]) reads the store at
    /// `store_idx` as one of its arguments. Staged `[esp+k]` stores where
    /// it finds any, else the run of pushes before the call; either way
    /// widened to the declared argument area
    /// ([`Self::x86_32_declared_stack_arg_stores`]) where every store up to
    /// this one lowers to a value the call still reads -- the conditions
    /// under which the recovery prefers that area. Where a register read
    /// by one of those values is rewritten before the call, the recovery
    /// may keep it or stop there; read as stopping, the store is printed,
    /// and at worst stands next to the argument that also carries it.
    fn x86_32_call_reads_store(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        store_idx: usize,
    ) -> bool {
        let staged = self.x86_32_esp_staged_arg_stores(block, call_idx);
        if staged.contains(&store_idx) {
            return true;
        }
        let found = if staged.is_empty() {
            let pushes = self.x86_32_push_arg_stores(block, call_idx);
            if let Some(position) = pushes.iter().position(|&index| index == store_idx) {
                // A push the call drops as an alignment pad is no argument
                // either (unless an effect keeps it), and the store is all
                // that is left of it.
                let kept = self.x86_32_stack_args_kept_past_pads(block, call_idx, pushes.len());
                return position < kept
                    || self.x86_32_trailing_stack_args_have_an_effect(block, &pushes[position..]);
            }
            pushes.len()
        } else {
            staged.len()
        };
        let Some(declared) = self.x86_32_declared_stack_arg_stores(block, call_idx) else {
            return false;
        };
        let Some(position) = declared.iter().position(|&index| index == store_idx) else {
            return false;
        };
        position >= found
            && position < self.x86_32_stack_args_kept_past_pads(block, call_idx, declared.len())
            && declared[..=position].iter().all(|&index| {
                !self.x86_32_value_reads_esp_moved_before(block, index, call_idx)
                    && !self.x86_32_store_memory_rewritten_before(block, index, call_idx)
                    && self
                        .x86_32_store_registers_rewritten_before(block, index, call_idx)
                        .is_empty()
            })
    }

    /// Whether only pushes and call setup lie between the push at `op_idx`
    /// and the next call in its block.
    fn x86_32_push_reaches_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        for candidate in block.ops.iter().skip(op_idx + 1) {
            if candidate.address == op.address && self.x86_32_stack_push_update(candidate) {
                continue;
            }
            if self.x86_32_stack_push_update(candidate) || self.x86_32_stack_push_store(candidate) {
                continue;
            }
            if matches!(
                candidate.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            ) {
                return true;
            }
            // Allow pure call-setup ops between push and call (target Copy, etc.).
            if matches!(
                candidate.opcode,
                PcodeOpcode::Copy
                    | PcodeOpcode::Cast
                    | PcodeOpcode::IntZExt
                    | PcodeOpcode::IntSExt
                    | PcodeOpcode::IntAdd
                    | PcodeOpcode::IntSub
                    | PcodeOpcode::Load
            ) {
                continue;
            }
            return false;
        }
        false
    }

    /// Whether the store at `op_idx` writes the argument area of the next
    /// call in its block: memory below the function's own frame -- under the
    /// stack pointer's post-prologue depth, where no local lives -- that is
    /// still allocated when that call runs and that nothing in the block
    /// reads before it.
    ///
    /// The push check above gives up at the first op between a `push` and
    /// its call that is not call setup, such as the flags of `add eax, [edi +
    /// 8]` in `push n; push src; mov eax, [edi]; add eax, [edi + 8]; push
    /// eax; call memcpy`, and printed `push n` and `push src` as stores to
    /// locals nothing reads next to `memcpy(dst, src, n)`. Before the stack
    /// pointer was tracked through a block those pushes looked like stores
    /// to `[esp]` and were dropped as staged arguments by that position
    /// alone.
    ///
    /// Only where the stack pointer's coordinate is proven at the store and
    /// at every load in between, and only while the stack pointer moves no
    /// higher than the store left it before the call: a `pop` or `add esp, k`
    /// in between can release the slot.
    fn x86_32_store_feeds_call_argument_area(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        let block_idx = self.lowering_block_index(block);
        let coordinate_at = |index: usize| {
            self.proven_stack_pointer_coordinate(LoweringSite {
                block_idx,
                op_idx: index,
            })
        };
        let Some(start) = self
            .x86_32_esp_relative_store_displacement(block, op_idx)
            .zip(coordinate_at(op_idx))
            .map(|(displacement, coordinate)| coordinate + displacement)
        else {
            return false;
        };
        let end = start + i64::from(op.inputs.last().map_or(0, |value| value.size));
        if end > 0 {
            return false;
        }
        for (index, candidate) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if matches!(candidate.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                if candidate.address == op.address {
                    return false;
                }
                // The call reads the slot through its argument area only if
                // it cannot reach it any other way: handed the address of
                // the slot (`lea reg, [esp+k]`, `mov ecx, esp`, an address
                // stored where it can load it), it can read or rewrite the
                // memory, and the store is its initialization. The call's
                // own stack pointer is what the sight is measured from: the
                // callee's entry stack pointer, which is what the call op
                // reads.
                let Some(call_entry) = coordinate_at(index) else {
                    return false;
                };
                let Some(area) = end.checked_sub(call_entry) else {
                    return false;
                };
                return !self.x86_32_call_may_be_handed_slots(block, index, 0, area);
            }
            if candidate.opcode.is_control_flow() {
                return false;
            }
            if candidate
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_32_esp(output))
                && !self
                    .x86_32_esp_constant_adjustment(candidate)
                    .is_some_and(|delta| delta <= 0)
            {
                return false;
            }
            // A load through `esp` that reads the slot back keeps the store.
            if candidate.opcode == PcodeOpcode::Load
                && let Some(displacement) =
                    self.x86_32_esp_relative_store_displacement(block, index)
            {
                let Some(read) = coordinate_at(index).map(|coordinate| coordinate + displacement)
                else {
                    return false;
                };
                let width = candidate.output.as_ref().map_or(0, |out| out.size);
                if read < end && start < read + i64::from(width) {
                    return false;
                }
            }
        }
        false
    }

    /// Whether the store at `op_idx` only fills the stack-argument area of the
    /// next call in its block: an x86-64 store below the function's own
    /// frame -- under the stack pointer's post-prologue depth, where no local
    /// lives -- at a slot [`Self::recover_call_stack_args_from_block`] reads,
    /// with no other reader before the call. Only the callee reads such a
    /// slot, and the call's arguments print what it reads; a callee known to
    /// take registers only reads none of it (clang's `push rax` that aligns
    /// the stack for a call). The recovery reads slots by
    /// [`AbiState::stack_argument_index`] from the call's own stack pointer
    /// and takes them in order from the first, up to the first slot nothing
    /// wrote. So the store's slot, and every slot before it,
    /// must be written between the store and the call: `push r14; push rbx;
    /// sub rsp, 8; call f` saves two registers above an empty first slot,
    /// and dropping those stores would lose the saves. A push of a preserved
    /// register's entry value is a save wherever it is, and is never
    /// dropped.
    ///
    /// Once the stack pointer was tracked through a block, `push rdi; call
    /// snprintf` stored to a proven slot below the frame instead of to the
    /// block's assumed depth. Bound as a local, that slot's key collided with
    /// the frame pointer's: in a function with an `rbp` frame, the pushed
    /// argument and the loop counter at `[rbp-0x10]` became one variable,
    /// `local_48`, written with the argument after the loop.
    ///
    /// Only where the stack pointer's coordinate is proven at the store and
    /// at the call, and only while every instruction in between uses the
    /// stack pointer for nothing but moving it down and storing through it:
    /// a load through it may read the slot back, and a copy of it (`lea rdi,
    /// [rsp]`) hands the slot to someone who can.
    fn x86_64_store_is_pushed_call_argument(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        if !self.options.is_64bit
            || !matches!(
                self.options.calling_convention,
                CallingConvention::SystemVAmd64 | CallingConvention::WindowsX64
            )
        {
            return false;
        }
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        // A preserved register's entry value is the caller's, saved here
        // and read back by a `pop` that may sit in another block; no
        // function passes it on as an argument.
        let saves_a_register = |store: &PcodeOp| {
            store
                .inputs
                .last()
                .and_then(|saved| self.entry_register_origin(saved))
                .is_some_and(|register| {
                    self.options
                        .cspec_unaffected_offsets
                        .contains(&register.offset)
                })
        };
        if saves_a_register(op) {
            return false;
        }
        let block_idx = self.lowering_block_index(block);
        let coordinate_at = |index: usize| {
            self.proven_stack_pointer_coordinate(LoweringSite {
                block_idx,
                op_idx: index,
            })
        };
        let Some(start) = self
            .x86_64_rsp_relative_store_displacement(block, op_idx)
            .zip(coordinate_at(op_idx))
            .map(|(displacement, coordinate)| coordinate + displacement)
        else {
            return false;
        };
        let width = op.inputs[2].size;
        let end = start + i64::from(width);
        if width == 0 || end > 0 {
            return false;
        }
        // Temporaries the instructions in between compute from the stack
        // pointer, such as the address of `mov [rsp+8], rax`.
        let mut derived: Vec<&Varnode> = Vec::new();
        // The stores in between: where each writes, its instruction, and
        // whether the recovery takes it as an argument.
        let mut between: Vec<(i64, u64, bool)> = Vec::new();
        for (index, candidate) in block.ops.iter().enumerate().skip(op_idx + 1) {
            if matches!(candidate.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                if candidate.address == op.address {
                    return false;
                }
                let call_start = (op_idx + 1..=index)
                    .rev()
                    .take_while(|&i| block.ops[i].address == candidate.address)
                    .last()
                    .unwrap_or(index);
                let Some(call_coordinate) = coordinate_at(call_start) else {
                    return false;
                };
                let abi = self.abi_state();
                let slot_at = |at: i64| {
                    at.checked_sub(call_coordinate)
                        .and_then(|offset| abi.stack_argument_index(offset))
                };
                let Some(slot) = slot_at(start) else {
                    return false;
                };
                // The call instruction's own store is its return address.
                let written: HashSet<usize> = between
                    .iter()
                    .filter(|(_, address, argument)| *argument && *address != candidate.address)
                    .filter_map(|(at, _, _)| slot_at(*at))
                    .collect();
                return (0..slot).all(|earlier| written.contains(&earlier));
            }
            if candidate.opcode.is_control_flow() {
                return false;
            }
            let reads_stack_pointer =
                |value: &Varnode| self.is_x86_64_rsp(value) || derived.contains(&value);
            if !candidate
                .inputs
                .iter()
                .any(|input| reads_stack_pointer(input))
            {
                continue;
            }
            match candidate.opcode {
                PcodeOpcode::Store => {
                    if candidate.inputs.len() < 3
                        || reads_stack_pointer(&candidate.inputs[2])
                        || !reads_stack_pointer(&candidate.inputs[1])
                    {
                        return false;
                    }
                    let Some(other) = self
                        .x86_64_rsp_relative_store_displacement(block, index)
                        .zip(coordinate_at(index))
                        .map(|(displacement, coordinate)| coordinate + displacement)
                    else {
                        return false;
                    };
                    let other_end = other + i64::from(candidate.inputs[2].size);
                    if other < end && start < other_end {
                        return false;
                    }
                    between.push((other, candidate.address, !saves_a_register(candidate)));
                }
                _ => {
                    let Some(output) = candidate.output.as_ref() else {
                        return false;
                    };
                    if self.is_x86_64_rsp(output) {
                        // `sub rsp, k` and a push's own decrement only.
                        if !self
                            .x86_64_rsp_constant_adjustment(candidate)
                            .is_some_and(|delta| delta <= 0)
                        {
                            return false;
                        }
                    } else if is_unique_space_id(output.space_id)
                        && candidate.opcode != PcodeOpcode::Load
                    {
                        derived.push(output);
                    } else {
                        return false;
                    }
                }
            }
        }
        false
    }

    fn is_x86_64_rsp(&self, vn: &Varnode) -> bool {
        self.options.is_64bit
            && is_register_space_id(vn.space_id)
            && vn.size == 8
            && self
                .register_namer()
                .hw_name_at(vn.offset, vn.size)
                .is_some_and(|name| name == "rsp")
    }

    /// `rsp + k` for an `rsp`-relative add or subtract of a constant: `k`.
    fn x86_64_rsp_constant_adjustment(&self, op: &PcodeOp) -> Option<i64> {
        if op.inputs.len() < 2 || !self.is_x86_64_rsp(&op.inputs[0]) {
            return None;
        }
        let value = signed_const_displacement(&op.inputs[1])?;
        match op.opcode {
            PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => Some(value),
            PcodeOpcode::IntSub | PcodeOpcode::PtrSub => value.checked_neg(),
            _ => None,
        }
    }

    /// The displacement from `rsp` of the address the store at `store_idx`
    /// writes, where its own instruction computes it from `rsp`: `0` for
    /// `[rsp]`, `k` for `[rsp+k]`.
    fn x86_64_rsp_relative_store_displacement(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> Option<i64> {
        let store = block.ops.get(store_idx)?;
        let pointer = store.inputs.get(1)?;
        if self.is_x86_64_rsp(pointer) {
            return Some(0);
        }
        for prev in block.ops[..store_idx].iter().rev() {
            if prev.address != store.address {
                return None;
            }
            if prev.output.as_ref() == Some(pointer) {
                return self.x86_64_rsp_constant_adjustment(prev);
            }
            if prev
                .output
                .as_ref()
                .is_some_and(|output| self.is_x86_64_rsp(output))
            {
                return None;
            }
        }
        None
    }

    /// Whether the store at `op_idx` is one of the `[esp+k]` stores the
    /// next call's staged-argument scan reads
    /// ([`Self::x86_32_esp_staged_arg_stores`]).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `x86_32_store_is_esp_staged_call_arg_unwalked` (`call_recovery/unwalked.rs`).
    pub(in crate::midend::builder) fn x86_32_store_is_esp_staged_call_arg(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        let Some(call_idx) = Self::x86_32_next_call_after(block, op_idx) else {
            return false;
        };
        self.x86_32_esp_staged_arg_stores(block, call_idx)
            .contains(&op_idx)
    }

    fn x86_32_store_is_frame_param_restage(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
            return false;
        }
        let Some((base, offset)) = self.resolve_stack_address_from_memory_op(op).or_else(|| {
            // Same-instruction IntAdd ebp, imm → unique then Store via unique.
            let ptr = op.inputs.get(1)?;
            let store_addr = op.address;
            for prev_idx in (0..op_idx).rev() {
                let prev = &block.ops[prev_idx];
                if prev.address != store_addr {
                    break;
                }
                if prev.output.as_ref() != Some(ptr) {
                    continue;
                }
                if matches!(prev.opcode, PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd) {
                    return resolve_add_op_stack_address(self, prev);
                }
            }
            self.resolve_stack_address(ptr)
        }) else {
            return false;
        };
        if self
            .abi_state()
            .incoming_stack_argument_index(base, offset)
            .is_none()
        {
            return false;
        }
        // Require a later CallInd/BranchInd in this block (tail-call restage).
        block.ops.iter().skip(op_idx + 1).any(|candidate| {
            matches!(
                candidate.opcode,
                PcodeOpcode::CallInd | PcodeOpcode::BranchInd | PcodeOpcode::Call
            )
        })
    }

    fn is_x86_32_frame_pointer(&self, vn: &Varnode) -> bool {
        self.options.calling_convention == CallingConvention::X86_32
            && is_register_space_id(vn.space_id)
            && self
                .register_namer()
                .hw_name_at(vn.offset, vn.size)
                .is_some_and(|name| name == "ebp")
    }

    pub(super) fn is_x86_32_esp(&self, vn: &Varnode) -> bool {
        self.options.calling_convention == CallingConvention::X86_32
            && is_register_space_id(vn.space_id)
            && self
                .register_namer()
                .hw_name_at(vn.offset, vn.size)
                .is_some_and(|name| name == "esp")
    }

    /// Whether `value`, through copies, is a register nothing in this
    /// function has written yet: the value it held on entry.
    fn stores_an_entry_register_value(&self, value: &Varnode) -> bool {
        self.entry_register_origin(value).is_some()
    }

    /// Whether the store at op `store_idx` of `block` writes a callee-saved
    /// register's entry value: through copies, the value the register
    /// entered with, and nothing on a path to the store writes it first.
    /// That value is the caller's, which no C source can pass, so the store
    /// is a register save wherever it lands. Read at the store's lowering
    /// site.
    fn stores_callee_saved_entry_value(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        store_idx: usize,
    ) -> bool {
        block
            .ops
            .get(store_idx)
            .and_then(|op| op.inputs.last())
            .and_then(|saved| self.entry_register_origin(saved))
            .is_some_and(|origin| {
                self.is_callee_saved_register_varnode(&origin)
                    && !self.register_written_on_a_path_to(block, store_idx, &origin)
            })
    }

    /// Whether an op on some path from the function's entry to op `op_idx` of
    /// `block` writes a byte of `register`: one before it in its block, or
    /// any op of a block that reaches that block (all of the block itself,
    /// where a loop reaches it again).
    ///
    /// Gated functions run base's copy of this rule instead:
    /// `register_written_in_function_unwalked` (`call_recovery/unwalked.rs`).
    fn register_written_on_a_path_to(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        register: &Varnode,
    ) -> bool {
        let end = register.offset.saturating_add(u64::from(register.size));
        let writes = |op: &PcodeOp| {
            op.output.as_ref().is_some_and(|output| {
                output.space_id == register.space_id
                    && output.offset < end
                    && register.offset < output.offset.saturating_add(u64::from(output.size))
            })
        };
        if block.ops.iter().take(op_idx).any(writes) {
            return true;
        }
        let start = self.lowering_block_index(block);
        let mut visited = HashSet::default();
        let mut pending = self.predecessors.get(start).cloned().unwrap_or_default();
        while let Some(predecessor) = pending.pop() {
            let index = self.pcode_block_idx(predecessor);
            if !visited.insert(index) {
                continue;
            }
            let Some(reaching) = self.pcode.blocks.get(index) else {
                continue;
            };
            if reaching.ops.iter().any(writes) {
                return true;
            }
            pending.extend(
                self.predecessors
                    .get(predecessor)
                    .into_iter()
                    .flatten()
                    .copied(),
            );
        }
        false
    }

    /// The register whose entry value `value` is, through copies: a register
    /// with no definition reaching this use alone. Callers that need a proven
    /// entry value also check [`Self::register_written_on_a_path_to`].
    fn entry_register_origin(&self, value: &Varnode) -> Option<Varnode> {
        let mut cursor = value.clone();
        for _ in 0..6 {
            let Some((_, def)) = self.lookup_def_site(&cursor) else {
                return is_register_varnode(&cursor).then_some(cursor);
            };
            if !matches!(
                def.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
            ) {
                return None;
            }
            cursor = def.inputs.first()?.clone();
        }
        None
    }

    pub(in crate::midend::builder) fn recover_call_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        self.recover_call_args_from_block_with_mode(block, call_idx, false)
    }

    pub(in crate::midend::builder) fn recover_tail_call_args_from_block(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        self.recover_call_args_from_block_with_mode(block, call_idx, true)
    }

    /// For CallInd, the register family that holds the callee pointer must not
    /// also appear as a recovered ABI argument (win64 `call r8` writes r8 and
    /// r8 is also param slot 2).
    fn callind_target_param_slot_index(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<usize> {
        let op = block.ops.get(call_idx)?;
        if op.opcode != PcodeOpcode::CallInd {
            return None;
        }
        let mut cursor = op.inputs.first()?.clone();
        // Follow a short copy/zext chain to a register-space carrier.
        for _ in 0..6 {
            if is_register_space_id(cursor.space_id) {
                return self.param_index_for_varnode(&cursor, true);
            }
            let (_site, def_op) = self.lookup_def_site(&cursor)?;
            if !matches!(
                def_op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt | PcodeOpcode::Cast
            ) {
                return None;
            }
            cursor = def_op.inputs.first()?.clone();
        }
        None
    }

    /// The integer argument registers an exact resolved call's declaration
    /// proves are read, as indexes into the integer parameter slots.
    ///
    /// A call's basic block may stage only a later ABI slot while an earlier
    /// slot remains live from a dominating predecessor. Ordinary recovery
    /// deliberately requires a contiguous same-block prefix because an
    /// unknown call gives us no proof that a live register is an argument.
    /// An exact prototype supplies that missing proof: every declared
    /// integer-register-backed slot is consumed at this call site.
    ///
    /// A floating-point parameter is passed in a vector register and consumes
    /// no integer slot, so the declared arity is not the integer slot count:
    /// `Circle::perimeter(double k) const` is `this` in `rdi` and `k` in
    /// `xmm0`, and counting `k` as `rsi` printed the caller's own stale `rsi`
    /// as an argument. Under Windows x64 parameters are positional, so a
    /// floating-point parameter leaves its integer slot unused; under System V
    /// x86-64 and AArch64 integer and floating-point parameters are numbered
    /// separately.
    fn exact_call_integer_register_slots(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        param_count: usize,
    ) -> Option<ExactRegisterSlots> {
        let summary = self.exact_call_prototype_summary_at(block, call_idx)?;
        // The named parameters of a variadic declaration are as certain as an
        // exact arity: `open(const char *, int, ...)` reads `rdi` and `esi` at
        // every call, whatever follows in the variadic tail.
        // So are the slots a callee is proven to consume even when its exact
        // count is not known (its body hands further registers to a receiver
        // nobody could count): those are read, further ones observed.
        let arity = summary
            .locked_exact_arity
            .or(summary.variadic_fixed_arity)
            .or(summary.proven_min_arity)?;
        let is_float = |index: usize| {
            summary
                .param_surface_type_names
                .get(index)
                .and_then(|name| name.as_deref())
                .is_some_and(is_floating_point_surface_type)
        };
        let slots: Vec<usize> = match self.options.calling_convention {
            CallingConvention::WindowsX64 => (0..arity).filter(|&index| !is_float(index)).collect(),
            CallingConvention::SystemVAmd64 | CallingConvention::AArch64 => {
                (0..(0..arity).filter(|&index| !is_float(index)).count()).collect()
            }
            // Conventions that may pass floating point in integer registers
            // (soft-float ARM, for one) keep the declared arity.
            _ => (0..arity).collect(),
        };
        // Every declared parameter travels in a register: a locked (not
        // variadic) declaration whose integer parameters all have a slot,
        // under a convention that passes floating point in its own registers.
        // Such a call takes nothing from the stack.
        let register_only = summary.locked_exact_arity.is_some()
            && slots.iter().all(|&slot| slot < param_count)
            && matches!(
                self.options.calling_convention,
                CallingConvention::SystemVAmd64
                    | CallingConvention::AArch64
                    | CallingConvention::WindowsX64
            )
            && (self.options.calling_convention != CallingConvention::WindowsX64
                || arity <= param_count);
        Some(ExactRegisterSlots {
            slots: slots
                .into_iter()
                .filter(|&slot| slot < param_count)
                .collect(),
            register_only,
        })
    }

    /// The declared prototype of the callee of call `op`, when its target
    /// resolves to a name the type context summarises.
    fn exact_call_prototype_summary(
        &mut self,
        op: &PcodeOp,
    ) -> Option<&'a fission_midend_core::ir::NirCallPrototypeSummary> {
        let target = match op.opcode {
            // A direct call to a function with no symbol (every internal
            // callee of a stripped binary) resolves to no name here, but its
            // body was still summarised: the facts layer keys that summary,
            // and the call is printed, as `sub_<address>`. Without this the
            // callee's proven arity never reached its callers, and a caller
            // that hands its own argument register straight on (`f(x) {
            // return g(x); }`) printed `g()` and lost the parameter.
            PcodeOpcode::Call => {
                super::super::resolve_lifted_direct_call_target(op, self.options, self.type_context)
                    .or_else(|| {
                        let address = self.branch_target_address(op.inputs.first()?)?;
                        (!self.address_to_index.contains_key(&address))
                            .then(|| format!("sub_{address:x}"))
                    })?
            }
            // Rust-Sleigh represents an IAT-backed Windows call as
            // `Copy unique <- ram:IAT_slot; CallInd unique`. The existing
            // target resolver already proves that shape and returns the
            // imported symbol; reuse it here rather than guessing the
            // prototype from the indirect opcode alone.
            PcodeOpcode::CallInd => {
                self.resolve_iat_load_call_target_without_telemetry(op.inputs.first()?)?
            }
            // `jmp f` out of the function is a tail call, named by the same
            // lookup `recover_known_external_tail_call_expr` uses.
            PcodeOpcode::Branch => {
                let address = self.branch_target_address(op.inputs.first()?)?;
                self.external_jump_target_name(address)?
            }
            _ => return None,
        };
        self.type_context?.call_prototype_summaries.get(&target)
    }

    /// [`Self::exact_call_prototype_summary`] for the op at `call_idx`, which
    /// also reads a jump whose target its own instruction computes from
    /// constants (RISC-V `auipc` + `jr`) as the tail call `jmp f` is.
    fn exact_call_prototype_summary_at(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
    ) -> Option<&'a fission_midend_core::ir::NirCallPrototypeSummary> {
        let op = block.ops.get(call_idx)?;
        if op.opcode != PcodeOpcode::BranchInd {
            return self.exact_call_prototype_summary(op);
        }
        let jump = LoweringSite {
            block_idx: block.index as usize,
            op_idx: call_idx,
        };
        let address = self.constant_value_at(op.inputs.first()?, jump)?;
        let target = self.external_jump_target_name(address)?;
        self.type_context?.call_prototype_summaries.get(&target)
    }

    /// The name of the function a jump out of this function to `address`
    /// enters, when that address has a known identity.
    fn external_jump_target_name(&self, address: u64) -> Option<String> {
        if self.address_to_index.contains_key(&address) {
            return None;
        }
        crate::midend::support::resolve_call_target_address(address, self.type_context)
            .map(|name| sanitize_c_identifier(&name))
    }

    /// An exact callee declaration can prove that an ABI register is read by
    /// the call even when the lifted function body contains no p-code use of
    /// that register.  Treat it as an entry-owned parameter only when it still
    /// holds its entry value there.
    fn entry_register_arg_at_exact_call(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        vn: &Varnode,
        param_index: usize,
    ) -> Option<PreHirExpr> {
        if self
            .declared_variadic_fixed_arity
            .is_some_and(|fixed| param_index >= fixed)
            || !self.register_holds_entry_value_at_call(block, call_idx, vn)
        {
            return None;
        }
        let name = self.ensure_register_param_binding(vn, param_index);
        Some(PreHirExpr::Var(name))
    }

    /// Whether no path from the entry to the call writes `vn` -- through any
    /// view of it -- or makes a call, which clobbers every argument register.
    ///
    /// Having no single reaching definition is not the same thing: at a join
    /// where each arm loads a different format string into `rdx`, there is
    /// none, and reading the entry `rdx` instead printed the caller's third
    /// argument where the machine passes the string.
    fn register_holds_entry_value_at_call(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        vn: &Varnode,
    ) -> bool {
        let Some(call_block_idx) = self.block_position(block) else {
            return false;
        };
        let clobbers = |op: &PcodeOp| {
            op.opcode.is_call()
                || op.output.as_ref().is_some_and(|output| {
                    is_register_varnode(output)
                        && output.offset < vn.offset + u64::from(vn.size)
                        && vn.offset < output.offset + u64::from(output.size)
                })
        };
        let Some(call_block) = self.pcode.blocks.get(call_block_idx) else {
            return false;
        };
        if call_block.ops[..call_idx.min(call_block.ops.len())]
            .iter()
            .any(clobbers)
        {
            return false;
        }
        let mut seen = HashSet::default();
        let mut work = self
            .predecessors
            .get(call_block_idx)
            .cloned()
            .unwrap_or_default();
        while let Some(idx) = work.pop() {
            if !seen.insert(idx) {
                continue;
            }
            let Some(candidate) = self.pcode.blocks.get(idx) else {
                return false;
            };
            if candidate.ops.iter().any(clobbers) {
                return false;
            }
            if let Some(preds) = self.predecessors.get(idx) {
                work.extend(preds.iter().copied());
            }
        }
        true
    }

    /// Peel same-block Copy/ZExt/SExt/Cast so tail-call arg recovery sees the
    /// staged source register, not the ABI slot being written.
    ///
    /// Example (x64 O2 `jmp rax` after `mov ecx, edx; movsxd rcx, ecx`):
    /// prefer_source on the zext alone surfaces `ecx`/`param_1`; peeling reaches
    /// `edx`/`param_2`.
    ///
    /// Walks `scan_block.ops` locally (not `lookup_def_site`) so a wider zext of
    /// the same register family is not treated as the seed's own definition.
    fn peel_prefer_source_arg_varnode(
        &self,
        scan_block: &crate::pcode::PcodeBasicBlock,
        before_op_idx: usize,
        seed: &Varnode,
    ) -> (Varnode, usize) {
        let mut cursor = seed.clone();
        let mut limit = before_op_idx.min(scan_block.ops.len());
        for _ in 0..6 {
            let mut found: Option<(usize, Varnode)> = None;
            for prev_idx in (0..limit).rev() {
                let prev = &scan_block.ops[prev_idx];
                let Some(output) = prev.output.as_ref() else {
                    continue;
                };
                if !Self::varnode_covers_or_aliases_register(output, &cursor) {
                    continue;
                }
                if !matches!(
                    prev.opcode,
                    PcodeOpcode::Copy
                        | PcodeOpcode::IntZExt
                        | PcodeOpcode::IntSExt
                        | PcodeOpcode::Cast
                ) {
                    break;
                }
                let Some(input) = prev.inputs.first() else {
                    break;
                };
                found = Some((prev_idx, input.clone()));
                break;
            }
            let Some((def_idx, next)) = found else {
                break;
            };
            cursor = next;
            limit = def_idx;
            if cursor.is_constant {
                break;
            }
        }
        (cursor, limit)
    }

    /// True when `def` writes the same register family that `vn` reads
    /// (exact key or overlapping low/high view of the same offset bank).
    fn varnode_covers_or_aliases_register(def: &Varnode, vn: &Varnode) -> bool {
        if !is_register_varnode(def) || !is_register_varnode(vn) {
            return false;
        }
        if def.offset == vn.offset && def.size == vn.size {
            return true;
        }
        // Same base offset family: e.g. rcx (8) covers ecx (4) at offset 0x8.
        if def.offset == vn.offset && def.size >= vn.size {
            return true;
        }
        // Partial write into a wider view: ecx write feeds later rcx read.
        if vn.offset == def.offset && vn.size >= def.size {
            return true;
        }
        false
    }

    fn recover_call_args_from_block_with_mode(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        prefer_source_values: bool,
    ) -> Result<Option<Vec<PreHirExpr>>, MlilPreviewError> {
        if !self.options.is_64bit
            && !self.x86_32_stack_call_args_enabled()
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
            return Ok(None);
        }

        let abi = self.abi_state();
        let param_slots = abi.effective_param_reg_slots();
        let param_count = param_slots.len();
        let mut recovered: Vec<Option<PreHirExpr>> = vec![None; param_count];
        let skip_param = self.callind_target_param_slot_index(block, call_idx);
        // Also skip BranchInd target register if it aliases a param slot (rare).
        let skip_param = skip_param.or_else(|| {
            let op = block.ops.get(call_idx)?;
            if op.opcode != PcodeOpcode::BranchInd {
                return None;
            }
            let target = op.inputs.first()?;
            self.param_index_for_varnode(target, true)
        });
        let scan_end = call_idx.min(block.ops.len());
        let call_address = block.ops.get(call_idx).map(|op| op.address);
        let has_same_instruction_callother_marker = block.ops[..scan_end].iter().any(|prev| {
            prev.opcode == PcodeOpcode::CallOther
                && prev.output.is_none()
                && Some(prev.address) == call_address
        });

        // Scan current block, then (for BranchInd/CallInd tail arms) a single
        // predecessor so args staged before the null-check arm are recovered
        // (x64 O2: rcx/rdx set in parent, jmp in child).
        let mut scan_blocks: Vec<(&crate::pcode::PcodeBasicBlock, usize)> = vec![(block, scan_end)];
        if matches!(
            block.ops.get(call_idx).map(|op| op.opcode),
            Some(PcodeOpcode::BranchInd | PcodeOpcode::CallInd)
        ) {
            if let Some(block_idx) = self.block_position(block)
                && let Some(preds) = self.predecessors.get(block_idx)
                && let [pred_idx] = preds.as_slice()
                && let Some(pred_block) = self.pcode.blocks.get(*pred_idx)
            {
                scan_blocks.push((pred_block, pred_block.ops.len()));
            }
        }

        // A call has no register operands in raw p-code, so an unchanged ABI
        // carrier can sit before an earlier call while the current call
        // stages the rest of its prefix afterwards. Keep the current call's
        // snapshot bounded: cross at most that immediately preceding call,
        // and only after at least two contiguous current-call slots already
        // provide evidence that this is a new argument tuple. Without that
        // evidence, continuing would replay a prior call's staged arguments.
        let mut crossed_intervening_call = false;
        for (scan_block, scan_limit) in scan_blocks {
            for prev_idx in (0..scan_limit).rev() {
                let prev = &scan_block.ops[prev_idx];
                if prev.opcode.is_control_flow() {
                    if prev.opcode == PcodeOpcode::CallOther
                        && prev.output.is_none()
                        && Some(prev.address) == call_address
                    {
                        continue;
                    }
                    if self.call_is_terminal_branchind_artifact(scan_block, prev_idx) {
                        continue;
                    }
                    if prev.opcode.is_call() && std::ptr::eq(scan_block, block) {
                        let current_prefix =
                            recovered.iter().take_while(|expr| expr.is_some()).count();
                        if !crossed_intervening_call && current_prefix >= 2 {
                            crossed_intervening_call = true;
                            continue;
                        }
                    }
                    // Only hard-stop control-flow inside the *call* block.
                    if std::ptr::eq(scan_block, block) {
                        break;
                    }
                    continue;
                }
                let Some(output) = &prev.output else {
                    continue;
                };
                if prefer_source_values
                    && self.op_is_terminal_branchind_target_artifact(scan_block, prev_idx)
                {
                    continue;
                }
                let Some(param_index) = self.param_index_for_varnode(output, true) else {
                    continue;
                };
                if skip_param == Some(param_index) {
                    continue;
                }
                if param_index >= recovered.len() || recovered[param_index].is_some() {
                    continue;
                }

                let direct_rhs = if prefer_source_values
                    || self.options.calling_convention != CallingConvention::Arm32
                    || !has_same_instruction_callother_marker
                {
                    None
                } else {
                    // `prev`'s operands are read without the lowering site
                    // moving to `prev`; the join-web repair attributes the
                    // reads to `prev` (V5).
                    let call_site = self.current_lowering_site;
                    let outer = self.join_web.operation_site.replace((
                        LoweringSite {
                            block_idx: scan_block.index as usize,
                            op_idx: prev_idx,
                        },
                        call_site,
                    ));
                    let lowered =
                        self.try_lower_materialized_output_rhs(scan_block.start_address, prev);
                    self.join_web.operation_site = outer;
                    lowered?
                };
                // A tail call prefers the register a copy reads (`mov ecx,
                // edx; jmp rax` passes `edx`, not the slot's own entry
                // value), read where the copy reads it: the register may be
                // written again before the jump (`mov rdi, rbx; pop rbx; jmp
                // f`). Only a copy has a source to prefer -- `xor edi, edi`
                // is `edi = edi ^ edi`, whose first input is not its value --
                // so any other definition is read just after itself.
                let (source, source_site) = if prefer_source_values {
                    let copies = matches!(
                        prev.opcode,
                        PcodeOpcode::Copy
                            | PcodeOpcode::Cast
                            | PcodeOpcode::IntZExt
                            | PcodeOpcode::IntSExt
                    );
                    let (source, read_at) = match prev.inputs.first() {
                        Some(seed) if copies => {
                            self.peel_prefer_source_arg_varnode(scan_block, prev_idx, seed)
                        }
                        _ => (output.clone(), prev_idx + 1),
                    };
                    let site = LoweringSite {
                        block_idx: scan_block.index as usize,
                        op_idx: read_at,
                    };
                    (source, Some(site))
                } else {
                    (output.clone(), None)
                };
                let expr = if let Some(expr) = direct_rhs {
                    expr
                } else {
                    let lowered = match source_site {
                        Some(site) => self.with_lowering_site(site, |this| {
                            this.lower_varnode(&source, &mut HashSet::default())
                        }),
                        None => self.lower_varnode(&source, &mut HashSet::default()),
                    };
                    match lowered {
                        Ok(expr) => expr,
                        Err(MlilPreviewError::UnsupportedPattern("opcode"))
                            if self.surface_call_carrier_name(output).is_some() =>
                        {
                            PreHirExpr::Var(
                                self.surface_call_carrier_name(output)
                                    .expect("surface carrier exists after guard"),
                            )
                        }
                        Err(err) => {
                            self.debug_lowering_error(
                                "call_arg_recovery",
                                scan_block.start_address,
                                u64::from(prev.seq_num),
                                prev.opcode,
                                &err,
                            );
                            if matches!(err, MlilPreviewError::UnsupportedPattern("opcode")) {
                                self.record_unsupported_inventory_event(
                                    "call_recovery",
                                    Some(output),
                                    Some(prev),
                                    Some(prev.opcode),
                                    Some(scan_block.start_address),
                                    Some(u64::from(prev.seq_num)),
                                    false,
                                    "call_arg_recovery_lowering_failed",
                                );
                            }
                            continue;
                        }
                    }
                };
                recovered[param_index] = Some(self.normalize_recovered_call_arg(expr));
            }
        }

        // A locked declaration proves that every slot below its arity is a
        // real argument. Fill holes from the existing site-sensitive def-use
        // lookup when the single realistic definition is the only write that
        // reaches the call; otherwise from the CFG-sound unclobbered reaching
        // definitions (a path-restaged register after an earlier call, or a
        // merge of several writes). Only integer-register slots are filled:
        // a floating-point parameter takes no integer slot on SysV/AArch64,
        // and Windows leaves that slot unused.
        let exact_slots = self.exact_call_integer_register_slots(block, call_idx, param_count);
        if let Some(exact) = exact_slots.as_ref() {
            for &param_index in &exact.slots {
                if skip_param == Some(param_index) || recovered[param_index].is_some() {
                    continue;
                }
                let (offset, size) = param_slots[param_index];
                let vn = Varnode {
                    space_id: REGISTER_SPACE_ID,
                    offset,
                    size,
                    is_constant: false,
                    constant_val: 0,
                };
                if let Some((site, _)) = self.lookup_def_site(&vn) {
                    let def_site = crate::midend::support::DefSite {
                        block_idx: site.block_idx,
                        op_idx: site.op_idx,
                        _marker: std::marker::PhantomData,
                    };
                    if self.check_ancestor_realistic(&vn, &def_site, block.index as usize, call_idx)
                        && !self.argument_register_merges(&vn, block.index as usize, call_idx)
                    {
                        let expr = self.lower_varnode(&vn, &mut HashSet::default())?;
                        recovered[param_index] = Some(self.normalize_recovered_call_arg(expr));
                    } else if let Some(expr) = self.recover_unclobbered_predecessor_arg(
                        &vn,
                        block.index as usize,
                        call_idx,
                    ) {
                        recovered[param_index] = Some(expr);
                    }
                } else if let Some(expr) =
                    self.recover_unclobbered_predecessor_arg(&vn, block.index as usize, call_idx)
                {
                    recovered[param_index] = Some(expr);
                } else if let Some(expr) =
                    self.entry_register_arg_at_exact_call(block, call_idx, &vn, param_index)
                {
                    recovered[param_index] = Some(expr);
                }
            }
        }

        let assignments = self.call_arg_carrier_assignments(block, call_idx, &abi);
        for assignment in assignments {
            let param_index = assignment.resource.slot;
            if skip_param == Some(param_index) {
                continue;
            }
            if recovered[param_index].is_some() {
                continue;
            }
            let (offset, size) = param_slots[param_index];

            let vn = Varnode {
                space_id: REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            };

            if let Some((site, _)) = self.lookup_def_site(&vn) {
                let def_site = crate::midend::support::DefSite {
                    block_idx: site.block_idx,
                    op_idx: site.op_idx,
                    _marker: std::marker::PhantomData,
                };
                if self.check_ancestor_realistic(&vn, &def_site, block.index as usize, call_idx)
                    && !self.argument_register_merges(&vn, block.index as usize, call_idx)
                {
                    let expr = self.lower_varnode(&vn, &mut HashSet::default())?;
                    recovered[param_index] = Some(self.normalize_recovered_call_arg(expr));
                    continue;
                }
            }
            if let Some(expr) =
                self.recover_unclobbered_predecessor_arg(&vn, block.index as usize, call_idx)
            {
                recovered[param_index] = Some(expr);
            }
        }

        // A declared parameter is read by the call whether or not the
        // recovery could name its value. `__fwritex(s, len, f)` with `s` a
        // merge of several writes the builder has no variable for dropped
        // `len` and `f` with it, and printed a spill to `[rsp]` as a stack
        // argument instead. Mark such a slot explicitly instead of dropping
        // it and what follows it (or guessing the register's entry value).
        //
        // A slot below a recovered one is an argument by contiguity. Past the
        // last recovered slot the declaration is the only evidence, and a
        // body-derived arity counts every argument register the callee reads
        // -- a variadic callee's prologue saves them all -- so a trailing
        // slot is marked only when the register carries this function's own
        // value to the call on every path, written on at least one (a merge
        // the recovery could not name: `__gconv_release_shlib` with rdi
        // loaded on two paths printed `()`, and a Thumb tail call after
        // `ittt lt; mov.lt r0, #0` its entry values). Otherwise it stays out:
        // a register a call clobbered holds no value of this function, and
        // `printf(fmt, x)` is not `printf(fmt, x, ?, ?, ?, ?)`.
        if let Some(exact) = exact_slots.as_ref() {
            let unnamed_merges: Vec<usize> = exact
                .slots
                .iter()
                .copied()
                .filter(|&slot| recovered[slot].is_none() && skip_param != Some(slot))
                .filter(|&slot| {
                    let (offset, size) = param_slots[slot];
                    let vn = Varnode {
                        space_id: REGISTER_SPACE_ID,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    };
                    // The register carries this function's own value to the
                    // call on every path -- a write, or the value it entered
                    // with -- and a write on at least one. A register some
                    // call clobbered on the way holds a leftover, what a
                    // variadic callee's prologue saves without reading.
                    self.collect_reaching_writes(&vn, block.index as usize, call_idx)
                        .is_some_and(|(writes, _)| !writes.is_empty())
                })
                .collect();
            let last = exact
                .slots
                .iter()
                .copied()
                .filter(|&slot| recovered[slot].is_some())
                .chain(unnamed_merges.iter().copied())
                .max();
            for &slot in &exact.slots {
                let marked = last.is_some_and(|last| {
                    slot < last || (slot == last && unnamed_merges.contains(&slot))
                });
                if marked && recovered[slot].is_none() && skip_param != Some(slot) {
                    let size = param_slots[slot].1;
                    recovered[slot] = Some(PreHirExpr::Call {
                        origin: None,
                        target: UNRECOVERED_ARGUMENT.to_string(),
                        args: Vec::new(),
                        ty: type_from_size(size, false),
                    });
                }
            }
        }
        let contiguous_reg_count = recovered.iter().take_while(|expr| expr.is_some()).count();
        // The cspec numbers stack slot `k` as argument `param_count + k`: a
        // stack argument follows every register slot. While one is empty,
        // a store at the call's stack pointer is a local the caller keeps
        // there (`str r3, [sp]` before `bl g_strfreev` with only `r0` set
        // printed `g_strfreev(r0, local)`), never an argument. x86-32 reads
        // its pushed arguments on its own path.
        let stack_args = if exact_slots
            .as_ref()
            .is_some_and(|exact| exact.register_only)
            || (contiguous_reg_count < param_count && !self.x86_32_stack_call_args_enabled())
        {
            Vec::new()
        } else {
            self.recover_call_stack_args_from_block(block, call_idx)?
        };
        if contiguous_reg_count == 0 {
            if !stack_args.is_empty() {
                self.debug_call_recovery(&format!("reg_args=0 total_args={}", stack_args.len()));
                return Ok(Some(stack_args));
            }
            self.debug_call_recovery("no_contiguous_reg_args");
            return Ok(None);
        }

        let mut args = recovered
            .into_iter()
            .take(contiguous_reg_count)
            .map(|expr| expr.expect("contiguous recovered reg arg"))
            .collect::<Vec<_>>();
        args.extend(stack_args);
        self.debug_call_recovery(&format!(
            "reg_args={} total_args={}",
            contiguous_reg_count,
            args.len()
        ));
        Ok(Some(args))
    }

    fn call_arg_carrier_assignments(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        abi: &AbiState,
    ) -> Vec<CarrierAssignment> {
        // An earlier call in this block clobbered every argument register, so
        // only what is written after it is staged for this call: `xor esi,
        // esi; call dup2; mov edi, ebp; jmp f` printed `f(fd, 0)` from
        // `dup2`'s second argument.
        let last_call = block.ops[..call_idx]
            .iter()
            .enumerate()
            .rposition(|(idx, op)| {
                matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    && !self.call_is_terminal_branchind_artifact(block, idx)
            });
        let same_block_carriers = block.ops[last_call.map_or(0, |idx| idx + 1)..call_idx]
            .iter()
            .filter_map(|op| op.output.as_ref())
            .collect::<Vec<_>>();
        let same_block = abi.assign_carriers(same_block_carriers.iter().copied());
        if !same_block.is_empty() || last_call.is_some() {
            return same_block;
        }

        let block_idx = block.index as usize;
        let Some(pred_indices) = self.predecessors.get(block_idx) else {
            return same_block;
        };
        let mut predecessor_carriers = Vec::new();
        for pred_idx in pred_indices {
            let pred = self.pcode_block(*pred_idx);
            let end = self.block_terminator_index(pred).unwrap_or(pred.ops.len());
            // A predecessor that ends in a call staged those registers for
            // *that* call, and every argument register is caller-saved, so
            // none of them reach this call site. Reading them anyway hands a
            // previous call's arguments to this one: `setutent()`, which takes
            // none, came out carrying the preceding `sigaction`'s.
            if pred.ops.get(end).is_some_and(|op| op.opcode.is_call())
                || pred.ops[..end].iter().any(|op| op.opcode.is_call())
            {
                continue;
            }
            predecessor_carriers.extend(pred.ops[..end].iter().filter_map(|op| op.output.as_ref()));
        }
        abi.assign_carriers(predecessor_carriers)
    }
}

/// Whether a declared parameter type is passed in a floating-point register.
fn is_floating_point_surface_type(surface: &str) -> bool {
    let name = surface
        .split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile"))
        .collect::<Vec<_>>()
        .join(" ");
    matches!(name.as_str(), "float" | "double" | "long double")
}

/// The integer-register slots an exact callee declaration fills, and whether
/// the declaration leaves nothing to pass on the stack.
struct ExactRegisterSlots {
    slots: Vec<usize>,
    register_only: bool,
}

pub(crate) use fission_midend_core::labels::UNRECOVERED_ARGUMENT;

/// Whether the writes reaching a call carry more than one value, given how
/// many writes reach it and their distinct printed expressions.
///
/// Different expressions are different values. Several writes spelled alike
/// are one value only when the spelling reads nothing that can differ between
/// them -- a constant or a global's address: two `lea rsi, msg` agree, but a
/// loop's `rdi += 16` in the preheader and in the latch reads a different
/// `rdi` each time. Passing that expression counted the increment twice
/// (`pop_arg(p + 16)` where the call sees `p`).
fn writes_merge_at_call(reaching_writes: usize, path_values: &[PreHirExpr]) -> bool {
    let path_independent = |expr: &PreHirExpr| {
        let mut bare = expr;
        while let PreHirExpr::Cast { expr: inner, .. } = bare {
            bare = inner;
        }
        matches!(bare, PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_))
    };
    path_values.len() > 1 || (reaching_writes > 1 && !path_values.iter().all(path_independent))
}

#[cfg(test)]
mod writes_merge_tests {
    use super::*;

    #[test]
    fn add_op_stack_address_sign_extends_width_four_displacement() {
        let pcode = PcodeFunction { blocks: vec![] };
        let mut options = MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            calling_convention: CallingConvention::X86_32,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let esp = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let (base, offset) = builder.resolve_stack_address(&esp).expect("stack register");
        let mut add = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1000,
            output: None,
            inputs: vec![esp, Varnode::constant(0xffff_fbd4, 4)],
            asm_mnemonic: None,
        };
        assert_eq!(
            resolve_add_op_stack_address(&builder, &add),
            Some((base, offset - 0x42c))
        );
        add.inputs.swap(0, 1);
        assert_eq!(
            resolve_add_op_stack_address(&builder, &add),
            Some((base, offset - 0x42c))
        );
    }

    #[test]
    fn x64_rsp_adjustment_sign_extends_width_four_displacement() {
        let pcode = PcodeFunction { blocks: vec![] };
        let mut options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".to_string(),
            calling_convention: CallingConvention::SystemVAmd64,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let rsp = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x20,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let displacement = Varnode::constant(0xffff_fbd4, 4);
        let add = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0x1000,
            output: Some(rsp.clone()),
            inputs: vec![rsp.clone(), displacement.clone()],
            asm_mnemonic: None,
        };
        let sub = PcodeOp {
            opcode: PcodeOpcode::IntSub,
            ..add.clone()
        };

        assert_eq!(builder.x86_64_rsp_constant_adjustment(&add), Some(-0x42c));
        assert_eq!(builder.x86_64_rsp_constant_adjustment(&sub), Some(0x42c));
    }

    fn u64_ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    #[test]
    fn alike_writes_that_read_a_register_are_still_a_merge() {
        let update = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("p".into())),
            rhs: Box::new(PreHirExpr::Const(16, u64_ty())),
            ty: u64_ty(),
        };
        assert!(
            writes_merge_at_call(2, std::slice::from_ref(&update)),
            "two `p + 16` writes read different `p`s"
        );
        assert!(!writes_merge_at_call(1, std::slice::from_ref(&update)));
        let constant = PreHirExpr::AddressOfGlobal("\"msg\"".into());
        assert!(!writes_merge_at_call(2, std::slice::from_ref(&constant)));
        assert!(writes_merge_at_call(
            2,
            &[constant, PreHirExpr::Const(7, u64_ty())]
        ));
    }
}

/// Where each varnode of one block is written, and where its calls are, so
/// the definition reaching a read is found without scanning the block back
/// from the read: the def-use walks run once per pushed argument of every
/// call, and a scan per step made them quadratic in a long call-free block.
#[derive(Debug)]
pub(in crate::midend::builder) struct X86BlockDefinitions {
    /// Varnode -> the indices of the ops writing it, ascending.
    writes: HashMap<Varnode, Vec<usize>>,
    /// The indices of the block's `CALL` and `CALLIND` ops, ascending.
    calls: Vec<usize>,
}

impl X86BlockDefinitions {
    fn new(block: &crate::pcode::PcodeBasicBlock) -> Self {
        let mut writes: HashMap<Varnode, Vec<usize>> = HashMap::default();
        let mut calls = Vec::new();
        for (index, op) in block.ops.iter().enumerate() {
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                calls.push(index);
            }
            if let Some(output) = op.output.as_ref() {
                writes.entry(output.clone()).or_default().push(index);
            }
        }
        Self { writes, calls }
    }

    /// The op before `reader` that last writes `vn`, where no call lies
    /// between them (that op itself being no call): a call defines the
    /// result registers without saying so in p-code.
    fn reaching(&self, vn: &Varnode, reader: usize) -> Option<usize> {
        let writes = self.writes.get(vn)?;
        let def = *writes.get(
            writes
                .partition_point(|&index| index < reader)
                .checked_sub(1)?,
        )?;
        let first_call = self.calls.partition_point(|&index| index < def);
        let call_between = self
            .calls
            .get(first_call)
            .is_some_and(|&call| call < reader);
        (!call_between).then_some(def)
    }
}

/// Whether a call leaves `vn` as it found it: a register the cspec's
/// `<unaffected>` list names (at any width of the same general-purpose
/// register), or, where no list was loaded, one the convention's own table
/// names callee-saved. A call may clobber every other register.
pub(in crate::midend::builder) fn is_callee_saved_register(
    options: &MlilPreviewOptions,
    namer: &crate::midend::cspec::RegisterNamer,
    vn: &Varnode,
) -> bool {
    if is_register_varnode(vn) && !options.cspec_unaffected_offsets.is_empty() {
        if options.cspec_unaffected_offsets.contains(&vn.offset) {
            return true;
        }
        let Some(vn_family) = namer.gpr_family_index_at(vn.offset, vn.size) else {
            return false;
        };
        return options.cspec_unaffected_offsets.iter().any(|&offset| {
            namer
                .gpr_family_index_at(offset, options.pointer_size)
                .is_some_and(|fam| fam == vn_family)
        });
    }
    let reg_name = if is_register_varnode(vn) {
        namer.hw_name_at(vn.offset, vn.size).unwrap_or_default()
    } else if vn.space_id == UNIQUE_SPACE_ID {
        namer
            .x86_unique_register_name(vn.offset, vn.size)
            .map(str::to_string)
            .unwrap_or_default()
    } else {
        return false;
    };
    // No cspec `<unaffected>` list was loaded: fall back to the
    // convention's own table (ISA data lives with the convention, not in
    // this builder).
    options
        .calling_convention
        .callee_saved_register_names()
        .contains(&reg_name.to_ascii_lowercase().as_str())
}
