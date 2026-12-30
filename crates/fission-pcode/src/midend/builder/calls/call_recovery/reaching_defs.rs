use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(super) fn check_ancestor_realistic(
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
                .any(|op| self.ends_argument_reach(vn, op))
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
                if self.ends_argument_reach(vn, op) {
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
    pub(super) fn collect_reaching_writes(
        &self,
        vn: &Varnode,
        call_block_idx: usize,
        call_idx: usize,
    ) -> Option<(Vec<LoweringSite>, bool)> {
        self.collect_reaching_writes_until(vn, call_block_idx, call_idx, &|op| {
            self.ends_argument_reach(vn, op)
        })
    }

    /// [`Self::collect_reaching_writes`], with the caller's own answer to
    /// which operations destroy the value of `vn`.
    pub(super) fn collect_reaching_writes_until(
        &self,
        vn: &Varnode,
        call_block_idx: usize,
        call_idx: usize,
        ends_reach: &dyn Fn(&PcodeOp) -> bool,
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
            if ends_reach(op) {
                return None;
            }
        }

        let initial_preds = self.predecessors.get(call_block_idx)?;
        if initial_preds.is_empty() {
            return Some((Vec::new(), true));
        }
        // The function can also be entered at a block its own loop returns to.
        let mut reaches_entry = call_block_idx == 0;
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
                if ends_reach(op) {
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
                if preds.is_empty() || pred_pcode_idx == 0 {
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
    pub(super) fn collect_unclobbered_reaching_defs(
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
        self.recover_reaching_writes_arg(vn, call_block_idx, reached_defs)
    }

    /// The value of `vn` at a call every path reaches from one of
    /// `reached_defs`, or None when nothing the builder emits is that value.
    pub(super) fn recover_reaching_writes_arg(
        &mut self,
        vn: &Varnode,
        call_block_idx: usize,
        reached_defs: Vec<LoweringSite>,
    ) -> Option<PreHirExpr> {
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
}
