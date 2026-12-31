//! Recovery of indirect-branch and jump-table terminator surfaces.
//!
//! This module owns target inference, selector recovery, jump-table decoding,
//! and the conservative bounds used to turn an indirect branch into a switch.
//! The parent terminator module remains responsible for dispatching the
//! lowering pipeline and for direct conditional/return terminators.

use super::*;
use fission_pcode_ir::block_cfg::signed_const_displacement;

impl<'a> PreviewBuilder<'a> {
    /// The switch's `default`: where the selector goes when no listed case
    /// takes it.
    ///
    /// A compiled `switch` guards the table with a range check whose
    /// out-of-range edge is the `default` label, and the compiler fills every
    /// unused in-range entry with that same label. So when every predecessor
    /// of the dispatch block is a conditional whose other edge leaves to one
    /// block, and the table also targets that block, it is the default: the
    /// unused entries fold into it instead of printing as cases of their own,
    /// and every other in-range value keeps its own case.
    ///
    /// A table whose only known target is the guard's exit has no case left
    /// to list (its entries were not decoded), so it keeps the old choice.
    ///
    /// Without that evidence the block laid out after the dispatch is used,
    /// as before. Either choice is sound, because the cases list every
    /// in-range value whose target is not the default; this only decides
    /// which target is spelled `default`.
    pub(super) fn infer_switch_default_target(
        &mut self,
        idx: usize,
        targets: &[u64],
    ) -> Option<u64> {
        if let Some(exit) = self.switch_guard_exit_target(idx)
            && targets.contains(&exit)
            && targets.iter().any(|&target| target != exit)
        {
            return Some(exit);
        }
        let fallthrough = self.pcode_fallthrough_address(idx)?;
        targets.contains(&fallthrough).then_some(fallthrough)
    }

    /// The terminator of `idx`, for a guard probe that reads conditionals only.
    ///
    /// Only a block that ends in a conditional branch lowers to a `Cond`. Any
    /// other block is still lowered the first time, because lowering it records
    /// bindings and type evidence that the output reflects, but not again: a
    /// dispatch probes its own predecessors in turn and its result is not
    /// always cached, so a chain of dispatches was lowered a number of times
    /// exponential in its length.
    fn lower_guard_terminator(&mut self, idx: usize) -> Option<LoweredTerminator> {
        if !self.terminator_cache.contains_key(&idx)
            && !self.ends_in_conditional_branch(idx)
            && !self.dispatch.lowered_guards.insert(idx)
        {
            return None;
        }
        self.lower_block_terminator(idx).ok()
    }

    fn ends_in_conditional_branch(&self, idx: usize) -> bool {
        let Some(block) = self.pcode.blocks.get(self.pcode_block_idx(idx)) else {
            return false;
        };
        self.block_terminator_index(block)
            .and_then(|term| block.ops.get(term))
            .is_some_and(|op| {
                matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                    && op.inputs.len() >= 2
            })
    }

    /// The one block every guarding conditional sends the selector to
    /// instead of the dispatch block `idx`, if there is exactly one.
    ///
    /// Lowering a predecessor's terminator can come back to `idx` (a
    /// dispatcher that loops to itself, or two dispatchers guarding each
    /// other), so the probe shares the re-entry guard of the bound probes.
    fn switch_guard_exit_target(&mut self, idx: usize) -> Option<u64> {
        if !self.dispatch.bound_probes.insert(idx) {
            return None;
        }
        let exit = self.switch_guard_exit_target_unguarded(idx);
        self.dispatch.bound_probes.remove(&idx);
        exit
    }

    fn switch_guard_exit_target_unguarded(&mut self, idx: usize) -> Option<u64> {
        let predecessors = self.predecessors.get(idx)?.clone();
        if predecessors.is_empty() {
            return None;
        }
        let current = self.block_target_key(idx);
        let mut exit: Option<u64> = None;
        for pred_idx in predecessors {
            if pred_idx == idx {
                return None;
            }
            let LoweredTerminator::Cond {
                true_target,
                false_target,
                ..
            } = self.lower_guard_terminator(pred_idx)?
            else {
                return None;
            };
            let other = match (true_target == current, false_target == Some(current)) {
                (true, false) => false_target?,
                (false, true) => true_target,
                _ => return None,
            };
            if other == current || exit.is_some_and(|known| known != other) {
                return None;
            }
            exit = Some(other);
        }
        exit
    }

    pub(super) fn infer_unconditional_branch_successor_target(&self, idx: usize) -> Option<u64> {
        let use_current_cfg = idx >= self.pcode.blocks.len()
            || self.successors.get(idx).is_some_and(|successors| {
                successors
                    .iter()
                    .any(|succ| *succ >= self.pcode.blocks.len())
            });
        if use_current_cfg {
            let successors = self.successors.get(idx)?;
            if successors.len() != 1 {
                return None;
            }
            return Some(self.block_target_key(successors[0]));
        }
        let block = self.pcode.blocks.get(idx)?;
        if block.successors.len() != 1 {
            return None;
        }
        let succ_idx = block.successors[0] as usize;
        (succ_idx < self.pcode.blocks.len()).then(|| self.block_target_key(succ_idx))
    }

    pub(super) fn infer_cbranch_true_target_from_successors(&self, idx: usize) -> Option<u64> {
        let use_current_cfg = idx >= self.pcode.blocks.len()
            || self.successors.get(idx).is_some_and(|successors| {
                successors
                    .iter()
                    .any(|succ| *succ >= self.pcode.blocks.len())
            });
        let block = self.pcode.blocks.get(idx);
        let fallthrough = self.pcode_fallthrough_address(idx);
        let mut candidates = Vec::new();
        if use_current_cfg {
            for succ_idx in self.successors.get(idx)? {
                let target = self.block_target_key(*succ_idx);
                if Some(target) == fallthrough {
                    continue;
                }
                if !candidates.contains(&target) {
                    candidates.push(target);
                }
            }
        } else {
            let block = block?;
            for succ_idx in &block.successors {
                let succ_idx = *succ_idx as usize;
                if succ_idx >= self.pcode.blocks.len() {
                    continue;
                }
                let target = self.block_target_key(succ_idx);
                if Some(target) == fallthrough {
                    continue;
                }
                if !candidates.contains(&target) {
                    candidates.push(target);
                }
            }
        }
        if candidates.len() == 1 {
            Some(candidates[0])
        } else {
            None
        }
    }

    pub(super) fn infer_branchind_target_from_input(
        &self,
        idx: usize,
        op: &PcodeOp,
        switch_var: &Varnode,
    ) -> Option<u64> {
        self.resolve_branch_target_index_with_recovery(idx, op, switch_var)
            .or_else(|| self.infer_branchind_target_from_load_address(switch_var))
            .map(|target_idx| self.block_target_key(target_idx))
    }

    pub(super) fn resolve_branch_target_index_with_recovery(
        &self,
        idx: usize,
        op: &PcodeOp,
        vn: &Varnode,
    ) -> Option<usize> {
        let target_idx = resolve_branch_target_index(
            self.pcode,
            &self.address_to_index,
            idx,
            op,
            vn,
        )
        .or_else(|| {
            let peeled = self.peel_passthrough_varnode(vn);
            if peeled != *vn {
                if let Some(target_idx) = resolve_branch_target_index(
                    self.pcode,
                    &self.address_to_index,
                    idx,
                    op,
                    &peeled,
                ) {
                    return Some(target_idx);
                }
            }

            let target_addr = self.infer_branch_target_address_one_step(vn)?;
            canonical_block_index_for_address(self.pcode, &self.address_to_index, target_addr)
        })?;
        if self.virtual_block_map.is_empty() {
            return Some(target_idx);
        }

        // Address resolution identifies the p-code body, not the current CFG
        // node. Node splitting deliberately gives a redirected edge a virtual
        // successor whose body is that same p-code block. Prefer that
        // successor when the source block's current graph contains one; this
        // keeps branch lowering aligned with the graph that structuring sees.
        let Some(successors) = self.successors.get(idx) else {
            return Some(target_idx);
        };
        if successors.contains(&target_idx) {
            return Some(target_idx);
        }
        successors
            .iter()
            .copied()
            .find(|successor| self.pcode_block_idx(*successor) == target_idx)
            .or(Some(target_idx))
    }

    pub(super) fn infer_branch_target_address_one_step(&self, vn: &Varnode) -> Option<u64> {
        if let Some(addr) = self.branch_target_address(vn) {
            return Some(addr);
        }

        let peeled = self.peel_passthrough_varnode(vn);
        if let Some(addr) = self.branch_target_address(&peeled) {
            return Some(addr);
        }

        let (_, def) = self.lookup_def_site(&peeled)?;
        match def.opcode {
            PcodeOpcode::IntAdd | PcodeOpcode::IntSub if def.inputs.len() == 2 => {
                self.eval_one_step_address_expr(def.opcode, &def.inputs[0], &def.inputs[1])
            }
            _ => None,
        }
    }

    /// The value `vn` holds where `use_site` reads it, when the operations
    /// that compute it start from constants alone. RISC-V's `tail f` is
    /// `auipc t1, hi; jr lo(t1)`, which lifts to `((hi << 12) + pc + lo) & ~1`:
    /// an indirect branch only in form. MIPS `jr ra` builds the mask that
    /// clears its ISA-mode bit as `t = -2` before `t & ra`. Each step reads
    /// the one definition that reaches its use and writes exactly that
    /// varnode; a load, a value with several reaching writes, any other
    /// operation, or a chain deeper than eight steps is unknown.
    pub(in crate::midend::builder) fn constant_value_at(
        &self,
        vn: &Varnode,
        use_site: LoweringSite,
    ) -> Option<u64> {
        self.fold_constant_value(vn, use_site, 8)
    }

    fn fold_constant_value(
        &self,
        vn: &Varnode,
        use_site: LoweringSite,
        depth: usize,
    ) -> Option<u64> {
        fn width_mask(size: u32) -> u64 {
            match size.checked_mul(8) {
                Some(bits @ 1..=63) => (1_u64 << bits) - 1,
                _ => u64::MAX,
            }
        }
        if let Some(value) = fission_pcode_ir::block_cfg::const_offset(vn) {
            return Some(value as u64 & width_mask(vn.size));
        }
        let depth = depth.checked_sub(1)?;
        let (site, op) = self.lookup_def_site_at(vn, Some(use_site))?;
        let output = op.output.as_ref()?;
        if output.space_id != vn.space_id || output.offset != vn.offset || output.size != vn.size {
            return None;
        }
        let input = |index: usize| {
            op.inputs
                .get(index)
                .and_then(|input| self.fold_constant_value(input, site, depth))
        };
        let shift = |value: u64, amount: u64, left: bool| match (amount < 64, left) {
            (false, _) => 0,
            (true, true) => value << amount,
            (true, false) => value >> amount,
        };
        let value = match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::IntZExt => input(0)?,
            PcodeOpcode::IntSExt => {
                let source = width_mask(op.inputs.first()?.size);
                let value = input(0)?;
                if value & (source ^ (source >> 1)) == 0 {
                    value
                } else {
                    value | !source
                }
            }
            PcodeOpcode::IntNegate => !input(0)?,
            PcodeOpcode::Int2Comp => input(0)?.wrapping_neg(),
            PcodeOpcode::IntAdd => input(0)?.wrapping_add(input(1)?),
            PcodeOpcode::IntSub => input(0)?.wrapping_sub(input(1)?),
            PcodeOpcode::IntMult => input(0)?.wrapping_mul(input(1)?),
            PcodeOpcode::IntAnd => input(0)? & input(1)?,
            PcodeOpcode::IntOr => input(0)? | input(1)?,
            PcodeOpcode::IntXor => input(0)? ^ input(1)?,
            PcodeOpcode::IntLeft => shift(input(0)?, input(1)?, true),
            PcodeOpcode::IntRight => shift(input(0)?, input(1)?, false),
            _ => return None,
        };
        Some(value & width_mask(output.size))
    }

    pub(super) fn eval_one_step_address_expr(
        &self,
        opcode: PcodeOpcode,
        lhs: &Varnode,
        rhs: &Varnode,
    ) -> Option<u64> {
        let lhs_const = signed_const_displacement(lhs);
        let rhs_const = signed_const_displacement(rhs);
        let (base_vn, delta) = match (lhs_const, rhs_const) {
            (Some(delta), None) => (rhs, delta),
            (None, Some(delta)) => (lhs, delta),
            _ => return None,
        };

        let base_addr = self.branch_target_address(&self.peel_passthrough_varnode(base_vn))?;
        let base = i128::from(base_addr);
        let delta = i128::from(delta);
        let value = match opcode {
            PcodeOpcode::IntAdd => base + delta,
            PcodeOpcode::IntSub => base - delta,
            _ => return None,
        };
        (0..=i128::from(u64::MAX))
            .contains(&value)
            .then_some(value as u64)
    }

    pub(super) fn infer_branchind_target_from_load_address(
        &self,
        switch_var: &Varnode,
    ) -> Option<usize> {
        let peeled = self.peel_passthrough_varnode(switch_var);
        let (_, def) = self.lookup_def_site(&peeled)?;
        if def.opcode != PcodeOpcode::Load || def.inputs.len() < 2 {
            return None;
        }

        // For simple jump-table like forms, treat the computed LOAD address itself as
        // candidate target when it already lands inside the current CFG slice.
        let load_addr_vn = def.inputs.last()?;
        let load_addr = self.infer_branch_target_address_one_step(load_addr_vn)?;
        canonical_block_index_for_address(self.pcode, &self.address_to_index, load_addr)
    }

    /// See [`restore_table_base_symbols`].
    pub(super) fn restore_table_base_literals(&self, expr: PreHirExpr) -> PreHirExpr {
        let symbols = self.global_name_index.get_or_init(|| {
            fission_midend_core::ir::GlobalNameIndex::of(&self.options.global_names)
        });
        super::super::switch_table::restore_table_base_symbols(
            expr,
            &|name| {
                if let Some(addr) = self.string_literal_addresses.get(name) {
                    return *addr;
                }
                match symbols.addresses(name) {
                    [single] => Some(*single),
                    [] if name.starts_with("fission_symbol_") => {
                        let mut matches =
                            self.options.global_names.iter().filter_map(|(&addr, raw)| {
                                (fission_midend_core::ir::sanitize_c_identifier(raw) == name)
                                    .then_some(addr)
                            });
                        let first = matches.next()?;
                        matches.next().is_none().then_some(first)
                    }
                    _ => None,
                }
            },
            false,
        )
    }

    pub(super) fn lower_branchind_switch_expr(
        &mut self,
        idx: usize,
        switch_var: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let exact_expr = self.lower_wrapped_varnode(switch_var, visiting).ok();
        let alias_expr = self.lower_branchind_same_block_alias_expr(idx, switch_var, visiting);
        let predecessor_expr =
            self.recover_branchind_switch_expr_from_predecessors(idx, switch_var, visiting);
        let exact_expr = exact_expr.map(|expr| self.restore_table_base_literals(expr));
        let alias_expr = alias_expr.map(|expr| self.restore_table_base_literals(expr));
        let predecessor_expr = predecessor_expr.map(|expr| self.restore_table_base_literals(expr));

        let mut best_jump_table_expr = exact_expr
            .iter()
            .chain(alias_expr.iter())
            .chain(predecessor_expr.iter())
            .find(|expr| super::super::switch_table::has_jump_table_surface(expr, &self.options))
            .cloned();
        // A table whose address was hoisted out of the dispatching loop: the
        // block reads it from a register written before the loop, and every
        // lowering above shows that register's variable, not the address.
        if best_jump_table_expr.is_none()
            && let Some(expr) = self.lower_branchind_target_with_entry_constants(idx, switch_var)
            && super::super::switch_table::has_jump_table_surface(&expr, &self.options)
        {
            best_jump_table_expr = Some(expr);
        }

        // Remember the first lowering that still shows the table, and fall back
        // to it when a later lowering only finds the variable it was stored in.
        let block_key = self.block_target_key(idx);
        let best_jump_table_expr = match best_jump_table_expr {
            Some(expr) => {
                self.dispatch
                    .jump_table_exprs
                    .insert(block_key, expr.clone());
                Some(expr)
            }
            // Only a table that decoded once is worth looking through to: with no
            // targets behind it the recovered selector would be the only thing
            // the dispatch had, and a dispatch with a selector and no targets
            // lowers to a bare `return`.
            None if self.dispatch.jump_table_targets.contains_key(&block_key) => {
                self.guard_cached_expr_at_own_block(idx);
                self.dispatch.jump_table_exprs.get(&block_key).cloned()
            }
            // A relative table (`base + table[idx]`) is not decoded into
            // `branchind_jump_table_targets`; the lifter attaches its targets
            // to the block as successors instead. Look through to the
            // remembered table for those. Absolute tables are left to the
            // first arm: reusing a remembered absolute table on successors
            // alone re-lowered the same dispatch without end on a Thumb
            // `table[idx] & ~1` dispatch.
            None if self.pcode_block_has_successors(idx) => {
                self.guard_cached_expr_at_own_block(idx);
                self.dispatch
                    .jump_table_exprs
                    .get(&block_key)
                    .filter(|expr| {
                        super::super::switch_table::is_relative_table_surface(expr, &self.options)
                    })
                    .cloned()
            }
            None => None,
        };

        match (
            best_jump_table_expr,
            exact_expr,
            alias_expr,
            predecessor_expr,
        ) {
            (Some(expr), _, _, _) => Ok(expr),
            (None, Some(expr), _, _) => Ok(expr),
            (None, None, Some(alias), _) => Ok(alias),
            (None, None, None, Some(expr)) => Ok(expr),
            (None, None, None, None) => self.lower_wrapped_varnode(switch_var, visiting),
        }
    }

    /// The dispatch's target rebuilt from its own block's p-code, with each
    /// value the block reads on entry replaced by its constant when every path
    /// into the block agrees on one.
    ///
    /// Only the table arithmetic is rebuilt -- copies, widenings, adds,
    /// multiplies, shifts and the load. Anything else, and every block input
    /// that is not a constant (the index), is lowered at its use site exactly
    /// as the builder lowers it anywhere else. The constants come from
    /// conditional constant propagation over this function's p-code, whose
    /// CFG already carries the dispatch's own edges, so a case body that
    /// rewrote the register on its way back to the loop would have made it
    /// unknown here.
    pub(super) fn lower_branchind_target_with_entry_constants(
        &mut self,
        idx: usize,
        switch_var: &Varnode,
    ) -> Option<PreHirExpr> {
        let pcode_idx = self.pcode_block_idx(idx);
        let block = self.pcode.blocks.get(pcode_idx)?;
        let term_idx = self.block_terminator_index(block)?;
        if block.ops[term_idx].opcode != PcodeOpcode::BranchInd {
            return None;
        }
        if !indirect_branches_own_their_successors(self.pcode, pcode_idx) {
            return None;
        }
        // The block's inputs: storage some op reads before any op writes it.
        let mut written: Vec<&Varnode> = Vec::new();
        let mut inputs: Vec<Varnode> = Vec::new();
        for op in &block.ops[..=term_idx] {
            for input in &op.inputs {
                if !input.is_constant
                    && !written.iter().any(|w| varnodes_overlap(w, input))
                    && !inputs.contains(input)
                {
                    inputs.push(input.clone());
                }
            }
            if let Some(output) = op.output.as_ref() {
                written.push(output);
            }
        }
        if self.dispatch.entry_constants.is_none() {
            use fission_pcode_ir::pcode::optimizer::passes::{
                AnalysisOutcome, ByteOrder, ConditionalConstConfig, ConditionalConstantAnalysis,
            };
            let byte_order = if self.options.is_big_endian {
                ByteOrder::Big
            } else {
                ByteOrder::Little
            };
            let callee_saved_ranges = if self.options.cspec_unaffected_offsets.is_empty() {
                Vec::new()
            } else {
                let mut reg_spaces: Vec<u64> = Vec::new();
                for op in self.pcode.blocks.iter().flat_map(|b| &b.ops) {
                    for vn in op.output.iter().chain(&op.inputs) {
                        if !vn.is_constant
                            && fission_pcode_ir::space::is_register_space_id(vn.space_id)
                            && !reg_spaces.contains(&vn.space_id)
                        {
                            reg_spaces.push(vn.space_id);
                        }
                    }
                }
                let word = self.options.pointer_size.max(1);
                let mut ranges = Vec::new();
                for &offset in &self.options.cspec_unaffected_offsets {
                    let size = self
                        .options
                        .sla_register_map
                        .as_ref()
                        .and_then(|map| {
                            map.keys()
                                .filter(|&&(off, _)| off == offset)
                                .map(|&(_, sz)| sz)
                                .max()
                        })
                        .unwrap_or(word);
                    for &space_id in &reg_spaces {
                        ranges.push((space_id, offset, size));
                    }
                }
                ranges
            };
            let facts = ConditionalConstantAnalysis::new(ConditionalConstConfig {
                byte_order,
                callee_saved_ranges,
                ..ConditionalConstConfig::default()
            })
            .analyze(self.pcode);
            self.dispatch.entry_constants =
                Some((facts.outcome == AnalysisOutcome::Converged).then_some(facts));
        }
        // A block whose inputs are all unknown (an index reloaded from the
        // frame, a table address formed in the block itself) has no constants
        // to restore, but is still rebuilt: its lowerings above showed the
        // dispatch value as a variable, and the rebuild is used only when it
        // shows a table.
        let entry_constants: Vec<(Varnode, u64)> = match self
            .dispatch
            .entry_constants
            .as_ref()
            .and_then(Option::as_ref)
        {
            Some(facts) => {
                let byte_order = if self.options.is_big_endian {
                    fission_pcode_ir::pcode::optimizer::passes::ByteOrder::Big
                } else {
                    fission_pcode_ir::pcode::optimizer::passes::ByteOrder::Little
                };
                inputs
                    .into_iter()
                    .filter_map(|vn| {
                        facts
                            .constant_at_entry(pcode_idx, &vn, byte_order)
                            .map(|value| (vn, value))
                    })
                    .collect()
            }
            None => Vec::new(),
        };
        let mut visiting = HashSet::default();
        let expr = self.rebuild_dispatch_value(
            pcode_idx,
            term_idx,
            switch_var,
            &entry_constants,
            &mut visiting,
            0,
        )?;
        Some(self.restore_table_base_literals(expr))
    }

    /// the rebuilt expression for the value `vn` holds at `use_idx`, falling back to
    /// the binding that value was emitted into when the rebuild declines.
    ///
    /// The rebuild declines where re-evaluating an expression at the dispatch
    /// could read something that changed since (a frame slot rewritten after
    /// the reload). A definition the SSA plan emitted into its own binding
    /// has no such hazard: the binding was assigned at the definition and
    /// holds that value wherever it is read, so naming it is exact. A value
    /// with no binding still declines.
    fn rebuild_dispatch_value(
        &mut self,
        pcode_idx: usize,
        use_idx: usize,
        vn: &Varnode,
        entry_constants: &[(Varnode, u64)],
        visiting: &mut HashSet<VarnodeKey>,
        depth: usize,
    ) -> Option<PreHirExpr> {
        if let Some(rebuilt) =
            self.rebuild_dispatch_expr(pcode_idx, use_idx, vn, entry_constants, visiting, depth)
        {
            return Some(rebuilt);
        }
        if vn.is_constant {
            return None;
        }
        let block = &self.pcode.blocks[pcode_idx];
        let def_idx = block.ops[..use_idx].iter().rposition(|op| {
            op.output
                .as_ref()
                .is_some_and(|output| varnodes_overlap(output, vn))
        })?;
        if block.ops[def_idx].output.as_ref() != Some(vn) {
            return None;
        }
        // The name the definition was emitted under: its SSA binding, or the
        // binding the builder materialized at the definition.
        let binding_at = |this: &Self, idx: usize| {
            this.ssa_emitted_definition(pcode_idx, idx).or_else(|| {
                let op = &this.pcode.blocks[pcode_idx].ops[idx];
                let output = op.output.as_ref()?;
                this.materialized_vns
                    .get(&MaterializedVarnodeKey::new(output, op))
                    .cloned()
            })
        };
        let name = binding_at(self, def_idx)?;
        // A later write of the same storage that shares the binding (one
        // variable carried through the block) would overwrite the value
        // before the dispatch reads it.
        let block = &self.pcode.blocks[pcode_idx];
        let shared = (def_idx + 1..block.ops.len()).any(|later| {
            block.ops[later]
                .output
                .as_ref()
                .is_some_and(|output| varnodes_overlap(output, vn))
                && binding_at(self, later).as_ref() == Some(&name)
        });
        (!shared).then_some(PreHirExpr::Var(name))
    }

    fn rebuild_dispatch_expr(
        &mut self,
        pcode_idx: usize,
        use_idx: usize,
        vn: &Varnode,
        entry_constants: &[(Varnode, u64)],
        visiting: &mut HashSet<VarnodeKey>,
        depth: usize,
    ) -> Option<PreHirExpr> {
        const MAX_DEPTH: usize = 16;
        if depth > MAX_DEPTH {
            return None;
        }
        if vn.is_constant {
            return Some(PreHirExpr::Const(
                vn.constant_val,
                type_from_size(vn.size, false),
            ));
        }
        let block = &self.pcode.blocks[pcode_idx];
        let def_idx = block.ops[..use_idx].iter().rposition(|op| {
            op.output
                .as_ref()
                .is_some_and(|output| varnodes_overlap(output, vn))
        });
        let lower_at_use = |this: &mut Self, visiting: &mut HashSet<VarnodeKey>| {
            let site = LoweringSite {
                block_idx: pcode_idx,
                op_idx: use_idx,
            };
            this.with_lowering_site(site, |this| this.lower_wrapped_varnode(vn, visiting))
                .ok()
        };
        let Some(def_idx) = def_idx else {
            if let Some((_, value)) = entry_constants.iter().find(|(input, _)| input == vn) {
                return Some(PreHirExpr::Const(
                    *value as i64,
                    type_from_size(vn.size, false),
                ));
            }
            return lower_at_use(self, visiting);
        };
        let def = block.ops[def_idx].clone();
        // The register read here may be the low part of a wider one that was
        // written by extending it: x86-64 `mov eax, [table + idx*4]` writes
        // `rax`, and the `cdqe` after it reads `eax`. The value is the one
        // extended.
        if let Some(extended) = extended_low_part(&def, vn, self.options.is_big_endian) {
            return self.rebuild_dispatch_value(
                pcode_idx,
                def_idx,
                extended,
                entry_constants,
                visiting,
                depth + 1,
            );
        }
        // Any other partial write of the storage is not an expression of it.
        if def.output.as_ref() != Some(vn) {
            return lower_at_use(self, visiting);
        }
        let operand = |this: &mut Self, input: usize, visiting: &mut HashSet<VarnodeKey>| {
            this.rebuild_dispatch_value(
                pcode_idx,
                def_idx,
                def.inputs.get(input)?,
                entry_constants,
                visiting,
                depth + 1,
            )
        };
        let ty = type_from_size(vn.size, false);
        let binary = |op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr, ty: NirType| {
            PreHirExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                ty,
            }
        };
        match def.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast if def.inputs.len() == 1 => {
                operand(self, 0, visiting)
            }
            // C widens by the source type, so the narrow operand is cast to
            // the extension's signedness first: `(long)(char)x` sign-extends.
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt if def.inputs.len() == 1 => {
                let signed = def.opcode == PcodeOpcode::IntSExt;
                Some(PreHirExpr::Cast {
                    ty: type_from_size(vn.size, signed),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: type_from_size(def.inputs[0].size, signed),
                        expr: Box::new(operand(self, 0, visiting)?),
                    }),
                })
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
                if def.inputs.len() == 2 =>
            {
                let lhs = operand(self, 0, visiting)?;
                let rhs = operand(self, 1, visiting)?;
                let op = match def.opcode {
                    PcodeOpcode::IntAdd => PreHirBinaryOp::Add,
                    PcodeOpcode::IntMult => PreHirBinaryOp::Mul,
                    PcodeOpcode::IntLeft => PreHirBinaryOp::Shl,
                    PcodeOpcode::IntAnd => PreHirBinaryOp::And,
                    _ => PreHirBinaryOp::Or,
                };
                Some(binary(op, lhs, rhs, ty))
            }
            // A read of a frame slot is the local that slot is, as it is
            // everywhere else; spelled as a load through the stack pointer it
            // would name a register nothing assigns. Only while the slot
            // cannot have been rewritten between the read and the end of the
            // block: once something may have, the slot no longer holds the
            // value this read produced, and nothing here proves a name the
            // value was emitted under is not redefined or clobbered before the
            // branch, so the rebuild declines.
            PcodeOpcode::Load if def.inputs.len() == 2 => {
                let site = LoweringSite {
                    block_idx: pcode_idx,
                    op_idx: def_idx,
                };
                let slot_may_change = block.ops[def_idx + 1..].iter().any(|op| {
                    matches!(
                        op.opcode,
                        PcodeOpcode::Store
                            | PcodeOpcode::Call
                            | PcodeOpcode::CallInd
                            | PcodeOpcode::CallOther
                    )
                });
                if slot_may_change {
                    let is_frame_slot = self.with_lowering_site(site, |this| {
                        this.resolve_stack_address_from_memory_op(&def)
                            .or_else(|| this.resolve_stack_address(&def.inputs[1]))
                            .is_some()
                    });
                    if is_frame_slot {
                        return None;
                    }
                } else if let Some((slot, _)) = self.with_lowering_site(site, |this| {
                    let slot_ty = this.memory_load_type_for_output(&def, vn);
                    this.try_stack_slot_lvalue_for_memory_op(&def, &def.inputs[1], slot_ty)
                }) {
                    return Some(PreHirExpr::Var(slot));
                }
                Some(PreHirExpr::Load {
                    ptr: Box::new(operand(self, 1, visiting)?),
                    ty,
                })
            }
            _ => lower_at_use(self, visiting),
        }
    }

    /// Whether the lifter attached successors to this block's dispatch. A table
    /// that decoded to targets of its own (relative entries, for one) leaves
    /// them here rather than in `branchind_jump_table_targets`.
    fn pcode_block_has_successors(&self, idx: usize) -> bool {
        let pcode_idx = self.pcode_block_idx(idx);
        self.pcode
            .blocks
            .get(pcode_idx)
            .is_some_and(|block| !block.successors.is_empty())
    }

    pub(super) fn lower_branchind_same_block_alias_expr(
        &mut self,
        idx: usize,
        switch_var: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<PreHirExpr> {
        let pcode_idx = self.pcode_block_idx(idx);
        let block = &self.pcode.blocks[pcode_idx];
        let term_idx = self.block_terminator_index(block)?;
        let key = VarnodeKey::from(switch_var);
        let exact_local = self
            .block_defs
            .get(pcode_idx)
            .and_then(|defs| defs.get(&key))
            .and_then(|indices| {
                indices
                    .iter()
                    .copied()
                    .rev()
                    .find(|def_idx| *def_idx < term_idx)
            });

        for def_idx in (0..term_idx).rev() {
            let op = &block.ops[def_idx];
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if output.is_constant
                || output.space_id != switch_var.space_id
                || output.offset != switch_var.offset
                || output.size < switch_var.size
            {
                continue;
            }
            if !is_safe_selector_provenance_opcode(op.opcode) {
                if exact_local == Some(def_idx) {
                    continue;
                }
                continue;
            }
            let site = LoweringSite {
                block_idx: pcode_idx,
                op_idx: def_idx,
            };
            if let Ok(expr) = self.with_lowering_site(site, |this| {
                this.lower_selector_source_expr(output, visiting)
            }) {
                return Some(expr);
            }
        }
        None
    }

    /// Checks whether `selector_alias` comes from a `Load` whose address
    /// register (or memory) is modified before the `BranchInd` terminator.
    ///
    /// When true, re-evaluating the load expression at the `switch` statement
    /// would read the wrong value (e.g. `op = *pc; pc++; goto *t[op];`
    /// becoming `pc++; switch (*pc)`). Returns `(mutated, binding)` where
    /// `binding` is the variable already holding the loaded selector when one
    /// has been emitted for this block.
    pub(super) fn selector_alias_binding_if_load_mutated(
        &self,
        idx: usize,
        term_idx: usize,
        selector_alias: &Varnode,
    ) -> (bool, Option<PreHirExpr>) {
        let pcode_idx = self.pcode_block_idx(idx);
        let Some(block) = self.pcode.blocks.get(pcode_idx) else {
            return (false, None);
        };
        let mut cursor = selector_alias.clone();
        let mut chain_defs: Vec<usize> = Vec::new();
        let mut load_addr_vn = None;
        let mut load_idx = None;
        let mut search_end = term_idx;
        for _ in 0..8 {
            let Some(found) = block.ops[..search_end].iter().rposition(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|out| varnodes_overlap(out, &cursor))
            }) else {
                return (false, None);
            };
            let op = &block.ops[found];
            if op.output.as_ref() == Some(&cursor) {
                chain_defs.push(found);
            }
            match op.opcode {
                PcodeOpcode::Load if op.inputs.len() >= 2 => {
                    load_idx = Some(found);
                    load_addr_vn = op.inputs.last().cloned();
                    break;
                }
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt
                    if op.inputs.len() == 1 && !op.inputs[0].is_constant =>
                {
                    cursor = op.inputs[0].clone();
                    search_end = found;
                }
                _ => return (false, None),
            }
        }
        let (Some(load_idx), Some(load_addr_vn)) = (load_idx, load_addr_vn) else {
            return (false, None);
        };
        let mutated = block.ops[load_idx + 1..term_idx].iter().any(|op| {
            matches!(
                op.opcode,
                PcodeOpcode::Store
                    | PcodeOpcode::Call
                    | PcodeOpcode::CallInd
                    | PcodeOpcode::CallOther
            ) || op
                .output
                .as_ref()
                .is_some_and(|out| varnodes_overlap(out, &load_addr_vn))
        });
        if !mutated {
            return (false, None);
        }
        for def_idx in chain_defs {
            let def_op = &block.ops[def_idx];
            let Some(output) = def_op.output.as_ref() else {
                continue;
            };
            let Some(name) = self.ssa_emitted_definition(pcode_idx, def_idx).or_else(|| {
                self.materialized_vns
                    .get(&MaterializedVarnodeKey::new(output, def_op))
                    .cloned()
            }) else {
                continue;
            };
            // Reject if a later write in the block overwrites the same binding.
            let overwritten =
                block.ops[def_idx + 1..term_idx]
                    .iter()
                    .enumerate()
                    .any(|(off, later)| {
                        let later_idx = def_idx + 1 + off;
                        later
                            .output
                            .as_ref()
                            .is_some_and(|out| varnodes_overlap(out, output))
                            && self
                                .ssa_emitted_definition(pcode_idx, later_idx)
                                .or_else(|| {
                                    let out = later.output.as_ref()?;
                                    self.materialized_vns
                                        .get(&MaterializedVarnodeKey::new(out, later))
                                        .cloned()
                                })
                                .as_ref()
                                == Some(&name)
                    });
            if !overwritten {
                return (true, Some(PreHirExpr::Var(name)));
            }
        }
        (true, None)
    }

    pub(super) fn recover_branchind_render_selector_expr(
        &mut self,
        idx: usize,
        selector_alias: &Varnode,
        fallback: PreHirExpr,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> PreHirExpr {
        self.lower_branchind_same_block_alias_expr(idx, selector_alias, visiting)
            .or_else(|| self.recover_selector_expr_from_predecessors(idx, selector_alias, visiting))
            .unwrap_or(fallback)
    }

    pub(super) fn recover_branchind_switch_expr_from_predecessors(
        &mut self,
        idx: usize,
        switch_var: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<PreHirExpr> {
        let predecessors = self.predecessors.get(idx)?.clone();
        if preview_builder_diag_enabled() {
            let pred_blocks = predecessors
                .iter()
                .map(|pred_idx| format!("0x{:x}", self.block_start_address(*pred_idx)))
                .collect::<Vec<_>>()
                .join(",");
            eprintln!(
                "[DIAG] branchind_pred_scan block=0x{:x} preds=[{}] switch_var=space={} off=0x{:x} size={}",
                self.block_start_address(idx),
                pred_blocks,
                switch_var.space_id,
                switch_var.offset,
                switch_var.size
            );
        }
        for pred_idx in predecessors {
            let pcode_idx = self.pcode_block_idx(pred_idx);
            let block = self.pcode.blocks.get(pcode_idx)?;
            let term_idx = self
                .block_terminator_index(block)
                .unwrap_or(block.ops.len());
            for op_idx in (0..term_idx).rev() {
                let op = &block.ops[op_idx];
                let Some(output) = op.output.as_ref() else {
                    continue;
                };
                if output.is_constant
                    || output.space_id != switch_var.space_id
                    || output.offset != switch_var.offset
                {
                    continue;
                }
                let site = LoweringSite {
                    block_idx: pcode_idx,
                    op_idx,
                };
                if let Ok(expr) = self
                    .with_lowering_site(site, |this| this.lower_wrapped_varnode(output, visiting))
                {
                    if preview_builder_diag_enabled() {
                        eprintln!(
                            "[DIAG] branchind_pred_expr block=0x{:x} pred=0x{:x} op_seq=0x{:x} expr={}",
                            self.block_start_address(idx),
                            block.start_address,
                            op.seq_num,
                            print_prehir_expr(&expr)
                        );
                    }
                    return Some(expr);
                }
            }
            if term_idx < block.ops.len() {
                let term_op = &block.ops[term_idx];
                if term_op.opcode == PcodeOpcode::BranchInd
                    && let Some(term_input) = term_op.inputs.first()
                {
                    let site = LoweringSite {
                        block_idx: pcode_idx,
                        op_idx: term_idx,
                    };
                    if let Ok(expr) = self.with_lowering_site(site, |this| {
                        this.lower_wrapped_varnode(term_input, visiting)
                    }) && super::super::switch_table::has_jump_table_surface(
                        &expr,
                        &self.options,
                    ) {
                        if preview_builder_diag_enabled() {
                            eprintln!(
                                "[DIAG] branchind_pred_term_expr block=0x{:x} pred=0x{:x} term_seq=0x{:x} expr={}",
                                self.block_start_address(idx),
                                block.start_address,
                                term_op.seq_num,
                                print_prehir_expr(&expr)
                            );
                        }
                        return Some(expr);
                    }
                }
            }
        }

        None
    }

    pub(super) fn normalize_rendered_selector_expr(
        &self,
        expr: PreHirExpr,
        min_val: i64,
    ) -> (PreHirExpr, i64) {
        let Some((base_expr, offset)) =
            super::super::switch_table::split_selector_base_offset(&expr)
        else {
            return (expr, min_val);
        };
        let Some(next_min) = min_val.checked_add(offset) else {
            return (expr, min_val);
        };
        (base_expr, next_min)
    }

    pub(super) fn selector_normalization_for_branchind(
        &self,
        expr: &PreHirExpr,
        min_val: i64,
        entry_size: u64,
        recovered_cases: Option<&[(i64, u64)]>,
    ) -> SelectorNormalization {
        let guard_bounds = recovered_cases
            .filter(|cases| !cases.is_empty())
            .map(|cases| {
                let min_case = cases.iter().map(|(value, _)| *value).min();
                let max_case = cases.iter().map(|(value, _)| *value).max();
                vec![(min_case, max_case)]
            })
            .unwrap_or_default();
        SelectorNormalization {
            base_subtract: (min_val != 0).then_some(min_val),
            mask: None,
            stride: (entry_size > 1).then_some(entry_size),
            width: Self::selector_expr_width(expr),
            address_space: None,
            guard_bounds,
        }
    }

    pub(super) fn selector_expr_width(expr: &PreHirExpr) -> Option<u32> {
        match expr {
            PreHirExpr::Const(_, ty)
            | PreHirExpr::Load { ty, .. }
            | PreHirExpr::Cast { ty, .. }
            | PreHirExpr::Unary { ty, .. }
            | PreHirExpr::Binary { ty, .. }
            | PreHirExpr::FieldAccess { ty, .. } => Self::nir_type_width(ty),
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
                None
            }
            PreHirExpr::Call { ty, .. } => Self::nir_type_width(ty),
            PreHirExpr::PtrOffset { .. } => None,
            PreHirExpr::AggregateCopy { size, .. } => Some(*size * 8),
            PreHirExpr::Index { elem_ty, .. } => Self::nir_type_width(elem_ty),
            PreHirExpr::Select { ty, .. } => Self::nir_type_width(ty),
        }
    }

    pub(super) fn nir_type_width(ty: &NirType) -> Option<u32> {
        match ty {
            NirType::Bool => Some(1),
            NirType::Int { bits, .. } => Some(*bits),
            NirType::Ptr(_) => None,
            NirType::Aggregate { size, .. } => Some(*size * 8),
            NirType::Float { bits } => Some(*bits),
            NirType::Vector(_) => None,
            NirType::Unknown => None,
        }
    }

    pub(super) fn selector_expr_is_side_effect_free(expr: &PreHirExpr) -> bool {
        match expr {
            PreHirExpr::Const(_, _)
            | PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_) => true,
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => {
                Self::selector_expr_is_side_effect_free(expr)
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                Self::selector_expr_is_side_effect_free(lhs)
                    && Self::selector_expr_is_side_effect_free(rhs)
            }
            PreHirExpr::Index { base, index, .. } => {
                Self::selector_expr_is_side_effect_free(base)
                    && Self::selector_expr_is_side_effect_free(index)
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                Self::selector_expr_is_side_effect_free(cond)
                    && Self::selector_expr_is_side_effect_free(then_expr)
                    && Self::selector_expr_is_side_effect_free(else_expr)
            }
            PreHirExpr::Call { .. } => false,
        }
    }

    pub(super) fn infer_branchind_targets_from_jump_table_expr(
        &mut self,
        idx: usize,
        switch_expr: &PreHirExpr,
        selector_alias: Option<&Varnode>,
    ) -> Option<InferredJumpTableTargets> {
        // Entries read past what the dominating range check proves: a heuristic
        // extension, kept short.
        const MAX_JUMP_TABLE_CASES: u64 = 256;
        // Entries a range check proves. The check bounds the selector, so the table
        // is exactly that long; the cap only guards against a garbage bound.
        const MAX_PROVEN_JUMP_TABLE_CASES: u64 = 1 << 16;

        let binary = self.binary?;
        let selector =
            super::super::switch_table::recover_switch_discriminant(switch_expr, &self.options)?;
        if preview_builder_diag_enabled() {
            eprintln!(
                "[DIAG] branchind_switch_selector block=0x{:x} expr={} discrim={} min={} table=0x{:x} target_base={:?} relative={} entry_size={}",
                self.block_start_address(idx),
                print_prehir_expr(switch_expr),
                print_prehir_expr(&selector.discriminant),
                selector.min_val,
                selector.table_base,
                selector.target_base.map(|addr| format!("0x{addr:x}")),
                selector.relative_entries,
                selector.entry_size
            );
        }
        let normalized_selector = selector_alias
            .and_then(|alias| {
                let mut selector_visiting = HashSet::default();
                self.recover_selector_expr_from_predecessors(idx, alias, &mut selector_visiting)
            })
            .unwrap_or_else(|| selector.discriminant.clone());
        let direct_bound = self.infer_branchind_selector_upper_bound(
            idx,
            &normalized_selector,
            selector_alias,
            selector.min_val,
        );
        let alias_family_bound = selector_alias.and_then(|alias| {
            self.infer_branchind_selector_upper_bound_from_alias_family(
                idx,
                alias,
                selector.min_val,
            )
        });
        let successor_targets: HashSet<u64> = self
            .pcode
            .blocks
            .get(idx)
            .map(|block| {
                block
                    .successors
                    .iter()
                    .copied()
                    .filter_map(|succ| {
                        let succ_idx = succ as usize;
                        (succ_idx < self.pcode.blocks.len())
                            .then(|| self.block_target_key(succ_idx))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (proven_case_count, successor_bounded) = match (direct_bound, alias_family_bound) {
            (Some(direct), Some(alias_family)) => (
                direct
                    .max(alias_family)
                    .saturating_add(1)
                    .min(MAX_PROVEN_JUMP_TABLE_CASES),
                false,
            ),
            (Some(bound), None) | (None, Some(bound)) => (
                bound.saturating_add(1).min(MAX_PROVEN_JUMP_TABLE_CASES),
                false,
            ),
            (None, None) if successor_targets.len() >= 2 => (0, true),
            (None, None) => return None,
        };
        if preview_builder_diag_enabled() {
            eprintln!(
                "[DIAG] branchind_switch_bound block=0x{:x} normalized_selector={} proven_case_count={} successor_bounded={} min={}",
                self.block_start_address(idx),
                print_prehir_expr(&normalized_selector),
                proven_case_count,
                successor_bounded,
                selector.min_val
            );
        }
        if (!successor_bounded && proven_case_count < 2) || selector.entry_size == 0 {
            return None;
        }

        // A table of narrow scaled offsets is not read here (see
        // `wide_entry_width`). The emulator fallback runs the dispatch itself
        // for each index, which reads any entry width the code does.
        let entry_width = selector.wide_entry_width(u64::from(self.options.pointer_size.max(1)))?;
        let little_endian = binary.is_little_endian();
        let decode_modes = branchind_decode_modes(
            selector.relative_entries,
            selector.table_base,
            selector.target_base,
            self.options.image_base,
            &self.options.sections,
        );

        let mut best: Option<InferredJumpTableTargets> = None;
        for (decode_mode, relative_entries, relative_base) in decode_modes {
            let mut recovered_cases = Vec::new();
            let mut unique_targets = Vec::new();
            for ordinal in 0..MAX_JUMP_TABLE_CASES.max(proven_case_count) {
                let Some(entry_addr) = selector
                    .table_base
                    .checked_add(ordinal.saturating_mul(selector.entry_size))
                else {
                    break;
                };
                if !successor_bounded
                    && ordinal >= proven_case_count
                    && self.address_to_index.contains_key(&entry_addr)
                {
                    break;
                }
                let Some(raw) = binary.get_bytes(entry_addr, entry_width) else {
                    break;
                };
                let Some(target_addr) =
                    decode_jump_table_target(&raw, little_endian, relative_entries, relative_base)
                else {
                    if successor_bounded || ordinal >= proven_case_count {
                        break;
                    }
                    continue;
                };
                let Some(target_idx) = canonical_block_index_for_address(
                    self.pcode,
                    &self.address_to_index,
                    target_addr,
                ) else {
                    if successor_bounded || ordinal >= proven_case_count {
                        break;
                    }
                    continue;
                };
                let target = self.block_target_key(target_idx);
                if successor_bounded && !successor_targets.contains(&target) {
                    break;
                }
                recovered_cases.push((selector.min_val + ordinal as i64, target));
                if !unique_targets.contains(&target) {
                    unique_targets.push(target);
                }
            }
            if unique_targets.len() < 2 || recovered_cases.len() < 2 {
                continue;
            }
            if successor_bounded && unique_targets.len() != successor_targets.len() {
                continue;
            }
            let selector_cardinality = (proven_case_count as usize).max(recovered_cases.len());
            let candidate = InferredJumpTableTargets {
                unique_targets,
                recovered_cases,
                selector_cardinality,
                decode_mode,
            };
            let replace = best.as_ref().is_none_or(|current| {
                candidate.recovered_cases.len() > current.recovered_cases.len()
                    || (candidate.recovered_cases.len() == current.recovered_cases.len()
                        && candidate.unique_targets.len() > current.unique_targets.len())
            });
            if replace {
                best = Some(candidate);
            }
        }

        if preview_builder_diag_enabled() {
            if let Some(best) = best.as_ref() {
                eprintln!(
                    "[DIAG] branchind_switch_targets block=0x{:x} mode={} targets={:?} cases={:?}",
                    self.block_start_address(idx),
                    best.decode_mode,
                    best.unique_targets,
                    best.recovered_cases
                );
            } else {
                eprintln!(
                    "[DIAG] branchind_switch_targets block=0x{:x} mode=none targets=[]",
                    self.block_start_address(idx)
                );
            }
        }

        best
    }

    pub(super) fn emulate_branchind_targets_with_emulator(
        &mut self,
        idx: usize,
        op: &PcodeOp,
        switch_var: &Varnode,
    ) -> Option<InferredJumpTableTargets> {
        let (ordered_ops, leaves) =
            collect_switch_dependencies(switch_var, &self.defs, self.pcode)?;

        let little_endian = if let Some(bin) = self.binary {
            bin.is_little_endian()
        } else {
            !self.options.is_big_endian
        };

        let mut selector_leaf: Option<VarnodeKey> = None;
        let mut other_leaf_values = HashMap::default();

        for leaf in &leaves {
            let is_reg = is_register_space_id(leaf.space_id);
            let name = if is_reg {
                self.sla_hw_name(leaf.offset, leaf.size)
            } else {
                None
            };

            let is_pc = name.as_deref() == Some("pc")
                || (self.options.calling_convention == CallingConvention::SystemVAmd64
                    && leaf.offset == 0x80)
                || (self.options.calling_convention == CallingConvention::WindowsX64
                    && leaf.offset == 0x80);

            if is_pc {
                other_leaf_values.insert(leaf.clone(), op.address);
            } else if name.as_deref() == Some("sp")
                || name.as_deref() == Some("rsp")
                || name.as_deref() == Some("rbp")
            {
                other_leaf_values.insert(leaf.clone(), 0);
            } else if selector_leaf.is_none() {
                selector_leaf = Some(leaf.clone());
            } else {
                other_leaf_values.insert(leaf.clone(), 0);
            }
        }

        let mut unique_targets = Vec::new();
        let mut recovered_cases = Vec::new();
        let mut consecutive_failures = 0;

        for s in 0..64 {
            let mut leaf_values = other_leaf_values.clone();
            if let Some(ref sel) = selector_leaf {
                leaf_values.insert(sel.clone(), s);
            }
            if let Some(target_addr) =
                emulate_path(&ordered_ops, &leaf_values, self.binary, !little_endian)
            {
                if let Some(&target_idx) = self.address_to_index.get(&target_addr) {
                    let target = self.block_target_key(target_idx);
                    recovered_cases.push((s as i64, target));
                    if !unique_targets.contains(&target) {
                        unique_targets.push(target);
                    }
                    consecutive_failures = 0;
                    continue;
                }
            }
            consecutive_failures += 1;
            if consecutive_failures >= 3 {
                break;
            }
        }

        if unique_targets.len() >= 2 && recovered_cases.len() >= 2 {
            if preview_builder_diag_enabled() {
                eprintln!(
                    "[DIAG] branchind_emulator_targets block=0x{:x} targets={:?} cases={:?}",
                    self.block_start_address(idx),
                    unique_targets,
                    recovered_cases
                );
            }
            Some(InferredJumpTableTargets {
                unique_targets,
                recovered_cases,
                selector_cardinality: 64,
                decode_mode: "emulator",
            })
        } else {
            None
        }
    }

    pub(super) fn recover_branchind_jump_table_selector_varnode(
        &self,
        idx: usize,
    ) -> Option<Varnode> {
        let pcode_idx = self.pcode_block_idx(idx);
        let block = self.pcode.blocks.get(pcode_idx)?;
        let term_idx = self.block_terminator_index(block)?;
        for op_idx in (0..term_idx).rev() {
            let op = &block.ops[op_idx];
            if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
                continue;
            }
            if let Some(selector) = self.extract_jump_table_selector_varnode(&op.inputs[1]) {
                return Some(selector);
            }
        }
        None
    }

    pub(super) fn extract_jump_table_selector_varnode(&self, ptr: &Varnode) -> Option<Varnode> {
        let (_, op) = self.lookup_def_site(ptr)?;
        if op.opcode == PcodeOpcode::IntAdd && op.inputs.len() == 2 {
            return self
                .extract_scaled_selector_varnode(&op.inputs[0])
                .or_else(|| self.extract_scaled_selector_varnode(&op.inputs[1]));
        }
        self.extract_scaled_selector_varnode(ptr)
    }

    pub(super) fn extract_scaled_selector_varnode(&self, vn: &Varnode) -> Option<Varnode> {
        let peeled = self.peel_passthrough_varnode(vn);
        if peeled.is_constant || self.materializes_const_address(&peeled) {
            return None;
        }
        let (_, op) = self.lookup_def_site(&peeled)?;
        match op.opcode {
            PcodeOpcode::IntLeft | PcodeOpcode::IntMult if op.inputs.len() == 2 => {
                if op.inputs[0].is_constant {
                    Some(op.inputs[1].clone())
                } else if op.inputs[1].is_constant {
                    Some(op.inputs[0].clone())
                } else {
                    None
                }
            }
            _ => Some(peeled),
        }
    }

    pub(super) fn materializes_const_address(&self, vn: &Varnode) -> bool {
        self.materializes_const_address_within(vn, PASSTHROUGH_PEEL_MAX_STEPS)
    }

    /// Walk a chain of pass-through definitions looking for a constant, with a
    /// budget.
    ///
    /// Bounded because the definition graph this walks can contain a cycle:
    /// `lookup_def_site` answers block-locally, and SLEIGH reuses one unique
    /// offset many times inside a block, so a temporary's "definition" can be
    /// an op that reads the same temporary. `peel_passthrough_varnode` has
    /// always guarded against exactly this; this walk did not, and once jump
    /// tables started resolving it was the first caller to reach such a chain
    /// -- `bash`'s `unwind_frame_discard_internal` stopped terminating, with
    /// 91% of its time inside `lookup_def_site`.
    pub(super) fn materializes_const_address_within(&self, vn: &Varnode, budget: usize) -> bool {
        let Some(budget) = budget.checked_sub(1) else {
            return false;
        };
        let Some((_, op)) = self.lookup_def_site(vn) else {
            return false;
        };
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
                if op.inputs.len() == 1 =>
            {
                op.inputs[0].is_constant
                    || self.materializes_const_address_within(&op.inputs[0], budget)
            }
            PcodeOpcode::IntAdd | PcodeOpcode::IntSub if op.inputs.len() == 2 => {
                op.inputs[0].is_constant && op.inputs[1].is_constant
            }
            _ => false,
        }
    }

    /// A cached dispatch expression is returned without lowering, so it
    /// replays none of the join-web reads it made (V5). That is sound only
    /// while it is consumed at the dispatch block's own terminator. A rebuild
    /// that consumes one anywhere else declines (release-active, not a
    /// debug assertion): the cache is cleared when a rebuild prepares
    /// (`invalidate_materialization_dependent_caches`), so every entry it
    /// holds was lowered by the rebuild itself, and a hit away from its block
    /// is a real, unreplayed read.
    pub(in crate::midend::builder) fn guard_cached_expr_at_own_block(&mut self, idx: usize) {
        if self.join_web.applied_is_empty() {
            return;
        }
        let away = self
            .join_web
            .pin
            .or(self.lowering.placement_site)
            .is_some_and(|site| site.block_idx != self.pcode_block_idx(idx));
        if away {
            let detail = (idx, "cached dispatch expression used away from its block");
            self.join_web_abort(
                crate::midend::builder::join_web::JoinWebRepairFailure::Reevaluation,
                &detail,
            );
        }
    }

    pub(super) fn recover_selector_expr_from_predecessors(
        &mut self,
        idx: usize,
        selector_alias: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<PreHirExpr> {
        let cache_key = (idx, selector_alias.space_id, selector_alias.offset);
        if let Some(cached) = self.selector_representatives.get(&cache_key).cloned() {
            self.guard_cached_expr_at_own_block(idx);
            return Some(cached);
        }

        let predecessors = self.predecessors.get(idx)?.clone();
        let selector_family = (selector_alias.space_id, selector_alias.offset);
        for pred_idx in predecessors {
            let pcode_idx = self.pcode_block_idx(pred_idx);
            let block = self.pcode.blocks.get(pcode_idx)?;
            let term_idx = self
                .block_terminator_index(block)
                .unwrap_or(block.ops.len());
            for op_idx in (0..term_idx).rev() {
                let op = &block.ops[op_idx];
                let Some(output) = op.output.as_ref() else {
                    continue;
                };
                if (output.space_id, output.offset) != selector_family {
                    continue;
                }
                let site = LoweringSite {
                    block_idx: pcode_idx,
                    op_idx,
                };
                if let Ok(expr) = self.with_lowering_site(site, |this| {
                    this.lower_selector_source_expr(output, visiting)
                }) {
                    self.selector_representatives
                        .insert(cache_key, expr.clone());
                    return Some(expr);
                }
            }
        }

        None
    }

    pub(super) fn lower_selector_source_expr(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let peeled = self.peel_passthrough_varnode(vn);
        // Unlike `lower_wrapped_varnode`'s own Copy/Cast peel fallback, this
        // recursion never routes through `lower_varnode`'s `visiting`-set
        // cycle guard -- it walks `op.inputs[0]` directly. A loop-carried
        // selector (e.g. a switch discriminant fed by the loop induction
        // variable) can have its Copy chain fold back on a def already on
        // this call stack, which would otherwise recurse forever. Guard it
        // with the same key locally.
        let key = VarnodeKey::from(&peeled);
        if !visiting.insert(key.clone()) {
            return self.lower_wrapped_varnode(&peeled, visiting);
        }
        let result = if let Some((_, op)) = self.lookup_def_site(&peeled) {
            match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt
                | PcodeOpcode::SubPiece
                    if !op.inputs.is_empty() =>
                {
                    let input = op.inputs[0].clone();
                    self.lower_selector_source_expr(&input, visiting)
                }
                _ => self.lower_wrapped_varnode(&peeled, visiting),
            }
        } else {
            self.lower_wrapped_varnode(&peeled, visiting)
        };
        visiting.remove(&key);
        result
    }

    pub(super) fn extract_modulo_bound(expr: &PreHirExpr) -> Option<u64> {
        let mut current = expr;
        loop {
            match current {
                PreHirExpr::Cast { expr, .. } => {
                    current = expr;
                }
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mod,
                    rhs,
                    ..
                } => {
                    let stripped_rhs = strip_casts(rhs);
                    if let PreHirExpr::Const(divisor, _) = stripped_rhs {
                        if divisor > 0 {
                            return Some((divisor - 1) as u64);
                        }
                    }
                    return None;
                }
                _ => return None,
            }
        }
    }

    /// Bound the selector from the guards in front of the dispatch at `idx`.
    ///
    /// That lowers each predecessor's terminator, and a predecessor can be
    /// reached from the dispatch again (a dispatch inside a loop, or a state
    /// machine whose cases jump back to the dispatch). Lowering it then needs
    /// this bound again, without end. A dispatch that is already being bounded
    /// has no answer for its own re-entry.
    pub(super) fn infer_branchind_selector_upper_bound(
        &mut self,
        idx: usize,
        selector: &PreHirExpr,
        selector_alias: Option<&Varnode>,
        min_val: i64,
    ) -> Option<u64> {
        if !self.dispatch.bound_probes.insert(idx) {
            return None;
        }
        let bound = self.infer_branchind_selector_upper_bound_unguarded(
            idx,
            selector,
            selector_alias,
            min_val,
        );
        self.dispatch.bound_probes.remove(&idx);
        bound
    }

    fn infer_branchind_selector_upper_bound_unguarded(
        &mut self,
        idx: usize,
        selector: &PreHirExpr,
        selector_alias: Option<&Varnode>,
        min_val: i64,
    ) -> Option<u64> {
        let normalized = strip_casts(selector);
        let predecessors = self.predecessors.get(idx)?.clone();

        let mut selector_names = HashSet::default();
        if let PreHirExpr::Var(name) = &normalized {
            selector_names.insert(name.clone());
        }
        if let PreHirExpr::Var(name) = strip_casts(selector) {
            selector_names.insert(name.clone());
        }

        let mut queue = Vec::new();
        if let Some(alias) = selector_alias {
            queue.push(alias.clone());
        }

        let mut visited_vns = HashSet::default();
        while let Some(current_vn) = queue.pop() {
            let key = VarnodeKey::from(&current_vn);
            if !visited_vns.insert(key) {
                continue;
            }

            for (key, name) in &self.materialized_vns {
                if key.varnode.space_id == current_vn.space_id
                    && key.varnode.offset == current_vn.offset
                {
                    selector_names.insert(name.clone());
                }
            }

            if is_register_space_id(current_vn.space_id) {
                if let Some(&param_idx) = self.register_param_aliases.get(&current_vn.offset) {
                    if param_idx < self.named_entry_param_arity() {
                        let param_name = self.abi_state().param_name(param_idx);
                        selector_names.insert(param_name);
                    }
                }
                for size in [1, 2, 4, 8] {
                    let name = self
                        .sla_hw_name(current_vn.offset, size)
                        .unwrap_or_else(|| "reg".to_string());
                    selector_names.insert(name.to_string());
                }
            }

            if let Some((_, op)) = self.lookup_def_site(&current_vn) {
                if matches!(
                    op.opcode,
                    PcodeOpcode::Copy
                        | PcodeOpcode::Cast
                        | PcodeOpcode::IntZExt
                        | PcodeOpcode::IntSExt
                        | PcodeOpcode::SubPiece
                ) && !op.inputs.is_empty()
                {
                    queue.push(op.inputs[0].clone());
                }
            }
        }

        let is_match = |expr: &PreHirExpr| {
            let stripped = strip_casts(expr);
            if let PreHirExpr::Var(name) = &stripped {
                if selector_names.contains(name) {
                    return true;
                }
            }
            stripped == normalized
        };

        let mut best =
            self.infer_bound_across_predecessors(idx, min_val, |_this, _pred, cond, on_true| {
                extract_selector_upper_bound_from_cond(cond, &is_match, on_true)
            });

        if best.is_none() {
            if let Some(bound) = Self::extract_modulo_bound(selector) {
                best = normalize_selector_bound(bound, min_val);
            }
        }

        best
    }

    fn infer_bound_across_predecessors(
        &mut self,
        idx: usize,
        min_val: i64,
        mut extract_for_edge: impl FnMut(&Self, usize, &PreHirExpr, bool) -> Option<u64>,
    ) -> Option<u64> {
        let predecessors = self.predecessors.get(idx)?.clone();
        if predecessors.is_empty() {
            return None;
        }
        let current_target = self.block_target_key(idx);
        let mut best: Option<u64> = None;

        // Every predecessor must enforce an upper bound along its edge(s) into
        // `idx`, and the join upper bound is the maximum across all incoming
        // paths (using `.min()` or skipping unbounded predecessors would drop
        // valid switch targets or claim a false bound).
        for pred_idx in predecessors {
            let LoweredTerminator::Cond {
                cond,
                true_target,
                false_target,
                ..
            } = self.lower_guard_terminator(pred_idx)?
            else {
                return None;
            };
            let on_true = true_target == current_target;
            let on_false = false_target == Some(current_target);
            let bound = match (on_true, on_false) {
                (true, true) => {
                    let b_true = extract_for_edge(self, pred_idx, &cond, true)?;
                    let b_false = extract_for_edge(self, pred_idx, &cond, false)?;
                    b_true.max(b_false)
                }
                (true, false) => extract_for_edge(self, pred_idx, &cond, true)?,
                (false, true) => extract_for_edge(self, pred_idx, &cond, false)?,
                (false, false) => return None,
            };
            let normalized_bound = normalize_selector_bound(bound, min_val)?;
            best = Some(best.map_or(normalized_bound, |existing| existing.max(normalized_bound)));
        }

        best
    }

    /// See [`Self::infer_branchind_selector_upper_bound`] for the re-entry guard.
    pub(super) fn infer_branchind_selector_upper_bound_from_alias_family(
        &mut self,
        idx: usize,
        selector_alias: &Varnode,
        min_val: i64,
    ) -> Option<u64> {
        if !self.dispatch.bound_probes.insert(idx) {
            return None;
        }
        let bound = self.infer_branchind_selector_upper_bound_from_alias_family_unguarded(
            idx,
            selector_alias,
            min_val,
        );
        self.dispatch.bound_probes.remove(&idx);
        bound
    }

    fn infer_branchind_selector_upper_bound_from_alias_family_unguarded(
        &mut self,
        idx: usize,
        selector_alias: &Varnode,
        min_val: i64,
    ) -> Option<u64> {
        let selector_family = (selector_alias.space_id, selector_alias.offset);
        self.infer_bound_across_predecessors(idx, min_val, |this, pred_idx, _cond, on_true| {
            this.extract_selector_upper_bound_from_predicate_family(
                pred_idx,
                selector_family,
                on_true,
            )
        })
    }

    pub(super) fn extract_selector_upper_bound_from_predicate_family(
        &self,
        pred_idx: usize,
        selector_family: (u64, u64),
        current_on_true: bool,
    ) -> Option<u64> {
        let pcode_idx = self.pcode_block_idx(pred_idx);
        let block = self.pcode.blocks.get(pcode_idx)?;
        let term_idx = self.block_terminator_index(block)?;
        let term_op = block.ops.get(term_idx)?;
        if term_op.opcode != PcodeOpcode::CBranch || term_op.inputs.len() < 2 {
            return None;
        }
        let scope = LoweringSite {
            block_idx: pcode_idx,
            op_idx: term_idx,
        };
        self.extract_selector_upper_bound_from_predicate_vn(
            &term_op.inputs[1],
            scope,
            selector_family,
            current_on_true,
            0,
        )
    }

    fn extract_selector_upper_bound_from_predicate_vn(
        &self,
        vn: &Varnode,
        scope: LoweringSite,
        selector_family: (u64, u64),
        current_on_true: bool,
        depth: usize,
    ) -> Option<u64> {
        if depth > 16 {
            return None;
        }
        let (def_site, def_op) = self.peel_predicate_def_at(vn, scope)?;
        match def_op.opcode {
            PcodeOpcode::BoolNegate if def_op.inputs.len() == 1 => self
                .extract_selector_upper_bound_from_predicate_vn(
                    &def_op.inputs[0],
                    def_site,
                    selector_family,
                    !current_on_true,
                    depth + 1,
                ),
            PcodeOpcode::BoolAnd if def_op.inputs.len() == 2 => {
                let lhs = self.extract_selector_upper_bound_from_predicate_vn(
                    &def_op.inputs[0],
                    def_site,
                    selector_family,
                    current_on_true,
                    depth + 1,
                );
                let rhs = self.extract_selector_upper_bound_from_predicate_vn(
                    &def_op.inputs[1],
                    def_site,
                    selector_family,
                    current_on_true,
                    depth + 1,
                );
                combine_and_bounds(lhs, rhs, current_on_true)
            }
            PcodeOpcode::BoolOr if def_op.inputs.len() == 2 => {
                let lhs = self.extract_selector_upper_bound_from_predicate_vn(
                    &def_op.inputs[0],
                    def_site,
                    selector_family,
                    current_on_true,
                    depth + 1,
                );
                let rhs = self.extract_selector_upper_bound_from_predicate_vn(
                    &def_op.inputs[1],
                    def_site,
                    selector_family,
                    current_on_true,
                    depth + 1,
                );
                combine_and_bounds(lhs, rhs, !current_on_true)
            }
            PcodeOpcode::IntLess | PcodeOpcode::IntSLess if def_op.inputs.len() == 2 => self
                .extract_bound_from_lt_pair(
                    &def_op.inputs[0],
                    &def_op.inputs[1],
                    def_site,
                    selector_family,
                    current_on_true,
                ),
            PcodeOpcode::IntLessEqual | PcodeOpcode::IntSLessEqual if def_op.inputs.len() == 2 => {
                let in0 = &def_op.inputs[0];
                let in1 = &def_op.inputs[1];
                if self.matches_selector_family_at(in0, def_site, selector_family)
                    && let Some(bound) = self.extract_nonneg_const_at(in1, def_site)
                {
                    current_on_true.then_some(bound)
                } else if let Some(bound) = self.extract_nonneg_const_at(in0, def_site)
                    && self.matches_selector_family_at(in1, def_site, selector_family)
                {
                    (!current_on_true).then(|| bound.checked_sub(1)).flatten()
                } else {
                    None
                }
            }
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual if def_op.inputs.len() == 2 => {
                let eq_holds = if def_op.opcode == PcodeOpcode::IntEqual {
                    current_on_true
                } else {
                    !current_on_true
                };
                if eq_holds
                    && let Some(bound) = self.extract_equality_bound_from_pair(
                        &def_op.inputs[0],
                        &def_op.inputs[1],
                        def_site,
                        selector_family,
                    )
                {
                    return Some(bound);
                }
                let lt_holds = if def_op.opcode == PcodeOpcode::IntNotEqual {
                    current_on_true
                } else {
                    !current_on_true
                };
                self.extract_signed_cmp_pair_bound(
                    &def_op.inputs[0],
                    &def_op.inputs[1],
                    def_site,
                    selector_family,
                    lt_holds,
                )
            }
            PcodeOpcode::BoolXor if def_op.inputs.len() == 2 => self.extract_signed_cmp_pair_bound(
                &def_op.inputs[0],
                &def_op.inputs[1],
                def_site,
                selector_family,
                current_on_true,
            ),
            _ => None,
        }
    }

    fn extract_bound_from_lt_pair(
        &self,
        lhs: &Varnode,
        rhs: &Varnode,
        scope: LoweringSite,
        selector_family: (u64, u64),
        lt_holds: bool,
    ) -> Option<u64> {
        if self.matches_selector_family_at(lhs, scope, selector_family)
            && let Some(bound) = self.extract_nonneg_const_at(rhs, scope)
        {
            lt_holds.then(|| bound.checked_sub(1)).flatten()
        } else if let Some(bound) = self.extract_nonneg_const_at(lhs, scope)
            && self.matches_selector_family_at(rhs, scope, selector_family)
        {
            (!lt_holds).then_some(bound)
        } else {
            None
        }
    }

    fn extract_equality_bound_from_pair(
        &self,
        in0: &Varnode,
        in1: &Varnode,
        scope: LoweringSite,
        selector_family: (u64, u64),
    ) -> Option<u64> {
        if self.matches_selector_family_at(in0, scope, selector_family)
            && let Some(bound) = self.extract_nonneg_const_at(in1, scope)
        {
            return Some(bound);
        }
        if let Some(bound) = self.extract_nonneg_const_at(in0, scope)
            && self.matches_selector_family_at(in1, scope, selector_family)
        {
            return Some(bound);
        }
        let check_diff = |diff_vn: &Varnode, zero_vn: &Varnode| -> Option<u64> {
            if self.extract_nonneg_const_at(zero_vn, scope) != Some(0) {
                return None;
            }
            let (diff_site, diff_op) = self.peel_predicate_def_at(diff_vn, scope)?;
            if diff_op.opcode != PcodeOpcode::IntSub || diff_op.inputs.len() != 2 {
                return None;
            }
            if self.matches_selector_family_at(&diff_op.inputs[0], diff_site, selector_family)
                && let Some(bound) = self.extract_nonneg_const_at(&diff_op.inputs[1], diff_site)
            {
                return Some(bound);
            }
            if let Some(bound) = self.extract_nonneg_const_at(&diff_op.inputs[0], diff_site)
                && self.matches_selector_family_at(&diff_op.inputs[1], diff_site, selector_family)
            {
                return Some(bound);
            }
            None
        };
        check_diff(in0, in1).or_else(|| check_diff(in1, in0))
    }

    fn extract_signed_cmp_pair_bound(
        &self,
        in0: &Varnode,
        in1: &Varnode,
        scope: LoweringSite,
        selector_family: (u64, u64),
        lt_holds: bool,
    ) -> Option<u64> {
        let is_sf = |vn: &Varnode| -> bool {
            let Some((s, op)) = self.peel_predicate_def_at(vn, scope) else {
                return false;
            };
            op.opcode == PcodeOpcode::IntSLess
                && op.inputs.len() == 2
                && self.extract_nonneg_const_at(&op.inputs[1], s) == Some(0)
        };
        let match_of = |vn: &Varnode| -> Option<(LoweringSite, &PcodeOp)> {
            let (s, op) = self.peel_predicate_def_at(vn, scope)?;
            (op.opcode == PcodeOpcode::IntSBorrow && op.inputs.len() == 2).then_some((s, op))
        };
        let (of_site, of_op) = if is_sf(in0) {
            match_of(in1)?
        } else if is_sf(in1) {
            match_of(in0)?
        } else {
            return None;
        };
        self.extract_bound_from_lt_pair(
            &of_op.inputs[0],
            &of_op.inputs[1],
            of_site,
            selector_family,
            lt_holds,
        )
    }

    fn peel_predicate_def_at(
        &self,
        vn: &Varnode,
        scope: LoweringSite,
    ) -> Option<(LoweringSite, &'a PcodeOp)> {
        let mut cur = vn.clone();
        let mut cur_scope = scope;
        for _ in 0..PASSTHROUGH_PEEL_MAX_STEPS {
            let (def_site, def_op) = self.lookup_def_site_at(&cur, Some(cur_scope))?;
            match def_op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt
                    if def_op.inputs.len() == 1 =>
                {
                    cur = def_op.inputs[0].clone();
                    cur_scope = def_site;
                }
                PcodeOpcode::IntAdd | PcodeOpcode::IntSub if def_op.inputs.len() == 2 => {
                    if const_offset(&def_op.inputs[0]) == Some(0) {
                        cur = def_op.inputs[1].clone();
                        cur_scope = def_site;
                    } else if const_offset(&def_op.inputs[1]) == Some(0) {
                        cur = def_op.inputs[0].clone();
                        cur_scope = def_site;
                    } else {
                        return Some((def_site, def_op));
                    }
                }
                _ => return Some((def_site, def_op)),
            }
        }
        None
    }

    fn matches_selector_family_at(
        &self,
        vn: &Varnode,
        scope: LoweringSite,
        selector_family: (u64, u64),
    ) -> bool {
        let mut cur = vn.clone();
        let mut cur_scope = scope;
        for _ in 0..PASSTHROUGH_PEEL_MAX_STEPS {
            if same_family_varnode(&cur, selector_family) {
                return true;
            }
            let Some((def_site, def_op)) = self.lookup_def_site_at(&cur, Some(cur_scope)) else {
                return false;
            };
            match def_op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt
                    if def_op.inputs.len() == 1 =>
                {
                    cur = def_op.inputs[0].clone();
                    cur_scope = def_site;
                }
                PcodeOpcode::SubPiece
                    if def_op.inputs.len() >= 2 && const_offset(&def_op.inputs[1]) == Some(0) =>
                {
                    cur = def_op.inputs[0].clone();
                    cur_scope = def_site;
                }
                PcodeOpcode::IntAdd | PcodeOpcode::IntSub if def_op.inputs.len() == 2 => {
                    if const_offset(&def_op.inputs[0]) == Some(0) {
                        cur = def_op.inputs[1].clone();
                        cur_scope = def_site;
                    } else if const_offset(&def_op.inputs[1]) == Some(0) {
                        cur = def_op.inputs[0].clone();
                        cur_scope = def_site;
                    } else {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        same_family_varnode(&cur, selector_family)
    }

    fn extract_nonneg_const_at(&self, vn: &Varnode, scope: LoweringSite) -> Option<u64> {
        let mut cur = vn.clone();
        let mut cur_scope = scope;
        for _ in 0..PASSTHROUGH_PEEL_MAX_STEPS {
            if cur.is_constant {
                return u64::try_from(cur.constant_val).ok();
            }
            let (def_site, def_op) = self.lookup_def_site_at(&cur, Some(cur_scope))?;
            match def_op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt
                    if def_op.inputs.len() == 1 =>
                {
                    cur = def_op.inputs[0].clone();
                    cur_scope = def_site;
                }
                PcodeOpcode::IntAdd | PcodeOpcode::IntSub if def_op.inputs.len() == 2 => {
                    if const_offset(&def_op.inputs[0]) == Some(0) {
                        cur = def_op.inputs[1].clone();
                        cur_scope = def_site;
                    } else if const_offset(&def_op.inputs[1]) == Some(0) {
                        cur = def_op.inputs[0].clone();
                        cur_scope = def_site;
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        cur.is_constant
            .then(|| u64::try_from(cur.constant_val).ok())
            .flatten()
    }
}

fn normalize_selector_bound(bound: u64, min_val: i64) -> Option<u64> {
    if min_val <= 0 {
        bound.checked_add(min_val.unsigned_abs())
    } else {
        bound.checked_sub(min_val as u64)
    }
}

fn combine_and_bounds(lhs: Option<u64>, rhs: Option<u64>, conjunction: bool) -> Option<u64> {
    if conjunction {
        match (lhs, rhs) {
            (Some(l), Some(r)) => Some(l.min(r)),
            (Some(b), None) | (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    } else {
        match (lhs, rhs) {
            (Some(l), Some(r)) => Some(l.max(r)),
            _ => None,
        }
    }
}

/// The operand of the extension `def`, when `read` is the part of its output
/// that holds the operand as it was.
fn extended_low_part<'op>(
    def: &'op PcodeOp,
    read: &Varnode,
    is_big_endian: bool,
) -> Option<&'op Varnode> {
    if !matches!(def.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt) {
        return None;
    }
    let ([operand], Some(output)) = (def.inputs.as_slice(), def.output.as_ref()) else {
        return None;
    };
    let above = u64::from(output.size.checked_sub(read.size)?);
    let low_part = output.offset + if is_big_endian { above } else { 0 };
    (above > 0
        && operand.size == read.size
        && output.space_id == read.space_id
        && read.offset == low_part)
        .then_some(operand)
}

/// Whether two varnodes share a byte of storage.
fn varnodes_overlap(a: &Varnode, b: &Varnode) -> bool {
    !a.is_constant
        && !b.is_constant
        && a.space_id == b.space_id
        && a.offset < b.offset.saturating_add(u64::from(b.size))
        && b.offset < a.offset.saturating_add(u64::from(a.size))
}

/// Whether the CFG shows every path around the dispatch in block `dispatch`,
/// so a constant every path into it agrees on is the value it really has.
///
/// The decoder wires each dispatch whose table it resolved to that table's
/// targets, and every other indirect branch to the union of all indirect
/// targets in the function -- which holds every resolved table's targets too.
/// It leaves a table it read with entry constants and then refuted with no
/// successors (`fission_sleigh::runtime::confirm_cfg_dependent_dispatches`).
/// So the dispatch must have successors, and no other indirect branch may be
/// without its own: one with none, or whose successors contain the dispatch's
/// (or are contained in them, when the dispatch is the one on the union), was
/// not resolved, and its real targets may rewrite the base and come back.
pub(super) fn indirect_branches_own_their_successors(
    pcode: &PcodeFunction,
    dispatch: usize,
) -> bool {
    let successor_set = |block: &crate::PcodeBasicBlock| {
        block
            .successors
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<u32>>()
    };
    let Some(own) = pcode.blocks.get(dispatch).map(successor_set) else {
        return false;
    };
    if own.is_empty() {
        return false;
    }
    pcode
        .blocks
        .iter()
        .enumerate()
        .filter(|(idx, block)| {
            *idx != dispatch
                && block
                    .ops
                    .iter()
                    .any(|op| op.opcode == PcodeOpcode::BranchInd)
        })
        .all(|(_, block)| {
            let other = successor_set(block);
            !other.is_empty() && !other.is_superset(&own) && !own.is_superset(&other)
        })
}

#[cfg(test)]
mod tests {
    use super::indirect_branches_own_their_successors;
    use crate::midend::builder::PreviewBuilder;
    use crate::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

    fn block(index: u32, opcode: PcodeOpcode, successors: Vec<u32>) -> PcodeBasicBlock {
        let address = 0x1000 + u64::from(index) * 0x10;
        let target = Varnode {
            space_id: 1,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        PcodeBasicBlock {
            index,
            start_address: address,
            successors,
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode,
                address,
                output: None,
                inputs: vec![target],
                asm_mnemonic: None,
            }],
        }
    }

    /// Block 0 dispatches to cases 2 and 3; block 1 is another indirect
    /// branch with `other` as its successors.
    fn dispatch_and_another(other: Vec<u32>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![
                block(0, PcodeOpcode::BranchInd, vec![2, 3]),
                block(1, PcodeOpcode::BranchInd, other),
                block(2, PcodeOpcode::Return, vec![]),
                block(3, PcodeOpcode::Return, vec![]),
                block(4, PcodeOpcode::Return, vec![]),
            ],
        }
    }

    #[test]
    fn another_branch_with_its_own_targets_leaves_the_dispatch_its_paths() {
        assert!(indirect_branches_own_their_successors(
            &dispatch_and_another(vec![4]),
            0
        ));
    }

    /// The union of indirect targets holds the dispatch's own: the other
    /// branch was never resolved.
    #[test]
    fn another_branch_on_the_union_hides_paths() {
        assert!(!indirect_branches_own_their_successors(
            &dispatch_and_another(vec![2, 3, 4]),
            0
        ));
    }

    /// Seen from the other side: the dispatch is the one on the union.
    #[test]
    fn a_dispatch_on_the_union_was_not_resolved() {
        assert!(!indirect_branches_own_their_successors(
            &dispatch_and_another(vec![3]),
            0
        ));
    }

    /// No successors: a refuted table the decoder detached, or a branch it
    /// knows nothing about in a function with no indirect targets.
    #[test]
    fn a_branch_with_no_successors_hides_paths() {
        assert!(!indirect_branches_own_their_successors(
            &dispatch_and_another(vec![]),
            0
        ));
        let mut detached = dispatch_and_another(vec![4]);
        detached.blocks[0].successors.clear();
        assert!(!indirect_branches_own_their_successors(&detached, 0));
    }

    #[test]
    fn one_step_address_expression_sign_extends_width_four_displacements() {
        let pcode = PcodeFunction { blocks: vec![] };
        let options = crate::midend::builder::MlilPreviewOptions::default();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let base = Varnode {
            // A code/data address space, not a register: branch-target
            // classification rejects register varnodes explicitly.
            space_id: 0,
            offset: 0x0040_1000,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let negative = Varnode::constant(0xffff_fbd4, 4);

        assert_eq!(
            builder.eval_one_step_address_expr(PcodeOpcode::IntAdd, &base, &negative),
            Some(0x0040_0bd4)
        );
        assert_eq!(
            builder.eval_one_step_address_expr(PcodeOpcode::IntSub, &base, &negative),
            Some(0x0040_142c)
        );
    }

    #[test]
    fn selector_alias_detects_mutated_load_base_before_branchind() {
        use super::{MaterializedVarnodeKey, PreHirExpr, RUST_SLEIGH_REGISTER_SPACE_ID};
        let mk_vn = |space_id, offset, size| Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let mk_op = |seq_num, opcode, output, inputs| PcodeOp {
            address: 0x1000 + u64::from(seq_num),
            seq_num,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let rdi = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
        let tmp_byte = mk_vn(2, 0x23b00, 1);
        let edx = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
        let rdx = mk_vn(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
        let target = mk_vn(2, 0x23e00, 8);
        let load_op = mk_op(
            0,
            PcodeOpcode::Load,
            Some(tmp_byte.clone()),
            vec![Varnode::constant(3, 4), rdi.clone()],
        );
        let zext_lo = mk_op(1, PcodeOpcode::IntZExt, Some(edx.clone()), vec![tmp_byte]);
        let zext_hi = mk_op(2, PcodeOpcode::IntZExt, Some(rdx.clone()), vec![edx]);
        let inc_rdi = mk_op(
            3,
            PcodeOpcode::IntAdd,
            Some(rdi.clone()),
            vec![rdi.clone(), Varnode::constant(1, 8)],
        );
        let branch_ind = mk_op(4, PcodeOpcode::BranchInd, None, vec![target]);

        let mutated_pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![
                    load_op.clone(),
                    zext_lo.clone(),
                    zext_hi.clone(),
                    inc_rdi,
                    branch_ind.clone(),
                ],
            }],
        };
        let options = crate::midend::builder::MlilPreviewOptions::default();
        let mut builder = PreviewBuilder::new(&mutated_pcode, &options, None);
        assert_eq!(
            builder.selector_alias_binding_if_load_mutated(0, 4, &rdx),
            (true, None),
            "must flag mutated load before binding exists"
        );
        builder.materialized_vns.insert(
            MaterializedVarnodeKey::new(&rdx, &zext_hi),
            "opcode_var".to_string(),
        );
        assert_eq!(
            builder.selector_alias_binding_if_load_mutated(0, 4, &rdx),
            (true, Some(PreHirExpr::Var("opcode_var".to_string()))),
            "must return materialized selector binding when load base changes"
        );

        // Negative control: no mutation of load base or memory before BranchInd.
        let clean_pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![load_op, zext_lo, zext_hi, branch_ind],
            }],
        };
        let clean_builder = PreviewBuilder::new(&clean_pcode, &options, None);
        assert_eq!(
            clean_builder.selector_alias_binding_if_load_mutated(0, 3, &rdx),
            (false, None)
        );
    }
}
