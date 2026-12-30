use super::super::state::CallArgumentMergePlan;
use super::*;

impl<'a> PreviewBuilder<'a> {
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
            if super::super::super::debug::preview_builder_diag_enabled() {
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
                    let call = LoweringSite {
                        block_idx,
                        op_idx: call_idx,
                    };
                    let planned = defs.as_ref().is_some_and(|defs| {
                        defs.len() >= 2
                            && self.reaching_writes_need_a_merge_variable(&vn, defs, block_idx)
                            && !self.ssa_plan_names_merged_argument(&vn, defs, call)
                    });
                    if super::super::super::debug::preview_builder_diag_enabled() {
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
            if !is_register_varnode(output)
                || output.offset != vn.offset
                || output.size != vn.size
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

    /// Whether the SSA emission plan already has a name for what `vn` holds at
    /// `call`, which `defs` reach together.
    ///
    /// Owning the register is not enough. The plan may name it in pieces whose
    /// values join different writes, so that no name covers the register, or
    /// leave out the join, because a call reads its arguments without a p-code
    /// operand. Each write is then emitted under a name of its own, and none of
    /// them is what the call reads.
    fn ssa_plan_names_merged_argument(
        &mut self,
        vn: &Varnode,
        defs: &[LoweringSite],
        call: LoweringSite,
    ) -> bool {
        self.with_lowering_site(call, |this| this.ssa_emitted_read(vn))
            .is_some()
            || self.ssa_name_shared_by_writes(vn, defs).is_some()
    }

    /// The one name the SSA emission plan gives every write in `defs`, when
    /// each writes exactly `vn`. The plan names one register with it, so what
    /// it holds after the last of them is what the register holds.
    pub(super) fn ssa_name_shared_by_writes(
        &self,
        vn: &Varnode,
        defs: &[LoweringSite],
    ) -> Option<String> {
        let mut names = defs.iter().map(|site| {
            let output = self
                .pcode
                .blocks
                .get(site.block_idx)?
                .ops
                .get(site.op_idx)?;
            let output = output.output.as_ref()?;
            (output.offset == vn.offset && output.size == vn.size)
                .then(|| self.ssa_emitted_definition(site.block_idx, site.op_idx))?
        });
        let name = names.next()??;
        names
            .all(|other| other.as_ref() == Some(&name))
            .then_some(name)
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
            self.record_register_origin(&name, output.offset, output.size);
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
    /// when it is emitted under another name -- a loop-carried update, a
    /// select half or a write the SSA emission plan names keeps the name its
    /// own rule gives it, and the group's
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
    pub(super) fn promise_call_argument_merge(
        &mut self,
        reached_defs: &[LoweringSite],
    ) -> Option<String> {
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
            let lowered: Result<Option<Vec<PreHirStmt>>, MlilPreviewError> = (|| {
                let body = self.lower_function_body()?;
                let broken = self.broken_call_argument_promises();
                if broken.is_empty() {
                    return Ok(Some(body));
                }
                if super::super::super::debug::preview_builder_diag_enabled() {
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
            })();
            let lowered = lowered?;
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
    pub(super) fn argument_register_merges(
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
            return Some(PreHirExpr::Select {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
                ty: type_from_size(def_out.size, false),
            });
        }
        None
    }
}
