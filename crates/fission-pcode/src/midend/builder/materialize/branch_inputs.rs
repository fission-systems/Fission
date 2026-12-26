//! Loop registers a block's branch condition reads that are given their next
//! value before the branch.

use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Whether the block's branch condition is computed from the operation at
    /// `op_idx`, and before the branch a later instruction gives a register
    /// that operation reads its loop variable's next value.
    ///
    /// Rebuilt at the branch, such an operation reads that value: `flag =
    /// r8 != 0; r8 = r6; if (flag)` printed `r8 = r6; if (r8 != 0)`. It needs
    /// a statement of its own, where the machine read the register. A delay
    /// slot writes between the compare and the jump in this way.
    ///
    /// A write that takes a name of its own is left to the lowering of the
    /// condition.
    pub(in crate::midend::builder) fn branch_condition_input_rewritten(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
    ) -> bool {
        let (Some(branch), Some(op)) = (terminator_index, block.ops.get(op_idx)) else {
            return false;
        };
        if branch_condition(block, branch).is_none() {
            return false;
        }
        let writers: Vec<usize> = op
            .inputs
            .iter()
            .flat_map(|read| self.later_writers(block, op_idx..branch, read))
            .collect();
        // The walk back from the branch costs less than naming the writes.
        !writers.is_empty()
            && self
                .branch_condition_operations(block, branch)
                .contains(&op_idx)
            && writers
                .into_iter()
                .any(|later| self.write_takes_a_loop_variable(block, later))
    }

    /// Whether the statement for the definition at `op_idx` has to be kept: a
    /// read lowered first has the name it assigns, or the branch reads a value
    /// computed from a register that is overwritten before it.
    pub(super) fn statement_is_required(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
    ) -> bool {
        let named = block.ops.get(op_idx).is_some_and(|op| {
            op.output.as_ref().is_some_and(|output| {
                self.early_named_definitions
                    .contains(&MaterializedVarnodeKey::new(output, op))
            })
        });
        // A later read across a memory write names a load's copy
        // (`snapshot_name_for_loaded_register`).
        named
            || self.branch_condition_input_rewritten(block, op_idx, terminator_index)
            || self.named_load_is_required(block, op_idx)
    }

    /// Whether the statement for `op` can be left out because the branch
    /// computes its value again.
    pub(super) fn rebuilt_at_branch(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
    ) -> bool {
        let Some(op) = block.ops.get(op_idx) else {
            return false;
        };
        let Some(output) = op.output.as_ref() else {
            return false;
        };
        Self::is_predicate_passthrough_to_terminator(op)
            && self.output_used_only_by_block_terminator(block, op_idx, terminator_index, output)
    }

    /// Reserves a name for each value `branch_condition_input_rewritten` keeps,
    /// before the branch is lowered. The branch is lowered ahead of the block's
    /// statements on some paths, and reads this name; the statement takes it,
    /// or, when a naming rule gives the write another, copies that into it.
    /// The output may be any storage: a flag, a temporary or a register.
    pub(in crate::midend::builder) fn name_rewritten_condition_inputs(&mut self, block_idx: usize) {
        let pcode = self.pcode;
        let Some(block) = pcode.blocks.get(self.pcode_block_idx(block_idx)) else {
            return;
        };
        // Statements already lowered have their names, and assign no other.
        if self
            .lowered_block_stmts_cache
            .contains_key(&self.pcode_block_idx(block.index as usize))
        {
            return;
        }
        let Some(branch) = self.block_terminator_index(block) else {
            return;
        };
        for op_idx in self
            .branch_condition_operations(block, branch)
            .into_iter()
            .rev()
        {
            self.name_condition_input(block, op_idx, branch);
        }
    }

    fn name_condition_input(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        branch: usize,
    ) {
        let op = &block.ops[op_idx];
        let Some(output) = op.output.as_ref() else {
            return;
        };
        let key = MaterializedVarnodeKey::new(output, op);
        if self.is_already_named(block, op_idx, &key)
            || !self.branch_condition_input_rewritten(block, op_idx, Some(branch))
        {
            return;
        }
        // A branch lowered first computes this value itself, and lowering a
        // value is what names its inputs. Lower it here too, so that keeping
        // a statement does not change the order names are given in.
        let site = LoweringSite {
            block_idx: self.lowering_block_index(block),
            op_idx,
        };
        let _ = self.with_lowering_site(site, |this| {
            this.try_lower_materialized_output_rhs(block.start_address, op)
        });
        let ty = pcode_output_type_from_size(op.opcode, output.size);
        let name = self.bind_materialized_output_to_fresh_temp(op, output, ty, true);
        self.ssa_emission.branch_copies.insert(key, name);
    }

    /// Whether a statement lowered earlier, or the emission plan, named the
    /// value `key`, defined at `op_idx` of `block`.
    fn is_already_named(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        key: &MaterializedVarnodeKey,
    ) -> bool {
        self.materialized_vns.contains_key(key)
            || self
                .ssa_emitted_definition(self.lowering_block_index(block), op_idx)
                .is_some()
    }

    /// `statement`, the one lowered for `op`, followed by the assignment of the
    /// name a branch lowered first reads.
    pub(super) fn with_branch_copy(
        &mut self,
        block_addr: u64,
        op: &PcodeOp,
        statement: Option<PreHirStmt>,
    ) -> Result<Option<PreHirStmt>, MlilPreviewError> {
        let Some(key) = op
            .output
            .as_ref()
            .map(|output| MaterializedVarnodeKey::new(output, op))
        else {
            return Ok(statement);
        };
        let Some(copy) = self.ssa_emission.branch_copies.get(&key).cloned() else {
            return Ok(statement);
        };
        let Some(statement) = statement else {
            let rhs = self.try_lower_materialized_output_rhs(block_addr, op)?;
            self.materialized_vns.insert(key.clone(), copy.clone());
            return Ok(rhs.map(|rhs| self.assignment_to(key, &copy, rhs)));
        };
        let Some(name) = self
            .materialized_vns
            .get(&key)
            .filter(|name| **name != copy)
        else {
            return Ok(Some(statement));
        };
        let assignment = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(copy),
            rhs: PreHirExpr::Var(name.clone()),
        };
        Ok(Some(PreHirStmt::Block(vec![statement, assignment].into())))
    }

    /// Whether an operation that computes the condition of the branch at
    /// `branch` reads `operand`, and a later instruction gives it its loop
    /// variable's next value before the branch.
    pub(in crate::midend::builder) fn condition_operand_rewritten(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        branch: usize,
        operand: &Varnode,
    ) -> bool {
        self.branch_condition_operations(block, branch)
            .into_iter()
            .any(|op_idx| {
                let mut reads = block.ops[op_idx]
                    .inputs
                    .iter()
                    .filter(|read| varnodes_overlap(read, operand));
                reads.any(|read| self.read_is_rewritten(block, op_idx..branch, read))
            })
    }

    /// Whether a later instruction gives the register `read`, an input of the
    /// operation at `span.start`, its loop variable's next value before
    /// `span.end`.
    fn read_is_rewritten(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        span: std::ops::Range<usize>,
        read: &Varnode,
    ) -> bool {
        self.later_writers(block, span, read)
            .into_iter()
            .any(|later| self.write_takes_a_loop_variable(block, later))
    }

    /// The operations of later instructions in `span` that write part of the
    /// register `read`, an input of the operation at `span.start`.
    ///
    /// A write by the same instruction is not counted: flags are computed
    /// before the destination is written (`sub eax, ebx`), and the branch
    /// lowering restates those. The stack pointer is excluded as in
    /// `def_input_written_before`.
    fn later_writers(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        span: std::ops::Range<usize>,
        read: &Varnode,
    ) -> Vec<usize> {
        if !is_register_varnode(read) || self.output_is_stack_pointer_register(read) {
            return Vec::new();
        }
        let Some(address) = block.ops.get(span.start).map(|op| op.address) else {
            return Vec::new();
        };
        (span.start + 1..span.end.min(block.ops.len()))
            .filter(|&later| writes_after_instruction(&block.ops[later], address, read))
            .collect()
    }

    /// Whether the write at `op_idx` of `block` gives a register its loop
    /// variable's next value, so that the statement and the loop's reads of the
    /// register use one name.
    ///
    /// The naming rules reserve names as they answer. A name reserved by the
    /// question alone can be read by code that never assigns it, so a copy of
    /// the builder is asked.
    fn write_takes_a_loop_variable(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let Some(block_idx) = self.block_position(block) else {
            return false;
        };
        let asked_before = self
            .ssa_emission
            .loop_variable_writes
            .get(&(block_idx, op_idx));
        if let Some(&answer) = asked_before {
            return answer;
        }
        let mut probe = self.clone();
        let site = LoweringSite { block_idx, op_idx };
        let asked = with_discarded_register_origins(|| {
            Ok::<_, std::convert::Infallible>(probe.names_a_loop_variable(block, site))
        });
        let answer = matches!(asked, Ok(true));
        self.ssa_emission
            .loop_variable_writes
            .insert((block_idx, op_idx), answer);
        answer
    }

    fn names_a_loop_variable(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        site: LoweringSite,
    ) -> bool {
        let op = &block.ops[site.op_idx];
        let Some(output) = op.output.as_ref() else {
            return false;
        };
        self.with_lowering_site(site, |this| {
            this.loop_carried_output_binding_name(block, site.op_idx, op, output)
                .or_else(|| {
                    this.loop_carried_passthrough_output_binding_name(
                        block,
                        site.op_idx,
                        op,
                        output,
                    )
                })
                .or_else(|| this.loop_head_phi_latch_binding_name(block, site.op_idx, output))
                .or_else(|| this.loop_head_web_binding_name(site, output))
                .is_some()
        })
    }

    /// The operations of `block` that compute the condition of the conditional
    /// branch at `branch`, found by walking back from it.
    ///
    /// The walk looks no further back than a value has a statement of its own:
    /// a register with more than one reader, or one a call gave its value.
    pub(in crate::midend::builder) fn branch_condition_operations(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        branch: usize,
    ) -> Vec<usize> {
        let mut wanted: Vec<&Varnode> = branch_condition(block, branch).into_iter().collect();
        let mut operations = Vec::new();
        for (op_idx, op) in block.ops.iter().enumerate().take(branch).rev() {
            self.forget_call_results(&mut wanted, op);
            let read = |output: &&Varnode| wanted.iter().any(|read| varnodes_overlap(read, output));
            let Some(output) = op.output.as_ref().filter(read) else {
                continue;
            };
            wanted.retain(|read| !covers(output, read));
            operations.push(op_idx);
            if self.may_be_computed_again(block, op_idx, output) {
                wanted.extend(op.inputs.iter().filter(|input| !input.is_constant));
            }
        }
        operations
    }

    /// Drops the registers a call at `op` replaces: their values are its own.
    /// `CallOther` is an intrinsic, which replaces only its output.
    fn forget_call_results(&self, wanted: &mut Vec<&Varnode>, op: &PcodeOp) {
        if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
            wanted.retain(|read| {
                !is_register_varnode(read) || !self.call_clobbers_register_varnode(read, op)
            });
        }
    }

    /// Whether the value the operation at `op_idx` writes to `output` may be
    /// computed again where it is read. A register read elsewhere too is read
    /// from its statement, which ran where the machine wrote it.
    fn may_be_computed_again(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        output: &Varnode,
    ) -> bool {
        if !is_register_varnode(output) || Self::is_x86_status_flag_output(output) {
            return true;
        }
        self.output_use_sites_in_block(block, op_idx, output).len() <= 1
    }
}

/// The condition the conditional branch at `branch` reads.
fn branch_condition(block: &crate::pcode::PcodeBasicBlock, branch: usize) -> Option<&Varnode> {
    let op = block
        .ops
        .get(branch)
        .filter(|op| op.opcode == PcodeOpcode::CBranch)?;
    op.inputs.get(1)
}

/// Whether `op`, of an instruction other than the one at `address`, writes
/// part of `read`.
fn writes_after_instruction(op: &PcodeOp, address: u64, read: &Varnode) -> bool {
    let written = op.output.as_ref();
    op.address != address && written.is_some_and(|written| varnodes_overlap(written, read))
}

/// The space and the bytes a varnode names. A constant names none.
fn bytes(varnode: &Varnode) -> Option<(u64, std::ops::Range<u64>)> {
    let end = varnode.offset.saturating_add(u64::from(varnode.size));
    (!varnode.is_constant).then(|| (varnode.space_id, varnode.offset..end))
}

fn varnodes_overlap(a: &Varnode, b: &Varnode) -> bool {
    match (bytes(a), bytes(b)) {
        (Some((space, a)), Some((other, b))) if space == other => {
            a.start.max(b.start) < a.end.min(b.end)
        }
        _ => false,
    }
}

/// Whether a write of `output` replaces every byte of `read`.
fn covers(output: &Varnode, read: &Varnode) -> bool {
    match (bytes(output), bytes(read)) {
        (Some((space, written)), Some((other, read))) if space == other => {
            written.start <= read.start && read.end <= written.end
        }
        _ => false,
    }
}
