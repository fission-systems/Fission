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
        op.inputs
            .iter()
            .any(|read| self.read_is_rewritten_before(block, op_idx, read, branch))
            && self
                .branch_condition_operations(block, branch)
                .contains(&op_idx)
    }

    /// Names the values `branch_condition_input_rewritten` keeps in temporaries
    /// and flags, before the branch is lowered. The branch is lowered ahead of
    /// the block's statements on some paths, and reads the name each statement
    /// will assign.
    pub(in crate::midend::builder) fn name_rewritten_condition_inputs(&mut self, block_idx: usize) {
        let pcode = self.pcode;
        let Some(block) = pcode.blocks.get(self.pcode_block_idx(block_idx)) else {
            return;
        };
        let Some(branch) = self.block_terminator_index(block) else {
            return;
        };
        for op_idx in self
            .branch_condition_operations(block, branch)
            .into_iter()
            .rev()
        {
            let op = &block.ops[op_idx];
            // A register write keeps the name its statement rules give it.
            let Some(output) = op.output.as_ref().filter(|output| {
                Self::is_x86_status_flag_output(output)
                    || (self.is_scratch_varnode(output) && !is_register_varnode(output))
            }) else {
                continue;
            };
            if !self.branch_condition_input_rewritten(block, op_idx, Some(branch)) {
                continue;
            }
            let binding = self.ensure_temp_binding_for_output(op, output, true);
            self.early_named_definitions
                .insert(MaterializedVarnodeKey::new(output, op));
            self.bind_materialized_output_to_existing_name(op, output, &binding.name, true);
        }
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
                reads.any(|read| self.read_is_rewritten_before(block, op_idx, read, branch))
            })
    }

    /// Whether a later instruction gives the register `read`, an input of the
    /// operation at `op_idx`, its loop variable's next value before `until`.
    ///
    /// A write by the same instruction is not counted: flags are computed
    /// before the destination is written (`sub eax, ebx`), and the branch
    /// lowering restates those. The stack pointer is excluded as in
    /// `def_input_written_before`.
    fn read_is_rewritten_before(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        read: &Varnode,
        until: usize,
    ) -> bool {
        if !is_register_varnode(read) || self.output_is_stack_pointer_register(read) {
            return false;
        }
        let Some(address) = block.ops.get(op_idx).map(|op| op.address) else {
            return false;
        };
        (op_idx + 1..until.min(block.ops.len())).any(|later| {
            let op = &block.ops[later];
            op.address != address
                && op
                    .output
                    .as_ref()
                    .is_some_and(|written| varnodes_overlap(written, read))
                && self.write_takes_a_loop_variable(block, later)
        })
    }

    /// Whether the write at `op_idx` of `block` gives a register its loop
    /// variable's next value, so that the statement and the loop's reads of the
    /// register use one name.
    fn write_takes_a_loop_variable(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
    ) -> bool {
        let op = &block.ops[op_idx];
        let (Some(block_idx), Some(output)) = (self.block_position(block), op.output.as_ref())
        else {
            return false;
        };
        let site = LoweringSite { block_idx, op_idx };
        self.with_lowering_site(site, |this| {
            this.loop_carried_output_binding_name(block, op_idx, op, output)
                .or_else(|| {
                    this.loop_carried_passthrough_output_binding_name(block, op_idx, op, output)
                })
                .or_else(|| this.loop_head_phi_latch_binding_name(block, op_idx, output))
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
        let Some(condition) = block
            .ops
            .get(branch)
            .filter(|op| op.opcode == PcodeOpcode::CBranch)
            .and_then(|op| op.inputs.get(1))
        else {
            return Vec::new();
        };
        let mut wanted = vec![condition];
        let mut operations = Vec::new();
        for (op_idx, op) in block.ops[..branch].iter().enumerate().rev() {
            // `CallOther` is an intrinsic, which replaces only its output.
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                wanted.retain(|read| {
                    !is_register_varnode(read) || !self.call_clobbers_register_varnode(read, op)
                });
            }
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if !wanted.iter().any(|read| varnodes_overlap(read, output)) {
                continue;
            }
            wanted.retain(|read| !covers(output, read));
            operations.push(op_idx);
            // A register read elsewhere too is read from its statement, which
            // ran where the machine wrote it.
            if !is_register_varnode(output)
                || Self::is_x86_status_flag_output(output)
                || self.output_use_sites_in_block(block, op_idx, output).len() <= 1
            {
                wanted.extend(op.inputs.iter().filter(|input| !input.is_constant));
            }
        }
        operations
    }
}

fn varnodes_overlap(a: &Varnode, b: &Varnode) -> bool {
    !a.is_constant
        && !b.is_constant
        && a.space_id == b.space_id
        && a.offset < b.offset.saturating_add(u64::from(b.size))
        && b.offset < a.offset.saturating_add(u64::from(a.size))
}

/// Whether a write of `output` replaces every byte of `read`.
fn covers(output: &Varnode, read: &Varnode) -> bool {
    output.space_id == read.space_id
        && output.offset <= read.offset
        && read.offset.saturating_add(u64::from(read.size))
            <= output.offset.saturating_add(u64::from(output.size))
}
