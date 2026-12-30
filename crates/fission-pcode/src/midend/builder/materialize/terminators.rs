use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(super) fn output_used_only_as_stack_return_target(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        op: &PcodeOp,
        output: &Varnode,
    ) -> bool {
        if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
            return false;
        }
        if !self.is_stack_pointer_operand(&op.inputs[1]) {
            return false;
        }
        let Some(term_idx) = terminator_index else {
            return false;
        };
        let Some(term) = block.ops.get(term_idx) else {
            return false;
        };
        term.opcode == PcodeOpcode::Return
            && term.inputs.last().is_some_and(|input| input == output)
            && self
                .output_use_sites_in_block(block, op_idx, output)
                .into_iter()
                .all(|(use_idx, _)| use_idx == term_idx)
    }

    /// Whether the register written at `op_idx` holds a step from the
    /// jump-table entry this block loads to the address it jumps to, which
    /// nothing after the jump depends on.
    ///
    /// Compilers compute the target in the register that indexed the table
    /// (`movslq rax, [rbx + rax*4]; add rax, rbx; jmp rax`). Named as that
    /// register, the statement overwrites the index the `switch` is on. A read
    /// inside the block names the definition that reaches it, so only one past
    /// the jump can need the register's own name.
    pub(super) fn output_only_computes_dispatch_target(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        op_idx: usize,
        terminator_index: Option<usize>,
        output: &Varnode,
    ) -> bool {
        let Some(term_idx) = terminator_index.filter(|&idx| {
            block
                .ops
                .get(idx)
                .is_some_and(|op| op.opcode == PcodeOpcode::BranchInd)
        }) else {
            return false;
        };
        if op_idx >= term_idx || !is_register_varnode(output) {
            return false;
        }
        if !dispatch_target_steps(block, term_idx).contains(&op_idx) {
            return false;
        }
        // A case body may name the register and not need what it holds: it
        // clears it (`xor eax, eax`), or is padded (`nop [rax + rax]`).
        self.first_reaching_output_use_that(
            self.lowering_block_index(block),
            op_idx,
            output,
            |use_block_idx, use_idx, op| {
                !result_ignores_operands(op)
                    && !self.op_only_computes_a_dead_value(use_block_idx, use_idx)
            },
        )
        .is_none()
    }

    pub(in crate::midend::builder) fn output_is_stack_pointer_register(
        &self,
        output: &Varnode,
    ) -> bool {
        self.is_stack_pointer_operand(output)
    }

    /// True when `op` defines a condition flag from stack-pointer arithmetic only
    /// (prologue/epilogue `sub/add rsp` flag noise).
    pub(super) fn flag_def_is_stack_pointer_only(&self, op: &PcodeOp, output: &Varnode) -> bool {
        if !is_register_space_id(output.space_id) {
            return false;
        }
        // x86 flag-bank offsets used by SLEIGH (CF/PF/AF/ZF/SF/OF-class).
        let is_flag = matches!(output.offset, 0x200 | 0x201 | 0x202 | 0x206 | 0x207 | 0x20b)
            && output.size <= 1;
        if !is_flag {
            return false;
        }
        let mut saw_stack = false;
        for input in &op.inputs {
            if input.is_constant {
                continue;
            }
            if self.output_is_stack_pointer_register(input) {
                saw_stack = true;
                continue;
            }
            // Any non-const, non-stack input means a real data predicate.
            return false;
        }
        saw_stack
    }

    pub(super) fn is_predicate_passthrough_to_terminator(op: &PcodeOp) -> bool {
        matches!(
            op.opcode,
            PcodeOpcode::BoolNegate
                | PcodeOpcode::BoolAnd
                | PcodeOpcode::BoolOr
                | PcodeOpcode::BoolXor
                | PcodeOpcode::IntEqual
                | PcodeOpcode::IntNotEqual
                | PcodeOpcode::IntLess
                | PcodeOpcode::IntLessEqual
                | PcodeOpcode::IntSLess
                | PcodeOpcode::IntSLessEqual
        )
    }

    /// Return the canonical inter-block terminator for `block`.
    ///
    /// SLEIGH can encode a conditional move as a forward `Branch`/`CBranch`
    /// followed by more p-code for the same machine instruction in the same
    /// basic block. Those branches are consumed by `lower_block_ops_range` as
    /// guarded intra-block skips; exposing one here would make structuring
    /// manufacture a loop or conditional edge that is not present in the CFG.
    pub(in crate::midend::builder) fn block_terminator_index(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Option<usize> {
        block.ops.iter().enumerate().rposition(|(idx, op)| {
            let is_control = matches!(
                op.opcode,
                PcodeOpcode::Branch
                    | PcodeOpcode::CBranch
                    | PcodeOpcode::BranchInd
                    | PcodeOpcode::Return
            );
            is_control && !crate::midend::cfg::is_instruction_local_branch(block, idx, op)
        })
    }

    /// Terminator index for statement materialization.
    ///
    /// Same-block-forward CBranch tails (cmov body after a branch to the next
    /// machine instruction / next BB start) stay in the op stream so
    /// `lower_block_ops_range` can emit `if (!cond) { body }`. The canonical
    /// terminator lookup already excludes those instruction-local branches;
    /// this helper additionally preserves the historical scan for a real
    /// control-flow terminator when one follows a guarded tail.
    pub(super) fn materialize_block_terminator_index(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
    ) -> Option<usize> {
        let mut idx = self.block_terminator_index(block)?;
        loop {
            let op = block.ops.get(idx)?;
            let is_tail_cmov = op.opcode == PcodeOpcode::CBranch
                && op.inputs.len() >= 2
                && crate::midend::cfg::same_block_forward_branch_target_op_idx(
                    block,
                    idx,
                    block.ops.len(),
                    op,
                    &op.inputs[0],
                )
                .is_some_and(|target| target > idx + 1);
            if !is_tail_cmov {
                return Some(idx);
            }
            // Walk earlier for a real CFG terminator (branch/return).
            idx = block.ops[..idx].iter().rposition(|candidate| {
                matches!(
                    candidate.opcode,
                    PcodeOpcode::Branch
                        | PcodeOpcode::CBranch
                        | PcodeOpcode::BranchInd
                        | PcodeOpcode::Return
                )
            })?;
        }
    }
}

/// Whether `op` gives the same result whatever its register operands hold:
/// `x ^ x`, `x - x` and the comparisons of `x` with itself (`xor eax, eax`,
/// `sbb eax, eax`), `x & 0`, or `x | -1`.
fn result_ignores_operands(op: &PcodeOp) -> bool {
    let [lhs, rhs] = op.inputs.as_slice() else {
        return false;
    };
    let either_is = |value: u64| {
        let mask = match lhs.size {
            size @ 1..=7 => (1_u64 << (size * 8)) - 1,
            8 => u64::MAX,
            _ => return false,
        };
        [lhs, rhs]
            .into_iter()
            .any(|input| input.is_constant && input.constant_val as u64 & mask == value & mask)
    };
    match op.opcode {
        PcodeOpcode::IntXor
        | PcodeOpcode::IntSub
        | PcodeOpcode::IntEqual
        | PcodeOpcode::IntNotEqual
        | PcodeOpcode::IntLess
        | PcodeOpcode::IntLessEqual
        | PcodeOpcode::IntSLess
        | PcodeOpcode::IntSLessEqual
        | PcodeOpcode::IntSBorrow => lhs == rhs,
        PcodeOpcode::IntAnd => either_is(0),
        PcodeOpcode::IntOr => either_is(u64::MAX),
        _ => false,
    }
}

/// The operations of `block` that lead from the entry it loads out of a jump
/// table to the target of the indirect branch at `term_idx`, the load
/// included. What only forms the entry's address is not one of them.
fn dispatch_target_steps(
    block: &crate::pcode::PcodeBasicBlock,
    term_idx: usize,
) -> BTreeSet<usize> {
    let definition_before = |read_at: usize, read: &Varnode| {
        let key = VarnodeKey::from(read);
        block.ops[..read_at].iter().rposition(|op| {
            op.output
                .as_ref()
                .is_some_and(|output| PreviewBuilder::varnode_matches_key(output, &key))
        })
    };
    // Every operation the target is computed from, with the operations its own
    // inputs come from. A load is where the search ends.
    let mut computed_from: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut pending: Vec<usize> = block.ops[term_idx]
        .inputs
        .first()
        .and_then(|target| definition_before(term_idx, target))
        .into_iter()
        .collect();
    while let Some(op_idx) = pending.pop() {
        if computed_from.contains_key(&op_idx) {
            continue;
        }
        let op = &block.ops[op_idx];
        let sources = if op.opcode == PcodeOpcode::Load {
            Vec::new()
        } else {
            op.inputs
                .iter()
                .filter_map(|input| definition_before(op_idx, input))
                .collect()
        };
        pending.extend(&sources);
        computed_from.insert(op_idx, sources);
    }
    // In block order, so an operation's sources are judged before it.
    let mut steps = BTreeSet::new();
    for (op_idx, sources) in computed_from {
        if block.ops[op_idx].opcode == PcodeOpcode::Load
            || sources.iter().any(|source| steps.contains(source))
        {
            steps.insert(op_idx);
        }
    }
    steps
}
