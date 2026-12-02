use super::{function_unique_space_id, space_has_observable_storage};
use crate::block_cfg::instruction_local_branch_targets;
use crate::pcode::{PcodeFunction, PcodeOpcode, Varnode};
use std::collections::HashMap;

/// Common Subexpression Elimination (CSE)
///
/// Identifies and removes redundant computations by hashing operations.
/// If an operation computes the same value as a previous operation,
/// it is replaced with a COPY from the previous result.
pub struct CommonSubexpressionEliminator {
    // Map from (opcode, inputs, output size) to the varnode that holds the value.
    // The output size is part of the key: `IntZExt(x:1)` into 4 bytes and into 8
    // bytes are different values, and rewriting one into a COPY of the other
    // hands back a value of the wrong width.
    available_exprs: HashMap<(PcodeOpcode, Vec<Varnode>, Option<u32>), Varnode>,
}

impl CommonSubexpressionEliminator {
    pub fn new() -> Self {
        Self {
            available_exprs: HashMap::new(),
        }
    }

    /// Apply Local CSE to the function (per basic block)
    /// Returns true if any changes were made
    pub fn eliminate(&mut self, func: &mut PcodeFunction) -> bool {
        let mut modified = false;
        let unique_space_id = function_unique_space_id(func);
        let has_observable_access = |vn: &Varnode| {
            !vn.is_constant && space_has_observable_storage(vn.space_id, unique_space_id)
        };

        for block in &mut func.blocks {
            self.available_exprs.clear();

            // SLEIGH branches between the ops of one instruction without ending
            // the block: forward to skip some (a conditional move), backward to
            // repeat some (a bit scan). The scan below visits ops in layout
            // order, which is not the order they execute in around such a
            // branch. An expression registered in a skipped region may never
            // have been computed by the time a later op wants it, and one
            // registered ahead of a loop head describes inputs the loop body
            // has since rewritten. Availability therefore restarts wherever a
            // branch lands as well as wherever one leaves.
            let branch_targets = instruction_local_branch_targets(block);

            for (op, is_branch_target) in block.ops.iter_mut().zip(branch_targets) {
                if is_branch_target {
                    self.available_exprs.clear();
                }

                // This is not SSA: registers and reused `unique` varnodes are
                // written again inside a block. An expression stays available
                // only while neither its inputs nor the varnode holding its
                // value have been overwritten, so every write kills what it
                // overlaps -- including the writes of ops that are not CSE
                // candidates themselves.
                if matches!(
                    op.opcode,
                    PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::CallOther
                        | PcodeOpcode::Store
                        | PcodeOpcode::Branch
                        | PcodeOpcode::CBranch
                        | PcodeOpcode::BranchInd
                        | PcodeOpcode::Return
                ) {
                    // Calls, stores, and control-flow ops invalidate intra-block availability.
                    self.available_exprs.clear();
                }

                // Skip operations with side effects or no output
                let Some(written) = op.output.clone() else {
                    continue;
                };

                // Reusing a direct memory output adds a read. Reusing an
                // expression with a direct memory input suppresses a read.
                if !self.is_pure_arithmetic(op.opcode)
                    || has_observable_access(&written)
                    || op.inputs.iter().any(has_observable_access)
                {
                    self.kill_overlapping(&written);
                    continue;
                }

                let key = (op.opcode, op.inputs.clone(), Some(written.size));

                // Check if we've seen this expression before
                let mut found = false;

                // 1. Check exact match
                if let Some(existing_output) = self.available_exprs.get(&key) {
                    self.apply_cse(op, existing_output);
                    modified = true;
                    found = true;
                }
                // 2. Check commutative match (a+b vs b+a)
                else if op.opcode.is_commutative() && op.inputs.len() == 2 {
                    let swapped_key = (
                        op.opcode,
                        vec![op.inputs[1].clone(), op.inputs[0].clone()],
                        Some(written.size),
                    );
                    if let Some(existing_output) = self.available_exprs.get(&swapped_key) {
                        self.apply_cse(op, existing_output);
                        modified = true;
                        found = true;
                    }
                }

                // This op overwrites its output, whatever it computed.
                self.kill_overlapping(&written);

                // If not found, register this expression -- unless its own result
                // overwrote one of its inputs, in which case `key` describes the
                // old input value and no longer matches what is stored.
                if !found && !op.inputs.iter().any(|input| input.overlaps(&written)) {
                    self.available_exprs.insert(key, written);
                }
            }
        }

        modified
    }

    /// Forget every expression that reads, or is held in, storage `written` overlaps.
    fn kill_overlapping(&mut self, written: &Varnode) {
        self.available_exprs.retain(|(_, inputs, _), holder| {
            !holder.overlaps(written) && !inputs.iter().any(|input| input.overlaps(written))
        });
    }

    fn apply_cse(&self, op: &mut crate::pcode::PcodeOp, existing_output: &Varnode) {
        // Replace with COPY
        op.opcode = PcodeOpcode::Copy;
        op.inputs = vec![existing_output.clone()];
        // Output remains the same
    }

    fn is_pure_arithmetic(&self, opcode: PcodeOpcode) -> bool {
        matches!(
            opcode,
            PcodeOpcode::IntAdd
                | PcodeOpcode::IntSub
                | PcodeOpcode::IntMult
                | PcodeOpcode::IntDiv
                | PcodeOpcode::IntSDiv
                | PcodeOpcode::IntRem
                | PcodeOpcode::IntSRem
                | PcodeOpcode::IntAnd
                | PcodeOpcode::IntOr
                | PcodeOpcode::IntXor
                | PcodeOpcode::IntLeft
                | PcodeOpcode::IntRight
                | PcodeOpcode::IntSRight
                | PcodeOpcode::IntEqual
                | PcodeOpcode::IntNotEqual
                | PcodeOpcode::IntLess
                | PcodeOpcode::IntSLess
                | PcodeOpcode::IntLessEqual
                | PcodeOpcode::IntSLessEqual
                | PcodeOpcode::BoolAnd
                | PcodeOpcode::BoolOr
                | PcodeOpcode::BoolXor
                | PcodeOpcode::FloatAdd
                | PcodeOpcode::FloatSub
                | PcodeOpcode::FloatMult
                | PcodeOpcode::FloatDiv
                | PcodeOpcode::IntNegate
                | PcodeOpcode::Int2Comp
                | PcodeOpcode::BoolNegate
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt
        )
    }
}
