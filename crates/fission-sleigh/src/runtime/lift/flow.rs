//! Where control goes from a lifted instruction, and which of the addresses a
//! lift failed at are not code.
//!
//! The decode worklist follows every fall-through, so it walks off a call
//! that never returns into whatever follows: a literal pool, padding, the
//! next function. A failure there is no missing instruction.

use super::jump_table::{const_value, eval_const_expr};
use super::*;
use fission_pcode_ir::space::{is_register_space_id, RUST_SLEIGH_UNIQUE_SPACE_ID};
use std::collections::HashMap;

/// The fall-through and the direct branch target of the instruction whose
/// p-code is `ops` and whose fall-through address is `fallthrough`. Indirect
/// targets are the caller's to add.
pub(super) fn instruction_successors(
    ops: &[PcodeOp],
    fallthrough: u64,
) -> (Option<u64>, Option<u64>) {
    let last = ops.last();
    let target = last.and_then(direct_pcode_branch_target);
    let exits = || instruction_cbranch_exits_to_fallthrough(ops, fallthrough);
    match last.map(|op| op.opcode) {
        Some(PcodeOpcode::Branch) => (exits().then_some(fallthrough), target),
        Some(PcodeOpcode::CBranch) => (Some(fallthrough), target),
        Some(PcodeOpcode::Return | PcodeOpcode::BranchInd) => {
            (exits().then_some(fallthrough), None)
        }
        _ => (Some(fallthrough), None),
    }
}

/// Whether the instruction at `address` is an unconditional call that never
/// returns, so that nothing falls through it.
pub(super) fn call_never_returns(
    address: u64,
    ops: &[PcodeOp],
    memory_context: &DecodeMemoryContext,
) -> bool {
    let Some(last) = ops.last() else {
        return false;
    };
    if !matches!(last.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
        || ops.iter().any(|op| op.opcode == PcodeOpcode::CBranch)
    {
        return false;
    }
    memory_context.noreturn_callsites.contains(&address)
        || (last.opcode == PcodeOpcode::Call
            && last.inputs.first().is_some_and(|target| {
                !target.is_constant
                    && target.space_id != 0
                    && memory_context
                        .noreturn_targets
                        .binary_search(&target.offset)
                        .is_ok()
            }))
}

/// The `(address, length)` ranges one instruction reads at fixed addresses:
/// a literal pool entry, a table, a pointer slot.
pub(super) fn fixed_address_reads(ops: &[PcodeOp]) -> Vec<(u64, u64)> {
    let mut defs = HashMap::<Varnode, &PcodeOp>::new();
    let mut reads = Vec::new();
    for op in ops {
        // The first input of a direct transfer names code, not data.
        let skip = usize::from(matches!(
            op.opcode,
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
        ));
        for input in op.inputs.iter().skip(skip) {
            if !input.is_constant
                && input.space_id != 0
                && input.space_id != RUST_SLEIGH_UNIQUE_SPACE_ID
                && !is_register_space_id(input.space_id)
            {
                reads.push((input.offset, u64::from(input.size)));
            }
        }
        if op.opcode == PcodeOpcode::Load {
            let pointer = op.inputs.get(1);
            let at =
                pointer.and_then(|vn| const_value(vn).or_else(|| eval_const_expr(vn, &defs, 0)));
            if let (Some(at), Some(output)) = (at, &op.output) {
                reads.push((at, u64::from(output.size)));
            }
        }
        if let Some(output) = &op.output {
            defs.insert(output.clone(), op);
        }
    }
    reads
}
