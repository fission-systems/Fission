//! A translation block: the guest instructions, lifted to p-code, that run
//! as one unit, and the per-instruction facts the interpreter needs about
//! them.

use anyhow::{Result, ensure};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

/// One guest instruction already lifted to P-Code.
#[derive(Clone, Debug)]
pub struct GuestInsn {
    pub pc: u64,
    pub len: u32,
    pub ops: Vec<PcodeOp>,
}

/// Whether an instruction's p-code can raise a guest page fault: it loads,
/// stores, names memory directly by varnode, or calls out (a userop such as
/// AArch64 `DC ZVA` writes memory): the instructions a fault must leave
/// un-retired, so their register writes are checkpointed first.
pub(crate) fn insn_may_fault(ops: &[PcodeOp], register_space: u64, unique_space: u64) -> bool {
    let memory = |vn: &Varnode| {
        !vn.is_constant
            && vn.space_id != 0
            && vn.space_id != register_space
            && vn.space_id != unique_space
    };
    ops.iter().any(|op| {
        matches!(
            op.opcode,
            PcodeOpcode::Load | PcodeOpcode::Store | PcodeOpcode::CallOther
        ) || op.output.iter().any(memory)
            || op
                .inputs
                .iter()
                // A branch or call names its target by a RAM varnode; that
                // is an address, not an access.
                .skip(usize::from(matches!(
                    op.opcode,
                    PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
                )))
                .any(memory)
    })
}

/// The registers an instruction's p-code writes, as (offset, size) in
/// eight-byte pieces, deduplicated in first-write order.
pub(crate) fn insn_register_writes(ops: &[PcodeOp], register_space: u64) -> Vec<(u64, u32)> {
    let mut out: Vec<(u64, u32)> = Vec::new();
    for vn in ops.iter().filter_map(|op| op.output.as_ref()) {
        if vn.is_constant || vn.space_id != register_space {
            continue;
        }
        let mut offset = vn.offset;
        let end = vn.offset + u64::from(vn.size);
        while offset < end {
            let piece = ((end - offset).min(8)) as u32;
            if !out.contains(&(offset, piece)) {
                out.push((offset, piece));
            }
            offset += u64::from(piece);
        }
    }
    out
}

/// Resolve a BRANCH or CBRANCH inside one instruction to an index in the
/// block's flat list of ops.
///
/// P-code says which kind of destination it has. A constant is a distance in
/// ops from the branch, which SLEIGH uses for loops and skips within one
/// instruction (`tzcnt` loops back, `cmpxchg` skips its store). Anything else
/// is a guest address, whatever its value, and stays as it is.
///
/// The op sits at `local_index` of an instruction of `insn_op_count` ops that
/// starts at `base` in the flat list. One past the last op is a destination
/// too: `goto <end>` with the label after the final statement.
pub(crate) fn remap_relative_branches(
    op: &mut PcodeOp,
    base: usize,
    local_index: usize,
    insn_op_count: usize,
) -> Result<()> {
    if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
        return Ok(());
    }
    let Some(dest) = op.inputs.first_mut() else {
        return Ok(());
    };
    if !dest.is_constant && dest.space_id != 0 {
        return Ok(());
    }
    let delta = dest.constant_val;
    let target = (local_index as i64).saturating_add(delta);
    ensure!(
        (0..=insn_op_count as i64).contains(&target),
        "interpreter: the branch at 0x{:X} goes {delta} p-code ops, outside its instruction",
        op.address
    );
    // The evaluator reads the index of a constant destination from here.
    dest.constant_val = base as i64 + target;
    dest.is_constant = true;
    Ok(())
}
