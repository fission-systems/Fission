//! A translation block: the guest instructions, lifted to p-code, that run
//! as one unit, and the per-instruction facts the interpreter needs about
//! them.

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

/// Convert SLEIGH relative BRANCH/CBRANCH destinations to absolute flat indices.
///
/// In lifted p-code, a constant branch target is an offset **relative to the
/// current op** within the instruction (e.g. TZCNT loop: `CBranch +5` from the
/// LSB test, `Branch -6` back to the loop head). Adding only `base` (instruction
/// start in the flat stream) treats the constant as absolute-within-insn and
/// breaks backward loops: `-6 as usize` becomes a huge out-of-range index and
/// the block falls through, so `tzcnt` never iterates and size-class recovery
/// livelocks (static CRT stop_pc `0x10035A3`).
/// `insn_op_count` is the number of p-code ops in the *single guest
/// instruction* `op` belongs to (before flattening into the TB-wide `flat`
/// vec) -- used to validate a candidate relative delta, not to bound the
/// search.
///
pub(crate) fn remap_relative_branches(
    op: &mut PcodeOp,
    base: usize,
    local_index: usize,
    insn_op_count: usize,
) {
    match op.opcode {
        PcodeOpcode::Branch | PcodeOpcode::CBranch => {
            if let Some(dest) = op.inputs.first_mut() {
                // Two encodings of a branch destination reach here:
                // 1. An already-resolved absolute guest address (the common
                //    case -- normal cross-instruction jumps/calls).
                // 2. A relative delta, from SLEIGH's own intra-instruction
                //    control flow (loop/skip constructs within one
                //    instruction's semantic template, e.g. TZCNT's bit-scan
                //    loop) -- always small in magnitude, since it can only
                //    ever address an op within the *same* instruction.
                //
                // Ghidra's own decompiler-facing lifter tags relative deltas
                // with space_id==0 (constant space) and is_constant==true,
                // but this emulator's own SLEIGH decode path does not draw
                // that distinction the same way -- confirmed empirically
                // (real static-binary fixture, `space_id`/`is_constant` were
                // identical for both an absolute target and a relative -1/-2
                // delta; the raw delta value showed up in `offset`, not
                // `constant_val`). Rather than guess a magic-number
                // threshold, validate against the one invariant that's
                // actually true of every relative delta: it must land
                // *inside this same instruction's own op range* when added
                // to `local_index`. A real guest address essentially never
                // satisfies that by coincidence (every loaded binary in
                // practice starts well above the highest plausible
                // instruction op count).
                let raw = if dest.offset != 0 {
                    dest.offset as u32
                } else {
                    dest.constant_val as u32
                };
                let delta = i32::from_le_bytes(raw.to_le_bytes());
                let candidate = local_index as i64 + delta as i64;
                // One past the last op is a target too: SLEIGH's `goto <end>`
                // with the label after the final statement. `cmpxchg`'s
                // failing path is one; left unresolved, its delta read as a
                // flat op index and the block jumped back into an earlier
                // op, so a failed compare-exchange went on to store.
                let is_relative = delta != 0
                    && candidate >= 0
                    && (candidate as usize) <= insn_op_count
                    && candidate as usize != local_index;
                if is_relative {
                    // Downstream (this file's Branch/CBranch codegen) reads
                    // `constant_val` as a flat TB op index precisely when
                    // `space_id == 0 || is_constant` -- mark this resolved
                    // the same way, or it falls into the "absolute guest
                    // address" branch and treats the flat index as a real
                    // address instead.
                    let abs = base as i128 + candidate as i128;
                    dest.constant_val = abs as i64;
                    dest.is_constant = true;
                }
            }
        }
        _ => {}
    }
}
