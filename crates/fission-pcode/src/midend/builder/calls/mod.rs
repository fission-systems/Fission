//! Call argument, result, and ABI carrier recovery.

pub(super) use super::*;

pub(in crate::midend::builder) mod call_recovery;
pub(super) mod stack_address_sight;

/// The stack frame the direct callee of call `op` proves from its own body:
/// the stack pointer it returns with and how far above its entry it reaches.
/// The one place the builder reads a callee's stack effect, for the walks
/// that need it (`stack_address_sight` and the stack-pointer coordinate walk
/// in `entry_analysis`).
pub(super) fn callee_stack_frame_of_call(
    type_context: Option<&PreviewTypeContext>,
    op: &PcodeOp,
    numbering: fission_pcode_ir::space::PcodeSpaceNumbering,
) -> Option<fission_midend_core::ir::NirCalleeStackFrame> {
    if op.opcode != PcodeOpcode::Call {
        return None;
    }
    let target = branch_target_address(op.inputs.first()?, numbering)?;
    type_context?.callee_stack_frames.get(&target).copied()
}

/// What the stack pointer does between a call's callee entry and the return,
/// as the callee's own body proves it: the bytes it moves up, the return
/// address included (Ghidra's `extrapop`), and `None` when its returns
/// disagree. Any other callee (an import, an indirect target, a body not
/// decoded) is `None`: the cspec's default prototype is a default, not a
/// fact about the callee. Under `x86gcc.cspec` its `extrapop` is the return
/// address alone, yet an i386 SysV callee returning an aggregate in memory
/// pops the hidden pointer (`div` through the PLT ends in `ret 4`). Read by
/// `stack_address_sight` and the stack-pointer coordinate walk in
/// `entry_analysis`, which keeps the old reading in a function where a call
/// this proves nothing for reaches a stack-pointer read.
pub(super) fn callee_return_stack_delta(
    type_context: Option<&PreviewTypeContext>,
    op: &PcodeOp,
    numbering: fission_pcode_ir::space::PcodeSpaceNumbering,
) -> Option<i64> {
    callee_stack_frame_of_call(type_context, op, numbering)?.return_stack_delta
}
