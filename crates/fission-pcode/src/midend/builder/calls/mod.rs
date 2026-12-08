//! Call argument, result, and ABI carrier recovery.

pub(super) use super::*;

mod call_recovery;
pub(super) mod stack_address_sight;

/// The stack frame the direct callee of call `op` proves from its own body:
/// the stack pointer it returns with and how far above its entry it reaches.
/// The one place the builder reads a callee's stack effect, for the walks
/// that need it (`stack_address_sight` and the stack-pointer coordinate walk
/// in `entry_analysis`).
pub(super) fn callee_stack_frame_of_call(
    type_context: Option<&PreviewTypeContext>,
    op: &PcodeOp,
) -> Option<fission_midend_core::ir::NirCalleeStackFrame> {
    if op.opcode != PcodeOpcode::Call {
        return None;
    }
    let target = branch_target_address(op.inputs.first()?)?;
    type_context?.callee_stack_frames.get(&target).copied()
}
