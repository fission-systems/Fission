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
) -> Option<fission_midend_core::ir::NirCalleeStackFrame> {
    if op.opcode != PcodeOpcode::Call {
        return None;
    }
    let target = branch_target_address(op.inputs.first()?)?;
    type_context?.callee_stack_frames.get(&target).copied()
}

/// What the stack pointer does between a call's callee entry and the return:
/// the bytes it moves up, the return address included (Ghidra's `extrapop`).
/// The one rule for "how a call moves the stack pointer", read by
/// `stack_address_sight` and by the stack-pointer coordinate walk in
/// `entry_analysis`.
///
/// A callee whose body is analyzed answers for itself, `None` when its
/// returns disagree. Any other callee (an import, an indirect target, a body
/// not decoded) is taken to follow the default prototype the cspec names,
/// whose `extrapop` is the return address alone for `x86gcc.cspec`'s
/// `__cdecl` and unknown for `x86win.cspec`'s `__stdcall`.
pub(super) fn callee_return_stack_delta(
    type_context: Option<&PreviewTypeContext>,
    options: &MlilPreviewOptions,
    op: &PcodeOp,
) -> Option<i64> {
    match callee_stack_frame_of_call(type_context, op) {
        Some(frame) => frame.return_stack_delta,
        None => options.cspec_extrapop,
    }
}
