//! Universal (ISA-independent) SLEIGH user-operation semantics.
//!
//! Covers ADR 0036 [`ExtendedOp`] (`lane_*`, `carryless_multiply`), integral
//! rounding ops (`rounds_to_integral`), and architectural-state writers that
//! must remain observable without clobbering ABI registers.

use fission_midend_core::ir::NirType;
use fission_midend_core::rounds_to_integral;
use fission_pcode_ir::ExtendedOp;

use super::super::pieces::coerce_float_operand;
use super::super::storage::{float_type, uint_type};
use super::{UseropLowerCtx, UseropOutcome};

/// `ValueUserOp` names that update architectural configuration registers and
/// therefore stay observable even if their explicit output register is dead.
pub(super) fn is_arch_state_write_userop(name: &str) -> bool {
    matches!(name, "vsetvl" | "vsetvl_vtype")
}

/// Lower ISA-independent extended/rounding userops into typed intrinsic calls.
pub(super) fn lower_universal_userop(ctx: &UseropLowerCtx<'_>) -> UseropOutcome {
    if ExtendedOp::from_name(ctx.target).is_some() {
        let ty = ctx
            .op
            .output
            .as_ref()
            .map_or(NirType::Unknown, |out| uint_type(out.size));
        return UseropOutcome::TypedCall {
            target: ctx.target.to_string(),
            args: ctx.args.to_vec(),
            ty,
        };
    }

    if rounds_to_integral(ctx.target) {
        let mut args = ctx.args.to_vec();
        if let (Some(first), Some(vn)) = (
            args.first_mut(),
            ctx.op.inputs.first().and(ctx.op.inputs.get(1)),
        ) {
            *first = coerce_float_operand(first.clone(), vn);
        }
        let ty = ctx
            .op
            .output
            .as_ref()
            .map_or(NirType::Unknown, |out| float_type(out.size));
        return UseropOutcome::TypedCall {
            target: ctx.target.to_string(),
            args,
            ty,
        };
    }

    UseropOutcome::Pass
}
