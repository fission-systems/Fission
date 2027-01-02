//! Processor-family user-operation semantics dispatched by SLEIGH family.
//!
//! To extend support for a new SLEIGH specification family:
//! add a `match` arm keyed on [`fission_pcode_ir::language_family`] in
//! [`lower_family_userop`] (and, when pure or float-producing, in
//! [`is_pure_family_userop`] / [`family_userop_produces_float`]).

use fission_midend_core::ir::NirType;
use fission_midend_core::vector::{LaneType, VectorType};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr};
use fission_pcode_ir::PcodeOpcode;

use super::super::pieces::coerce_float_operand;
use super::super::storage::{float_type, uint_type};
use super::{UseropLowerCtx, UseropOutcome};

/// Whether a family-specific userop is pure (demand-driven, non-call-barrier).
pub(super) fn is_pure_family_userop(family: &str, name: &str) -> bool {
    match family {
        "Hexagon" => matches!(name, "min" | "minu"),
        "AARCH64" => matches!(name, "NEON_fpmuladd" | "NEON_fpmulsub"),
        "x86" => x86_packed_fp_spec(name).is_some(),
        _ => false,
    }
}

/// Whether a family-specific userop produces an IEEE floating-point scalar.
pub(super) fn family_userop_produces_float(family: &str, name: &str) -> bool {
    matches!(
        (family, name),
        ("AARCH64", "NEON_fpmuladd" | "NEON_fpmulsub")
    )
}

/// Dispatch processor-family userop lowering rules.
pub(super) fn lower_family_userop(ctx: &UseropLowerCtx<'_>) -> UseropOutcome {
    let _ = ctx.pointer_size;
    match ctx.language_family {
        "Hexagon" => lower_hexagon(ctx),
        "AARCH64" => lower_aarch64(ctx),
        "x86" => lower_x86(ctx),
        _ => UseropOutcome::Pass,
    }
}

fn lower_hexagon(ctx: &UseropLowerCtx<'_>) -> UseropOutcome {
    if !matches!(ctx.target, "min" | "minu") || ctx.args.len() != 2 {
        return UseropOutcome::Pass;
    }
    let Some(out) = ctx.op.output.as_ref().filter(|o| matches!(o.size, 4 | 8)) else {
        return UseropOutcome::Pass;
    };
    let compare = if ctx.target == "minu" {
        PreHirBinaryOp::Lt
    } else {
        PreHirBinaryOp::SLt
    };
    let cond = PreHirExpr::Binary {
        op: compare,
        lhs: Box::new(ctx.args[0].clone()),
        rhs: Box::new(ctx.args[1].clone()),
        ty: NirType::Bool,
    };
    UseropOutcome::Expr(PreHirExpr::Select {
        cond: Box::new(cond),
        then_expr: Box::new(ctx.args[0].clone()),
        else_expr: Box::new(ctx.args[1].clone()),
        ty: uint_type(out.size),
    })
}

fn lower_aarch64(ctx: &UseropLowerCtx<'_>) -> UseropOutcome {
    if !matches!(ctx.target, "NEON_fpmuladd" | "NEON_fpmulsub") || ctx.args.len() != 3 {
        return UseropOutcome::Pass;
    }
    let Some(out) = ctx
        .op
        .output
        .as_ref()
        .filter(|o| matches!(o.size, 2 | 4 | 8))
    else {
        return UseropOutcome::Pass;
    };
    let coerce_arg = |idx: usize| -> PreHirExpr {
        let arg = ctx.args[idx].clone();
        match ctx.op.inputs.get(idx + 1) {
            Some(vn) if ctx.op.inputs.len() == 4 => coerce_float_operand(arg, vn),
            _ => arg,
        }
    };
    let a = coerce_arg(0);
    let b = coerce_arg(1);
    let c = coerce_arg(2);
    let ty = float_type(out.size);
    let outer_op = if ctx.target == "NEON_fpmulsub" {
        PreHirBinaryOp::Sub
    } else {
        PreHirBinaryOp::Add
    };
    let prod = PreHirExpr::Binary {
        op: PreHirBinaryOp::Mul,
        lhs: Box::new(b),
        rhs: Box::new(c),
        ty: ty.clone(),
    };
    UseropOutcome::Expr(PreHirExpr::Binary {
        op: outer_op,
        lhs: Box::new(a),
        rhs: Box::new(prod),
        ty,
    })
}

fn x86_packed_fp_spec(name: &str) -> Option<(LaneType, bool)> {
    match name {
        "vdivps_avx" | "vsubps_avx" => Some((LaneType::F32, false)),
        "vdivpd_avx" | "vsubpd_avx" => Some((LaneType::F64, false)),
        "vaddps_avx512vl" | "vsubps_avx512vl" | "vmulps_avx512vl" | "vdivps_avx512vl" => {
            Some((LaneType::F32, false))
        }
        "vaddpd_avx512vl" | "vsubpd_avx512vl" | "vmulpd_avx512vl" | "vdivpd_avx512vl" => {
            Some((LaneType::F64, false))
        }
        "vaddps_avx512f" | "vsubps_avx512f" | "vmulps_avx512f" | "vdivps_avx512f" => {
            Some((LaneType::F32, true))
        }
        "vaddpd_avx512f" | "vsubpd_avx512f" | "vmulpd_avx512f" | "vdivpd_avx512f" => {
            Some((LaneType::F64, true))
        }
        _ => None,
    }
}

fn lower_x86(ctx: &UseropLowerCtx<'_>) -> UseropOutcome {
    if !ctx.language_id.is_some_and(|id| id.starts_with("x86:LE:"))
        || ctx.op.opcode != PcodeOpcode::CallOther
    {
        return UseropOutcome::Pass;
    }
    let Some((lane, zmm_only)) = x86_packed_fp_spec(ctx.target) else {
        return UseropOutcome::Pass;
    };
    let [id, a, b] = ctx.op.inputs.as_slice() else {
        return UseropOutcome::Pass;
    };
    if !id.is_constant || ctx.args.len() != 2 {
        return UseropOutcome::Pass;
    }
    let Some(out) = ctx.op.output.as_ref() else {
        return UseropOutcome::Pass;
    };
    if a.size != out.size || b.size != out.size {
        return UseropOutcome::Pass;
    }
    if !matches!((zmm_only, out.size), (false, 16 | 32) | (true, 64)) {
        return UseropOutcome::Pass;
    }
    let Some(lanes) = u8::try_from(out.size as usize / lane.bytes()).ok() else {
        return UseropOutcome::Pass;
    };
    let Some(vec_ty) = VectorType::new(lane, lanes) else {
        return UseropOutcome::Pass;
    };
    UseropOutcome::TypedCall {
        target: ctx.target.to_string(),
        args: ctx.args.to_vec(),
        ty: NirType::Vector(vec_ty),
    }
}
