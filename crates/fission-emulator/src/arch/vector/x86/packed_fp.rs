//! Packed VEX FP userops whose SLEIGH signatures expose both full operands.
//! EVEX forms are deliberately not admitted here: their masks and embedded
//! rounding/SAE are not operands of the arithmetic CALLOTHER.
use anyhow::{Result, ensure};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

use super::super::{
    UpperBitsPolicy, VectorIsa, apply_vector_write, read_bytes, read_elem_u64, write_elem_u64,
};
use crate::core::Emulator;
use crate::float_ops::FloatBinOp;
use crate::fp_environment::{FpEnvironment, FpRegisters};
use crate::softfloat::{self, Format};

fn descriptor(name: &str) -> Option<(&'static str, Format, usize, FloatBinOp)> {
    Some(match name {
        "vsubps_avx" => ("vsubps_avx", Format::Single, 4, FloatBinOp::Sub),
        "vsubpd_avx" => ("vsubpd_avx", Format::Double, 8, FloatBinOp::Sub),
        "vdivps_avx" => ("vdivps_avx", Format::Single, 4, FloatBinOp::Div),
        "vdivpd_avx" => ("vdivpd_avx", Format::Double, 8, FloatBinOp::Div),
        _ => return None,
    })
}

pub(in crate::arch::vector) fn shape(name: &str) -> Option<(&'static str, &'static [usize])> {
    let (name, _, _, _) = descriptor(name)?;
    Some((name, &[16, 32]))
}

pub(in crate::arch::vector) fn answer(
    emu: &mut Emulator,
    name: &str,
    op: &PcodeOp,
    out: &Varnode,
) -> Option<Result<()>> {
    let (_, fmt, lane_bytes, operation) = descriptor(name)?;
    Some((|| {
        ensure!(
            emu.arch.name.starts_with("x86:"),
            "packed VEX FP requires x86"
        );
        ensure!(
            op.opcode == PcodeOpcode::CallOther
                && op.inputs.len() == 3
                && op.inputs[0].is_constant
                && matches!(out.size, 16 | 32)
                && op.inputs[1].size == out.size
                && op.inputs[2].size == out.size
                && !out.is_constant
                && (out.space_id == emu.state.spaces_layout.unique
                    || emu.state.spaces_layout.is_register(out.space_id)),
            "invalid packed VEX FP signature"
        );
        ensure!(
            !matches!(emu.shadow_mode, crate::observe::ShadowMode::Symbolic),
            "symbolic packed VEX FP not implemented"
        );
        let mxcsr = emu.read_register_u64("MXCSR")?;
        let env = FpEnvironment::new(FpRegisters::Mxcsr, mxcsr, mxcsr)?;
        let a = read_bytes(emu, op, 1)?;
        let b = read_bytes(emu, op, 2)?;
        let mut result = vec![0; out.size as usize];
        let mut ctx = env.context();
        for lane in 0..result.len() / lane_bytes {
            let lhs = u128::from(read_elem_u64(&a, lane, lane_bytes));
            let rhs = u128::from(read_elem_u64(&b, lane, lane_bytes));
            // A denormal input does not always raise DE: e.g. division
            // by zero takes precedence. Do not invent exception priority.
            // Under DAZ the operand is a zero and raises nothing.
            ensure!(
                !env.raises_denormal_operand(lane_bytes as u32, lhs)
                    && !env.raises_denormal_operand(lane_bytes as u32, rhs),
                "packed VEX FP denormal-operand exception priority not implemented"
            );
            let (lhs, rhs) = (
                env.flush_input(lane_bytes as u32, lhs),
                env.flush_input(lane_bytes as u32, rhs),
            );
            let bits = softfloat::binop_with_context(
                operation,
                fmt,
                emu.arch.nan_policy,
                emu.arch.default_nan,
                lhs,
                rhs,
                &mut ctx,
            )
            .ok_or_else(|| anyhow::anyhow!("unsupported packed VEX FP operation"))?;
            let bits = env.flush_result(lane_bytes as u32, bits, &mut ctx.flags)?;
            write_elem_u64(&mut result, lane, lane_bytes, bits as u64);
        }
        // All lanes contribute sticky flags before any result write. In
        // particular, an unmasked exception in the last lane cannot leave
        // an earlier lane committed or let SLEIGH zero the upper register.
        let status = env.finish(ctx.flags, false)?;
        apply_vector_write(
            emu,
            out,
            &result,
            VectorIsa::X86,
            UpperBitsPolicy::PreserveUpper,
        )?;
        if status != mxcsr {
            emu.write_register_u64("MXCSR", status)?;
        }
        Ok(())
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_explicit_vex_packed_geometries() {
        for name in ["vsubps_avx", "vsubpd_avx", "vdivps_avx", "vdivpd_avx"] {
            assert_eq!(shape(name), Some((name, &[16, 32][..])));
        }
        assert!(shape("vdivps_avx512vl").is_none());
        assert!(shape("vsubpd_avx512f").is_none());
        assert!(shape("vsubss_avx").is_none());
    }
}
