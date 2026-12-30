//! `CALLOTHER`s whose operands are vectors or SIMD operations.
//!
//! SLEIGH lifts most SIMD instructions to a `CALLOTHER` rather than to p-code:
//! `Rd.16B = NEON_umaxp(Rn.16B, Rm.16B, 1:1)`. The emulator's ordinary userop
//! interface passes `u64` values and loses varnode byte widths, so vector and
//! SIMD `CALLOTHER`s (including narrow 64-bit / scalar forms that share those
//! semantics) are answered here directly from the `PcodeOp` itself, reading and
//! writing whole varnodes, through [`answer_vector_userop`].

mod aarch64;
pub mod contract;
mod x86;

pub use contract::*;

use std::collections::BTreeMap;

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode};

use crate::core::Emulator;

/// Is this a `CALLOTHER` with an operand too wide for the `u64` interface?
///
/// Width rather than name: the compiler decides whether to hand an op back
/// here, and it has no userop table to resolve names with unless supplied via
/// [`is_known_vector_userop`].
pub fn is_wide_userop(op: &PcodeOp) -> bool {
    op.opcode == PcodeOpcode::CallOther
        && (op.output.as_ref().is_some_and(|v| v.size > 8) || op.inputs.iter().any(|v| v.size > 8))
}

/// Is `name` a SIMD/vector `CALLOTHER` implemented by this module?
///
/// Includes narrow forms (`pavgb`, `pavgw`, MMX 8-byte instructions, AArch64
/// `VPR64`/scalar `NEON_*` ops) so the interpreter can route them
/// through [`answer_vector_userop`] with full varnode sizes intact.
pub fn is_known_vector_userop(name: &str) -> bool {
    x86::is_known(name) || aarch64::is_known(name)
}

/// Should `op` be routed through [`answer_vector_userop`] in the interpreter?
pub fn is_vector_userop(op: &PcodeOp, userop_map: &BTreeMap<u32, String>) -> bool {
    if is_wide_userop(op) {
        return true;
    }
    op.opcode == PcodeOpcode::CallOther
        && op
            .inputs
            .first()
            .and_then(|vn| userop_map.get(&(vn.constant_val as u32)))
            .is_some_and(|name| is_known_vector_userop(name))
}

/// Answer a vector/SIMD `CALLOTHER`. Returns whether it was one this knows.
pub fn answer_vector_userop(emu: &mut Emulator, op: &PcodeOp) -> bool {
    answer_vector_userop_checked(emu, op).unwrap_or(false)
}

/// Unlike an unknown legacy userop, a recognized FP operation with an
/// unsupported environment must stop execution, not continue with stale
/// result bytes (e.g. an enabled but unimplemented FP trap).
pub(crate) fn answer_vector_userop_checked(
    emu: &mut Emulator,
    op: &PcodeOp,
) -> anyhow::Result<bool> {
    let Some(id) = op.inputs.first().map(|vn| vn.constant_val as u32) else {
        return Ok(false);
    };
    let Some(name) = emu.userop_map.get(&id).cloned() else {
        return Ok(false);
    };
    let Some(out) = op.output.clone() else {
        return Ok(false);
    };
    // The handlers number lanes from the least significant byte. Big-endian
    // AArch64 registers are reversed into that order on the way in
    // (`read_bytes`) and back on the way out (`apply_vector_write`); no other
    // big-endian userop is answered here.
    let aarch64_neon = emu.arch.name.starts_with("AARCH64") && name.starts_with("NEON_");
    if emu.arch.endian != crate::arch::Endianness::Little && !aarch64_neon {
        return Ok(false);
    }

    if let Some(result) = x86::answer_packed_fp(emu, &name, op, &out) {
        return result.map(|()| true);
    }
    if name.starts_with("NEON_") {
        Ok(aarch64::answer(emu, &name, op, &out))
    } else {
        x86::refuse_unmodelled_flush_mode(emu, &name, op)?;
        x86::answer(emu, &name, op, &out)
    }
}

pub(super) fn read_bytes(
    emu: &mut Emulator,
    op: &PcodeOp,
    index: usize,
) -> anyhow::Result<Vec<u8>> {
    let vn = op
        .inputs
        .get(index)
        .ok_or_else(|| anyhow::anyhow!("userop input {index} missing"))?;
    if vn.is_constant {
        let mut out = vec![0u8; vn.size as usize];
        for (slot, byte) in out.iter_mut().zip((vn.constant_val as u64).to_le_bytes()) {
            *slot = byte;
        }
        return Ok(out);
    }
    let mut value = emu
        .state
        .read_space(vn.space_id, vn.offset, vn.size as usize)?;
    if emu.arch.endian == crate::arch::Endianness::Big {
        value.reverse();
    }
    Ok(value)
}

pub(super) fn read_input_bytes(
    emu: &mut Emulator,
    op: &PcodeOp,
    index: usize,
) -> anyhow::Result<Option<Vec<u8>>> {
    if index >= op.inputs.len() {
        return Ok(None);
    }
    read_bytes(emu, op, index).map(Some)
}

pub(super) fn read_const_u64(op: &PcodeOp, index: usize) -> Option<u64> {
    let vn = op.inputs.get(index).filter(|vn| vn.is_constant)?;
    let bits = vn.size.saturating_mul(8);
    let raw = vn.constant_val as u64;
    if bits == 0 || bits >= 64 {
        Some(raw)
    } else {
        Some(raw & ((1u64 << bits) - 1))
    }
}

pub(super) fn read_u64_le(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = bytes.len().min(8);
    buf[..n].copy_from_slice(&bytes[..n]);
    u64::from_le_bytes(buf)
}

pub(super) fn read_elem_u64(v: &[u8], idx: usize, esize: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf[..esize].copy_from_slice(&v[idx * esize..(idx + 1) * esize]);
    u64::from_le_bytes(buf)
}

pub(super) fn sign_extend_esize(val: u64, esize: usize) -> i64 {
    let bits = esize * 8;
    if bits >= 64 {
        val as i64
    } else {
        let shift = 64 - bits;
        ((val << shift) as i64) >> shift
    }
}

pub(super) fn write_elem_u64(out: &mut [u8], idx: usize, esize: usize, val: u64) {
    out[idx * esize..(idx + 1) * esize].copy_from_slice(&val.to_le_bytes()[..esize]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode_ir::ir::Varnode;

    fn callother_op(userop_id: u32, inputs: Vec<Varnode>, output: Varnode) -> PcodeOp {
        let mut all_inputs = vec![Varnode {
            space_id: 0,
            offset: userop_id as u64,
            size: 4,
            is_constant: true,
            constant_val: userop_id as i64,
        }];
        all_inputs.extend(inputs);
        PcodeOp {
            opcode: PcodeOpcode::CallOther,
            inputs: all_inputs,
            output: Some(output),
            address: 0,
            seq_num: 0,
            asm_mnemonic: None,
        }
    }

    #[test]
    fn x86_vector_userop_propagates_memory_read_fault_and_rejects_short_arity() {
        let mut emu = crate::core::tests::fixture_emulator();
        emu.state.enforce_page_faults = true;
        let ram = emu.state.spaces_layout.ram;
        let reg = emu.state.spaces_layout.register;
        let (_, xmm0_off, _) = *emu.register_map.get("XMM0").expect("XMM0");

        let divps_id = *emu
            .userop_map
            .iter()
            .find(|(_, name)| name.as_str() == "divps")
            .expect("divps userop")
            .0;
        let pmovzxwd_id = *emu
            .userop_map
            .iter()
            .find(|(_, name)| name.as_str() == "pmovzxwd")
            .expect("pmovzxwd userop")
            .0;

        let xmm0 = Varnode {
            space_id: reg,
            offset: xmm0_off,
            size: 16,
            is_constant: false,
            constant_val: 0,
        };
        let unmapped_m128 = Varnode {
            space_id: ram,
            offset: 0x0000_0030_7ce8_6557,
            size: 16,
            is_constant: false,
            constant_val: 0,
        };
        let unmapped_m64 = Varnode {
            size: 8,
            ..unmapped_m128.clone()
        };

        let divps_fault = callother_op(divps_id, vec![xmm0.clone(), unmapped_m128], xmm0.clone());
        let err = answer_vector_userop_checked(&mut emu, &divps_fault)
            .expect_err("unmapped m128 must propagate as a fault, not Ok(false)");
        let msg = format!("{err:#}").to_ascii_lowercase();
        assert!(
            msg.contains("fault") || msg.contains("mapped"),
            "unexpected error for unmapped divps source: {msg}"
        );

        let pmov_fault = callother_op(pmovzxwd_id, vec![xmm0.clone(), unmapped_m64], xmm0.clone());
        let err = answer_vector_userop_checked(&mut emu, &pmov_fault)
            .expect_err("unmapped m64 must propagate as a fault, not Ok(false)");
        let msg = format!("{err:#}").to_ascii_lowercase();
        assert!(
            msg.contains("fault") || msg.contains("mapped"),
            "unexpected error for unmapped pmovzxwd source: {msg}"
        );

        // Missing operand index is still a shape mismatch (Ok(false)), not a fault.
        let short_divps = callother_op(divps_id, vec![xmm0.clone()], xmm0);
        assert!(
            !answer_vector_userop_checked(&mut emu, &short_divps)
                .expect("short arity must not fault")
        );
    }
}
