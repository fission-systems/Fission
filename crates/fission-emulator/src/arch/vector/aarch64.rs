//! AArch64 NEON / AdvSIMD `CALLOTHER` vector and scalar userops.

use fission_pcode_ir::ir::{PcodeOp, Varnode};

use super::contract::{UpperBitsPolicy, VectorIsa, apply_vector_write};
use super::{read_bytes, read_const_u64, read_elem_u64, sign_extend_esize, write_elem_u64};
use crate::core::Emulator;
use crate::softfloat::{self, Format};

pub(super) fn is_known(name: &str) -> bool {
    matches!(
        name,
        "NEON_umaxp"
            | "NEON_uminp"
            | "NEON_smaxp"
            | "NEON_sminp"
            | "NEON_ext"
            | "NEON_fmin"
            | "NEON_fmax"
            | "NEON_fminnm"
            | "NEON_fmaxnm"
            | "NEON_fpmuladd"
            | "NEON_fpmulsub"
            | "NEON_scvtf"
            | "NEON_ucvtf"
            | "NEON_sqadd"
            | "NEON_uqadd"
            | "NEON_sqsub"
            | "NEON_uqsub"
            | "NEON_sqxtn"
            | "NEON_uqxtn"
            | "NEON_sqxtun"
            | "NEON_sqxtn2"
            | "NEON_uqxtn2"
            | "NEON_sqxtun2"
            | "NEON_sshl"
            | "NEON_ushl"
            | "NEON_urshr"
            | "NEON_srshr"
            | "NEON_rshrn"
            | "NEON_rshrn2"
            | "NEON_sqrdmulh"
            | "NEON_sqdmulh"
            | "NEON_saba"
            | "NEON_uaba"
            | "NEON_uabd"
            | "NEON_sabd"
            | "NEON_uaddlv"
            | "NEON_saddlv"
            | "NEON_rev64"
            | "NEON_rev32"
            | "NEON_rev16"
            | "NEON_fmov"
            | "NEON_fcvtxn"
            | "NEON_bfcvt"
            | "NEON_bfcvtn"
            | "NEON_fjcvtzs"
    )
}

pub(super) fn answer(emu: &mut Emulator, name: &str, op: &PcodeOp, out: &Varnode) -> bool {
    let nargs = op.inputs.len().saturating_sub(1);
    match name {
        "NEON_umaxp" => pairwise_op(emu, op, out, Pairwise::UnsignedMax),
        "NEON_uminp" => pairwise_op(emu, op, out, Pairwise::UnsignedMin),
        "NEON_smaxp" => pairwise_op(emu, op, out, Pairwise::SignedMax),
        "NEON_sminp" => pairwise_op(emu, op, out, Pairwise::SignedMin),
        "NEON_ext" => {
            let Some(index) = op
                .inputs
                .get(3)
                .filter(|vn| vn.is_constant && vn.constant_val >= 0)
                .and_then(|vn| usize::try_from(vn.constant_val).ok())
            else {
                return false;
            };
            let (Ok(a), Ok(b)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            let Some(result) = extract_bytes(&a, &b, index) else {
                return false;
            };
            if result.len() != out.size as usize {
                return false;
            }
            write_neon_result(emu, out, &result)
        }
        "NEON_fmin" | "NEON_fmax" | "NEON_fminnm" | "NEON_fmaxnm" => {
            let (Ok(a), Ok(b)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            let esize = if nargs == 2 {
                out.size as usize
            } else {
                let Some(e) = read_const_u64(op, 3) else {
                    return false;
                };
                e as usize
            };
            let is_max = name.contains("max");
            let is_nm = name.ends_with("nm");
            neon_fp_minmax(&a, &b, esize, is_max, is_nm)
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_fpmuladd" | "NEON_fpmulsub" => {
            let negate_op1 = name == "NEON_fpmulsub";
            let (Ok(acc), Ok(op1), Ok(op2)) = (
                read_bytes(emu, op, 1),
                read_bytes(emu, op, 2),
                read_bytes(emu, op, 3),
            ) else {
                return false;
            };
            let esize = match nargs {
                3 => out.size as usize,
                4 => {
                    let Some(e) = read_const_u64(op, 4) else {
                        return false;
                    };
                    e as usize
                }
                _ => return false,
            };
            neon_fp_muladd(&acc, &op1, &op2, esize, negate_op1)
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_scvtf" => answer_scvtf(emu, op, out, nargs),
        "NEON_ucvtf" => answer_ucvtf(emu, op, out, nargs),
        "NEON_fmov" => answer_fmov(emu, op, out),
        "NEON_fcvtxn" => answer_fcvtxn(emu, op, out),
        "NEON_bfcvt" => answer_bfcvt(emu, op, out),
        "NEON_bfcvtn" => answer_bfcvtn(emu, op, out),
        "NEON_fjcvtzs" => answer_fjcvtzs(emu, op, out),
        "NEON_sqadd" | "NEON_uqadd" | "NEON_sqsub" | "NEON_uqsub" => {
            let (Ok(a), Ok(b)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            let esize = if nargs == 2 {
                out.size as usize
            } else {
                let Some(e) = read_const_u64(op, 3) else {
                    return false;
                };
                e as usize
            };
            let signed = name.contains("sq");
            let is_sub = name.ends_with("sub");
            neon_sat_add_sub(&a, &b, esize, signed, is_sub)
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_sqxtn" | "NEON_uqxtn" | "NEON_sqxtun" | "NEON_sqxtn2" | "NEON_uqxtn2"
        | "NEON_sqxtun2" => {
            let is_part2 = name.ends_with('2');
            let (Ok(rd), Ok(rn)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            let src_esize = if nargs == 2 {
                rn.len()
            } else {
                let Some(e) = read_const_u64(op, 3) else {
                    return false;
                };
                e as usize
            };
            let kind = match name {
                "NEON_sqxtn" | "NEON_sqxtn2" => NarrowSatKind::SignedToSigned,
                "NEON_uqxtn" | "NEON_uqxtn2" => NarrowSatKind::UnsignedToUnsigned,
                _ => NarrowSatKind::SignedToUnsigned,
            };
            neon_xtn(&rd, &rn, src_esize, kind, is_part2)
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| {
                    let policy = if is_part2 {
                        UpperBitsPolicy::MergeHighHalf {
                            low_preserve_bytes: 8,
                        }
                    } else {
                        UpperBitsPolicy::ZeroUpperTo { full_reg_bytes: 16 }
                    };
                    write_neon_result_with_policy(emu, out, &r, policy)
                })
        }
        "NEON_sshl" | "NEON_ushl" => {
            let (Ok(a), Ok(b)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            let esize = if nargs == 2 {
                out.size as usize
            } else {
                let Some(e) = read_const_u64(op, 3) else {
                    return false;
                };
                e as usize
            };
            neon_shl(&a, &b, esize, name == "NEON_sshl")
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_urshr" | "NEON_srshr" => {
            let (Ok(rn), Some(shift_raw)) = (read_bytes(emu, op, 1), read_const_u64(op, 2)) else {
                return false;
            };
            let (esize, shift) = if nargs == 2 {
                // Scalar `urshr Rd_FPR64, Rn_FPR64, Imm_shr_imm32` in AArch64neon.sinc
                // passes `(true_shift - 64) as u8` because it used Imm_shr_imm32 instead of imm64.
                let s = if name == "NEON_urshr" {
                    u32::from((shift_raw as u8).wrapping_add(64))
                } else {
                    shift_raw as u32
                };
                (out.size as usize, s)
            } else {
                let Some(e) = read_const_u64(op, 3) else {
                    return false;
                };
                (e as usize, shift_raw as u32)
            };
            neon_rshr(&rn, shift, esize, name == "NEON_srshr")
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_rshrn" | "NEON_rshrn2" => {
            let is_part2 = name.ends_with('2');
            let (Ok(rd), Ok(rn), Some(shift), Some(src_esize)) = (
                read_bytes(emu, op, 1),
                read_bytes(emu, op, 2),
                read_const_u64(op, 3),
                read_const_u64(op, 4),
            ) else {
                return false;
            };
            neon_rshrn(&rd, &rn, shift as u32, src_esize as usize, is_part2)
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| {
                    let policy = if is_part2 {
                        UpperBitsPolicy::MergeHighHalf {
                            low_preserve_bytes: 8,
                        }
                    } else {
                        UpperBitsPolicy::ZeroUpperTo { full_reg_bytes: 16 }
                    };
                    write_neon_result_with_policy(emu, out, &r, policy)
                })
        }
        "NEON_sqrdmulh" | "NEON_sqdmulh" => {
            let (Ok(a), Ok(b)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            let esize = if nargs == 2 {
                out.size as usize
            } else {
                let Some(e) = read_const_u64(op, 3) else {
                    return false;
                };
                e as usize
            };
            neon_sqdmulh(&a, &b, esize, name == "NEON_sqrdmulh")
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_saba" | "NEON_uaba" => {
            let (Ok(rd), Ok(rn), Ok(rm), Some(esize)) = (
                read_bytes(emu, op, 1),
                read_bytes(emu, op, 2),
                read_bytes(emu, op, 3),
                read_const_u64(op, 4),
            ) else {
                return false;
            };
            neon_aba(&rd, &rn, &rm, esize as usize, name == "NEON_saba")
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_uabd" | "NEON_sabd" => {
            let (Ok(rn), Ok(rm), Some(esize)) = (
                read_bytes(emu, op, 1),
                read_bytes(emu, op, 2),
                read_const_u64(op, 3),
            ) else {
                return false;
            };
            neon_abd(&rn, &rm, esize as usize, name == "NEON_sabd")
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_uaddlv" | "NEON_saddlv" => {
            let (Ok(rn), Some(esize)) = (read_bytes(emu, op, 1), read_const_u64(op, 2)) else {
                return false;
            };
            neon_addlv(
                &rn,
                esize as usize,
                name == "NEON_saddlv",
                out.size as usize,
            )
            .filter(|r| r.len() == out.size as usize)
            .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        "NEON_rev64" | "NEON_rev32" | "NEON_rev16" => {
            let (Ok(rn), Some(esize)) = (read_bytes(emu, op, 1), read_const_u64(op, 2)) else {
                return false;
            };
            let container = match name {
                "NEON_rev64" => 8,
                "NEON_rev32" => 4,
                _ => 2,
            };
            neon_rev(&rn, container, esize as usize)
                .filter(|r| r.len() == out.size as usize)
                .is_some_and(|r| write_neon_result(emu, out, &r))
        }
        _ => false,
    }
}

fn pairwise_op(emu: &mut Emulator, op: &PcodeOp, out: &Varnode, kind: Pairwise) -> bool {
    let Some(esize) = op.inputs.get(3).map(|vn| vn.constant_val as usize) else {
        return false;
    };
    if !matches!(esize, 1 | 2 | 4 | 8) {
        return false;
    }
    let (Ok(a), Ok(b)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
        return false;
    };
    if a.len() != b.len() || !matches!(a.len(), 8 | 16) || a.len() % (esize * 2) != 0 {
        return false;
    }
    let result = pairwise_reduce(&a, &b, esize, kind);
    if result.len() != out.size as usize {
        return false;
    }
    write_neon_result(emu, out, &result)
}

/// Write a NEON register or scalar result and zero bits `[out.size*8 .. 128]`
/// when the destination is an AArch64 VPR/FPR register smaller than 16 bytes.
///
/// The SLEIGH `NEON_*` userops omit the `zext_z*` tail macros that pure p-code
/// SIMD constructors emit; enclosing `q0`..`q31` storage is resolved through
/// [`apply_vector_write`].
fn write_neon_result(emu: &mut Emulator, out: &Varnode, data: &[u8]) -> bool {
    write_neon_result_with_policy(
        emu,
        out,
        data,
        UpperBitsPolicy::ZeroUpperTo { full_reg_bytes: 16 },
    )
}

fn write_neon_result_with_policy(
    emu: &mut Emulator,
    out: &Varnode,
    data: &[u8],
    policy: UpperBitsPolicy,
) -> bool {
    apply_vector_write(emu, out, data, VectorIsa::AArch64, policy).is_ok()
}

#[derive(Clone, Copy)]
enum Pairwise {
    UnsignedMax,
    UnsignedMin,
    SignedMax,
    SignedMin,
}

fn pairwise_reduce(a: &[u8], b: &[u8], esize: usize, kind: Pairwise) -> Vec<u8> {
    let n = a.len() / esize;
    let half = n / 2;
    let mut out = vec![0u8; a.len()];
    for i in 0..n {
        let (src, j) = if i < half { (a, i) } else { (b, i - half) };
        let (x, y) = (
            read_elem_u64(src, 2 * j, esize),
            read_elem_u64(src, 2 * j + 1, esize),
        );
        let picked = match kind {
            Pairwise::UnsignedMax => x.max(y),
            Pairwise::UnsignedMin => x.min(y),
            Pairwise::SignedMax => {
                sign_extend_esize(x, esize).max(sign_extend_esize(y, esize)) as u64
            }
            Pairwise::SignedMin => {
                sign_extend_esize(x, esize).min(sign_extend_esize(y, esize)) as u64
            }
        };
        write_elem_u64(&mut out, i, esize, picked);
    }
    out
}

fn extract_bytes(a: &[u8], b: &[u8], index: usize) -> Option<Vec<u8>> {
    if !matches!(a.len(), 8 | 16) || a.len() != b.len() || index >= a.len() {
        return None;
    }
    let end = index.checked_add(a.len())?;
    let mut joined = Vec::with_capacity(a.len().checked_mul(2)?);
    joined.extend_from_slice(a);
    joined.extend_from_slice(b);
    (end <= joined.len()).then(|| joined[index..end].to_vec())
}

fn f16_to_f64(bits: u16) -> f64 {
    let sign = (u64::from(bits) & 0x8000) << 48;
    let exp = (bits >> 10) & 0x1F;
    let frac = bits & 0x03FF;
    match exp {
        0 => {
            if frac == 0 {
                f64::from_bits(sign)
            } else {
                let mag = (f64::from(frac)) * (1.0 / ((1u64 << 24) as f64));
                f64::from_bits(mag.to_bits() | sign)
            }
        }
        0x1F => {
            if frac == 0 {
                f64::from_bits(sign | 0x7FF0_0000_0000_0000)
            } else {
                f64::from_bits(sign | 0x7FF0_0000_0000_0000 | (u64::from(frac) << 42))
            }
        }
        _ => {
            let f64_exp = u64::from(exp) + 1008;
            f64::from_bits(sign | (f64_exp << 52) | (u64::from(frac) << 42))
        }
    }
}

fn f64_to_f16(val: f64) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 48) & 0x8000) as u16;
    let exp = ((bits >> 52) & 0x7FF) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if exp == 0x7FF {
        return if frac == 0 {
            sign | 0x7C00
        } else {
            sign | 0x7E00 | (((frac >> 42) as u16) & 0x03FF)
        };
    }
    if exp == 0 {
        return sign;
    }
    let mut e16 = exp - 1023 + 15;
    if e16 >= 31 {
        return sign | 0x7C00;
    }
    let sig = (1u64 << 52) | frac;
    if e16 >= 1 {
        let mut q = sig >> 42;
        let rem = sig & ((1u64 << 42) - 1);
        let half = 1u64 << 41;
        if rem > half || (rem == half && (q & 1) != 0) {
            q += 1;
            if q == 0x0800 {
                e16 += 1;
                q = 0;
                if e16 >= 31 {
                    return sign | 0x7C00;
                }
            }
        }
        return sign | ((e16 as u16) << 10) | ((q as u16) & 0x03FF);
    }
    let extra = 1 - e16;
    if extra > 11 {
        return sign;
    }
    let shift = 42 + extra as u32;
    let half = 1u64 << (shift - 1);
    let mask = (1u64 << shift) - 1;
    let mut q = sig >> shift;
    let rem = sig & mask;
    if rem > half || (rem == half && (q & 1) != 0) {
        q += 1;
    }
    sign | (q as u16)
}

fn classify_nan(bits: u64, esize: usize) -> Option<(bool, u64)> {
    match esize {
        2 => {
            let b = bits as u16;
            ((b & 0x7FFF) > 0x7C00).then(|| ((b & 0x0200) == 0, u64::from(b | 0x0200)))
        }
        4 => {
            let b = bits as u32;
            ((b & 0x7FFF_FFFF) > 0x7F80_0000)
                .then(|| ((b & 0x0040_0000) == 0, u64::from(b | 0x0040_0000)))
        }
        8 => ((bits & 0x7FFF_FFFF_FFFF_FFFF) > 0x7FF0_0000_0000_0000).then(|| {
            (
                (bits & 0x0008_0000_0000_0000) == 0,
                bits | 0x0008_0000_0000_0000,
            )
        }),
        _ => None,
    }
}

fn fp_to_f64(bits: u64, esize: usize) -> Option<f64> {
    match esize {
        2 => Some(f16_to_f64(bits as u16)),
        4 => Some(f64::from(f32::from_bits(bits as u32))),
        8 => Some(f64::from_bits(bits)),
        _ => None,
    }
}

fn neon_fp_muladd(
    acc: &[u8],
    op1: &[u8],
    op2: &[u8],
    esize: usize,
    negate_op1: bool,
) -> Option<Vec<u8>> {
    if acc.len() != op1.len()
        || !matches!(esize, 2 | 4 | 8)
        || !(acc.len() == esize || matches!(acc.len(), 8 | 16))
        || acc.len() % esize != 0
        || (op2.len() != acc.len() && op2.len() != esize)
    {
        return None;
    }
    let sign_bit = 1u64 << (esize * 8 - 1);
    let lanes = acc.len() / esize;
    let broadcast = op2.len() == esize && acc.len() != esize;
    let mut out = vec![0u8; acc.len()];
    for i in 0..lanes {
        let a = read_elem_u64(acc, i, esize);
        let raw_b = read_elem_u64(op1, i, esize);
        let b = if negate_op1 { raw_b ^ sign_bit } else { raw_b };
        let c = read_elem_u64(op2, if broadcast { 0 } else { i }, esize);
        let res = neon_fp_muladd_lane(a, b, c, esize)?;
        write_elem_u64(&mut out, i, esize, res);
    }
    Some(out)
}

/// Evaluate a single fused `a + b * c` lane with Arm ARM `FPProcessNaNs3`
/// rules (after `FPNeg` has already been applied to operands where required).
fn neon_fp_muladd_lane(a: u64, b: u64, c: u64, esize: usize) -> Option<u64> {
    let (default_nan, inf_bits) = match esize {
        2 => (0x7E00u64, 0x7C00u64),
        4 => (0x7FC0_0000u64, 0x7F80_0000u64),
        8 => (0x7FF8_0000_0000_0000u64, 0x7FF0_0000_0000_0000u64),
        _ => return None,
    };
    let mag_mask = (1u64 << (esize * 8 - 1)) - 1;

    let ca = classify_nan(a, esize);
    let cb = classify_nan(b, esize);
    let cc = classify_nan(c, esize);
    if ca.is_some() || cb.is_some() || cc.is_some() {
        for classified in [ca, cb, cc] {
            if let Some((true, q)) = classified {
                return Some(q);
            }
        }
        if ca.is_some() {
            let b_abs = b & mag_mask;
            let c_abs = c & mag_mask;
            if (b_abs == inf_bits && c_abs == 0) || (b_abs == 0 && c_abs == inf_bits) {
                return Some(default_nan);
            }
        }
        for classified in [ca, cb, cc] {
            if let Some((_, q)) = classified {
                return Some(q);
            }
        }
    }

    let bits = match esize {
        2 => {
            let r = f16_to_f64(b as u16).mul_add(f16_to_f64(c as u16), f16_to_f64(a as u16));
            if r.is_nan() {
                default_nan
            } else {
                u64::from(f64_to_f16(r))
            }
        }
        4 => {
            let r = f32::from_bits(b as u32)
                .mul_add(f32::from_bits(c as u32), f32::from_bits(a as u32));
            if r.is_nan() {
                default_nan
            } else {
                u64::from(r.to_bits())
            }
        }
        8 => {
            let r = f64::from_bits(b).mul_add(f64::from_bits(c), f64::from_bits(a));
            if r.is_nan() { default_nan } else { r.to_bits() }
        }
        _ => return None,
    };
    Some(bits)
}

fn neon_fp_minmax(a: &[u8], b: &[u8], esize: usize, is_max: bool, is_nm: bool) -> Option<Vec<u8>> {
    if a.len() != b.len()
        || !matches!(esize, 2 | 4 | 8)
        || !(a.len() == esize || matches!(a.len(), 8 | 16))
        || a.len() % esize != 0
    {
        return None;
    }
    let sign_bit = 1u64 << (esize * 8 - 1);
    let lanes = a.len() / esize;
    let mut out = vec![0u8; a.len()];
    for i in 0..lanes {
        let ab = read_elem_u64(a, i, esize);
        let bb = read_elem_u64(b, i, esize);
        let picked = match (classify_nan(ab, esize), classify_nan(bb, esize)) {
            (Some((true, aq)), _) => aq,
            (_, Some((true, bq))) => bq,
            (Some((false, aq)), Some((false, _))) => aq,
            (Some((false, aq)), None) => {
                if is_nm {
                    bb
                } else {
                    aq
                }
            }
            (None, Some((false, bq))) => {
                if is_nm {
                    ab
                } else {
                    bq
                }
            }
            (None, None) => {
                let af = fp_to_f64(ab, esize)?;
                let bf = fp_to_f64(bb, esize)?;
                if af == 0.0 && bf == 0.0 {
                    if is_max {
                        if (ab & sign_bit) == 0 { ab } else { bb }
                    } else if (ab & sign_bit) != 0 {
                        ab
                    } else {
                        bb
                    }
                } else if is_max {
                    if af > bf { ab } else { bb }
                } else if af < bf {
                    ab
                } else {
                    bb
                }
            }
        };
        write_elem_u64(&mut out, i, esize, picked);
    }
    Some(out)
}

/// Vector FMOV immediate: replicate the low `esize` bytes of the decoded
/// immediate across the destination vector register.
fn answer_fmov(emu: &mut Emulator, op: &PcodeOp, out: &Varnode) -> bool {
    let (Ok(imm), Some(esize)) = (read_bytes(emu, op, 1), read_const_u64(op, 2)) else {
        return false;
    };
    let esize = esize as usize;
    if !matches!(esize, 4 | 8) || imm.len() < esize || out.size as usize % esize != 0 {
        return false;
    }
    let lane = &imm[..esize];
    let mut result = vec![0u8; out.size as usize];
    for chunk in result.chunks_exact_mut(esize) {
        chunk.copy_from_slice(lane);
    }
    write_neon_result(emu, out, &result)
}

/// FCVTXN / FCVTXN2: double -> single with Arm round-to-odd rounding.
fn answer_fcvtxn(emu: &mut Emulator, op: &PcodeOp, out: &Varnode) -> bool {
    let Ok(rn) = read_bytes(emu, op, 1) else {
        return false;
    };
    if rn.len() % 8 != 0 || out.size as usize != rn.len() / 2 {
        return false;
    }
    let mut result = Vec::with_capacity(rn.len() / 2);
    for lane in 0..rn.len() / 8 {
        let bits = read_elem_u64(&rn, lane, 8);
        let single =
            softfloat::convert_round_to_odd(Format::Double, Format::Single, u128::from(bits));
        result.extend_from_slice(&(single as u32).to_le_bytes());
    }
    write_neon_result(emu, out, &result)
}

/// Single-precision to BFloat16, round to nearest even; a NaN keeps its
/// sign and top payload bits and is quieted.
fn f32_to_bf16(bits: u32) -> u16 {
    if bits & 0x7fff_ffff > 0x7f80_0000 {
        return ((bits >> 16) | 0x0040) as u16;
    }
    let rounding_bias = 0x7fff + ((bits >> 16) & 1);
    ((bits.wrapping_add(rounding_bias)) >> 16) as u16
}

fn answer_bfcvt(emu: &mut Emulator, op: &PcodeOp, out: &Varnode) -> bool {
    let Ok(rn) = read_bytes(emu, op, 1) else {
        return false;
    };
    if rn.len() != 4 || out.size != 2 {
        return false;
    }
    let bits = u32::from_le_bytes(rn.try_into().unwrap());
    write_neon_result(emu, out, &f32_to_bf16(bits).to_le_bytes())
}

fn answer_bfcvtn(emu: &mut Emulator, op: &PcodeOp, out: &Varnode) -> bool {
    let Ok(rn) = read_bytes(emu, op, 1) else {
        return false;
    };
    if rn.len() % 4 != 0 || out.size as usize != rn.len() / 2 {
        return false;
    }
    let mut result = vec![0u8; rn.len() / 2];
    for lane in 0..rn.len() / 4 {
        let bits = u32::from_le_bytes(rn[lane * 4..(lane + 1) * 4].try_into().unwrap());
        let bf = f32_to_bf16(bits);
        result[lane * 2..(lane + 1) * 2].copy_from_slice(&bf.to_le_bytes());
    }
    write_neon_result(emu, out, &result)
}

/// FJCVTZS: JavaScript ToInt32 of a double, with Z set exactly when the
/// conversion is exact (not -0.0, not fractional, not out of range, not NaN).
fn fjcvtzs(bits: u64) -> (u32, bool) {
    let sign = bits >> 63 != 0;
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if exp == 0x7ff {
        return (0, false);
    }
    if exp == 0 && frac == 0 {
        // +0.0 is exact; JavaScript treats -0.0 as inexact.
        return (0, !sign);
    }
    if exp == 0 {
        // A nonzero subnormal truncates to zero and is inexact.
        return (0, false);
    }
    let mant = frac | (1u64 << 52);
    let shift = exp - 1023 - 52;
    let (magnitude, discarded) = if shift >= 0 {
        if shift >= 32 {
            (0u64, 0u64)
        } else {
            (((mant << shift) as u32) as u64, 0)
        }
    } else {
        let rshift = (-shift) as u32;
        if rshift >= 64 {
            (0, mant)
        } else {
            (
                (mant >> rshift) & 0xffff_ffff,
                mant & ((1u64 << rshift) - 1),
            )
        }
    };
    let result = if sign {
        (magnitude as u32).wrapping_neg()
    } else {
        magnitude as u32
    };
    // Exact means an integer in the signed 32-bit range with no discarded
    // fractional bits; out-of-range finite values wrap modulo 2^32 and clear Z.
    let exact_magnitude = if shift >= 0 {
        if shift >= 31 {
            // Only -2^31 (one bit shifted to bit 31) is representable.
            sign && shift == 31 && mant == 1
        } else {
            let value = (mant as u128) << shift;
            if sign {
                value <= (1u128 << 31)
            } else {
                value <= (1u128 << 31) - 1
            }
        }
    } else {
        let rshift = (-shift) as u32;
        let integer = if rshift >= 64 { 0 } else { mant >> rshift };
        let in_range = if sign {
            integer <= (1u64 << 31)
        } else {
            integer <= (1u64 << 31) - 1
        };
        discarded == 0 && in_range
    };
    let exact = discarded == 0 && exact_magnitude;
    (result, exact)
}

fn answer_fjcvtzs(emu: &mut Emulator, op: &PcodeOp, out: &Varnode) -> bool {
    let Ok(rn) = read_bytes(emu, op, 1) else {
        return false;
    };
    if rn.len() != 8 || out.size != 8 {
        return false;
    }
    let bits = u64::from_le_bytes(rn.try_into().unwrap());
    let (value, z) = fjcvtzs(bits);
    let mut pair = [0u8; 8];
    pair[..4].copy_from_slice(&value.to_le_bytes());
    pair[4] = u8::from(z);
    write_neon_result(emu, out, &pair)
}

fn answer_scvtf(emu: &mut Emulator, op: &PcodeOp, out: &Varnode, nargs: usize) -> bool {
    let Ok(rn) = read_bytes(emu, op, 1) else {
        return false;
    };
    let (fbits, esize) = match nargs {
        2 => {
            let Some(vn2) = op.inputs.get(2) else {
                return false;
            };
            let Some(val) = read_const_u64(op, 2) else {
                return false;
            };
            if vn2.size == 1 {
                (0u32, val as usize)
            } else {
                (val as u32, out.size as usize)
            }
        }
        3 => {
            let (Some(fb), Some(es)) = (read_const_u64(op, 2), read_const_u64(op, 3)) else {
                return false;
            };
            let esize = es as usize;
            // Fixed-point 4H/8H uses Imm_shr_imm32 (64 - immh:immb), adding 32 to fracbits.
            let fbits = if esize == 2 && fb > 32 {
                (fb - 32) as u32
            } else {
                fb as u32
            };
            (fbits, esize)
        }
        _ => return false,
    };
    neon_cvtf(&rn, esize, fbits, true)
        .filter(|r| r.len() == out.size as usize)
        .is_some_and(|r| write_neon_result(emu, out, &r))
}

fn answer_ucvtf(emu: &mut Emulator, op: &PcodeOp, out: &Varnode, nargs: usize) -> bool {
    let Ok(rn) = read_bytes(emu, op, 1) else {
        return false;
    };
    let (fbits, esize) = match nargs {
        1 => (0u32, out.size as usize),
        2 => {
            let Some(val) = read_const_u64(op, 2) else {
                return false;
            };
            if out.size == 16 || (out.size == 8 && (val == 2 || val == 4)) {
                (0u32, val as usize)
            } else {
                (val as u32, out.size as usize)
            }
        }
        3 => {
            let (Some(fb), Some(es)) = (read_const_u64(op, 2), read_const_u64(op, 3)) else {
                return false;
            };
            let esize = es as usize;
            let fbits = if esize == 2 && fb > 32 {
                (fb - 32) as u32
            } else {
                fb as u32
            };
            (fbits, esize)
        }
        _ => return false,
    };
    neon_cvtf(&rn, esize, fbits, false)
        .filter(|r| r.len() == out.size as usize)
        .is_some_and(|r| write_neon_result(emu, out, &r))
}

fn neon_cvtf(rn: &[u8], esize: usize, fbits: u32, signed: bool) -> Option<Vec<u8>> {
    if rn.is_empty() || rn.len() % esize != 0 || !matches!(esize, 2 | 4 | 8) {
        return None;
    }
    let scale = if fbits == 0 {
        1.0
    } else {
        2.0f64.powi(-(fbits as i32))
    };
    let lanes = rn.len() / esize;
    let mut out = vec![0u8; rn.len()];
    for i in 0..lanes {
        let raw = read_elem_u64(rn, i, esize);
        let float_val = if signed {
            (sign_extend_esize(raw, esize) as f64) * scale
        } else {
            let unsigned = match esize {
                2 => raw as u16 as u64,
                4 => raw as u32 as u64,
                _ => raw,
            };
            (unsigned as f64) * scale
        };
        let encoded = match esize {
            2 => u64::from(f64_to_f16(float_val)),
            4 => u64::from((float_val as f32).to_bits()),
            _ => float_val.to_bits(),
        };
        write_elem_u64(&mut out, i, esize, encoded);
    }
    Some(out)
}

fn neon_sat_add_sub(
    a: &[u8],
    b: &[u8],
    esize: usize,
    signed: bool,
    is_sub: bool,
) -> Option<Vec<u8>> {
    if a.len() != b.len()
        || !matches!(esize, 1 | 2 | 4 | 8)
        || !(a.len() == esize || matches!(a.len(), 8 | 16))
        || a.len() % esize != 0
    {
        return None;
    }
    let lanes = a.len() / esize;
    let mut out = vec![0u8; a.len()];
    for i in 0..lanes {
        let x = read_elem_u64(a, i, esize);
        let y = read_elem_u64(b, i, esize);
        let res = match (esize, signed, is_sub) {
            (1, true, false) => (x as i8).saturating_add(y as i8) as u64,
            (1, true, true) => (x as i8).saturating_sub(y as i8) as u64,
            (1, false, false) => (x as u8).saturating_add(y as u8) as u64,
            (1, false, true) => (x as u8).saturating_sub(y as u8) as u64,
            (2, true, false) => (x as i16).saturating_add(y as i16) as u64,
            (2, true, true) => (x as i16).saturating_sub(y as i16) as u64,
            (2, false, false) => (x as u16).saturating_add(y as u16) as u64,
            (2, false, true) => (x as u16).saturating_sub(y as u16) as u64,
            (4, true, false) => (x as i32).saturating_add(y as i32) as u32 as u64,
            (4, true, true) => (x as i32).saturating_sub(y as i32) as u32 as u64,
            (4, false, false) => (x as u32).saturating_add(y as u32) as u64,
            (4, false, true) => (x as u32).saturating_sub(y as u32) as u64,
            (8, true, false) => (x as i64).saturating_add(y as i64) as u64,
            (8, true, true) => (x as i64).saturating_sub(y as i64) as u64,
            (8, false, false) => x.saturating_add(y),
            (8, false, true) => x.saturating_sub(y),
            _ => return None,
        };
        write_elem_u64(&mut out, i, esize, res);
    }
    Some(out)
}

#[derive(Clone, Copy)]
enum NarrowSatKind {
    SignedToSigned,
    UnsignedToUnsigned,
    SignedToUnsigned,
}

fn neon_xtn(
    rd: &[u8],
    rn: &[u8],
    src_esize: usize,
    kind: NarrowSatKind,
    is_part2: bool,
) -> Option<Vec<u8>> {
    if !matches!(src_esize, 2 | 4 | 8) || rn.is_empty() || rn.len() % src_esize != 0 {
        return None;
    }
    let dst_esize = src_esize / 2;
    let lanes = rn.len() / src_esize;
    let half_bytes = lanes * dst_esize;
    let (mut out, write_offset) = if is_part2 {
        if rd.len() != half_bytes * 2 {
            return None;
        }
        (rd.to_vec(), half_bytes)
    } else {
        (vec![0u8; half_bytes], 0)
    };
    let dst_bits = (dst_esize * 8) as u32;
    let s_min = -(1i128 << (dst_bits - 1));
    let s_max = (1i128 << (dst_bits - 1)) - 1;
    let u_max = (1i128 << dst_bits) - 1;

    for i in 0..lanes {
        let raw = read_elem_u64(rn, i, src_esize);
        let val = match kind {
            NarrowSatKind::SignedToSigned => {
                (sign_extend_esize(raw, src_esize) as i128).clamp(s_min, s_max) as u64
            }
            NarrowSatKind::UnsignedToUnsigned => {
                let u = match src_esize {
                    2 => raw as u16 as u64,
                    4 => raw as u32 as u64,
                    _ => raw,
                };
                (u as i128).min(u_max) as u64
            }
            NarrowSatKind::SignedToUnsigned => {
                (sign_extend_esize(raw, src_esize) as i128).clamp(0, u_max) as u64
            }
        };
        let slot = &mut out[write_offset + i * dst_esize..write_offset + (i + 1) * dst_esize];
        slot.copy_from_slice(&val.to_le_bytes()[..dst_esize]);
    }
    Some(out)
}

fn neon_shl(a: &[u8], b: &[u8], esize: usize, signed: bool) -> Option<Vec<u8>> {
    if a.len() != b.len()
        || !matches!(esize, 1 | 2 | 4 | 8)
        || !(a.len() == esize || matches!(a.len(), 8 | 16))
        || a.len() % esize != 0
    {
        return None;
    }
    let bits = (esize * 8) as i32;
    let lanes = a.len() / esize;
    let mut out = vec![0u8; a.len()];
    for i in 0..lanes {
        let x = read_elem_u64(a, i, esize);
        let shift = (read_elem_u64(b, i, esize) as u8) as i8 as i32;
        let res = if shift >= 0 {
            if shift >= bits {
                0
            } else {
                x << (shift as u32)
            }
        } else {
            let r = -shift;
            if signed {
                let s = sign_extend_esize(x, esize);
                if r >= bits {
                    if s < 0 { !0u64 } else { 0 }
                } else {
                    (s >> (r as u32)) as u64
                }
            } else if r >= bits {
                0
            } else {
                let mask = if bits == 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                (x & mask) >> (r as u32)
            }
        };
        write_elem_u64(&mut out, i, esize, res);
    }
    Some(out)
}

fn neon_rshr(rn: &[u8], shift: u32, esize: usize, signed: bool) -> Option<Vec<u8>> {
    if !matches!(esize, 1 | 2 | 4 | 8)
        || !(rn.len() == esize || matches!(rn.len(), 8 | 16))
        || rn.len() % esize != 0
    {
        return None;
    }
    let bits = (esize * 8) as u32;
    if shift == 0 || shift > bits {
        return None;
    }
    let lanes = rn.len() / esize;
    let mut out = vec![0u8; rn.len()];
    for i in 0..lanes {
        let raw = read_elem_u64(rn, i, esize);
        let res = if signed {
            let round = 1i128 << (shift - 1);
            ((sign_extend_esize(raw, esize) as i128 + round) >> shift) as i64 as u64
        } else {
            let round = 1u128 << (shift - 1);
            let mask = if bits == 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            ((u128::from(raw & mask) + round) >> shift) as u64
        };
        write_elem_u64(&mut out, i, esize, res);
    }
    Some(out)
}

fn neon_rshrn(
    rd: &[u8],
    rn: &[u8],
    shift: u32,
    src_esize: usize,
    is_part2: bool,
) -> Option<Vec<u8>> {
    if !matches!(src_esize, 2 | 4 | 8) || rn.is_empty() || rn.len() % src_esize != 0 {
        return None;
    }
    let dst_esize = src_esize / 2;
    let dst_bits = (dst_esize * 8) as u32;
    if shift == 0 || shift > dst_bits {
        return None;
    }
    let lanes = rn.len() / src_esize;
    let half_bytes = lanes * dst_esize;
    let (mut out, write_offset) = if is_part2 {
        if rd.len() != half_bytes * 2 {
            return None;
        }
        (rd.to_vec(), half_bytes)
    } else {
        (vec![0u8; half_bytes], 0)
    };
    let round = 1u128 << (shift - 1);
    for i in 0..lanes {
        let raw = read_elem_u64(rn, i, src_esize);
        let res = (u128::from(raw).wrapping_add(round) >> shift) as u64;
        let slot = &mut out[write_offset + i * dst_esize..write_offset + (i + 1) * dst_esize];
        slot.copy_from_slice(&res.to_le_bytes()[..dst_esize]);
    }
    Some(out)
}

fn neon_sqdmulh(a: &[u8], b: &[u8], esize: usize, rounding: bool) -> Option<Vec<u8>> {
    if a.len() != b.len()
        || !matches!(esize, 2 | 4)
        || !(a.len() == esize || matches!(a.len(), 8 | 16))
        || a.len() % esize != 0
    {
        return None;
    }
    let bits = (esize * 8) as u32;
    let min_val = -(1i128 << (bits - 1));
    let max_val = (1i128 << (bits - 1)) - 1;
    let round = if rounding { 1i128 << (bits - 1) } else { 0 };
    let lanes = a.len() / esize;
    let mut out = vec![0u8; a.len()];
    for i in 0..lanes {
        let x = sign_extend_esize(read_elem_u64(a, i, esize), esize) as i128;
        let y = sign_extend_esize(read_elem_u64(b, i, esize), esize) as i128;
        let val = ((2 * x * y + round) >> bits).clamp(min_val, max_val) as i64 as u64;
        write_elem_u64(&mut out, i, esize, val);
    }
    Some(out)
}

fn elem_abs_diff(a: u64, b: u64, esize: usize, signed: bool) -> u64 {
    if signed {
        let sa = i128::from(sign_extend_esize(a, esize));
        let sb = i128::from(sign_extend_esize(b, esize));
        (sa - sb).unsigned_abs() as u64
    } else {
        let mask = if esize >= 8 {
            u64::MAX
        } else {
            (1u64 << (esize * 8)) - 1
        };
        (a & mask).abs_diff(b & mask)
    }
}

fn neon_abd(rn: &[u8], rm: &[u8], esize: usize, signed: bool) -> Option<Vec<u8>> {
    if rn.len() != rm.len()
        || !matches!(esize, 1 | 2 | 4)
        || !(rn.len() == esize || matches!(rn.len(), 8 | 16))
        || rn.len() % esize != 0
    {
        return None;
    }
    let lanes = rn.len() / esize;
    let mut out = vec![0u8; rn.len()];
    for i in 0..lanes {
        let d = elem_abs_diff(
            read_elem_u64(rn, i, esize),
            read_elem_u64(rm, i, esize),
            esize,
            signed,
        );
        write_elem_u64(&mut out, i, esize, d);
    }
    Some(out)
}

fn neon_aba(rd: &[u8], rn: &[u8], rm: &[u8], esize: usize, signed: bool) -> Option<Vec<u8>> {
    if rd.len() != rn.len()
        || rd.len() != rm.len()
        || !matches!(esize, 1 | 2 | 4)
        || !(rd.len() == esize || matches!(rd.len(), 8 | 16))
        || rd.len() % esize != 0
    {
        return None;
    }
    let lanes = rd.len() / esize;
    let mut out = vec![0u8; rd.len()];
    for i in 0..lanes {
        let acc = read_elem_u64(rd, i, esize);
        let diff = elem_abs_diff(
            read_elem_u64(rn, i, esize),
            read_elem_u64(rm, i, esize),
            esize,
            signed,
        );
        write_elem_u64(&mut out, i, esize, acc.wrapping_add(diff));
    }
    Some(out)
}

fn neon_addlv(rn: &[u8], esize: usize, signed: bool, out_size: usize) -> Option<Vec<u8>> {
    if !matches!(rn.len(), 8 | 16)
        || rn.len() % esize != 0
        || !matches!(esize, 1 | 2 | 4)
        || out_size != esize * 2
    {
        return None;
    }
    let lanes = rn.len() / esize;
    let total = if signed {
        let mut sum = 0i128;
        for i in 0..lanes {
            sum += i128::from(sign_extend_esize(read_elem_u64(rn, i, esize), esize));
        }
        sum as i64 as u64
    } else {
        let mut sum = 0u64;
        for i in 0..lanes {
            sum = sum.wrapping_add(read_elem_u64(rn, i, esize));
        }
        sum
    };
    let mut out = vec![0u8; out_size];
    out.copy_from_slice(&total.to_le_bytes()[..out_size]);
    Some(out)
}

fn neon_rev(rn: &[u8], container: usize, esize: usize) -> Option<Vec<u8>> {
    if !matches!(rn.len(), 8 | 16)
        || container == 0
        || esize == 0
        || rn.len() % container != 0
        || container % esize != 0
    {
        return None;
    }
    let elems_per_c = container / esize;
    let mut out = vec![0u8; rn.len()];
    for (c_out, c_in) in out
        .chunks_exact_mut(container)
        .zip(rn.chunks_exact(container))
    {
        for i in 0..elems_per_c {
            let src = &c_in[(elems_per_c - 1 - i) * esize..(elems_per_c - i) * esize];
            c_out[i * esize..(i + 1) * esize].copy_from_slice(src);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn umaxp_takes_the_first_half_from_the_first_vector() {
        let a: Vec<u8> = vec![1, 9, 3, 7, 5, 5, 8, 2];
        let b: Vec<u8> = vec![0, 4, 6, 6, 2, 1, 9, 9];
        let out = pairwise_reduce(&a, &b, 1, Pairwise::UnsignedMax);
        assert_eq!(out, vec![9, 7, 5, 8, 4, 6, 2, 9]);
    }

    #[test]
    fn uminp_is_the_same_shape() {
        let a: Vec<u8> = vec![1, 9, 3, 7, 5, 5, 8, 2];
        let b: Vec<u8> = vec![0, 4, 6, 6, 2, 1, 9, 9];
        let out = pairwise_reduce(&a, &b, 1, Pairwise::UnsignedMin);
        assert_eq!(out, vec![1, 3, 5, 2, 0, 6, 1, 9]);
    }

    #[test]
    fn the_comparison_is_unsigned_unless_it_is_not() {
        let a: Vec<u8> = vec![0xFF, 0x01, 0, 0, 0, 0, 0, 0];
        let b: Vec<u8> = vec![0; 8];
        assert_eq!(
            pairwise_reduce(&a, &b, 1, Pairwise::UnsignedMax)[0],
            0xFF,
            "255 > 1"
        );
        assert_eq!(
            pairwise_reduce(&a, &b, 1, Pairwise::SignedMax)[0],
            0x01,
            "-1 < 1"
        );
    }

    #[test]
    fn wider_elements_keep_their_width() {
        let a: Vec<u8> = vec![0x00, 0x01, 0xFF, 0x00, 0x34, 0x12, 0x00, 0x00];
        let b: Vec<u8> = vec![0; 8];
        let out = pairwise_reduce(&a, &b, 2, Pairwise::UnsignedMax);
        assert_eq!(&out[0..2], &[0x00, 0x01]);
        assert_eq!(&out[2..4], &[0x34, 0x12]);
    }

    #[test]
    fn ext_extracts_a_window_across_the_vector_boundary() {
        let a: Vec<u8> = (0..16).collect();
        let b: Vec<u8> = (16..32).collect();
        assert_eq!(
            extract_bytes(&a, &b, 11).unwrap(),
            (11..27).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ext_supports_the_64_bit_vector_form() {
        let a: Vec<u8> = (0..8).collect();
        let b: Vec<u8> = (8..16).collect();
        assert_eq!(
            extract_bytes(&a, &b, 7).unwrap(),
            (7..15).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ext_rejects_out_of_range_or_mismatched_vectors() {
        let a: Vec<u8> = (0..16).collect();
        let b: Vec<u8> = (16..32).collect();
        assert!(extract_bytes(&a, &b, 16).is_none());
        assert!(extract_bytes(&a, &b[..8], 0).is_none());
        assert!(extract_bytes(&[], &[], 0).is_none());
    }

    #[test]
    fn fminnm_prefers_numbers_over_qnan_but_propagates_snan() {
        let qnan = 0x7FC0_0001u32;
        let snan = 0x7F80_0001u32;
        let two = 2.0f32.to_bits();
        let out = neon_fp_minmax(&qnan.to_le_bytes(), &two.to_le_bytes(), 4, false, true).unwrap();
        assert_eq!(out, two.to_le_bytes());

        let out_snan =
            neon_fp_minmax(&snan.to_le_bytes(), &two.to_le_bytes(), 4, false, true).unwrap();
        assert_eq!(out_snan, (snan | 0x0040_0000).to_le_bytes());

        // -0.0 vs +0.0: fmin returns -0.0, fmax returns +0.0
        let nz = (-0.0f32).to_bits().to_le_bytes();
        let pz = 0.0f32.to_bits().to_le_bytes();
        assert_eq!(neon_fp_minmax(&pz, &nz, 4, false, false).unwrap(), nz);
        assert_eq!(neon_fp_minmax(&nz, &pz, 4, true, false).unwrap(), pz);
    }

    #[test]
    fn rshr_rshrn_sqrdmulh_and_addlv_match_arm_semantics() {
        // urshr u64 shift 64: 0x8000... -> 1, 0x7FFF... -> 0
        let hi = (1u64 << 63).to_le_bytes();
        let lo = ((1u64 << 63) - 1).to_le_bytes();
        assert_eq!(
            u64::from_le_bytes(neon_rshr(&hi, 64, 8, false).unwrap().try_into().unwrap()),
            1
        );
        assert_eq!(
            u64::from_le_bytes(neon_rshr(&lo, 64, 8, false).unwrap().try_into().unwrap()),
            0
        );

        // sqrdmulh saturates INT32_MIN * INT32_MIN -> INT32_MAX
        let min_i32 = i32::MIN.to_le_bytes();
        let prod = neon_sqdmulh(&min_i32, &min_i32, 4, true).unwrap();
        assert_eq!(i32::from_le_bytes(prod.try_into().unwrap()), i32::MAX);

        // uaddlv across 16x 0xFF bytes -> 16 * 255 = 4080
        let bytes = [0xFFu8; 16];
        let sum = neon_addlv(&bytes, 1, false, 2).unwrap();
        assert_eq!(u16::from_le_bytes(sum.try_into().unwrap()), 4080);

        // sqxtun clamps negative values to 0
        let rn = (-5i32).to_le_bytes();
        let narrow = neon_xtn(&[0u8; 2], &rn, 4, NarrowSatKind::SignedToUnsigned, false).unwrap();
        assert_eq!(narrow, vec![0, 0]);
    }

    #[test]
    fn fpmuladd_and_fpmulsub_round_once_and_respect_nans3() {
        // Repro case from native_differential (#1072): fmsub s0, s1, s2, s3#78
        // s1=-13.0 (0xc1500000), s2=0xe98bfbdc, s3=2.5 (0x40200000) -> FPNeg(s1)=+13.0 (0x41500000).
        let ra = 0x4020_0000u32.to_le_bytes();
        let rn_neg = 0x4150_0000u32.to_le_bytes();
        let rm = 0xe98b_fbdcu32.to_le_bytes();
        let fused = neon_fp_muladd(&ra, &rn_neg, &rm, 4, false).unwrap();
        assert_eq!(
            u32::from_le_bytes(fused.try_into().unwrap()),
            0xeb63_7945,
            "single rounding must match native fmsub result"
        );

        // Product overflow: -inf + MAX * 2.0 -> -inf (unfused overflows product to +inf, then NaN).
        let inf_neg = f64::NEG_INFINITY.to_bits().to_le_bytes();
        let max_val = f64::MAX.to_bits().to_le_bytes();
        let two = 2.0f64.to_bits().to_le_bytes();
        let out_fnmsub = neon_fp_muladd(&inf_neg, &max_val, &two, 8, false).unwrap();
        assert_eq!(
            u64::from_le_bytes(out_fnmsub.try_into().unwrap()),
            f64::NEG_INFINITY.to_bits()
        );

        // Midpoint cancellation: (1 + eps) * (1 - 0.5*eps) - 1 = 0.5*eps * (1 - eps)
        // (unfused product 1 + 0.5*eps - 0.5*eps^2 rounds down to 1.0, giving 0.0).
        let neg_one = (-1.0f32).to_bits().to_le_bytes();
        let plus_ulp = (1.0f32 + f32::EPSILON).to_bits().to_le_bytes();
        let minus_half_ulp = (1.0f32 - 0.5 * f32::EPSILON).to_bits().to_le_bytes();
        let diff_fused = neon_fp_muladd(&neg_one, &plus_ulp, &minus_half_ulp, 4, false).unwrap();
        assert_eq!(
            u32::from_le_bytes(diff_fused.try_into().unwrap()),
            0x337f_fffe
        );

        // FP16 scalar + vector .4H broadcast + FMLS op1 sign flip on NaN
        let mut h_acc = Vec::new();
        let mut h_rn = Vec::new();
        for bits in [0x3c00u16, 0x4000, 0x3c00, 0x8000] {
            h_acc.extend_from_slice(&bits.to_le_bytes());
        }
        for bits in [0x3e00u16, 0x3c00, 0x7c01, 0x8000] {
            h_rn.extend_from_slice(&bits.to_le_bytes());
        }
        let h_elem = 0x4000u16.to_le_bytes(); // 2.0f16
        let fmls_vec = neon_fp_muladd(&h_acc, &h_rn, &h_elem, 2, true).unwrap();
        // Lane 0: 1.0 - 1.5 * 2.0 = -2.0 (0xc000)
        assert_eq!(
            u16::from_le_bytes(fmls_vec[0..2].try_into().unwrap()),
            0xc000
        );
        // Lane 1: 2.0 - 1.0 * 2.0 = +0.0 (0x0000)
        assert_eq!(
            u16::from_le_bytes(fmls_vec[2..4].try_into().unwrap()),
            0x0000
        );
        // Lane 2: op1 is +sNaN (0x7c01) -> FPNeg flips to 0xfc01, then quieted -> 0xfe01
        assert_eq!(
            u16::from_le_bytes(fmls_vec[4..6].try_into().unwrap()),
            0xfe01
        );
        // Lane 3: -0.0 - (-0.0) * 2.0 = -0.0 + +0.0 = +0.0 (0x0000)
        assert_eq!(
            u16::from_le_bytes(fmls_vec[6..8].try_into().unwrap()),
            0x0000
        );

        // FPProcessNaNs3: quiet addend + inf * 0 -> default NaN
        let qnan_d = 0x7ff8_0000_0000_1234u64.to_le_bytes();
        let inf_d = f64::INFINITY.to_bits().to_le_bytes();
        let zero_d = 0.0f64.to_bits().to_le_bytes();
        let defnan = neon_fp_muladd(&qnan_d, &inf_d, &zero_d, 8, false).unwrap();
        assert_eq!(
            u64::from_le_bytes(defnan.try_into().unwrap()),
            0x7ff8_0000_0000_0000
        );

        // FP16 carry into next binade (f64_to_f16 q == 0x0800): scvtf/ucvtf 32767 -> 32768 (0x7800),
        // and fmls -0.125 - (2^-24) * (-small) rounding up into -0.125 (0xb000).
        assert_eq!(f64_to_f16(32767.0), 0x7800);
        let fmls_binade = neon_fp_muladd(
            &0xb000u16.to_le_bytes(),
            &0x0001u16.to_le_bytes(),
            &0x989fu16.to_le_bytes(),
            2,
            true,
        )
        .unwrap();
        assert_eq!(u16::from_le_bytes(fmls_binade.try_into().unwrap()), 0xb000);
    }
    #[test]
    fn bfcvt_fcvtxn_fmov_and_fjcvtzs_match_probed_hardware() {
        for (input, expected) in [
            (0x0000_0000u32, 0x0000u16),
            (0x8000_0000, 0x8000),
            (0x3f80_8000, 0x3f80),
            (0x3f81_8000, 0x3f82),
            (0x7f7f_ffff, 0x7f80),
            (0x7f80_0001, 0x7fc0),
            (0x7fa0_0000, 0x7fe0),
            (0x0000_0001, 0x0000),
        ] {
            assert_eq!(f32_to_bf16(input), expected, "{input:08x}");
        }

        let rto = |bits: u64| {
            softfloat::convert_round_to_odd(Format::Double, Format::Single, u128::from(bits)) as u32
        };
        for (input, expected) in [
            (0x3ff0_0000_0000_0000u64, 0x3f80_0000u32),
            (0x3ff0_0000_1000_0000, 0x3f80_0001),
            (0x3ff0_0000_0000_0001, 0x3f80_0001),
            (0x3ff0_0000_6000_0000, 0x3f80_0003),
            (0x7fef_ffff_ffff_ffff, 0x7f7f_ffff),
            (0x7ff0_0000_0000_0000, 0x7f80_0000),
            (0x7ff0_0000_0000_0001, 0x7fc0_0000),
            (0xfff0_0000_0000_0000, 0xff80_0000),
            (0x380f_ffff_efff_ffff, 0x007f_ffff),
            (0x3810_0000_0000_0000, 0x0080_0000),
            (0x0000_0000_0000_0001, 0x0000_0001),
            (0x47f0_0000_0000_0000, 0x7f7f_ffff),
        ] {
            assert_eq!(rto(input), expected, "{input:016x}");
        }

        for (input, expected, z) in [
            (0.0f64.to_bits(), 0u32, true),
            ((-0.0f64).to_bits(), 0, false),
            (1.5f64.to_bits(), 1, false),
            ((-1.5f64).to_bits(), 0xffff_ffff, false),
            (2147483647.0f64.to_bits(), 0x7fff_ffff, true),
            (2147483648.0f64.to_bits(), 0x8000_0000, false),
            ((-2147483648.0f64).to_bits(), 0x8000_0000, true),
            ((-2147483649.0f64).to_bits(), 0x7fff_ffff, false),
            (1e300f64.to_bits(), 0, false),
            (f64::NAN.to_bits(), 0, false),
            (f64::INFINITY.to_bits(), 0, false),
        ] {
            assert_eq!(fjcvtzs(input), (expected, z), "{input:016x}");
        }
    }
}
