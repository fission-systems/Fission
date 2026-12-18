//! VEX floating-point and lane-shuffle userops that SLEIGH leaves as a
//! `CALLOTHER` (`vmaxps_avx`, `vcmpps_avx`, `vunpcklps_avx`, `vcvtdq2pd_avx`,
//! `vpermilps_avx`, ...).
//!
//! As in `wide_integer`, the lifting template owns the register write and the
//! zeroing of the bits above the destination; these functions only compute the
//! raw result bytes from the operands, so [`compute`] is a pure function of the
//! operand bytes. Operations are per 128-bit lane, as the encodings are.
//!
//! Not modeled, as for the legacy SSE handlers in the parent module: the MXCSR
//! exception flags these arithmetic operations would raise, and unmasked
//! SIMD FP exceptions. The DAZ/FTZ guard in `refuse_unmodelled_flush_mode`
//! covers the flush modes (see `host_fp_userop`).

use super::super::UpperBitsPolicy;
use super::{
    dppd, f32_add, f32_max, f32_min, f32_rcp, f32_rsqrt, f32_sqrt, f32_sub, f64_add, f64_max,
    f64_min, f64_sqrt, f64_sub, fp_unop_f32, fp_unop_f64, is_nan32, is_nan64, mpsadbw, read_bytes,
    read_const_u64, read_elem_u64, resolve_round_mode, round_f32_bits, round_f64_bits,
    write_elem_u64, write_sse_result,
};
use crate::core::Emulator;
use fission_pcode_ir::ir::{PcodeOp, Varnode};

/// Every userop this module answers (sorted, for `binary_search`).
const NAMES: &[&str] = &[
    "vaddsubpd_avx",
    "vaddsubps_avx",
    "vblendpd_avx",
    "vblendps_avx",
    "vcmppd_avx",
    "vcmpps_avx",
    "vcmpsd_avx",
    "vcmpss_avx",
    "vcvtdq2pd_avx",
    "vcvtdq2ps_avx",
    "vcvtpd2dq_avx",
    "vcvtpd2ps_avx",
    "vcvtps2dq_avx",
    "vcvtps2pd_avx",
    "vcvttpd2dq_avx",
    "vcvttps2dq_avx",
    "vdppd_avx",
    "vextractps_avx",
    "vhaddpd_avx",
    "vhaddps_avx",
    "vhsubpd_avx",
    "vhsubps_avx",
    "vinsertps_avx",
    "vmaxpd_avx",
    "vmaxps_avx",
    "vmaxsd_avx",
    "vmaxss_avx",
    "vminpd_avx",
    "vminps_avx",
    "vminsd_avx",
    "vminss_avx",
    "vmovddup_avx",
    "vmovhlps_avx",
    "vmovhpd_avx",
    "vmovhps_avx",
    "vmovlhps_avx",
    "vmovlpd_avx",
    "vmovlps_avx",
    "vmovmskpd_avx",
    "vmovmskps_avx",
    "vmovntdq_avx",
    "vmovntdqa_avx",
    "vmovntpd_avx",
    "vmovntps_avx",
    "vmovshdup_avx",
    "vmovsldup_avx",
    "vmpsadbw_avx",
    "vpalignr_avx",
    "vpermilpd_avx",
    "vpermilps_avx",
    "vpinsrb_avx",
    "vpinsrw_avx",
    "vrcpps_avx",
    "vrcpss_avx",
    "vroundpd_avx",
    "vroundps_avx",
    "vroundsd_avx",
    "vroundss_avx",
    "vrsqrtps_avx",
    "vrsqrtss_avx",
    "vsqrtpd_avx",
    "vsqrtps_avx",
    "vunpckhpd_avx",
    "vunpckhps_avx",
    "vunpcklpd_avx",
    "vunpcklps_avx",
];

pub(super) fn is_known(name: &str) -> bool {
    NAMES.binary_search(&name).is_ok()
}

/// Which source operands of `name` are read as floats, for the DAZ/FTZ guard:
/// `(lane bytes, source input indices, scalar, result can be tiny)`.
pub(super) fn flush_shape(name: &str) -> Option<(usize, &'static [usize], bool, bool)> {
    Some(match name {
        "vmaxps_avx" | "vminps_avx" | "vcmpps_avx" | "vunpcklps_avx" => (4, &[1, 2], false, false),
        "vmaxpd_avx" | "vminpd_avx" | "vcmppd_avx" => (8, &[1, 2], false, false),
        "vaddsubps_avx" | "vhaddps_avx" | "vhsubps_avx" => (4, &[1, 2], false, true),
        "vaddsubpd_avx" | "vhaddpd_avx" | "vhsubpd_avx" | "vdppd_avx" => (8, &[1, 2], false, true),
        "vmaxss_avx" | "vminss_avx" | "vcmpss_avx" => (4, &[1, 2], true, false),
        "vmaxsd_avx" | "vminsd_avx" | "vcmpsd_avx" => (8, &[1, 2], true, false),
        "vsqrtps_avx" | "vrcpps_avx" | "vrsqrtps_avx" | "vroundps_avx" | "vcvtps2dq_avx"
        | "vcvttps2dq_avx" | "vcvtps2pd_avx" => (4, &[1], false, false),
        "vsqrtpd_avx" | "vroundpd_avx" | "vcvtpd2dq_avx" | "vcvttpd2dq_avx" => {
            (8, &[1], false, false)
        }
        "vcvtpd2ps_avx" => (8, &[1], false, true),
        "vrcpss_avx" | "vrsqrtss_avx" | "vroundss_avx" => (4, &[2], true, false),
        "vroundsd_avx" => (8, &[2], true, false),
        _ => return None,
    })
}

pub(super) fn answer(emu: &mut Emulator, name: &str, op: &PcodeOp, out: &Varnode) -> bool {
    let mut args = Vec::with_capacity(op.inputs.len().saturating_sub(1));
    for index in 1..op.inputs.len() {
        match read_bytes(emu, op, index) {
            Ok(bytes) => args.push(bytes),
            Err(_) => return false,
        }
    }
    // Rounding for `vround*` comes from the immediate (or MXCSR when its
    // bit 2 is set); the conversions always use MXCSR.RC.
    let mxcsr_rc = emu
        .read_register_u64("MXCSR")
        .map_or(0, |m| ((m >> 13) & 3) as u8);
    let imm_mode = if name.starts_with("vround") {
        read_const_u64(op, op.inputs.len() - 1)
            .map(|imm| resolve_round_mode(emu, imm))
            .unwrap_or(0)
    } else {
        0
    };
    if name == "vextractps_avx" {
        // Same destination contract as the legacy EXTRACTPS userop: a 32-bit
        // register destination is zero-extended to 64 bits, a memory one is
        // exactly the dword.
        let (Some(src), Some(imm)) = (args.first(), args.get(1).and_then(|v| v.first())) else {
            return false;
        };
        return super::extractps(src, *imm, out.size as usize).is_some_and(|res| {
            let policy = if out.size == 8 {
                UpperBitsPolicy::PreserveUpper
            } else {
                UpperBitsPolicy::ZeroUpperTo { full_reg_bytes: 8 }
            };
            write_sse_result(emu, out, &res, policy)
        });
    }
    let env = Env {
        round_mode: imm_mode,
        mxcsr_rc,
    };
    compute(name, &args, out.size as usize, env)
        .is_some_and(|res| write_sse_result(emu, out, &res, UpperBitsPolicy::PreserveUpper))
}

/// Rounding state a result depends on.
#[derive(Clone, Copy)]
pub(super) struct Env {
    /// Rounding mode for `vround*` (already resolved from imm8 / MXCSR).
    pub(super) round_mode: u8,
    /// MXCSR.RC, for the conversions.
    pub(super) mxcsr_rc: u8,
}

fn lanes(v: &[u8]) -> std::slice::ChunksExact<'_, u8> {
    v.chunks_exact(16)
}

fn per_lane2(
    a: &[u8],
    b: &[u8],
    out_size: usize,
    f: impl Fn(&[u8], &[u8], &mut Vec<u8>) -> Option<()>,
) -> Option<Vec<u8>> {
    if a.len() != out_size || b.len() != out_size || !matches!(out_size, 16 | 32) {
        return None;
    }
    let mut out = Vec::with_capacity(out_size);
    for (x, y) in lanes(a).zip(lanes(b)) {
        f(x, y, &mut out)?;
    }
    Some(out)
}

fn f32s(v: &[u8]) -> [u32; 4] {
    std::array::from_fn(|i| read_elem_u64(v, i, 4) as u32)
}

fn f64s(v: &[u8]) -> [u64; 2] {
    std::array::from_fn(|i| read_elem_u64(v, i, 8))
}

fn push32(out: &mut Vec<u8>, vals: [u32; 4]) {
    for v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn push64(out: &mut Vec<u8>, vals: [u64; 2]) {
    for v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Element-wise binary float op over every lane of two equal-sized operands.
fn zip32(a: &[u8], b: &[u8], out_size: usize, f: impl Fn(u32, u32) -> u32) -> Option<Vec<u8>> {
    if a.len() != out_size || b.len() != out_size || !matches!(out_size, 16 | 32) {
        return None;
    }
    let mut out = vec![0u8; out_size];
    for i in 0..out_size / 4 {
        let (x, y) = (read_elem_u64(a, i, 4) as u32, read_elem_u64(b, i, 4) as u32);
        write_elem_u64(&mut out, i, 4, u64::from(f(x, y)));
    }
    Some(out)
}

fn zip64(a: &[u8], b: &[u8], out_size: usize, f: impl Fn(u64, u64) -> u64) -> Option<Vec<u8>> {
    if a.len() != out_size || b.len() != out_size || !matches!(out_size, 16 | 32) {
        return None;
    }
    let mut out = vec![0u8; out_size];
    for i in 0..out_size / 8 {
        write_elem_u64(
            &mut out,
            i,
            8,
            f(read_elem_u64(a, i, 8), read_elem_u64(b, i, 8)),
        );
    }
    Some(out)
}

/// A scalar op: element 0 of the result is `f(a[0], b[0])`, the rest is `a`.
fn scalar_merge(a: &[u8], b: &[u8], width: usize, f: impl Fn(u64, u64) -> u64) -> Option<Vec<u8>> {
    if a.len() != 16 || b.len() < width {
        return None;
    }
    let mut out = a.to_vec();
    let r = f(read_elem_u64(a, 0, width), read_elem_u64(b, 0, width));
    out[..width].copy_from_slice(&r.to_le_bytes()[..width]);
    Some(out)
}

/// The comparison predicate of `vcmp*` (imm8 bits 4:0) applied to one pair.
/// `lt`/`eq`/`gt` are `None` for an unordered pair.
fn cmp_predicate(pred: u8, ord: Option<std::cmp::Ordering>) -> bool {
    use std::cmp::Ordering::*;
    let p = pred & 15;
    match ord {
        // Unordered (a NaN): true for UNORD, NEQ, NLT, NLE, EQ_UQ, NGE, NGT, TRUE.
        None => matches!(p, 3 | 4 | 5 | 6 | 8 | 9 | 10 | 15),
        Some(o) => match p {
            0 | 8 => o == Equal,
            1 => o == Less,
            2 => o != Greater,
            3 | 11 => false,
            4 | 12 => o != Equal,
            5 => o != Less,
            6 => o == Greater,
            7 | 15 => true,
            9 => o == Less,
            10 => o != Greater,
            13 => o != Less,
            14 => o == Greater,
            _ => false,
        },
    }
}

fn cmp32(pred: u8, a: u32, b: u32) -> u32 {
    let ord = f32::from_bits(a).partial_cmp(&f32::from_bits(b));
    if cmp_predicate(pred, ord) {
        u32::MAX
    } else {
        0
    }
}

fn cmp64(pred: u8, a: u64, b: u64) -> u64 {
    let ord = f64::from_bits(a).partial_cmp(&f64::from_bits(b));
    if cmp_predicate(pred, ord) {
        u64::MAX
    } else {
        0
    }
}

/// f32 -> i32 under rounding `mode` (0 nearest-even, 1 down, 2 up, 3 truncate);
/// NaN and out-of-range give the "integer indefinite" `0x8000_0000`.
fn f_to_i32(v: f64, mode: u8) -> u32 {
    if v.is_nan() {
        return 0x8000_0000;
    }
    let r = match mode & 3 {
        0 => v.round_ties_even(),
        1 => v.floor(),
        2 => v.ceil(),
        _ => v.trunc(),
    };
    if r >= -2147483648.0 && r < 2147483648.0 {
        r as i32 as u32
    } else {
        0x8000_0000
    }
}

fn f32_to_f64_bits(b: u32) -> u64 {
    if is_nan32(b) {
        // Quiet the NaN, keep sign and payload.
        let sign = u64::from(b >> 31) << 63;
        let mant = u64::from(b & 0x007F_FFFF) << 29;
        return sign | 0x7FF8_0000_0000_0000 | mant;
    }
    f64::from(f32::from_bits(b)).to_bits()
}

fn f64_to_f32_bits(b: u64) -> Option<u32> {
    if is_nan64(b) {
        let sign = ((b >> 63) as u32) << 31;
        let mant = ((b & 0x000F_FFFF_FFFF_FFFF) >> 29) as u32;
        return Some(sign | 0x7FC0_0000 | mant);
    }
    Some((f64::from_bits(b) as f32).to_bits())
}

pub(super) fn compute(name: &str, args: &[Vec<u8>], out_size: usize, env: Env) -> Option<Vec<u8>> {
    let arg = |i: usize| args.get(i).map(Vec::as_slice);
    let imm = |i: usize| args.get(i).filter(|v| v.len() == 1).map(|v| v[0]);
    match name {
        // --- packed min/max -------------------------------------------------
        "vmaxps_avx" => zip32(arg(0)?, arg(1)?, out_size, f32_max),
        "vminps_avx" => zip32(arg(0)?, arg(1)?, out_size, f32_min),
        "vmaxpd_avx" => zip64(arg(0)?, arg(1)?, out_size, f64_max),
        "vminpd_avx" => zip64(arg(0)?, arg(1)?, out_size, f64_min),
        // --- scalar min/max/rcp/rsqrt/round/compare ---------------------------
        "vmaxss_avx" => scalar_merge(arg(0)?, arg(1)?, 4, |a, b| {
            u64::from(f32_max(a as u32, b as u32))
        }),
        "vminss_avx" => scalar_merge(arg(0)?, arg(1)?, 4, |a, b| {
            u64::from(f32_min(a as u32, b as u32))
        }),
        "vmaxsd_avx" => scalar_merge(arg(0)?, arg(1)?, 8, f64_max),
        "vminsd_avx" => scalar_merge(arg(0)?, arg(1)?, 8, f64_min),
        "vrcpss_avx" => scalar_merge(arg(0)?, arg(1)?, 4, |_, b| u64::from(f32_rcp(b as u32))),
        "vrsqrtss_avx" => scalar_merge(arg(0)?, arg(1)?, 4, |_, b| u64::from(f32_rsqrt(b as u32))),
        "vroundss_avx" => scalar_merge(arg(0)?, arg(1)?, 4, |_, b| {
            u64::from(round_f32_bits(b as u32, env.round_mode))
        }),
        "vroundsd_avx" => scalar_merge(arg(0)?, arg(1)?, 8, |_, b| {
            round_f64_bits(b, env.round_mode)
        }),
        "vcmpss_avx" => {
            let pred = imm(2)? & 31;
            scalar_merge(arg(0)?, arg(1)?, 4, |a, b| {
                u64::from(cmp32(pred, a as u32, b as u32))
            })
        }
        "vcmpsd_avx" => {
            let pred = imm(2)? & 31;
            scalar_merge(arg(0)?, arg(1)?, 8, |a, b| cmp64(pred, a, b))
        }
        // --- packed compare ---------------------------------------------------
        "vcmpps_avx" => {
            let pred = imm(2)? & 31;
            zip32(arg(0)?, arg(1)?, out_size, |a, b| cmp32(pred, a, b))
        }
        "vcmppd_avx" => {
            let pred = imm(2)? & 31;
            zip64(arg(0)?, arg(1)?, out_size, |a, b| cmp64(pred, a, b))
        }
        // --- packed unary -----------------------------------------------------
        "vsqrtps_avx" => unary32(arg(0)?, out_size, f32_sqrt),
        "vsqrtpd_avx" => unary64(arg(0)?, out_size, f64_sqrt),
        "vrcpps_avx" => unary32(arg(0)?, out_size, f32_rcp),
        "vrsqrtps_avx" => unary32(arg(0)?, out_size, f32_rsqrt),
        "vroundps_avx" => unary32(arg(0)?, out_size, |b| round_f32_bits(b, env.round_mode)),
        "vroundpd_avx" => unary64(arg(0)?, out_size, |b| round_f64_bits(b, env.round_mode)),
        // --- horizontal / add-sub ---------------------------------------------
        "vaddsubps_avx" => per_lane2(arg(0)?, arg(1)?, out_size, |a, b, out| {
            let (a, b) = (f32s(a), f32s(b));
            push32(
                out,
                [
                    f32_sub(a[0], b[0]),
                    f32_add(a[1], b[1]),
                    f32_sub(a[2], b[2]),
                    f32_add(a[3], b[3]),
                ],
            );
            Some(())
        }),
        "vaddsubpd_avx" => per_lane2(arg(0)?, arg(1)?, out_size, |a, b, out| {
            let (a, b) = (f64s(a), f64s(b));
            push64(out, [f64_sub(a[0], b[0]), f64_add(a[1], b[1])]);
            Some(())
        }),
        "vhaddps_avx" | "vhsubps_avx" => {
            let sub = name == "vhsubps_avx";
            per_lane2(arg(0)?, arg(1)?, out_size, |a, b, out| {
                let (a, b) = (f32s(a), f32s(b));
                let op = |x, y| if sub { f32_sub(x, y) } else { f32_add(x, y) };
                push32(
                    out,
                    [
                        op(a[0], a[1]),
                        op(a[2], a[3]),
                        op(b[0], b[1]),
                        op(b[2], b[3]),
                    ],
                );
                Some(())
            })
        }
        "vhaddpd_avx" | "vhsubpd_avx" => {
            let sub = name == "vhsubpd_avx";
            per_lane2(arg(0)?, arg(1)?, out_size, |a, b, out| {
                let (a, b) = (f64s(a), f64s(b));
                let op = |x, y| if sub { f64_sub(x, y) } else { f64_add(x, y) };
                push64(out, [op(a[0], a[1]), op(b[0], b[1])]);
                Some(())
            })
        }
        // --- shuffles -----------------------------------------------------------
        "vunpcklps_avx" | "vunpckhps_avx" => {
            let hi = name == "vunpckhps_avx";
            per_lane2(arg(0)?, arg(1)?, out_size, |a, b, out| {
                let (a, b) = (f32s(a), f32s(b));
                let o = if hi { 2 } else { 0 };
                push32(out, [a[o], b[o], a[o + 1], b[o + 1]]);
                Some(())
            })
        }
        "vunpcklpd_avx" | "vunpckhpd_avx" => {
            let hi = name == "vunpckhpd_avx";
            per_lane2(arg(0)?, arg(1)?, out_size, |a, b, out| {
                let (a, b) = (f64s(a), f64s(b));
                let o = usize::from(hi);
                push64(out, [a[o], b[o]]);
                Some(())
            })
        }
        "vpermilps_avx" => permil(arg(0)?, arg(1)?, out_size, 4),
        "vpermilpd_avx" => permil(arg(0)?, arg(1)?, out_size, 8),
        "vmovshdup_avx" => per_lane2(arg(0)?, arg(0)?, out_size, |a, _, out| {
            let a = f32s(a);
            push32(out, [a[1], a[1], a[3], a[3]]);
            Some(())
        }),
        "vmovsldup_avx" => per_lane2(arg(0)?, arg(0)?, out_size, |a, _, out| {
            let a = f32s(a);
            push32(out, [a[0], a[0], a[2], a[2]]);
            Some(())
        }),
        "vmovddup_avx" => {
            // The 128-bit form reads 8 bytes from memory, the 256-bit one 32.
            let a = arg(0)?;
            let mut a = a.to_vec();
            if a.len() == 8 {
                a.resize(16, 0);
            }
            if !matches!(out_size, 16 | 32) || a.len() < out_size.min(16) {
                return None;
            }
            let mut out = Vec::with_capacity(out_size);
            for lane in 0..out_size / 16 {
                let base = lane * 16;
                let low = read_elem_u64(&a[base..base + 16], 0, 8);
                push64(&mut out, [low, low]);
            }
            Some(out)
        }
        "vblendps_avx" | "vblendpd_avx" => {
            let width = if name == "vblendps_avx" { 4 } else { 8 };
            let (a, b, mask) = (arg(0)?, arg(1)?, imm(2)?);
            if a.len() != out_size || b.len() != out_size || !matches!(out_size, 16 | 32) {
                return None;
            }
            let mut out = a.to_vec();
            for i in 0..out_size / width {
                if (mask >> i) & 1 != 0 {
                    out[i * width..(i + 1) * width].copy_from_slice(&b[i * width..(i + 1) * width]);
                }
            }
            Some(out)
        }
        "vpalignr_avx" => {
            let (hi, lo, count) = (arg(0)?, arg(1)?, imm(2)? as usize);
            per_lane2(hi, lo, out_size, |hi, lo, out| {
                let mut cat = [0u8; 32];
                cat[..16].copy_from_slice(lo);
                cat[16..].copy_from_slice(hi);
                for i in 0..16 {
                    out.push(cat.get(i + count).copied().unwrap_or(0));
                }
                Some(())
            })
        }
        "vmpsadbw_avx" => {
            let m = imm(2)?;
            per_lane2(arg(0)?, arg(1)?, out_size, |a, b, out| {
                out.extend(mpsadbw(a, b, m)?);
                Some(())
            })
        }
        "vdppd_avx" => dppd(arg(0)?, arg(1)?, imm(2)?),
        "vinsertps_avx" => {
            let (dst, src, m) = (arg(0)?, arg(1)?, imm(2)?);
            super::insertps(dst, src, m)
        }
        "vpinsrb_avx" | "vpinsrw_avx" => {
            let width = if name == "vpinsrb_avx" { 1 } else { 2 };
            let (a, v, m) = (arg(0)?, arg(1)?, imm(2)?);
            if a.len() != 16 || v.len() < width {
                return None;
            }
            let mut out = a.to_vec();
            let slot = usize::from(m) & (16 / width - 1);
            out[slot * width..(slot + 1) * width].copy_from_slice(&v[..width]);
            Some(out)
        }
        // --- partial moves ------------------------------------------------------
        "vmovhps_avx" | "vmovhpd_avx" | "vmovlps_avx" | "vmovlpd_avx" => {
            let high = name.starts_with("vmovh");
            match args.len() {
                // load: merge a 64-bit memory operand into one half of `a`.
                2 => {
                    let (a, m) = (arg(0)?, arg(1)?);
                    if a.len() != 16 || m.len() != 8 {
                        return None;
                    }
                    let mut out = a.to_vec();
                    out[if high { 8..16 } else { 0..8 }].copy_from_slice(m);
                    Some(out)
                }
                // store: the selected half of the register.
                1 => {
                    let a = arg(0)?;
                    (a.len() == 16).then(|| a[if high { 8..16 } else { 0..8 }].to_vec())
                }
                _ => None,
            }
        }
        "vmovhlps_avx" => {
            let (a, b) = (arg(0)?, arg(1)?);
            (a.len() == 16 && b.len() == 16).then(|| [&b[8..16], &a[8..16]].concat())
        }
        "vmovlhps_avx" => {
            let (a, b) = (arg(0)?, arg(1)?);
            (a.len() == 16 && b.len() == 16).then(|| [&a[0..8], &b[0..8]].concat())
        }
        "vmovmskps_avx" | "vmovmskpd_avx" => {
            let width = if name == "vmovmskps_avx" { 4 } else { 8 };
            let a = arg(0)?;
            if !matches!(a.len(), 16 | 32) || out_size != 4 {
                return None;
            }
            let mut mask = 0u32;
            for i in 0..a.len() / width {
                mask |= u32::from(a[i * width + width - 1] >> 7) << i;
            }
            Some(mask.to_le_bytes().to_vec())
        }
        // Non-temporal hints have no architectural effect on the value.
        "vmovntdq_avx" | "vmovntdqa_avx" | "vmovntpd_avx" | "vmovntps_avx" => {
            let a = arg(0)?;
            (a.len() == out_size).then(|| a.to_vec())
        }
        // --- conversions --------------------------------------------------------
        "vcvtdq2ps_avx" => {
            (env.mxcsr_rc == 0).then_some(())?;
            let a = arg(0)?;
            (a.len() == out_size && matches!(out_size, 16 | 32)).then(|| {
                let mut out = vec![0u8; out_size];
                for i in 0..out_size / 4 {
                    let v = read_elem_u64(a, i, 4) as u32 as i32;
                    write_elem_u64(&mut out, i, 4, u64::from((v as f32).to_bits()));
                }
                out
            })
        }
        "vcvtdq2pd_avx" => {
            let a = arg(0)?;
            let n = out_size / 8;
            (matches!(out_size, 16 | 32) && a.len() >= n * 4).then(|| {
                let mut out = vec![0u8; out_size];
                for i in 0..n {
                    let v = read_elem_u64(a, i, 4) as u32 as i32;
                    write_elem_u64(&mut out, i, 8, f64::from(v).to_bits());
                }
                out
            })
        }
        "vcvtps2pd_avx" => {
            let a = arg(0)?;
            let n = out_size / 8;
            (matches!(out_size, 16 | 32) && a.len() >= n * 4).then(|| {
                let mut out = vec![0u8; out_size];
                for i in 0..n {
                    write_elem_u64(
                        &mut out,
                        i,
                        8,
                        f32_to_f64_bits(read_elem_u64(a, i, 4) as u32),
                    );
                }
                out
            })
        }
        "vcvtps2dq_avx" | "vcvttps2dq_avx" => {
            let mode = if name == "vcvttps2dq_avx" {
                3
            } else {
                env.mxcsr_rc
            };
            let a = arg(0)?;
            (a.len() == out_size && matches!(out_size, 16 | 32)).then(|| {
                let mut out = vec![0u8; out_size];
                for i in 0..out_size / 4 {
                    let f = f64::from(f32::from_bits(read_elem_u64(a, i, 4) as u32));
                    write_elem_u64(&mut out, i, 4, u64::from(f_to_i32(f, mode)));
                }
                out
            })
        }
        "vcvtpd2dq_avx" | "vcvttpd2dq_avx" => {
            let mode = if name == "vcvttpd2dq_avx" {
                3
            } else {
                env.mxcsr_rc
            };
            let a = arg(0)?;
            let n = a.len() / 8;
            (out_size == 16 && matches!(a.len(), 16 | 32)).then(|| {
                let mut out = vec![0u8; 16];
                for i in 0..n {
                    let f = f64::from_bits(read_elem_u64(a, i, 8));
                    write_elem_u64(&mut out, i, 4, u64::from(f_to_i32(f, mode)));
                }
                out
            })
        }
        "vcvtpd2ps_avx" => {
            (env.mxcsr_rc == 0).then_some(())?;
            let a = arg(0)?;
            let n = a.len() / 8;
            (out_size == 16 && matches!(a.len(), 16 | 32)).then(|| {
                let mut out = vec![0u8; 16];
                for i in 0..n {
                    let bits = f64_to_f32_bits(read_elem_u64(a, i, 8)).unwrap_or(0);
                    write_elem_u64(&mut out, i, 4, u64::from(bits));
                }
                out
            })
        }
        _ => None,
    }
}

fn unary32(a: &[u8], out_size: usize, f: impl Fn(u32) -> u32) -> Option<Vec<u8>> {
    if a.len() != out_size || !matches!(out_size, 16 | 32) {
        return None;
    }
    let mut out = Vec::with_capacity(out_size);
    for lane in lanes(a) {
        out.extend(fp_unop_f32(lane, &f)?);
    }
    Some(out)
}

fn unary64(a: &[u8], out_size: usize, f: impl Fn(u64) -> u64) -> Option<Vec<u8>> {
    if a.len() != out_size || !matches!(out_size, 16 | 32) {
        return None;
    }
    let mut out = Vec::with_capacity(out_size);
    for lane in lanes(a) {
        out.extend(fp_unop_f64(lane, &f)?);
    }
    Some(out)
}

/// `vpermilps` / `vpermilpd`: the variable form takes `(data, control)`, the
/// immediate form `(data, imm8)`. Selection never crosses a 128-bit lane.
fn permil(data: &[u8], ctl: &[u8], out_size: usize, width: usize) -> Option<Vec<u8>> {
    if data.len() != out_size || !matches!(out_size, 16 | 32) {
        return None;
    }
    let per_lane = 16 / width;
    let mut out = vec![0u8; out_size];
    let imm_form = ctl.len() == 1;
    if !imm_form && ctl.len() != out_size {
        return None;
    }
    for lane in 0..out_size / 16 {
        for i in 0..per_lane {
            let sel = if imm_form {
                let m = ctl[0];
                if width == 4 {
                    usize::from(m >> (2 * i)) & 3
                } else {
                    // vpermilpd imm8 carries one bit per output element,
                    // two per lane, taken in order across the register.
                    usize::from(m >> (lane * per_lane + i)) & 1
                }
            } else {
                let c = read_elem_u64(ctl, lane * per_lane + i, width);
                if width == 4 {
                    (c & 3) as usize
                } else {
                    ((c >> 1) & 1) as usize
                }
            };
            let from = lane * 16 + sel * width;
            let to = lane * 16 + i * width;
            out[to..to + width].copy_from_slice(&data[from..from + width]);
        }
    }
    Some(out)
}

/// Every operation here is checked against the host CPU's own AVX instruction
/// (through `core::arch`), not against another Fission handler: the SDM's
/// result for each operand pattern, NaN payloads and signed zeros included.
#[cfg(test)]
#[allow(clippy::undocumented_unsafe_blocks)] // SAFETY: every test returns early unless `avx` is detected, and its loads/stores use local 16/32-byte buffers.
mod tests {
    use super::*;
    use std::arch::x86_64::*;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn bytes(&mut self, n: usize, wide: bool) -> Vec<u8> {
            const F32: [u32; 12] = [
                0x0000_0000,
                0x8000_0000,
                0x3F80_0000,
                0xBFC0_0000,
                0x7F80_0000,
                0xFF80_0000,
                0x7FC0_0001,
                0x7FA0_0000,
                0xFFC0_0000,
                0x7F7F_FFFF,
                0x4B00_0001,
                0xC2F6_E979,
            ];
            let mut out = Vec::with_capacity(n);
            while out.len() < n {
                let r = self.next();
                if wide {
                    let v = match r & 7 {
                        0 => u64::from(F32[(r >> 8) as usize % 12]) << 32 | 0x3FF0_0000,
                        1 => 0x7FF8_0000_0000_0001,
                        2 => 0x7FF0_0000_0000_0000,
                        3 => 0x8000_0000_0000_0000,
                        _ => self.next(),
                    };
                    out.extend_from_slice(&v.to_le_bytes());
                } else {
                    let v = if r & 3 == 0 {
                        self.next() as u32
                    } else {
                        F32[(r >> 8) as usize % 12]
                    };
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            out.truncate(n);
            out
        }
    }

    fn avx() -> bool {
        is_x86_feature_detected!("avx")
    }

    fn env() -> Env {
        Env {
            round_mode: 0,
            mxcsr_rc: 0,
        }
    }

    fn ps(v: &[u8]) -> __m256 {
        let mut b = [0u8; 32];
        b[..v.len()].copy_from_slice(v);
        // SAFETY: `b` is 32 readable bytes.
        unsafe { _mm256_loadu_ps(b.as_ptr().cast()) }
    }

    fn pd(v: &[u8]) -> __m256d {
        let mut b = [0u8; 32];
        b[..v.len()].copy_from_slice(v);
        // SAFETY: `b` is 32 readable bytes.
        unsafe { _mm256_loadu_pd(b.as_ptr().cast()) }
    }

    fn bytes_ps(x: __m256, n: usize) -> Vec<u8> {
        let mut b = [0u8; 32];
        // SAFETY: `b` is 32 writable bytes.
        unsafe { _mm256_storeu_ps(b.as_mut_ptr().cast(), x) };
        b[..n].to_vec()
    }

    fn bytes_pd(x: __m256d, n: usize) -> Vec<u8> {
        let mut b = [0u8; 32];
        // SAFETY: `b` is 32 writable bytes.
        unsafe { _mm256_storeu_pd(b.as_mut_ptr().cast(), x) };
        b[..n].to_vec()
    }

    /// Run `$host` (an expression over `a: __m256`, `b: __m256`) at the full
    /// 256-bit width and compare each 128-bit prefix with `compute`.
    macro_rules! check_ps {
        ($name:literal, $host:expr) => {{
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
            for _ in 0..400 {
                for n in [16usize, 32] {
                    let (ab, bb) = (rng.bytes(n, false), rng.bytes(n, false));
                    let (a, b) = (ps(&ab), ps(&bb));
                    #[allow(clippy::redundant_closure_call)]
                    let want = bytes_ps(unsafe { ($host)(a, b) }, n);
                    let got = compute($name, &[ab.clone(), bb.clone()], n, env());
                    assert_eq!(
                        got,
                        Some(want),
                        "{} width {n} a={ab:02x?} b={bb:02x?}",
                        $name
                    );
                }
            }
        }};
    }

    macro_rules! check_pd {
        ($name:literal, $host:expr) => {{
            let mut rng = Rng(0xD1B5_4A32_D192_ED03);
            for _ in 0..400 {
                for n in [16usize, 32] {
                    let (ab, bb) = (rng.bytes(n, true), rng.bytes(n, true));
                    let (a, b) = (pd(&ab), pd(&bb));
                    #[allow(clippy::redundant_closure_call)]
                    let want = bytes_pd(unsafe { ($host)(a, b) }, n);
                    let got = compute($name, &[ab.clone(), bb.clone()], n, env());
                    assert_eq!(
                        got,
                        Some(want),
                        "{} width {n} a={ab:02x?} b={bb:02x?}",
                        $name
                    );
                }
            }
        }};
    }

    #[test]
    fn packed_arithmetic_matches_the_host_cpu() {
        if !avx() {
            return;
        }
        check_ps!("vmaxps_avx", |a, b| _mm256_max_ps(a, b));
        check_ps!("vminps_avx", |a, b| _mm256_min_ps(a, b));
        check_pd!("vmaxpd_avx", |a, b| _mm256_max_pd(a, b));
        check_pd!("vminpd_avx", |a, b| _mm256_min_pd(a, b));
        check_ps!("vhaddps_avx", |a, b| _mm256_hadd_ps(a, b));
        check_ps!("vhsubps_avx", |a, b| _mm256_hsub_ps(a, b));
        check_pd!("vhaddpd_avx", |a, b| _mm256_hadd_pd(a, b));
        check_pd!("vhsubpd_avx", |a, b| _mm256_hsub_pd(a, b));
        check_ps!("vaddsubps_avx", |a, b| _mm256_addsub_ps(a, b));
        check_pd!("vaddsubpd_avx", |a, b| _mm256_addsub_pd(a, b));
        check_ps!("vunpcklps_avx", |a, b| _mm256_unpacklo_ps(a, b));
        check_ps!("vunpckhps_avx", |a, b| _mm256_unpackhi_ps(a, b));
        check_pd!("vunpcklpd_avx", |a, b| _mm256_unpacklo_pd(a, b));
        check_pd!("vunpckhpd_avx", |a, b| _mm256_unpackhi_pd(a, b));
    }

    /// All 32 comparison predicates, packed and scalar, on operands that
    /// include NaNs, signed zeros and infinities.
    #[test]
    fn compare_predicates_match_the_host_cpu() {
        if !avx() {
            return;
        }
        macro_rules! preds {
            ($($p:literal),*) => {$({
                let mut rng = Rng(0xA076_1D64_78BD_642F ^ $p);
                for _ in 0..200 {
                    let (ab, bb) = (rng.bytes(32, false), rng.bytes(32, false));
                    let want = bytes_ps(unsafe { _mm256_cmp_ps::<$p>(ps(&ab), ps(&bb)) }, 32);
                    let imm = vec![$p as u8];
                    let got = compute("vcmpps_avx", &[ab.clone(), bb.clone(), imm.clone()], 32, env());
                    assert_eq!(got, Some(want), "vcmpps pred {} a={ab:02x?} b={bb:02x?}", $p);
                    // Scalar: element 0 compared, the rest from `a`.
                    let (a16, b16) = (ab[..16].to_vec(), bb[..16].to_vec());
                    let want_s = bytes_ps(
                        unsafe {
                            _mm256_castps128_ps256(_mm_cmp_ss::<$p>(
                                _mm256_castps256_ps128(ps(&a16)),
                                _mm256_castps256_ps128(ps(&b16)),
                            ))
                        },
                        16,
                    );
                    let got_s = compute("vcmpss_avx", &[a16, b16[..4].to_vec(), imm.clone()], 16, env());
                    assert_eq!(got_s, Some(want_s), "vcmpss pred {}", $p);

                    let (ab, bb) = (rng.bytes(32, true), rng.bytes(32, true));
                    let want = bytes_pd(unsafe { _mm256_cmp_pd::<$p>(pd(&ab), pd(&bb)) }, 32);
                    let got = compute("vcmppd_avx", &[ab.clone(), bb.clone(), imm.clone()], 32, env());
                    assert_eq!(got, Some(want), "vcmppd pred {} a={ab:02x?} b={bb:02x?}", $p);
                    let (a16, b16) = (ab[..16].to_vec(), bb[..16].to_vec());
                    let want_s = bytes_pd(
                        unsafe {
                            _mm256_castpd128_pd256(_mm_cmp_sd::<$p>(
                                _mm256_castpd256_pd128(pd(&a16)),
                                _mm256_castpd256_pd128(pd(&b16)),
                            ))
                        },
                        16,
                    );
                    let got_s = compute("vcmpsd_avx", &[a16, b16[..8].to_vec(), imm], 16, env());
                    assert_eq!(got_s, Some(want_s), "vcmpsd pred {}", $p);
                }
            })*};
        }
        preds!(
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31
        );
    }

    #[test]
    fn permutes_and_integer_shuffles_match_the_host_cpu() {
        if !avx() {
            return;
        }
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        macro_rules! imms {
            ($($i:literal),*) => {$({
                for _ in 0..40 {
                    let ab = rng.bytes(32, false);
                    let want = bytes_ps(unsafe { _mm256_permute_ps::<$i>(ps(&ab)) }, 32);
                    assert_eq!(compute("vpermilps_avx", &[ab.clone(), vec![$i]], 32, env()), Some(want));
                    let want = bytes_pd(unsafe { _mm256_permute_pd::<{ $i & 15 }>(pd(&ab)) }, 32);
                    assert_eq!(
                        compute("vpermilpd_avx", &[ab.clone(), vec![$i & 15]], 32, env()),
                        Some(want)
                    );
                    let bb = rng.bytes(32, false);
                    let want: Vec<u8> = {
                        let (a, b) = (
                            unsafe { _mm256_loadu_si256(ab.as_ptr().cast()) },
                            unsafe { _mm256_loadu_si256(bb.as_ptr().cast()) },
                        );
                        let r = unsafe { _mm256_alignr_epi8::<$i>(a, b) };
                        let mut o = [0u8; 32];
                        unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), r) };
                        o.to_vec()
                    };
                    assert_eq!(
                        compute("vpalignr_avx", &[ab.clone(), bb.clone(), vec![$i]], 32, env()),
                        Some(want),
                        "palignr {}",
                        $i
                    );
                    let want = bytes_ps(unsafe { _mm256_blend_ps::<$i>(ps(&ab), ps(&bb)) }, 32);
                    assert_eq!(
                        compute("vblendps_avx", &[ab.clone(), bb.clone(), vec![$i]], 32, env()),
                        Some(want)
                    );
                }
            })*};
        }
        imms!(
            0, 1, 2, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 0x55, 0xAA, 0xE4, 0xFF
        );
        // Variable permutes take the control from a vector.
        for _ in 0..200 {
            let (ab, cb) = (rng.bytes(32, false), rng.bytes(32, false));
            let want = bytes_ps(
                unsafe { _mm256_permutevar_ps(ps(&ab), _mm256_loadu_si256(cb.as_ptr().cast())) },
                32,
            );
            assert_eq!(
                compute("vpermilps_avx", &[ab.clone(), cb.clone()], 32, env()),
                Some(want)
            );
            let want = bytes_pd(
                unsafe { _mm256_permutevar_pd(pd(&ab), _mm256_loadu_si256(cb.as_ptr().cast())) },
                32,
            );
            assert_eq!(compute("vpermilpd_avx", &[ab, cb], 32, env()), Some(want));
        }
    }

    #[test]
    fn conversions_and_masks_match_the_host_cpu() {
        if !avx() {
            return;
        }
        let mut rng = Rng(0xC2B2_AE3D_27D4_EB4F);
        for _ in 0..300 {
            let ab = rng.bytes(32, false);
            let want = bytes_ps(
                unsafe { _mm256_cvtepi32_ps(_mm256_loadu_si256(ab.as_ptr().cast())) },
                32,
            );
            assert_eq!(
                compute("vcvtdq2ps_avx", std::slice::from_ref(&ab), 32, env()),
                Some(want)
            );
            let want = {
                let r = unsafe { _mm256_cvtps_epi32(ps(&ab)) };
                let mut o = [0u8; 32];
                unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), r) };
                o.to_vec()
            };
            assert_eq!(
                compute("vcvtps2dq_avx", std::slice::from_ref(&ab), 32, env()),
                Some(want)
            );
            let want = {
                let r = unsafe { _mm256_cvttps_epi32(ps(&ab)) };
                let mut o = [0u8; 32];
                unsafe { _mm256_storeu_si256(o.as_mut_ptr().cast(), r) };
                o.to_vec()
            };
            assert_eq!(
                compute("vcvttps2dq_avx", std::slice::from_ref(&ab), 32, env()),
                Some(want)
            );
            let want = bytes_pd(
                unsafe { _mm256_cvtps_pd(_mm256_castps256_ps128(ps(&ab))) },
                32,
            );
            assert_eq!(
                compute("vcvtps2pd_avx", &[ab[..16].to_vec()], 32, env()),
                Some(want)
            );
            let want = bytes_pd(
                unsafe {
                    _mm256_cvtepi32_pd(_mm256_castsi256_si128(_mm256_loadu_si256(
                        ab.as_ptr().cast(),
                    )))
                },
                32,
            );
            assert_eq!(
                compute("vcvtdq2pd_avx", &[ab[..16].to_vec()], 32, env()),
                Some(want)
            );
            let want = (unsafe { _mm256_movemask_ps(ps(&ab)) } as u32)
                .to_le_bytes()
                .to_vec();
            assert_eq!(
                compute("vmovmskps_avx", std::slice::from_ref(&ab), 4, env()),
                Some(want)
            );

            let db = rng.bytes(32, true);
            let want = {
                let r = unsafe { _mm256_cvtpd_epi32(pd(&db)) };
                let mut o = [0u8; 16];
                unsafe { _mm_storeu_si128(o.as_mut_ptr().cast(), r) };
                o.to_vec()
            };
            assert_eq!(
                compute("vcvtpd2dq_avx", std::slice::from_ref(&db), 16, env()),
                Some(want)
            );
            let want = {
                let r = unsafe { _mm256_cvttpd_epi32(pd(&db)) };
                let mut o = [0u8; 16];
                unsafe { _mm_storeu_si128(o.as_mut_ptr().cast(), r) };
                o.to_vec()
            };
            assert_eq!(
                compute("vcvttpd2dq_avx", std::slice::from_ref(&db), 16, env()),
                Some(want)
            );
            let want = {
                let r = unsafe { _mm256_cvtpd_ps(pd(&db)) };
                let mut o = [0u8; 16];
                unsafe { _mm_storeu_ps(o.as_mut_ptr().cast(), r) };
                o.to_vec()
            };
            assert_eq!(
                compute("vcvtpd2ps_avx", std::slice::from_ref(&db), 16, env()),
                Some(want)
            );
            let want = (unsafe { _mm256_movemask_pd(pd(&db)) } as u32)
                .to_le_bytes()
                .to_vec();
            assert_eq!(compute("vmovmskpd_avx", &[db], 4, env()), Some(want));
        }
    }
}
