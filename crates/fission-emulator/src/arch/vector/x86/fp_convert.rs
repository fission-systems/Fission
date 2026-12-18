//! Scalar and half-precision conversions that SLEIGH leaves as a `CALLOTHER`:
//! the EVEX `vcvt{,t}{sd,ss,sh}2{si,usi}` and `vcvt{,u}si2{sd,ss,sh}` families,
//! `vcvttph2dq`, and the F16C `vcvtps2ph`.
//!
//! As in `vex_ops`, the lifting template owns the register write; these
//! functions compute the raw result bytes from the operand bytes, so
//! [`compute`] is a pure function of them and of the rounding state.
//!
//! One rounding routine ([`encode`]) turns any `sign * magnitude * 2^exp`
//! into binary16/32/64 under any of the four rounding modes, so integer to
//! float, double to half and the rest share the same code path.
//!
//! Not modeled, as for the other handlers here: the MXCSR exception flags,
//! unmasked SIMD FP exceptions, and the EVEX embedded rounding / SAE encoding
//! (the template has no operand for it, so MXCSR.RC is always used).

use super::{read_bytes, read_const_u64, read_elem_u64, resolve_round_mode, write_sse_result};
use crate::arch::vector::UpperBitsPolicy;
use crate::core::Emulator;
use fission_pcode_ir::ir::{PcodeOp, Varnode};

const NAMES: &[&str] = &[
    "vcvtps2ph_f16c",
    "vcvtsd2si_avx512f",
    "vcvtsd2usi_avx512f",
    "vcvtsh2si_avx512fp16",
    "vcvtsh2usi_avx512fp16",
    "vcvtsi2sd_avx512f",
    "vcvtsi2sh_avx512fp16",
    "vcvtsi2ss_avx512f",
    "vcvtss2si_avx512f",
    "vcvtss2usi_avx512f",
    "vcvttph2dq_avx512fp16",
    "vcvttsd2si_avx512f",
    "vcvttsd2usi_avx512f",
    "vcvttsh2si_avx512fp16",
    "vcvttsh2usi_avx512fp16",
    "vcvttss2si_avx512f",
    "vcvttss2usi_avx512f",
    "vcvtusi2sd_avx512f",
    "vcvtusi2sh_avx512fp16",
    "vcvtusi2ss_avx512f",
];

pub(super) fn is_known(name: &str) -> bool {
    NAMES.binary_search(&name).is_ok()
}

/// DAZ/FTZ guard shape (see `host_fp_userop`): only the float sources of the
/// single/double conversions are subject to DAZ; the half-precision forms
/// always handle denormals.
pub(super) fn flush_shape(name: &str) -> Option<(usize, &'static [usize], bool, bool)> {
    Some(match name {
        "vcvtsd2si_avx512f"
        | "vcvtsd2usi_avx512f"
        | "vcvttsd2si_avx512f"
        | "vcvttsd2usi_avx512f" => (8, &[1], true, false),
        "vcvtss2si_avx512f"
        | "vcvtss2usi_avx512f"
        | "vcvttss2si_avx512f"
        | "vcvttss2usi_avx512f" => (4, &[1], true, false),
        "vcvtps2ph_f16c" => (4, &[1], false, true),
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
    let mxcsr_rc = emu
        .read_register_u64("MXCSR")
        .map_or(0, |m| ((m >> 13) & 3) as u8);
    // `vcvtps2ph` takes its mode from imm8 (bit 2 selects MXCSR.RC).
    let mode = if name == "vcvtps2ph_f16c" {
        read_const_u64(op, op.inputs.len() - 1)
            .map(|imm| resolve_round_mode(emu, imm))
            .unwrap_or(0)
    } else {
        mxcsr_rc
    };
    let Some(res) = compute(name, &args, out.size as usize, mode) else {
        return false;
    };
    // A 32-bit destination register is zero-extended by the template, and the
    // vector forms take their upper lanes from the operands.
    write_sse_result(emu, out, &res, UpperBitsPolicy::PreserveUpper)
}

// ---- number formats --------------------------------------------------------

#[derive(Clone, Copy)]
struct Fmt {
    /// Stored fraction bits.
    frac: u32,
    /// Exponent field bits.
    exp: u32,
}

const F16: Fmt = Fmt { frac: 10, exp: 5 };
const F32: Fmt = Fmt { frac: 23, exp: 8 };
const F64: Fmt = Fmt { frac: 52, exp: 11 };

impl Fmt {
    fn bias(self) -> i32 {
        (1 << (self.exp - 1)) - 1
    }
    fn emin(self) -> i32 {
        1 - self.bias()
    }
    fn emax(self) -> i32 {
        self.bias()
    }
    /// Precision including the hidden bit.
    fn p(self) -> u32 {
        self.frac + 1
    }
}

/// `sign * m * 2^e` rounded into `fmt` under `mode` (0 nearest-even, 1 toward
/// -inf, 2 toward +inf, 3 toward zero), as the bit pattern.
fn encode(fmt: Fmt, sign: bool, m: u128, e: i32, mode: u8) -> u64 {
    let sign_bit = u64::from(sign) << (fmt.frac + fmt.exp);
    if m == 0 {
        return sign_bit;
    }
    let msb = 127 - m.leading_zeros() as i32;
    let top = msb + e; // exponent of the leading bit
    // Exponent of one unit in the last place of the result.
    let q = top.max(fmt.emin()) - (fmt.p() as i32 - 1);
    let shift = q - e;
    let mut mant: u128;
    let up = |rem_nonzero: bool, half_cmp: std::cmp::Ordering, odd: bool| match mode & 3 {
        0 => half_cmp == std::cmp::Ordering::Greater || (half_cmp.is_eq() && odd),
        1 => sign && rem_nonzero,
        2 => !sign && rem_nonzero,
        _ => false,
    };
    if shift <= 0 {
        mant = m << (-shift) as u32;
    } else if shift >= 128 {
        mant = 0;
        // The whole magnitude is below half an ulp unless shift == 128 exactly,
        // which cannot happen: `m` has at most 128 bits and `top >= emin - ...`.
        if up(true, std::cmp::Ordering::Less, false) {
            mant = 1;
        }
    } else {
        mant = m >> shift;
        let rem = m & ((1u128 << shift) - 1);
        let half = 1u128 << (shift - 1);
        if up(rem != 0, rem.cmp(&half), mant & 1 == 1) {
            mant += 1;
        }
    }
    let mut q = q;
    if mant >> fmt.p() != 0 {
        mant >>= 1;
        q += 1;
    }
    if mant == 0 {
        return sign_bit;
    }
    if mant >> fmt.frac == 0 {
        // Subnormal: q == emin - frac.
        return sign_bit | mant as u64;
    }
    let exp = q + fmt.frac as i32; // unbiased exponent of the leading bit
    if exp > fmt.emax() {
        let inf = ((1u64 << fmt.exp) - 1) << fmt.frac;
        let max = inf - 1;
        let to_inf = match mode & 3 {
            0 => true,
            1 => sign,
            2 => !sign,
            _ => false,
        };
        return sign_bit | if to_inf { inf } else { max };
    }
    let biased = (exp + fmt.bias()) as u64;
    sign_bit | (biased << fmt.frac) | (mant as u64 & ((1u64 << fmt.frac) - 1))
}

/// A finite binary value `(sign, magnitude, exponent)` of `fmt`, or the class
/// of a special one.
enum Decoded {
    Finite(bool, u128, i32),
    Inf(bool),
    Nan,
}

fn decode(fmt: Fmt, bits: u64) -> Decoded {
    let sign = bits >> (fmt.frac + fmt.exp) & 1 == 1;
    let exp = (bits >> fmt.frac) & ((1 << fmt.exp) - 1);
    let frac = bits & ((1u64 << fmt.frac) - 1);
    if exp == (1 << fmt.exp) - 1 {
        return if frac == 0 {
            Decoded::Inf(sign)
        } else {
            Decoded::Nan
        };
    }
    if exp == 0 {
        Decoded::Finite(sign, u128::from(frac), fmt.emin() - fmt.frac as i32)
    } else {
        Decoded::Finite(
            sign,
            u128::from(frac | 1u64 << fmt.frac),
            exp as i32 - fmt.bias() - fmt.frac as i32,
        )
    }
}

/// Integer part of `value` rounded under `mode`, as a sign and magnitude, or
/// `None` for NaN or infinity. Used by every float to integer conversion.
fn round_to_int(fmt: Fmt, bits: u64, mode: u8) -> Option<(bool, u128)> {
    let Decoded::Finite(sign, m, e) = decode(fmt, bits) else {
        return None;
    };
    if m == 0 {
        return Some((sign, 0));
    }
    if e >= 0 {
        // Large values are far outside any integer range; cap the shift.
        return Some((sign, if e > 70 { u128::MAX } else { m << e as u32 }));
    }
    let shift = (-e) as u32;
    if shift >= 128 {
        let up = match mode & 3 {
            1 => sign,
            2 => !sign,
            _ => false,
        };
        return Some((sign, u128::from(up)));
    }
    let int = m >> shift;
    let rem = m & ((1u128 << shift) - 1);
    let half = 1u128 << (shift - 1);
    let up = match mode & 3 {
        0 => rem > half || (rem == half && int & 1 == 1),
        1 => sign && rem != 0,
        2 => !sign && rem != 0,
        _ => false,
    };
    Some((sign, int + u128::from(up)))
}

/// `value` converted to an integer of `bytes` width. Out of range and NaN give
/// the "integer indefinite": `0x80..0` when signed, all ones when unsigned.
fn float_to_int(fmt: Fmt, bits: u64, mode: u8, bytes: usize, signed: bool) -> u64 {
    let width = bytes as u32 * 8;
    let indefinite = if signed {
        1u64 << (width - 1)
    } else if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let Some((sign, mag)) = round_to_int(fmt, bits, mode) else {
        return indefinite;
    };
    let value = if signed {
        let limit = 1u128 << (width - 1);
        if sign {
            if mag > limit {
                return indefinite;
            }
            (mag as u64).wrapping_neg()
        } else {
            if mag >= limit {
                return indefinite;
            }
            mag as u64
        }
    } else {
        if mag != 0 && sign {
            return indefinite;
        }
        if mag >> width != 0 {
            return indefinite;
        }
        mag as u64
    };
    if width == 64 {
        value
    } else {
        value & ((1u64 << width) - 1)
    }
}

fn int_to_float(fmt: Fmt, raw: u64, bytes: usize, signed: bool, mode: u8) -> u64 {
    let (sign, mag) = if signed {
        let v = match bytes {
            4 => i64::from(raw as u32 as i32),
            _ => raw as i64,
        };
        (v < 0, u128::from(v.unsigned_abs()))
    } else {
        (
            false,
            u128::from(if bytes == 4 { raw & 0xFFFF_FFFF } else { raw }),
        )
    };
    encode(fmt, sign, mag, 0, mode)
}

fn put(out: &mut [u8], bits: u64, bytes: usize) {
    out[..bytes].copy_from_slice(&bits.to_le_bytes()[..bytes]);
}

/// Parse `vcvt{t}?{sd|ss|sh}2{si|usi}_*`: (truncating, source format, signed).
fn float_to_int_form(name: &str) -> Option<(bool, Fmt, bool)> {
    let rest = name.strip_prefix("vcvt")?;
    let (trunc, rest) = match rest.strip_prefix('t') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let (fmt, rest) = if let Some(r) = rest.strip_prefix("sd") {
        (F64, r)
    } else if let Some(r) = rest.strip_prefix("ss") {
        (F32, r)
    } else if let Some(r) = rest.strip_prefix("sh") {
        (F16, r)
    } else {
        return None;
    };
    let signed = if rest.starts_with("2si_") {
        true
    } else if rest.starts_with("2usi_") {
        false
    } else {
        return None;
    };
    Some((trunc, fmt, signed))
}

/// Parse `vcvt{u}?si2{sd|ss|sh}_*`: (destination format, signed).
fn int_to_float_form(name: &str) -> Option<(Fmt, bool)> {
    let (signed, rest) = if let Some(r) = name.strip_prefix("vcvtsi2") {
        (true, r)
    } else {
        (false, name.strip_prefix("vcvtusi2")?)
    };
    let fmt = match rest.get(..2)? {
        "sd" => F64,
        "ss" => F32,
        "sh" => F16,
        _ => return None,
    };
    Some((fmt, signed))
}

pub(super) fn compute(name: &str, args: &[Vec<u8>], out_size: usize, mode: u8) -> Option<Vec<u8>> {
    if let Some((trunc, fmt, signed)) = float_to_int_form(name) {
        if !matches!(out_size, 4 | 8) {
            return None;
        }
        let src = args.first()?;
        let width = (fmt.frac + fmt.exp + 1) as usize / 8;
        if src.len() < width {
            return None;
        }
        let bits = read_elem_u64(src, 0, width);
        let mode = if trunc { 3 } else { mode };
        let v = float_to_int(fmt, bits, mode, out_size, signed);
        let mut out = vec![0u8; out_size];
        put(&mut out, v, out_size);
        return Some(out);
    }
    if let Some((fmt, signed)) = int_to_float_form(name) {
        let (src1, int) = (args.first()?, args.get(1)?);
        if src1.len() != 16 || out_size != 16 || !matches!(int.len(), 4 | 8) {
            return None;
        }
        let raw = read_elem_u64(int, 0, int.len());
        let bits = int_to_float(fmt, raw, int.len(), signed, mode);
        let mut out = src1.clone();
        put(&mut out, bits, (fmt.frac + fmt.exp + 1) as usize / 8);
        return Some(out);
    }
    match name {
        "vcvttph2dq_avx512fp16" => {
            let src = args.first()?;
            let n = out_size / 4;
            if !matches!(out_size, 16 | 32 | 64) || src.len() < n * 2 {
                return None;
            }
            let mut out = vec![0u8; out_size];
            for i in 0..n {
                let h = read_elem_u64(src, i, 2);
                let v = float_to_int(F16, h, 3, 4, true);
                out[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_le_bytes());
            }
            Some(out)
        }
        "vcvtps2ph_f16c" => {
            let src = args.first()?;
            let n = match src.len() {
                16 => 4,
                32 => 8,
                _ => return None,
            };
            if out_size < n * 2 {
                return None;
            }
            let mut out = vec![0u8; out_size];
            for i in 0..n {
                let bits = read_elem_u64(src, i, 4) as u32;
                let h = f32_to_f16(bits, mode);
                out[i * 2..i * 2 + 2].copy_from_slice(&h.to_le_bytes());
            }
            Some(out)
        }
        _ => None,
    }
}

/// binary32 to binary16: a NaN keeps its sign and the top of its payload with
/// the quiet bit set; everything else rounds under `mode`.
fn f32_to_f16(bits: u32, mode: u8) -> u16 {
    match decode(F32, u64::from(bits)) {
        Decoded::Nan => ((bits >> 16) & 0x8000) as u16 | 0x7E00 | ((bits >> 13) & 0x3FF) as u16,
        Decoded::Inf(sign) => (u16::from(sign) << 15) | 0x7C00,
        Decoded::Finite(sign, m, e) => encode(F16, sign, m, e, mode) as u16,
    }
}

#[cfg(test)]
#[allow(clippy::undocumented_unsafe_blocks)]
mod tests {
    use super::*;

    /// Deterministic bit patterns: specials plus a xorshift stream.
    fn patterns64() -> Vec<u64> {
        let mut v = vec![
            0,
            1,
            0x8000_0000_0000_0000,
            0x3FF0_0000_0000_0000,
            0xBFF0_0000_0000_0000,
            0x3FE0_0000_0000_0000,
            0x3FF8_0000_0000_0000,
            0x4004_0000_0000_0000,
            0x7FF0_0000_0000_0000,
            0xFFF0_0000_0000_0000,
            0x7FF8_0000_0000_0000,
            0xFFF8_0000_0000_0001,
            0x41DF_FFFF_FFC0_0000,
            0x41E0_0000_0000_0000,
            0xC1E0_0000_0000_0000,
            0xC1E0_0000_0020_0000,
            0x43DF_FFFF_FFFF_FFFF,
            0x43E0_0000_0000_0000,
            0xC3E0_0000_0000_0000,
            0x43F0_0000_0000_0000,
            0x41EF_FFFF_FFE0_0000,
            0x41F0_0000_0000_0000,
            0xBFE0_0000_0000_0000,
            0xBFD0_0000_0000_0000,
            0x0008_0000_0000_0000,
            0x400F_FFFF_FFFF_FFFF,
        ];
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..4000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            // Bias the exponent toward the integer-convertible range.
            let e = 0x380 + (s >> 58) as u64 * 0x10 % 0x100;
            v.push((s & 0x800F_FFFF_FFFF_FFFF) | (e << 52));
            v.push(s);
        }
        v
    }

    fn host_set_rounding(mode: u8) {
        let mut csr = 0u32;
        // SAFETY: `stmxcsr`/`ldmxcsr` read and write the calling thread's MXCSR through a live
        // local; only the rounding-control bits change, and the tests restore mode 0 afterwards.
        unsafe {
            core::arch::asm!("stmxcsr [{p}]", p = in(reg) &mut csr, options(nostack));
            csr = (csr & !0x6000) | (u32::from(mode) << 13);
            core::arch::asm!("ldmxcsr [{p}]", p = in(reg) &csr, options(nostack));
        }
    }

    #[test]
    fn float_to_int_matches_the_host_cpu() {
        use core::arch::x86_64::*;
        if !is_x86_feature_detected!("avx512f") {
            return;
        }
        for mode in 0..4u8 {
            host_set_rounding(mode);
            for &bits in &patterns64() {
                let d = f64::from_bits(bits);
                let f = f32::from_bits((bits >> 32) as u32);
                let vd = unsafe { _mm_set_sd(d) };
                let vs = unsafe { _mm_set_ss(f) };
                let c = |name: &str, src: u64, out: usize| {
                    let a = [src.to_le_bytes().to_vec()];
                    let r = compute(name, &a, out, mode).unwrap();
                    let mut b = [0u8; 8];
                    b[..out].copy_from_slice(&r);
                    u64::from_le_bytes(b)
                };
                let sb = u64::from(f.to_bits());
                unsafe {
                    assert_eq!(
                        c("vcvtsd2si_avx512f", bits, 4),
                        _mm_cvtsd_si32(vd) as u32 as u64,
                        "sd2si32 {bits:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtsd2si_avx512f", bits, 8),
                        _mm_cvtsd_si64(vd) as u64,
                        "sd2si64 {bits:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvttsd2si_avx512f", bits, 4),
                        _mm_cvttsd_si32(vd) as u32 as u64,
                        "tsd2si32 {bits:#x}"
                    );
                    assert_eq!(
                        c("vcvttsd2si_avx512f", bits, 8),
                        _mm_cvttsd_si64(vd) as u64,
                        "tsd2si64 {bits:#x}"
                    );
                    assert_eq!(
                        c("vcvtss2si_avx512f", sb, 4),
                        _mm_cvtss_si32(vs) as u32 as u64,
                        "ss2si32 {sb:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtss2si_avx512f", sb, 8),
                        _mm_cvtss_si64(vs) as u64,
                        "ss2si64 {sb:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvttss2si_avx512f", sb, 4),
                        _mm_cvttss_si32(vs) as u32 as u64,
                        "tss2si32 {sb:#x}"
                    );
                    assert_eq!(
                        c("vcvttss2si_avx512f", sb, 8),
                        _mm_cvttss_si64(vs) as u64,
                        "tss2si64 {sb:#x}"
                    );
                    assert_eq!(
                        c("vcvtsd2usi_avx512f", bits, 4),
                        u64::from(_mm_cvtsd_u32(vd)),
                        "sd2usi32 {bits:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtsd2usi_avx512f", bits, 8),
                        _mm_cvtsd_u64(vd),
                        "sd2usi64 {bits:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvttsd2usi_avx512f", bits, 4),
                        u64::from(_mm_cvttsd_u32(vd)),
                        "tsd2usi32 {bits:#x}"
                    );
                    assert_eq!(
                        c("vcvttsd2usi_avx512f", bits, 8),
                        _mm_cvttsd_u64(vd),
                        "tsd2usi64 {bits:#x}"
                    );
                    assert_eq!(
                        c("vcvtss2usi_avx512f", sb, 4),
                        u64::from(_mm_cvtss_u32(vs)),
                        "ss2usi32 {sb:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtss2usi_avx512f", sb, 8),
                        _mm_cvtss_u64(vs),
                        "ss2usi64 {sb:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvttss2usi_avx512f", sb, 4),
                        u64::from(_mm_cvttss_u32(vs)),
                        "tss2usi32 {sb:#x}"
                    );
                    assert_eq!(
                        c("vcvttss2usi_avx512f", sb, 8),
                        _mm_cvttss_u64(vs),
                        "tss2usi64 {sb:#x}"
                    );
                }
            }
        }
        host_set_rounding(0);
    }

    #[test]
    fn int_to_float_matches_the_host_cpu() {
        use core::arch::x86_64::*;
        if !is_x86_feature_detected!("avx512f") {
            return;
        }
        let src1 = [0xA5u8; 16];
        for mode in 0..4u8 {
            host_set_rounding(mode);
            for &raw in &patterns64() {
                let (i32v, i64v) = (raw as u32 as i32, raw as i64);
                let base = unsafe { _mm_loadu_si128(src1.as_ptr() as *const __m128i) };
                let (bd, bs): (__m128d, __m128) =
                    unsafe { (_mm_castsi128_pd(base), _mm_castsi128_ps(base)) };
                let bytes = |v: __m128| -> Vec<u8> {
                    let mut o = [0u8; 16];
                    unsafe { _mm_storeu_ps(o.as_mut_ptr() as *mut f32, v) };
                    o.to_vec()
                };
                let c = |name: &str, n: usize| {
                    let a = [src1.to_vec(), raw.to_le_bytes()[..n].to_vec()];
                    compute(name, &a, 16, mode).unwrap()
                };
                unsafe {
                    assert_eq!(
                        c("vcvtsi2sd_avx512f", 4),
                        bytes(_mm_castpd_ps(_mm_cvtsi32_sd(bd, i32v))),
                        "si2sd32 {raw:#x}"
                    );
                    assert_eq!(
                        c("vcvtsi2sd_avx512f", 8),
                        bytes(_mm_castpd_ps(_mm_cvtsi64_sd(bd, i64v))),
                        "si2sd64 {raw:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtsi2ss_avx512f", 4),
                        bytes(_mm_cvtsi32_ss(bs, i32v)),
                        "si2ss32 {raw:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtsi2ss_avx512f", 8),
                        bytes(_mm_cvtsi64_ss(bs, i64v)),
                        "si2ss64 {raw:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtusi2sd_avx512f", 4),
                        bytes(_mm_castpd_ps(_mm_cvtu32_sd(bd, raw as u32))),
                        "usi2sd32 {raw:#x}"
                    );
                    assert_eq!(
                        c("vcvtusi2sd_avx512f", 8),
                        bytes(_mm_castpd_ps(_mm_cvtu64_sd(bd, raw))),
                        "usi2sd64 {raw:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtusi2ss_avx512f", 4),
                        bytes(_mm_cvtu32_ss(bs, raw as u32)),
                        "usi2ss32 {raw:#x} rc{mode}"
                    );
                    assert_eq!(
                        c("vcvtusi2ss_avx512f", 8),
                        bytes(_mm_cvtu64_ss(bs, raw)),
                        "usi2ss64 {raw:#x} rc{mode}"
                    );
                }
            }
        }
        host_set_rounding(0);
    }

    #[test]
    fn ps2ph_matches_the_host_cpu() {
        use core::arch::x86_64::*;
        if !is_x86_feature_detected!("f16c") {
            return;
        }
        let pats = patterns64();
        macro_rules! check {
            ($imm:literal) => {
                for w in pats.chunks(4).filter(|w| w.len() == 4) {
                    let lanes: [u32; 4] =
                        std::array::from_fn(|i| (w[i] >> (if i % 2 == 0 { 0 } else { 32 })) as u32);
                    let mut src = Vec::new();
                    for l in lanes {
                        src.extend_from_slice(&l.to_le_bytes());
                    }
                    let got = compute("vcvtps2ph_f16c", &[src.clone(), vec![$imm]], 16, $imm as u8)
                        .unwrap();
                    let v = unsafe { _mm_loadu_ps(src.as_ptr() as *const f32) };
                    let mut want = [0u8; 16];
                    unsafe {
                        _mm_storeu_si128(want.as_mut_ptr() as *mut __m128i, _mm_cvtps_ph::<$imm>(v))
                    };
                    assert_eq!(got, want, "imm {} lanes {lanes:x?}", $imm);
                }
            };
        }
        check!(0);
        check!(1);
        check!(2);
        check!(3);
        // The 256-bit source: eight floats become eight halves.
        macro_rules! check256 {
            ($imm:literal) => {
                for w in pats.chunks(8).filter(|w| w.len() == 8) {
                    let mut src = Vec::new();
                    for (i, q) in w.iter().enumerate() {
                        src.extend_from_slice(
                            &((q >> (if i % 2 == 0 { 0 } else { 32 })) as u32).to_le_bytes(),
                        );
                    }
                    let got = compute("vcvtps2ph_f16c", &[src.clone(), vec![$imm]], 16, $imm as u8)
                        .unwrap();
                    let v = unsafe { _mm256_loadu_ps(src.as_ptr() as *const f32) };
                    let mut want = [0u8; 16];
                    unsafe {
                        _mm_storeu_si128(
                            want.as_mut_ptr() as *mut __m128i,
                            _mm256_cvtps_ph::<$imm>(v),
                        )
                    };
                    assert_eq!(got, want, "ymm imm {}", $imm);
                }
            };
        }
        check256!(0);
        check256!(1);
        check256!(2);
        check256!(3);
    }

    #[test]
    fn half_conversions_have_known_values() {
        // 65504 is the largest finite half; 65520 rounds to infinity (nearest).
        assert_eq!(encode(F16, false, 65504, 0, 0), 0x7BFF);
        assert_eq!(encode(F16, false, 65520, 0, 0), 0x7C00);
        assert_eq!(encode(F16, false, 65520, 0, 3), 0x7BFF);
        // The smallest subnormal and half of it (ties to even -> 0).
        assert_eq!(encode(F16, false, 1, -24, 0), 0x0001);
        assert_eq!(encode(F16, false, 1, -25, 0), 0x0000);
        assert_eq!(encode(F16, false, 1, -25, 2), 0x0001);
        // vcvttsh2si: -1.5 -> -1, NaN -> indefinite.
        let h = |bits: u16| vec![bits.to_le_bytes().to_vec()];
        assert_eq!(
            compute("vcvttsh2si_avx512fp16", &h(0xBE00), 4, 0).unwrap(),
            (-1i32).to_le_bytes()
        );
        assert_eq!(
            compute("vcvttsh2si_avx512fp16", &h(0x7E00), 4, 0).unwrap(),
            0x8000_0000u32.to_le_bytes()
        );
        // vcvtsh2si honours the rounding mode: 2.5 -> 2 (even), up -> 3.
        assert_eq!(
            compute("vcvtsh2si_avx512fp16", &h(0x4100), 4, 0).unwrap(),
            2u32.to_le_bytes()
        );
        assert_eq!(
            compute("vcvtsh2si_avx512fp16", &h(0x4100), 4, 2).unwrap(),
            3u32.to_le_bytes()
        );
    }
}
