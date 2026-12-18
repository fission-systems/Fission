//! Integer SIMD userops with explicit SLEIGH signatures. The lifting
//! template, not this value evaluator, owns the final architectural register
//! write, upper zeroing and EVEX masking. No FP exception or masked-memory
//! fault suppression is inferred by this module.

use super::{
    MulWordKind, PackKind, horiz_add_sub, pabs, pack, pavg, pmaddubsw, pmaddwd, pmul_words, pmuldq,
    pmulld, psadbw, pshuf_words, pshufb, psign, read_elem_u64, sat_add_sub, sign_extend_esize,
    write_elem_u64,
};

// Exact userop names present in avx.sinc, avx2.sinc and avx512.sinc.
// Operations with a different signature (e.g. mask-output comparisons,
// cross-128-bit permutes) are excluded.
const SUPPORTED: &[&str] = &[
    "vpabsb_avx",
    "vpabsb_avx2",
    "vpabsb_avx512bw",
    "vpabsb_avx512vl",
    "vpabsd_avx",
    "vpabsd_avx2",
    "vpabsd_avx512f",
    "vpabsd_avx512vl",
    "vpabsq_avx512f",
    "vpabsq_avx512vl",
    "vpabsw_avx",
    "vpabsw_avx2",
    "vpabsw_avx512bw",
    "vpabsw_avx512vl",
    "vpackssdw_avx",
    "vpackssdw_avx2",
    "vpackssdw_avx512bw",
    "vpackssdw_avx512vl",
    "vpacksswb_avx",
    "vpacksswb_avx2",
    "vpacksswb_avx512bw",
    "vpacksswb_avx512vl",
    "vpackusdw_avx",
    "vpackusdw_avx2",
    "vpackusdw_avx512bw",
    "vpackusdw_avx512vl",
    "vpackuswb_avx",
    "vpackuswb_avx2",
    "vpackuswb_avx512bw",
    "vpackuswb_avx512vl",
    "vpaddq_avx",
    "vpaddq_avx2",
    "vpaddsb_avx",
    "vpaddsb_avx2",
    "vpaddsb_avx512bw",
    "vpaddsb_avx512vl",
    "vpaddsw_avx",
    "vpaddsw_avx2",
    "vpaddsw_avx512bw",
    "vpaddsw_avx512vl",
    "vpaddusb_avx",
    "vpaddusb_avx2",
    "vpaddusb_avx512bw",
    "vpaddusb_avx512vl",
    "vpaddusw_avx",
    "vpaddusw_avx2",
    "vpaddusw_avx512bw",
    "vpaddusw_avx512vl",
    "vpand_avx",
    "vpand_avx2",
    "vpandd_avx512f",
    "vpandd_avx512vl",
    "vpandn_avx",
    "vpandn_avx2",
    "vpandnd_avx512f",
    "vpandnd_avx512vl",
    "vpandnq_avx512f",
    "vpandnq_avx512vl",
    "vpandq_avx512f",
    "vpandq_avx512vl",
    "vpavgb_avx",
    "vpavgb_avx2",
    "vpavgb_avx512bw",
    "vpavgb_avx512vl",
    "vpavgw_avx",
    "vpavgw_avx2",
    "vpavgw_avx512bw",
    "vpavgw_avx512vl",
    "vpcmpeqb_avx",
    "vpcmpeqb_avx2",
    "vpcmpeqd_avx",
    "vpcmpeqd_avx2",
    "vpcmpeqw_avx",
    "vpcmpeqw_avx2",
    "vpcmpgtb_avx",
    "vpcmpgtb_avx2",
    "vpcmpgtd_avx",
    "vpcmpgtd_avx2",
    "vpcmpgtq_avx",
    "vpcmpgtq_avx2",
    "vpcmpgtw_avx",
    "vpcmpgtw_avx2",
    "vphaddd_avx",
    "vphaddd_avx2",
    "vphaddsw_avx",
    "vphaddsw_avx2",
    "vphaddw_avx",
    "vphaddw_avx2",
    "vphsubd_avx",
    "vphsubd_avx2",
    "vphsubsw_avx",
    "vphsubsw_avx2",
    "vphsubw_avx",
    "vphsubw_avx2",
    "vpmaddubsw_avx",
    "vpmaddubsw_avx2",
    "vpmaddubsw_avx512bw",
    "vpmaddubsw_avx512vl",
    "vpmaddwd_avx",
    "vpmaddwd_avx2",
    "vpmaddwd_avx512bw",
    "vpmaddwd_avx512vl",
    "vpmaxsb_avx",
    "vpmaxsb_avx2",
    "vpmaxsb_avx512bw",
    "vpmaxsb_avx512vl",
    "vpmaxsd_avx",
    "vpmaxsd_avx2",
    "vpmaxsd_avx512f",
    "vpmaxsd_avx512vl",
    "vpmaxsq_avx512f",
    "vpmaxsq_avx512vl",
    "vpmaxsw_avx",
    "vpmaxsw_avx2",
    "vpmaxsw_avx512bw",
    "vpmaxsw_avx512vl",
    "vpmaxub_avx",
    "vpmaxub_avx2",
    "vpmaxub_avx512bw",
    "vpmaxub_avx512vl",
    "vpmaxud_avx",
    "vpmaxud_avx2",
    "vpmaxud_avx512f",
    "vpmaxud_avx512vl",
    "vpmaxuq_avx512f",
    "vpmaxuq_avx512vl",
    "vpmaxuw_avx",
    "vpmaxuw_avx2",
    "vpmaxuw_avx512bw",
    "vpmaxuw_avx512vl",
    "vpminsb_avx",
    "vpminsb_avx2",
    "vpminsb_avx512bw",
    "vpminsb_avx512vl",
    "vpminsd_avx",
    "vpminsd_avx2",
    "vpminsd_avx512f",
    "vpminsd_avx512vl",
    "vpminsq_avx512f",
    "vpminsq_avx512vl",
    "vpminsw_avx",
    "vpminsw_avx2",
    "vpminsw_avx512bw",
    "vpminsw_avx512vl",
    "vpminub_avx",
    "vpminub_avx2",
    "vpminub_avx512bw",
    "vpminub_avx512vl",
    "vpminud_avx",
    "vpminud_avx2",
    "vpminud_avx512f",
    "vpminud_avx512vl",
    "vpminuq_avx512f",
    "vpminuq_avx512vl",
    "vpminuw_avx",
    "vpminuw_avx2",
    "vpminuw_avx512bw",
    "vpminuw_avx512vl",
    "vpmuldq_avx",
    "vpmuldq_avx2",
    "vpmuldq_avx512f",
    "vpmuldq_avx512vl",
    "vpmulhrsw_avx",
    "vpmulhrsw_avx2",
    "vpmulhrsw_avx512bw",
    "vpmulhrsw_avx512vl",
    "vpmulhuw_avx",
    "vpmulhuw_avx2",
    "vpmulhuw_avx512bw",
    "vpmulhuw_avx512vl",
    "vpmulhw_avx",
    "vpmulhw_avx2",
    "vpmulhw_avx512bw",
    "vpmulhw_avx512vl",
    "vpmulld_avx",
    "vpmulld_avx2",
    "vpmulld_avx512f",
    "vpmulld_avx512vl",
    "vpmullw_avx",
    "vpmullw_avx2",
    "vpmuludq_avx",
    "vpmuludq_avx2",
    "vpor_avx",
    "vpor_avx2",
    "vpord_avx512f",
    "vpord_avx512vl",
    "vporq_avx512f",
    "vporq_avx512vl",
    "vprold_avx512f",
    "vprold_avx512vl",
    "vprolq_avx512f",
    "vprolq_avx512vl",
    "vprolvd_avx512f",
    "vprolvd_avx512vl",
    "vprolvq_avx512f",
    "vprolvq_avx512vl",
    "vprord_avx512f",
    "vprord_avx512vl",
    "vprorq_avx512f",
    "vprorq_avx512vl",
    "vprorvd_avx512f",
    "vprorvd_avx512vl",
    "vprorvq_avx512f",
    "vprorvq_avx512vl",
    "vpsadbw_avx",
    "vpsadbw_avx2",
    "vpsadbw_avx512bw",
    "vpsadbw_avx512vl",
    "vpshufb_avx",
    "vpshufb_avx2",
    "vpshufb_avx512bw",
    "vpshufb_avx512vl",
    "vpshufd_avx",
    "vpshufd_avx2",
    "vpshufd_avx512f",
    "vpshufd_avx512vl",
    "vpshufhw_avx",
    "vpshufhw_avx2",
    "vpshufhw_avx512bw",
    "vpshufhw_avx512vl",
    "vpshuflw_avx",
    "vpshuflw_avx2",
    "vpshuflw_avx512bw",
    "vpshuflw_avx512vl",
    "vpsignb_avx",
    "vpsignb_avx2",
    "vpsignd_avx",
    "vpsignd_avx2",
    "vpsignw_avx",
    "vpsignw_avx2",
    "vpsllvd_avx2",
    "vpsllvd_avx512f",
    "vpsllvd_avx512vl",
    "vpsllvq_avx2",
    "vpsllvq_avx512f",
    "vpsllvq_avx512vl",
    "vpsllvw_avx512bw",
    "vpsllvw_avx512vl",
    "vpsravd_avx2",
    "vpsravd_avx512f",
    "vpsravd_avx512vl",
    "vpsravq_avx512f",
    "vpsravq_avx512vl",
    "vpsravw_avx512bw",
    "vpsravw_avx512vl",
    "vpsrlvd_avx2",
    "vpsrlvd_avx512f",
    "vpsrlvd_avx512vl",
    "vpsrlvq_avx2",
    "vpsrlvq_avx512f",
    "vpsrlvq_avx512vl",
    "vpsrlvw_avx512bw",
    "vpsrlvw_avx512vl",
    "vpsubb_avx",
    "vpsubb_avx2",
    "vpsubsb_avx",
    "vpsubsb_avx2",
    "vpsubsb_avx512bw",
    "vpsubsb_avx512vl",
    "vpsubsw_avx",
    "vpsubsw_avx2",
    "vpsubsw_avx512bw",
    "vpsubsw_avx512vl",
    "vpsubusb_avx",
    "vpsubusb_avx2",
    "vpsubusb_avx512bw",
    "vpsubusb_avx512vl",
    "vpsubusw_avx",
    "vpsubusw_avx2",
    "vpsubusw_avx512bw",
    "vpsubusw_avx512vl",
    "vpsubw_avx",
    "vpsubw_avx2",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operands {
    Unary,
    Binary,
    Immediate,
}

pub(super) fn descriptor(name: &str) -> Option<(&'static str, &'static [usize], Operands)> {
    let name = SUPPORTED[SUPPORTED.binary_search(&name).ok()?];
    let (base, family) = name.split_once('_')?;
    let widths: &[usize] = match family {
        "avx" => &[16],
        "avx2"
            if matches!(
                base,
                "vpsllvd" | "vpsllvq" | "vpsrlvd" | "vpsrlvq" | "vpsravd"
            ) =>
        {
            &[16, 32]
        }
        "avx2" => &[32],
        "avx512vl" => &[16, 32],
        "avx512f" | "avx512bw" => &[64],
        _ => return None,
    };
    let operands = match base {
        "vpabsb" | "vpabsw" | "vpabsd" | "vpabsq" => Operands::Unary,
        "vpshufd" | "vpshufhw" | "vpshuflw" | "vprold" | "vprolq" | "vprord" | "vprorq" => {
            Operands::Immediate
        }
        _ => Operands::Binary,
    };
    Some((name, widths, operands))
}

pub(super) fn evaluate(name: &str, a: &[u8], b: Option<&[u8]>, imm: Option<u8>) -> Option<Vec<u8>> {
    let (_, widths, operands) = descriptor(name)?;
    if !widths.contains(&a.len()) {
        return None;
    }
    match operands {
        Operands::Unary if b.is_none() && imm.is_none() => (),
        Operands::Binary if b.is_some_and(|b| b.len() == a.len()) && imm.is_none() => (),
        Operands::Immediate if b.is_none() && imm.is_some() => (),
        _ => return None,
    }
    let op = name.strip_prefix('v')?.split_once('_')?.0;
    let mut result = Vec::with_capacity(a.len());
    // All admitted shuffles, horizontal ops and packs are local to each
    // 128-bit lane, even in 256/512-bit encodings.
    for (i, a) in a.chunks_exact(16).enumerate() {
        let b = b.map(|b| &b[i * 16..i * 16 + 16]).unwrap_or(&[]);
        let lane = match op {
            "pabsb" | "pabsw" | "pabsd" | "pabsq" => pabs(a, element_width(op)?),
            "psignb" | "psignw" | "psignd" => psign(a, b, element_width(op)?),
            "packsswb" => pack(a, b, PackKind::SignedWordToByte),
            "packssdw" => pack(a, b, PackKind::SignedDwordToWord),
            "packuswb" => pack(a, b, PackKind::UnsignedWordToByte),
            "packusdw" => pack(a, b, PackKind::UnsignedDwordToWord),
            "paddsb" | "paddsw" | "paddusb" | "paddusw" | "psubsb" | "psubsw" | "psubusb"
            | "psubusw" => sat_add_sub(a, b, op),
            "pshufb" => pshufb(a, b),
            "pshufhw" | "pshuflw" => pshuf_words(a, imm?, op == "pshufhw"),
            "pshufd" => {
                let imm = imm?;
                let mut out = Vec::with_capacity(16);
                for i in 0..4 {
                    let source = usize::from((imm >> (2 * i)) & 3) * 4;
                    out.extend_from_slice(&a[source..source + 4]);
                }
                Some(out)
            }
            "phaddw" | "phaddd" | "phaddsw" | "phsubw" | "phsubd" | "phsubsw" => {
                horiz_add_sub(a, b, op)
            }
            "paddq" | "psubb" | "psubw" | "pmullw" | "pmuludq" => lane_arith(a, b, op),
            "pmulhw" => pmul_words(a, b, MulWordKind::SignedHigh),
            "pmulhuw" => pmul_words(a, b, MulWordKind::UnsignedHigh),
            "pmulhrsw" => pmul_words(a, b, MulWordKind::SignedRoundScale),
            "pmulld" => pmulld(a, b),
            "pmuldq" => pmuldq(a, b),
            "pmaddwd" => pmaddwd(a, b),
            "pmaddubsw" => pmaddubsw(a, b),
            "psadbw" => psadbw(a, b),
            "pavgb" | "pavgw" => {
                let width = element_width(op)?;
                let mut out = Vec::with_capacity(16);
                for (a, b) in a.chunks_exact(width).zip(b.chunks_exact(width)) {
                    out.extend(pavg(a, b)?);
                }
                Some(out)
            }
            "pminsb" | "pminsw" | "pminsd" | "pminsq" | "pminub" | "pminuw" | "pminud"
            | "pminuq" | "pmaxsb" | "pmaxsw" | "pmaxsd" | "pmaxsq" | "pmaxub" | "pmaxuw"
            | "pmaxud" | "pmaxuq" | "pcmpeqb" | "pcmpeqw" | "pcmpeqd" | "pcmpgtb" | "pcmpgtw"
            | "pcmpgtd" | "pcmpgtq" => compare_lanes(a, b, op),
            "psllvw" | "psllvd" | "psllvq" | "psrlvw" | "psrlvd" | "psrlvq" | "psravw"
            | "psravd" | "psravq" => variable_shift(a, b, op),
            "prold" | "prolq" | "prord" | "prorq" | "prolvd" | "prolvq" | "prorvd" | "prorvq" => {
                rotate_lanes(a, b, imm, op)
            }
            "pand" | "pandd" | "pandq" => Some(a.iter().zip(b).map(|(&a, &b)| a & b).collect()),
            "pandn" | "pandnd" | "pandnq" => Some(a.iter().zip(b).map(|(&a, &b)| !a & b).collect()),
            "por" | "pord" | "porq" => Some(a.iter().zip(b).map(|(&a, &b)| a | b).collect()),
            _ => None,
        }?;
        if lane.len() != 16 {
            return None;
        }
        result.extend(lane);
    }
    Some(result)
}

// Unlike packed shifts, rotates reduce the unsigned count modulo the
// element width. Native integer rotate primitives implement exactly that.
/// Modular lane arithmetic that SLEIGH leaves as a userop in the VEX forms.
fn lane_arith(a: &[u8], b: &[u8], op: &str) -> Option<Vec<u8>> {
    let width = match op {
        "psubb" => 1,
        "psubw" | "pmullw" => 2,
        "paddq" | "pmuludq" => 8,
        _ => return None,
    };
    let mut out = Vec::with_capacity(a.len());
    for (x, y) in a.chunks_exact(width).zip(b.chunks_exact(width)) {
        let (x, y) = (read_elem_u64(x, 0, width), read_elem_u64(y, 0, width));
        let r = match op {
            "psubb" | "psubw" => x.wrapping_sub(y),
            "paddq" => x.wrapping_add(y),
            "pmullw" => x.wrapping_mul(y),
            // PMULUDQ: the low dword of each qword, widened to a qword.
            _ => (x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF),
        };
        out.extend_from_slice(&r.to_le_bytes()[..width]);
    }
    Some(out)
}

fn rotate_lanes(a: &[u8], b: &[u8], imm: Option<u8>, op: &str) -> Option<Vec<u8>> {
    let width = element_width(op)?;
    let left = op.starts_with("prol");
    let mut out = vec![0; a.len()];
    for i in 0..a.len() / width {
        let value = read_elem_u64(a, i, width);
        let count = imm.map_or_else(|| read_elem_u64(b, i, width), u64::from) as u32;
        let rotated = match (width, left) {
            (4, true) => u64::from((value as u32).rotate_left(count)),
            (4, false) => u64::from((value as u32).rotate_right(count)),
            (8, true) => value.rotate_left(count),
            (8, false) => value.rotate_right(count),
            _ => return None,
        };
        write_elem_u64(&mut out, i, width, rotated);
    }
    Some(out)
}

/// The SLEIGH ternary operations take three complete source vectors (the
/// first is the old destination) and an imm8. The immediate indexes bits
/// as (A << 2) | (B << 1) | C, identically for dword and qword forms.
pub(super) fn ternary_shape(name: &str) -> Option<(&'static str, &'static [usize])> {
    Some(match name {
        "vpternlogd_avx512vl" => ("vpternlogd_avx512vl", &[16, 32]),
        "vpternlogq_avx512vl" => ("vpternlogq_avx512vl", &[16, 32]),
        "vpternlogd_avx512f" => ("vpternlogd_avx512f", &[64]),
        "vpternlogq_avx512f" => ("vpternlogq_avx512f", &[64]),
        _ => return None,
    })
}

pub(super) fn ternary_logic(name: &str, a: &[u8], b: &[u8], c: &[u8], imm: u8) -> Option<Vec<u8>> {
    let (_, widths) = ternary_shape(name)?;
    if !widths.contains(&a.len()) || a.len() != b.len() || a.len() != c.len() {
        return None;
    }
    Some(
        a.iter()
            .zip(b)
            .zip(c)
            .map(|((&a, &b), &c)| {
                let mut result = 0;
                for bit in 0..8 {
                    let index = ((a >> bit) & 1) * 4 + ((b >> bit) & 1) * 2 + ((c >> bit) & 1);
                    result |= ((imm >> index) & 1) << bit;
                }
                result
            })
            .collect(),
    )
}

// Each element has its own *unsigned* count. Counts at least as wide as
// the element produce zero (logical) or sign fill (arithmetic); unlike
// scalar x86 shifts the count is never reduced modulo the lane width.
fn variable_shift(a: &[u8], b: &[u8], op: &str) -> Option<Vec<u8>> {
    let width = element_width(op)?;
    let bits = (width * 8) as u64;
    let mut out = vec![0; a.len()];
    for i in 0..a.len() / width {
        let value = read_elem_u64(a, i, width);
        let count = read_elem_u64(b, i, width);
        let shifted = if op.starts_with("psrav") {
            let count = count.min(bits - 1) as u32;
            (sign_extend_esize(value, width) >> count) as u64
        } else if count >= bits {
            0
        } else if op.starts_with("psllv") {
            value << count
        } else {
            value >> count
        };
        write_elem_u64(&mut out, i, width, shifted);
    }
    Some(out)
}

// A VEX compare writes an all-ones or zero *vector lane*. EVEX compares
// instead write an opmask and have a distinct signature (not admitted here).
fn compare_lanes(a: &[u8], b: &[u8], op: &str) -> Option<Vec<u8>> {
    let width = element_width(op)?;
    let mut out = vec![0; a.len()];
    for i in 0..a.len() / width {
        let lhs = read_elem_u64(a, i, width);
        let rhs = read_elem_u64(b, i, width);
        let signed = || sign_extend_esize(lhs, width).cmp(&sign_extend_esize(rhs, width));
        let value = if op.starts_with("pcmpeq") {
            if lhs == rhs { u64::MAX } else { 0 }
        } else if op.starts_with("pcmpgt") {
            if signed().is_gt() { u64::MAX } else { 0 }
        } else {
            let order = if op.as_bytes().get(4) == Some(&b's') {
                signed()
            } else {
                lhs.cmp(&rhs)
            };
            if (op.starts_with("pmin") && order.is_le())
                || (op.starts_with("pmax") && order.is_ge())
            {
                lhs
            } else {
                rhs
            }
        };
        write_elem_u64(&mut out, i, width, value);
    }
    Some(out)
}

fn element_width(name: &str) -> Option<usize> {
    Some(match name.as_bytes().last()? {
        b'b' => 1,
        b'w' => 2,
        b'd' => 4,
        b'q' => 8,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpshufb_is_lane_local_for_all_four_width_shapes() {
        for (name, width) in [
            ("vpshufb_avx", 16),
            ("vpshufb_avx2", 32),
            ("vpshufb_avx512vl", 32),
            ("vpshufb_avx512bw", 64),
        ] {
            let data = (0..width as u8).collect::<Vec<_>>();
            let mut mask = vec![0x0f; width];
            mask[0] = 0x80;
            let actual = evaluate(name, &data, Some(&mask), None).unwrap();
            assert_eq!(actual[0], 0);
            for i in 1..width {
                assert_eq!(actual[i], ((i / 16) * 16 + 15) as u8);
            }
        }
    }

    #[test]
    fn packing_interleaves_inputs_within_each_128_bit_lane() {
        let a: Vec<u8> = (0..16i16).flat_map(i16::to_le_bytes).collect();
        let b: Vec<u8> = (100..116i16).flat_map(i16::to_le_bytes).collect();
        let actual = evaluate("vpacksswb_avx2", &a, Some(&b), None).unwrap();
        let expected = (0..8)
            .chain(100..108)
            .chain(8..16)
            .chain(108..116)
            .collect::<Vec<u8>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn validates_exact_signatures_and_qword_abs() {
        assert!(evaluate("vpshufd_avx2", &[0; 32], None, None).is_none());
        assert!(evaluate("vpshufd_avx2", &[0; 16], None, Some(0)).is_none());
        assert!(evaluate("vpshufb_avx512bw", &[0; 32], Some(&[0; 32]), None).is_none());
        // Horizontal subtract has the same two-source shape as horizontal
        // add (the SLEIGH spec used to pass the destination as a third
        // operand); each 128-bit lane is its own (a0-a1, a2-a3, b0-b1, ...).
        assert!(descriptor("vphsubw_avx2").is_some());
        assert!(descriptor("vphsubd_avx512vl").is_none());
        let a: Vec<u8> = [10i32, 3, 7, 9, 100, 1, 50, 20]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let b: Vec<u8> = [1i32, 4, 8, 2, 5, 5, 0, 9]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let want: Vec<u8> = [7i32, -2, -3, 6, 99, 30, 0, -9]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        assert_eq!(evaluate("vphsubd_avx2", &a, Some(&b), None), Some(want));
        let a: Vec<u8> = [5i64, 1].iter().flat_map(|v| v.to_le_bytes()).collect();
        assert_eq!(
            evaluate("vpaddq_avx", &a, Some(&a), None),
            Some([10i64, 2].iter().flat_map(|v| v.to_le_bytes()).collect())
        );
        let data = [i64::MIN, -3]
            .into_iter()
            .flat_map(i64::to_le_bytes)
            .collect::<Vec<_>>();
        let expected = [1u64 << 63, 3]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            evaluate("vpabsq_avx512vl", &data, None, None).unwrap(),
            expected
        );
    }

    #[test]
    fn compares_signed_and_unsigned_lanes_without_cross_lane_carry() {
        let a = [i64::MIN, -1, 0, i64::MAX, -2, 3, 1, -9];
        let b = [0, -1, -1, i64::MIN, -3, 4, 2, -9];
        let bytes = |v: &[i64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
        let a_bytes = bytes(&a);
        let b_bytes = bytes(&b);
        let signed_min = bytes(&[i64::MIN, -1, -1, i64::MIN, -3, 3, 1, -9]);
        let unsigned_max = bytes(&[i64::MIN, -1, -1, i64::MIN, -2, 4, 2, -9]);
        assert_eq!(
            evaluate("vpminsq_avx512f", &a_bytes, Some(&b_bytes), None),
            Some(signed_min)
        );
        assert_eq!(
            evaluate("vpmaxuq_avx512f", &a_bytes, Some(&b_bytes), None),
            Some(unsigned_max)
        );
        assert_eq!(
            evaluate("vpcmpgtq_avx2", &a_bytes[..32], Some(&b_bytes[..32]), None),
            Some(bytes(&[0, 0, -1, -1]))
        );
        assert!(descriptor("vpcmpgtq_avx512f").is_none());
        assert!(descriptor("vpcmpeqd_avx512vl").is_none());
        let a = [0x80, 0xff, 0, 0x7f].repeat(4);
        let b = [0, 0xff, 0x80, 0x7f].repeat(4);
        assert_eq!(
            evaluate("vpcmpeqb_avx", &a, Some(&b), None),
            Some([0, 255, 0, 255].repeat(4))
        );
        assert_eq!(
            evaluate("vpminsb_avx", &a, Some(&b), None),
            Some([0x80, 0xff, 0x80, 0x7f].repeat(4))
        );
        assert_eq!(
            evaluate("vpminub_avx", &a, Some(&b), None),
            Some([0, 0xff, 0, 0x7f].repeat(4))
        );
    }

    #[test]
    fn variable_shifts_use_full_unsigned_counts_at_every_width() {
        for &name in SUPPORTED.iter().filter(|name| {
            name.starts_with("vpsllv") || name.starts_with("vpsrlv") || name.starts_with("vpsrav")
        }) {
            let (base, _) = name.split_once('_').unwrap();
            let lane = element_width(base).unwrap();
            let bits = (lane * 8) as u64;
            let mask = u64::MAX >> (64 - bits);
            let input = 1u64 << (bits - 1) | 1;
            let cases = [0, 1, bits - 1, bits, bits + 1, mask];
            for &width in descriptor(name).unwrap().1 {
                for count in cases {
                    let a = input.to_le_bytes()[..lane].repeat(width / lane);
                    let b = count.to_le_bytes()[..lane].repeat(width / lane);
                    let expected = if base.starts_with("vpsrav") {
                        match count {
                            0 => input,
                            1 => mask ^ (mask >> 2),
                            _ => mask,
                        }
                    } else if base.starts_with("vpsllv") {
                        match count {
                            0 => input,
                            1 => 2,
                            c if c == bits - 1 => 1 << (bits - 1),
                            _ => 0,
                        }
                    } else {
                        match count {
                            0 => input,
                            1 => 1 << (bits - 2),
                            c if c == bits - 1 => 1,
                            _ => 0,
                        }
                    };
                    assert_eq!(
                        evaluate(name, &a, Some(&b), None),
                        Some(expected.to_le_bytes()[..lane].repeat(width / lane)),
                        "{name}/{width}/{count}"
                    );
                }
            }
        }
    }

    #[test]
    fn rotates_reduce_full_counts_modulo_lane_width() {
        for &name in SUPPORTED.iter().filter(|n| n.starts_with("vpro")) {
            let (base, _) = name.split_once('_').unwrap();
            let lane = element_width(base).unwrap();
            let bits = (lane * 8) as u64;
            let value = 1u64 << (bits - 1) | 1;
            let mask = u64::MAX >> (64 - bits);
            let (_, widths, operands) = descriptor(name).unwrap();
            for &width in widths {
                let a = value.to_le_bytes()[..lane].repeat(width / lane);
                for count in [0, 1, bits - 1, bits, bits + 1, 255, mask] {
                    let k = count % bits;
                    let expected = if k == 0 {
                        value
                    } else if base.starts_with("vprol") {
                        ((value << k) | (value >> (bits - k))) & mask
                    } else {
                        ((value >> k) | (value << (bits - k))) & mask
                    };
                    let b = count.to_le_bytes()[..lane].repeat(width / lane);
                    let actual = match operands {
                        Operands::Binary => evaluate(name, &a, Some(&b), None),
                        Operands::Immediate if count <= 255 => {
                            evaluate(name, &a, None, Some(count as u8))
                        }
                        _ => continue,
                    };
                    assert_eq!(
                        actual,
                        Some(expected.to_le_bytes()[..lane].repeat(width / lane))
                    );
                }
            }
        }
    }

    #[test]
    fn ternary_logic_implements_all_256_truth_tables_and_shapes() {
        for name in [
            "vpternlogd_avx512vl",
            "vpternlogq_avx512vl",
            "vpternlogd_avx512f",
            "vpternlogq_avx512f",
        ] {
            for &width in ternary_shape(name).unwrap().1 {
                for imm in 0..=u8::MAX {
                    // These three bit patterns enumerate the entire truth
                    // table in bit order: A is high, C is low significance.
                    assert_eq!(
                        ternary_logic(
                            name,
                            &vec![0xf0; width],
                            &vec![0xcc; width],
                            &vec![0xaa; width],
                            imm
                        ),
                        Some(vec![imm; width])
                    );
                }
            }
        }
        assert!(ternary_logic("vpternlogd_avx512f", &[0; 16], &[0; 16], &[0; 16], 0).is_none());
    }

    #[test]
    fn every_admitted_userop_has_a_working_value_path() {
        for &name in SUPPORTED {
            let (_, widths, operands) = descriptor(name).unwrap();
            for &width in widths {
                let a = vec![0x7f; width];
                let b = vec![0x81; width];
                let result = match operands {
                    Operands::Unary => evaluate(name, &a, None, None),
                    Operands::Binary => evaluate(name, &a, Some(&b), None),
                    Operands::Immediate => evaluate(name, &a, None, Some(0x1b)),
                };
                assert_eq!(
                    result.unwrap_or_else(|| panic!("{name}/{width}")).len(),
                    width
                );
            }
        }
    }
}
