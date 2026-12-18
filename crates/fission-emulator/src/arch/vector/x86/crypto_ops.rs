//! SHA-NI and GFNI userops (`sha1rnds4_sha`, `gf2p8affineqb`, `vgf2p8mulb_avx`,
//! ...): bit-exact integer functions of their operands.
//!
//! Operand order is the order SLEIGH passes them in, which is not uniform:
//! the legacy `GF2P8*` forms pass `(source operand, destination)` while the VEX
//! forms pass `(vvvv, source operand)`, where the first of the VEX pair is the
//! data and the second the matrix. [`compute`] is a pure function of the
//! operand bytes.

use super::super::UpperBitsPolicy;
use super::{read_bytes, read_const_u64, write_sse_result};
use crate::core::Emulator;
use fission_pcode_ir::ir::{PcodeOp, Varnode};

const NAMES: &[&str] = &[
    "gf2p8affineinvqb",
    "gf2p8affineqb",
    "gf2p8mulb",
    "sha1msg1_sha",
    "sha1msg2_sha",
    "sha1nexte_sha",
    "sha1rnds4_sha",
    "sha256msg1_sha",
    "sha256msg2_sha",
    "sha256rnds2_sha",
    "vgf2p8affineinvqb_avx",
    "vgf2p8affineqb_avx",
    "vgf2p8mulb_avx",
];

pub(super) fn is_known(name: &str) -> bool {
    NAMES.binary_search(&name).is_ok()
}

pub(super) fn answer(emu: &mut Emulator, name: &str, op: &PcodeOp, out: &Varnode) -> bool {
    let mut args = Vec::with_capacity(op.inputs.len().saturating_sub(1));
    for index in 1..op.inputs.len() {
        match read_bytes(emu, op, index) {
            Ok(bytes) => args.push(bytes),
            Err(_) => return false,
        }
    }
    // The immediate is a constant of size 1 for every form that has one.
    let imm = op
        .inputs
        .last()
        .filter(|vn| vn.is_constant && vn.size == 1)
        .and_then(|_| read_const_u64(op, op.inputs.len() - 1))
        .map(|v| v as u8);
    compute(name, &args, imm, out.size as usize)
        .is_some_and(|res| write_sse_result(emu, out, &res, UpperBitsPolicy::PreserveUpper))
}

fn dwords(v: &[u8]) -> Option<[u32; 4]> {
    (v.len() == 16).then(|| {
        std::array::from_fn(|i| u32::from_le_bytes(v[4 * i..4 * i + 4].try_into().unwrap()))
    })
}

/// The register's dwords from the highest (`[127:96]`) to the lowest.
fn high_first(v: &[u8]) -> Option<[u32; 4]> {
    let d = dwords(v)?;
    Some([d[3], d[2], d[1], d[0]])
}

fn pack_high_first(w: [u32; 4]) -> Vec<u8> {
    [w[3], w[2], w[1], w[0]]
        .iter()
        .flat_map(|d| d.to_le_bytes())
        .collect()
}

fn sigma0_256(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

fn sigma1_256(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

fn sha1rnds4(src1: &[u8], src2: &[u8], func: u8) -> Option<Vec<u8>> {
    let [mut a, mut b, mut c, mut d] = high_first(src1)?;
    let w = high_first(src2)?;
    let (k, f): (u32, fn(u32, u32, u32) -> u32) = match func & 3 {
        0 => (0x5A82_7999, |b, c, d| (b & c) ^ (!b & d)),
        1 => (0x6ED9_EBA1, |b, c, d| b ^ c ^ d),
        2 => (0x8F1B_BCDC, |b, c, d| (b & c) ^ (b & d) ^ (c & d)),
        _ => (0xCA62_C1D6, |b, c, d| b ^ c ^ d),
    };
    // W0E (the high dword of SRC2) already holds W0 + E; the later rounds add
    // the previous round's E (the old `d`).
    let mut e = 0u32;
    for (i, wi) in w.iter().enumerate() {
        let next_a = f(b, c, d)
            .wrapping_add(a.rotate_left(5))
            .wrapping_add(*wi)
            .wrapping_add(e)
            .wrapping_add(k);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = next_a;
        let _ = i;
    }
    Some(pack_high_first([a, b, c, d]))
}

fn sha256rnds2(cdgh: &[u8], abef: &[u8], wk: &[u8]) -> Option<Vec<u8>> {
    let [mut c, mut d, mut g, mut h] = high_first(cdgh)?;
    let [mut a, mut b, mut e, mut f] = high_first(abef)?;
    let wk = dwords(wk)?;
    for i in 0..2 {
        let ch = (e & f) ^ (!e & g);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t1 = ch
            .wrapping_add(big_sigma1(e))
            .wrapping_add(wk[i])
            .wrapping_add(h);
        let new_a = t1.wrapping_add(maj).wrapping_add(big_sigma0(a));
        let new_e = t1.wrapping_add(d);
        h = g;
        g = f;
        f = e;
        e = new_e;
        d = c;
        c = b;
        b = a;
        a = new_a;
    }
    Some(pack_high_first([a, b, e, f]))
}

/// GF(2^8) multiplication modulo x^8 + x^4 + x^3 + x + 1.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(x: u8) -> u8 {
    if x == 0 {
        return 0;
    }
    (1..=255u8).find(|&y| gf_mul(x, y) == 1).unwrap_or(0)
}

/// `retbyte.bit[i] = parity(matrix.byte[7 - i] AND x) XOR imm8.bit[i]`.
fn affine_byte(matrix: u64, x: u8, imm: u8) -> u8 {
    let mut ret = 0u8;
    for i in 0..8 {
        let row = (matrix >> (8 * (7 - i))) as u8;
        ret |= (((row & x).count_ones() & 1) as u8 ^ ((imm >> i) & 1)) << i;
    }
    ret
}

fn affine(data: &[u8], matrix: &[u8], imm: u8, inverse: bool) -> Option<Vec<u8>> {
    if data.len() != matrix.len() || !matches!(data.len(), 16 | 32 | 64) {
        return None;
    }
    Some(
        data.iter()
            .enumerate()
            .map(|(j, &x)| {
                let q = u64::from_le_bytes(matrix[j / 8 * 8..j / 8 * 8 + 8].try_into().unwrap());
                affine_byte(q, if inverse { gf_inv(x) } else { x }, imm)
            })
            .collect(),
    )
}

pub(super) fn compute(
    name: &str,
    args: &[Vec<u8>],
    imm: Option<u8>,
    out_size: usize,
) -> Option<Vec<u8>> {
    let arg = |i: usize| args.get(i).map(Vec::as_slice);
    let res = match name {
        "sha1rnds4_sha" => sha1rnds4(arg(0)?, arg(1)?, imm?)?,
        "sha1nexte_sha" => {
            let (a, mut b) = (high_first(arg(0)?)?, high_first(arg(1)?)?);
            b[0] = b[0].wrapping_add(a[0].rotate_left(30));
            pack_high_first(b)
        }
        "sha1msg1_sha" => {
            let ([w0, w1, w2, w3], [w4, w5, _, _]) = (high_first(arg(0)?)?, high_first(arg(1)?)?);
            pack_high_first([w2 ^ w0, w3 ^ w1, w4 ^ w2, w5 ^ w3])
        }
        "sha1msg2_sha" => {
            let (s1, s2) = (high_first(arg(0)?)?, high_first(arg(1)?)?);
            let w16 = (s1[0] ^ s2[1]).rotate_left(1);
            let w17 = (s1[1] ^ s2[2]).rotate_left(1);
            let w18 = (s1[2] ^ s2[3]).rotate_left(1);
            let w19 = (s1[3] ^ w16).rotate_left(1);
            pack_high_first([w16, w17, w18, w19])
        }
        "sha256msg1_sha" => {
            // SRC1 = W3..W0 (high to low), SRC2 low dword = W4.
            let (s1, s2) = (dwords(arg(0)?)?, dwords(arg(1)?)?);
            let (w0, w1, w2, w3, w4) = (s1[0], s1[1], s1[2], s1[3], s2[0]);
            [
                w0.wrapping_add(sigma0_256(w1)),
                w1.wrapping_add(sigma0_256(w2)),
                w2.wrapping_add(sigma0_256(w3)),
                w3.wrapping_add(sigma0_256(w4)),
            ]
            .iter()
            .flat_map(|d| d.to_le_bytes())
            .collect()
        }
        "sha256msg2_sha" => {
            let (s1, s2) = (dwords(arg(0)?)?, dwords(arg(1)?)?);
            let (w14, w15) = (s2[2], s2[3]);
            let w16 = s1[0].wrapping_add(sigma1_256(w14));
            let w17 = s1[1].wrapping_add(sigma1_256(w15));
            let w18 = s1[2].wrapping_add(sigma1_256(w16));
            let w19 = s1[3].wrapping_add(sigma1_256(w17));
            [w16, w17, w18, w19]
                .iter()
                .flat_map(|d| d.to_le_bytes())
                .collect()
        }
        "sha256rnds2_sha" => sha256rnds2(arg(0)?, arg(1)?, arg(2)?)?,
        // Legacy GFNI: (matrix operand, data = destination). VEX: (data, matrix).
        "gf2p8affineqb" => affine(arg(1)?, arg(0)?, imm?, false)?,
        "gf2p8affineinvqb" => affine(arg(1)?, arg(0)?, imm?, true)?,
        "vgf2p8affineqb_avx" => affine(arg(0)?, arg(1)?, imm?, false)?,
        "vgf2p8affineinvqb_avx" => affine(arg(0)?, arg(1)?, imm?, true)?,
        "gf2p8mulb" | "vgf2p8mulb_avx" => {
            let (a, b) = (arg(0)?, arg(1)?);
            if a.len() != b.len() || !matches!(a.len(), 16 | 32 | 64) {
                return None;
            }
            a.iter().zip(b).map(|(&x, &y)| gf_mul(x, y)).collect()
        }
        _ => return None,
    };
    (res.len() == out_size).then_some(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::arch::x86_64::*;

    struct Rng(u64);

    impl Rng {
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n)
                .map(|_| {
                    self.0 ^= self.0 << 13;
                    self.0 ^= self.0 >> 7;
                    self.0 ^= self.0 << 17;
                    (self.0 >> 24) as u8
                })
                .collect()
        }
    }

    fn load(v: &[u8]) -> __m128i {
        // SAFETY: the caller passes 16 readable bytes.
        unsafe { _mm_loadu_si128(v.as_ptr().cast()) }
    }

    fn store(x: __m128i) -> Vec<u8> {
        let mut o = vec![0u8; 16];
        // SAFETY: `o` is 16 writable bytes.
        unsafe { _mm_storeu_si128(o.as_mut_ptr().cast(), x) };
        o
    }

    #[test]
    fn sha_extensions_match_the_host_cpu() {
        if !is_x86_feature_detected!("sha") {
            return;
        }
        let mut rng = Rng(0x1234_5678_9ABC_DEF1);
        macro_rules! rnds4 {
            ($($f:literal),*) => {$(
                let (a, b) = (rng.bytes(16), rng.bytes(16));
                // SAFETY: `sha` was detected.
                let want = store(unsafe { _mm_sha1rnds4_epu32::<$f>(load(&a), load(&b)) });
                assert_eq!(
                    compute("sha1rnds4_sha", &[a, b], Some($f), 16),
                    Some(want),
                    "sha1rnds4 func {}", $f
                );
            )*};
        }
        for _ in 0..200 {
            let (a, b, k) = (rng.bytes(16), rng.bytes(16), rng.bytes(16));
            // SAFETY: `sha` was detected.
            unsafe {
                assert_eq!(
                    compute("sha1nexte_sha", &[a.clone(), b.clone()], None, 16),
                    Some(store(_mm_sha1nexte_epu32(load(&a), load(&b))))
                );
                assert_eq!(
                    compute("sha1msg1_sha", &[a.clone(), b.clone()], None, 16),
                    Some(store(_mm_sha1msg1_epu32(load(&a), load(&b))))
                );
                assert_eq!(
                    compute("sha1msg2_sha", &[a.clone(), b.clone()], None, 16),
                    Some(store(_mm_sha1msg2_epu32(load(&a), load(&b))))
                );
                assert_eq!(
                    compute("sha256msg1_sha", &[a.clone(), b.clone()], None, 16),
                    Some(store(_mm_sha256msg1_epu32(load(&a), load(&b))))
                );
                assert_eq!(
                    compute("sha256msg2_sha", &[a.clone(), b.clone()], None, 16),
                    Some(store(_mm_sha256msg2_epu32(load(&a), load(&b))))
                );
                assert_eq!(
                    compute(
                        "sha256rnds2_sha",
                        &[a.clone(), b.clone(), k.clone()],
                        None,
                        16
                    ),
                    Some(store(_mm_sha256rnds2_epu32(load(&a), load(&b), load(&k))))
                );
            }
            rnds4!(0, 1, 2, 3);
        }
    }

    #[test]
    fn gf2p8_instructions_match_the_host_cpu() {
        if !is_x86_feature_detected!("gfni") || !is_x86_feature_detected!("sse2") {
            return;
        }
        let mut rng = Rng(0x0FED_CBA9_8765_4321);
        macro_rules! affine_imm {
            ($($i:literal),*) => {$(
                let (x, m) = (rng.bytes(16), rng.bytes(16));
                // SAFETY: `gfni` was detected.
                unsafe {
                    assert_eq!(
                        compute("vgf2p8affineqb_avx", &[x.clone(), m.clone()], Some($i), 16),
                        Some(store(_mm_gf2p8affine_epi64_epi8::<$i>(load(&x), load(&m)))),
                        "affine imm {}", $i
                    );
                    assert_eq!(
                        compute("vgf2p8affineinvqb_avx", &[x.clone(), m.clone()], Some($i), 16),
                        Some(store(_mm_gf2p8affineinv_epi64_epi8::<$i>(load(&x), load(&m)))),
                        "affineinv imm {}", $i
                    );
                    // Legacy operand order: (matrix, data).
                    assert_eq!(
                        compute("gf2p8affineqb", &[m.clone(), x.clone()], Some($i), 16),
                        Some(store(_mm_gf2p8affine_epi64_epi8::<$i>(load(&x), load(&m))))
                    );
                }
            )*};
        }
        for _ in 0..100 {
            affine_imm!(0, 1, 0x63, 0xFF, 0xA5);
            let (a, b) = (rng.bytes(16), rng.bytes(16));
            // SAFETY: `gfni` was detected.
            let want = store(unsafe { _mm_gf2p8mul_epi8(load(&a), load(&b)) });
            assert_eq!(
                compute("vgf2p8mulb_avx", &[a.clone(), b.clone()], None, 16),
                Some(want.clone())
            );
            assert_eq!(compute("gf2p8mulb", &[b, a], None, 16), Some(want));
        }
        // The multiplicative inverse is exhaustively consistent.
        for x in 1..=255u8 {
            assert_eq!(gf_mul(x, gf_inv(x)), 1);
        }
    }
}
