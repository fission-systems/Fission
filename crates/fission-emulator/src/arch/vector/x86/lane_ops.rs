//! AES-NI and the VEX integer/shuffle userops whose SLEIGH signatures differ
//! from the plain two-operand shape that `wide_integer` evaluates:
//!
//! * `aesenc`/`aesenclast`/`aesdec`/`aesdeclast`/`aesimc`/`aeskeygenassist`
//!   (same userop names for the legacy and VEX encodings),
//! * `vpsll*`/`vpsrl*`/`vpsra*` with either a 128-bit count operand or an
//!   immediate, and the byte shifts `vpslldq`/`vpsrldq`,
//! * `vpunpck{l,h}{bw,wd,dq,qdq}`,
//! * `vpmov{s,z}x*` (a narrow source, so the output is wider than the input),
//! * `vshufps`.
//!
//! As in `wide_integer`, the lifting template owns the final register write
//! and upper-bit zeroing; these functions only compute the raw result bytes.

use fission_pcode_ir::ir::{PcodeOp, Varnode};

use super::{
    UpperBitsPolicy, pmov_ext, read_bytes, read_const_u64, read_elem_u64, read_u64_le,
    sign_extend_esize, write_elem_u64, write_sse_result,
};
use crate::core::Emulator;

const AES_NAMES: &[&str] = &[
    "aesenc",
    "aesenclast",
    "aesdec",
    "aesdeclast",
    "aesimc",
    "aeskeygenassist",
];

/// Split `vpsllq_avx2` into (`psllq`, 32) — the base name and the output width
/// the VEX family implies. Only the 128-bit `_avx` and 256-bit `_avx2` encodings
/// share these signatures.
fn vex_base(name: &str) -> Option<(&str, usize)> {
    let rest = name.strip_prefix('v')?;
    let (base, family) = rest.rsplit_once('_')?;
    match family {
        "avx" => Some((base, 16)),
        "avx2" => Some((base, 32)),
        _ => None,
    }
}

fn unpack_esize(base: &str) -> Option<(usize, bool)> {
    let (rest, high) = if let Some(r) = base.strip_prefix("punpckl") {
        (r, false)
    } else {
        (base.strip_prefix("punpckh")?, true)
    };
    let esize = match rest {
        "bw" => 1,
        "wd" => 2,
        "dq" => 4,
        "qdq" => 8,
        _ => return None,
    };
    Some((esize, high))
}

#[derive(Clone, Copy)]
enum Shift {
    Left,
    LogicalRight,
    ArithRight,
}

fn bit_shift(base: &str) -> Option<(Shift, usize)> {
    Some(match base {
        "psllw" => (Shift::Left, 2),
        "pslld" => (Shift::Left, 4),
        "psllq" => (Shift::Left, 8),
        "psrlw" => (Shift::LogicalRight, 2),
        "psrld" => (Shift::LogicalRight, 4),
        "psrlq" => (Shift::LogicalRight, 8),
        "psraw" => (Shift::ArithRight, 2),
        "psrad" => (Shift::ArithRight, 4),
        _ => return None,
    })
}

fn is_pmov(base: &str) -> bool {
    matches!(
        base,
        "pmovsxbw"
            | "pmovsxbd"
            | "pmovsxbq"
            | "pmovsxwd"
            | "pmovsxwq"
            | "pmovsxdq"
            | "pmovzxbw"
            | "pmovzxbd"
            | "pmovzxbq"
            | "pmovzxwd"
            | "pmovzxwq"
            | "pmovzxdq"
    )
}

/// `vaesdec_vaes` -> `aesdec`: the 256/512-bit AES rounds apply the 128-bit
/// round to every 128-bit lane independently.
fn vaes_base(name: &str) -> Option<&'static str> {
    let base = name.strip_prefix('v')?.strip_suffix("_vaes")?;
    AES_NAMES
        .iter()
        .copied()
        .find(|aes| *aes == base && !matches!(*aes, "aesimc" | "aeskeygenassist"))
}

pub(super) fn is_known(name: &str) -> bool {
    if AES_NAMES.contains(&name) || vaes_base(name).is_some() {
        return true;
    }
    let Some((base, _)) = vex_base(name) else {
        return false;
    };
    bit_shift(base).is_some()
        || matches!(base, "pslldq" | "psrldq" | "shufps")
        || unpack_esize(base).is_some()
        || is_pmov(base)
}

pub(super) fn answer(emu: &mut Emulator, name: &str, op: &PcodeOp, out: &Varnode) -> bool {
    if AES_NAMES.contains(&name) {
        return answer_aes(emu, name, op, out);
    }
    if let Some(base) = vaes_base(name) {
        return answer_vaes(emu, base, op, out);
    }
    let Some((base, width)) = vex_base(name) else {
        return false;
    };
    if out.size as usize != width {
        return false;
    }
    let Some(result) = evaluate_vex(emu, base, op, width) else {
        return false;
    };
    write_sse_result(emu, out, &result, UpperBitsPolicy::PreserveUpper)
}

fn evaluate_vex(emu: &mut Emulator, base: &str, op: &PcodeOp, width: usize) -> Option<Vec<u8>> {
    if is_pmov(base) {
        if op.inputs.len() != 2 {
            return None;
        }
        let src = read_bytes(emu, op, 1).ok()?;
        return pmov_ext(&src, base, width);
    }
    if let Some((shift, esize)) = bit_shift(base) {
        if op.inputs.len() != 3 || op.inputs[1].size as usize != width {
            return None;
        }
        let a = read_bytes(emu, op, 1).ok()?;
        let count = shift_count(emu, op)?;
        return Some(bit_shift_lanes(&a, esize, count, shift));
    }
    match base {
        "pslldq" | "psrldq" => {
            if op.inputs.len() != 3 || op.inputs[1].size as usize != width {
                return None;
            }
            let a = read_bytes(emu, op, 1).ok()?;
            let count = read_const_u64(op, 2)?;
            Some(byte_shift_lanes(&a, count, base == "pslldq"))
        }
        "shufps" => {
            if op.inputs.len() != 4 {
                return None;
            }
            let (a, b) = (read_bytes(emu, op, 1).ok()?, read_bytes(emu, op, 2).ok()?);
            let imm = read_const_u64(op, 3)? as u8;
            (a.len() == width && b.len() == width).then(|| shufps_lanes(&a, &b, imm))
        }
        _ => {
            let (esize, high) = unpack_esize(base)?;
            if op.inputs.len() != 3 {
                return None;
            }
            let (a, b) = (read_bytes(emu, op, 1).ok()?, read_bytes(emu, op, 2).ok()?);
            (a.len() == width && b.len() == width).then(|| unpack_lanes(&a, &b, esize, high))
        }
    }
}

/// The count is an imm8 (one-byte operand) or the low 64 bits of an XMM/m128.
/// Bits above the low quadword never take part.
fn shift_count(emu: &mut Emulator, op: &PcodeOp) -> Option<u64> {
    if op.inputs[2].size == 1 {
        return read_const_u64(op, 2);
    }
    let count = read_bytes(emu, op, 2).ok()?;
    (count.len() >= 8).then(|| read_u64_le(&count))
}

fn bit_shift_lanes(a: &[u8], esize: usize, count: u64, shift: Shift) -> Vec<u8> {
    let bits = (esize * 8) as u64;
    let mut out = vec![0u8; a.len()];
    for i in 0..a.len() / esize {
        let value = read_elem_u64(a, i, esize);
        let result = match shift {
            Shift::Left if count >= bits => 0,
            Shift::Left => value << count,
            Shift::LogicalRight if count >= bits => 0,
            Shift::LogicalRight => value >> count,
            Shift::ArithRight => {
                // Counts past the element width fill with the sign bit.
                let signed = sign_extend_esize(value, esize);
                (signed >> count.min(bits - 1)) as u64
            }
        };
        write_elem_u64(&mut out, i, esize, result);
    }
    out
}

/// `PSLLDQ`/`PSRLDQ` move whole bytes inside each 128-bit lane; counts above 15
/// clear the lane.
fn byte_shift_lanes(a: &[u8], count: u64, left: bool) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    for (lane, dst) in a.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        if count > 15 {
            continue;
        }
        let n = count as usize;
        if left {
            dst[n..].copy_from_slice(&lane[..16 - n]);
        } else {
            dst[..16 - n].copy_from_slice(&lane[n..]);
        }
    }
    out
}

fn unpack_lanes(a: &[u8], b: &[u8], esize: usize, high: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len());
    for (la, lb) in a.chunks_exact(16).zip(b.chunks_exact(16)) {
        let half = 16 / esize / 2;
        let start = if high { half } else { 0 };
        for i in start..start + half {
            out.extend_from_slice(&la[i * esize..(i + 1) * esize]);
            out.extend_from_slice(&lb[i * esize..(i + 1) * esize]);
        }
    }
    out
}

/// Per 128-bit lane: two dwords of `a` chosen by imm[3:0], then two of `b` by
/// imm[7:4].
fn shufps_lanes(a: &[u8], b: &[u8], imm: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len());
    for (la, lb) in a.chunks_exact(16).zip(b.chunks_exact(16)) {
        for k in 0..4 {
            let sel = usize::from((imm >> (2 * k)) & 3);
            let src = if k < 2 { la } else { lb };
            out.extend_from_slice(&src[sel * 4..sel * 4 + 4]);
        }
    }
    out
}

// ---------------------------------------------------------------- AES-NI

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

const fn build_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        // Multiplicative inverse by exhaustive search (0 maps to 0), then the
        // FIPS-197 affine transform.
        let mut inv = 0u8;
        let mut y = 1usize;
        while y < 256 {
            if gf_mul(x as u8, y as u8) == 1 {
                inv = y as u8;
                break;
            }
            y += 1;
        }
        sbox[x] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        x += 1;
    }
    sbox
}

const fn invert_sbox(sbox: &[u8; 256]) -> [u8; 256] {
    let mut inverse = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        inverse[sbox[x] as usize] = x as u8;
        x += 1;
    }
    inverse
}

const SBOX: [u8; 256] = build_sbox();
const INV_SBOX: [u8; 256] = invert_sbox(&SBOX);

fn sub_bytes(state: &mut [u8; 16], table: &[u8; 256]) {
    for byte in state {
        *byte = table[usize::from(*byte)];
    }
}

/// State byte `r + 4c` is row `r`, column `c`; row `r` rotates left by `r`.
fn shift_rows(state: &[u8; 16], inverse: bool) -> [u8; 16] {
    let mut out = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            let from = if inverse {
                (c + 4 - r) % 4
            } else {
                (c + r) % 4
            };
            out[r + 4 * c] = state[r + 4 * from];
        }
    }
    out
}

fn mix_columns(state: &mut [u8; 16], inverse: bool) {
    const FORWARD: [u8; 4] = [2, 3, 1, 1];
    const INVERSE: [u8; 4] = [14, 11, 13, 9];
    let coeff = if inverse { INVERSE } else { FORWARD };
    for column in state.chunks_exact_mut(4) {
        let a = [column[0], column[1], column[2], column[3]];
        for (r, byte) in column.iter_mut().enumerate() {
            *byte = (0..4).fold(0, |acc, k| acc ^ gf_mul(a[k], coeff[(4 + k - r) % 4]));
        }
    }
}

fn xor_block(state: &mut [u8; 16], key: &[u8; 16]) {
    for (s, k) in state.iter_mut().zip(key) {
        *s ^= k;
    }
}

fn block(bytes: &[u8]) -> Option<[u8; 16]> {
    bytes.try_into().ok()
}

fn aes_round(name: &str, state: &[u8], key: &[u8]) -> Option<[u8; 16]> {
    let (state, key) = (block(state)?, block(key)?);
    let mut s = match name {
        "aesenc" | "aesenclast" => {
            let mut s = shift_rows(&state, false);
            sub_bytes(&mut s, &SBOX);
            s
        }
        "aesdec" | "aesdeclast" => {
            let mut s = shift_rows(&state, true);
            sub_bytes(&mut s, &INV_SBOX);
            s
        }
        _ => return None,
    };
    match name {
        "aesenc" => mix_columns(&mut s, false),
        "aesdec" => {
            // The equivalent-inverse-cipher order of the AESDEC instruction:
            // InvMixColumns is applied before the round key is XORed in.
            mix_columns(&mut s, true);
        }
        _ => {}
    }
    xor_block(&mut s, &key);
    Some(s)
}

fn aes_keygenassist(src: &[u8], rcon: u8) -> Option<[u8; 16]> {
    let src = block(src)?;
    let word = |i: usize| u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
    let sub_word = |w: u32| u32::from_le_bytes(w.to_le_bytes().map(|b| SBOX[usize::from(b)]));
    let (x1, x3) = (sub_word(word(4)), sub_word(word(12)));
    let rcon = u32::from(rcon);
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&x1.to_le_bytes());
    out[4..8].copy_from_slice(&(x1.rotate_right(8) ^ rcon).to_le_bytes());
    out[8..12].copy_from_slice(&x3.to_le_bytes());
    out[12..16].copy_from_slice(&(x3.rotate_right(8) ^ rcon).to_le_bytes());
    Some(out)
}

fn answer_vaes(emu: &mut Emulator, base: &str, op: &PcodeOp, out: &Varnode) -> bool {
    let size = out.size as usize;
    if !matches!(size, 16 | 32 | 64) || op.inputs.len() != 3 {
        return false;
    }
    let (Ok(state), Ok(key)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
        return false;
    };
    if state.len() != size || key.len() != size {
        return false;
    }
    let mut result = Vec::with_capacity(size);
    for (s, k) in state.chunks_exact(16).zip(key.chunks_exact(16)) {
        match aes_round(base, s, k) {
            Some(r) => result.extend_from_slice(&r),
            None => return false,
        }
    }
    write_sse_result(emu, out, &result, UpperBitsPolicy::PreserveUpper)
}

fn answer_aes(emu: &mut Emulator, name: &str, op: &PcodeOp, out: &Varnode) -> bool {
    if out.size != 16 {
        return false;
    }
    let result = match name {
        "aesimc" => {
            if op.inputs.len() != 2 {
                return false;
            }
            read_bytes(emu, op, 1)
                .ok()
                .and_then(|src| block(&src))
                .map(|mut s| {
                    mix_columns(&mut s, true);
                    s
                })
        }
        "aeskeygenassist" => {
            if op.inputs.len() != 3 {
                return false;
            }
            match (read_bytes(emu, op, 1), read_const_u64(op, 2)) {
                (Ok(src), Some(imm)) => aes_keygenassist(&src, imm as u8),
                _ => None,
            }
        }
        _ => {
            if op.inputs.len() != 3 {
                return false;
            }
            match (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) {
                (Ok(state), Ok(key)) => aes_round(name, &state, &key),
                _ => None,
            }
        }
    };
    result.is_some_and(|r| write_sse_result(emu, out, &r, UpperBitsPolicy::PreserveUpper))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn sbox_matches_fips_197() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        assert_eq!(INV_SBOX[0x63], 0x00);
        assert_eq!(INV_SBOX[0xed], 0x53);
    }

    #[test]
    fn aesenc_matches_the_fips_197_appendix_b_first_round() {
        // Start of round 1 and the round-1 key of the Appendix B example. The
        // finished round is the next line of that table.
        let state = hex("193de3bea0f4e22b9ac68d2ae9f84808");
        let key = hex("a0fafe1788542cb123a339392a6c7605");
        let round = aes_round("aesenc", &state, &key).unwrap();
        assert_eq!(round.to_vec(), hex("a49c7ff2689f352b6b5bea43026a5049"));
    }

    #[test]
    fn aes_decrypt_rounds_invert_the_encrypt_steps() {
        let state = hex("00112233445566778899aabbccddeeff");
        let zero = [0u8; 16];
        // The last rounds have no MixColumns, so they are exact inverses.
        let last = aes_round("aesenclast", &state, &zero).unwrap();
        assert_eq!(
            aes_round("aesdeclast", &last, &zero).unwrap().to_vec(),
            state
        );
        // AESDEC is the last-round inverse followed by InvMixColumns.
        let mut expected = aes_round("aesdeclast", &state, &zero).unwrap();
        mix_columns(&mut expected, true);
        assert_eq!(aes_round("aesdec", &state, &zero).unwrap(), expected);
        // InvMixColumns undoes MixColumns.
        let mut mixed = block(&state).unwrap();
        mix_columns(&mut mixed, false);
        mix_columns(&mut mixed, true);
        assert_eq!(mixed.to_vec(), state);
    }

    /// FIPS-197 5.2 key expansion for AES-128, written independently of
    /// `aes_keygenassist` so the known-answer test below checks the rounds
    /// alone.
    fn aes128_round_keys(key: &[u8]) -> Vec<[u8; 16]> {
        const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut w: Vec<[u8; 4]> = key.chunks_exact(4).map(|c| c.try_into().unwrap()).collect();
        for i in 4..44 {
            let mut t = w[i - 1];
            if i % 4 == 0 {
                t = [t[1], t[2], t[3], t[0]].map(|b| SBOX[usize::from(b)]);
                t[0] ^= RCON[i / 4 - 1];
            }
            w.push(std::array::from_fn(|j| w[i - 4][j] ^ t[j]));
        }
        w.chunks_exact(4)
            .map(|r| std::array::from_fn(|j| r[j / 4][j % 4]))
            .collect()
    }

    /// FIPS-197 Appendix C.1 (AES-128) end to end through the instruction
    /// helpers, in the order Intel's AES-NI white paper uses: AESENC x9 then
    /// AESENCLAST to encrypt; to decrypt, AESDEC x9 with AESIMC-transformed
    /// round keys (the equivalent inverse cipher) then AESDECLAST.
    #[test]
    fn aes128_round_instructions_match_fips_197_appendix_c1() {
        let keys = aes128_round_keys(&hex("000102030405060708090a0b0c0d0e0f"));
        assert_eq!(keys[10].to_vec(), hex("13111d7fe3944a17f307a78b4d2b30c5"));
        let plain = hex("00112233445566778899aabbccddeeff");
        let cipher = hex("69c4e0d86a7b0430d8cdb78070b4c55a");

        let mut state = block(&plain).unwrap();
        xor_block(&mut state, &keys[0]);
        for key in &keys[1..10] {
            state = aes_round("aesenc", &state, key).unwrap();
        }
        state = aes_round("aesenclast", &state, &keys[10]).unwrap();
        assert_eq!(state.to_vec(), cipher);

        let mut state = block(&cipher).unwrap();
        xor_block(&mut state, &keys[10]);
        for key in keys[1..10].iter().rev() {
            // AESIMC
            let mut dec_key = *key;
            mix_columns(&mut dec_key, true);
            state = aes_round("aesdec", &state, &dec_key).unwrap();
        }
        state = aes_round("aesdeclast", &state, &keys[0]).unwrap();
        assert_eq!(state.to_vec(), plain);
    }

    #[test]
    fn aeskeygenassist_matches_the_aes_128_key_schedule() {
        // FIPS-197 A.1: w3 = 09cf4f3c, so RotWord(SubWord(w3)) ^ Rcon[1] is
        // 8b84eb01 and SubWord(w3) is 018a84eb... in memory order.
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let out = aes_keygenassist(&key, 0x01).unwrap();
        assert_eq!(&out[12..16], &hex("8b84eb01")[..]);
        assert_eq!(&out[8..12], &hex("018a84eb")[..]);
    }

    #[test]
    fn bit_shifts_clear_or_sign_fill_when_the_count_reaches_the_element_width() {
        let a = [0xffu8; 16];
        assert_eq!(bit_shift_lanes(&a, 8, 64, Shift::Left), vec![0u8; 16]);
        assert_eq!(
            bit_shift_lanes(&a, 8, 64, Shift::LogicalRight),
            vec![0u8; 16]
        );
        assert_eq!(
            bit_shift_lanes(&a, 4, 99, Shift::ArithRight),
            vec![0xffu8; 16]
        );
        let one = hex("01000000000000000100000000000000");
        assert_eq!(
            bit_shift_lanes(&one, 8, 63, Shift::Left),
            hex("00000000000000800000000000000080")
        );
    }

    #[test]
    fn byte_shifts_stay_inside_each_128_bit_lane() {
        let a: Vec<u8> = (0..32).collect();
        let right = byte_shift_lanes(&a, 4, false);
        assert_eq!(&right[..4], &[4, 5, 6, 7]);
        assert_eq!(&right[12..16], &[0, 0, 0, 0]);
        assert_eq!(&right[16..20], &[20, 21, 22, 23]);
        let left = byte_shift_lanes(&a, 4, true);
        assert_eq!(&left[..4], &[0, 0, 0, 0]);
        assert_eq!(&left[4..8], &[0, 1, 2, 3]);
        assert_eq!(byte_shift_lanes(&a, 16, true), vec![0u8; 32]);
    }

    #[test]
    fn unpack_and_shufps_interleave_per_lane() {
        let a: Vec<u8> = (0..16).collect();
        let b: Vec<u8> = (16..32).collect();
        assert_eq!(unpack_lanes(&a, &b, 8, false), [&a[..8], &b[..8]].concat());
        assert_eq!(unpack_lanes(&a, &b, 8, true), [&a[8..], &b[8..]].concat());
        assert_eq!(&unpack_lanes(&a, &b, 1, false)[..4], &[0, 16, 1, 17]);
        // imm 0b00_01_10_11: a[3], a[2], b[1], b[0]
        let shuffled = shufps_lanes(&a, &b, 0b00_01_10_11);
        assert_eq!(&shuffled[0..4], &a[12..16]);
        assert_eq!(&shuffled[4..8], &a[8..12]);
        assert_eq!(&shuffled[8..12], &b[4..8]);
        assert_eq!(&shuffled[12..16], &b[0..4]);
    }

    #[test]
    fn only_vex_128_and_256_families_are_claimed() {
        assert!(is_known("vpsllq_avx"));
        assert!(is_known("vpunpcklqdq_avx2"));
        assert!(is_known("vpmovzxdq_avx"));
        assert!(is_known("vshufps_avx"));
        assert!(is_known("aesenc"));
        assert!(!is_known("vpsllq_avx512f"));
        assert!(!is_known("vpsllvq_avx2"));
    }
}
