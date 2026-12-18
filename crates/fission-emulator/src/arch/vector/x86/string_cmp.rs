//! SSE4.2 string compare: `PCMPISTRI`, `PCMPISTRM`, `PCMPESTRI`, `PCMPESTRM`
//! and their VEX forms.
//!
//! SLEIGH lifts these to one `CALLOTHER` that returns only `ECX` or `XMM0`;
//! the architecture also writes `CF`, `ZF`, `SF`, `OF` (and clears `AF`, `PF`),
//! which `strlen`/`strcmp` loops branch on. The spec therefore calls a second
//! userop for the flags, and both answer from [`compute`], so the two can
//! never disagree about what the instruction did.
//!
//! Semantics are SDM Vol. 2, "Intel SSE4.2 String and Text Instructions"
//! (imm8 control byte, Table 4-... *Comparison Result for Each Element
//! Pair*). `tests::matches_the_host_cpu` checks every valid imm8 against the
//! host's own `_mm_cmp[ie]str*` intrinsics, which is independent of SLEIGH.

/// What one instruction computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StrCmp {
    /// `ECX` of the `...I` forms.
    pub index: u32,
    /// `XMM0` of the `...M` forms.
    pub mask: [u8; 16],
    /// `CF | ZF << 1 | SF << 2 | OF << 3`.
    pub flags: u8,
}

pub(super) fn is_known(name: &str) -> bool {
    matches!(
        name,
        "pcmpistri"
            | "pcmpistrm"
            | "pcmpestri"
            | "pcmpestrm"
            | "vpcmpistri_avx"
            | "vpcmpistrm_avx"
            | "vpcmpestri_avx"
            | "vpcmpestrm_avx"
            | "pcmpistr_flags"
            | "pcmpestr_flags"
    )
}

/// The explicit-length forms take `(EAX, EDX)` / `(RAX, RDX)`.
pub(super) fn is_explicit(name: &str) -> bool {
    matches!(
        name,
        "pcmpestri" | "pcmpestrm" | "vpcmpestri_avx" | "vpcmpestrm_avx" | "pcmpestr_flags"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Aggregation {
    EqualAny,
    Ranges,
    EqualEach,
    EqualOrdered,
}

fn element(v: &[u8; 16], i: usize, word: bool, signed: bool) -> i32 {
    if word {
        let x = u16::from_le_bytes([v[2 * i], v[2 * i + 1]]);
        if signed {
            i32::from(x as i16)
        } else {
            i32::from(x)
        }
    } else if signed {
        i32::from(v[i] as i8)
    } else {
        i32::from(v[i])
    }
}

/// Length of an implicit-length operand: the first null element, or `n`.
fn implicit_len(v: &[u8; 16], n: usize, word: bool) -> usize {
    (0..n)
        .find(|&i| element(v, i, word, false) == 0)
        .unwrap_or(n)
}

/// Length of an explicit-length operand: `|reg|` saturated to `n`.
fn explicit_len(reg: i64, n: usize) -> usize {
    (reg.unsigned_abs().min(n as u64)) as usize
}

/// `lengths` is `Some((EAX/RAX, EDX/RDX))` sign-extended, for explicit forms.
pub(super) fn compute(a: &[u8; 16], b: &[u8; 16], imm8: u8, lengths: Option<(i64, i64)>) -> StrCmp {
    let word = imm8 & 1 != 0;
    let signed = imm8 & 2 != 0;
    let agg = match (imm8 >> 2) & 3 {
        0 => Aggregation::EqualAny,
        1 => Aggregation::Ranges,
        2 => Aggregation::EqualEach,
        _ => Aggregation::EqualOrdered,
    };
    let polarity = (imm8 >> 4) & 3;
    let n = if word { 8 } else { 16 };
    let (la, lb) = match lengths {
        Some((ra, rb)) => (explicit_len(ra, n), explicit_len(rb, n)),
        None => (implicit_len(a, n, word), implicit_len(b, n, word)),
    };

    // BoolRes[i, j]: element i of SRC1 against element j of SRC2, with the
    // result forced where either side is past its string's end.
    let bool_res = |i: usize, j: usize| -> bool {
        let (va, vb) = (i < la, j < lb);
        let x = element(a, i, word, signed);
        let y = element(b, j, word, signed);
        let cmp = match agg {
            Aggregation::Ranges => {
                if i % 2 == 0 {
                    y >= x
                } else {
                    y <= x
                }
            }
            _ => x == y,
        };
        match agg {
            Aggregation::EqualAny | Aggregation::Ranges => va && vb && cmp,
            Aggregation::EqualEach => match (va, vb) {
                (true, true) => cmp,
                (false, false) => true,
                _ => false,
            },
            Aggregation::EqualOrdered => match (va, vb) {
                (true, true) => cmp,
                (true, false) => false,
                (false, _) => true,
            },
        }
    };

    let mut int_res1 = 0u32;
    for j in 0..n {
        let hit = match agg {
            Aggregation::EqualAny => (0..n).any(|i| bool_res(i, j)),
            Aggregation::Ranges => (0..n)
                .step_by(2)
                .any(|i| bool_res(i, j) && bool_res(i + 1, j)),
            Aggregation::EqualEach => bool_res(j, j),
            Aggregation::EqualOrdered => (0..n - j).all(|i| bool_res(i, j + i)),
        };
        if hit {
            int_res1 |= 1 << j;
        }
    }

    let full = (1u32 << n) - 1;
    let valid_b = (1u32 << lb) - 1;
    let int_res2 = match polarity {
        1 => !int_res1 & full,
        3 => (int_res1 ^ valid_b) & full,
        _ => int_res1,
    };

    let index = if int_res2 == 0 {
        n as u32
    } else if imm8 & 0x40 != 0 {
        31 - int_res2.leading_zeros()
    } else {
        int_res2.trailing_zeros()
    };

    let mut mask = [0u8; 16];
    if imm8 & 0x40 == 0 {
        mask[..2].copy_from_slice(&(int_res2 as u16).to_le_bytes());
    } else {
        for j in 0..n {
            if int_res2 >> j & 1 != 0 {
                if word {
                    mask[2 * j..2 * j + 2].fill(0xff);
                } else {
                    mask[j] = 0xff;
                }
            }
        }
    }

    let cf = int_res2 != 0;
    let zf = lb < n;
    let sf = la < n;
    let of = int_res2 & 1 != 0;
    let flags = u8::from(cf) | u8::from(zf) << 1 | u8::from(sf) << 2 | u8::from(of) << 3;
    StrCmp { index, mask, flags }
}

/// Answer one of the string-compare userops (see the module docs for the
/// operand layout the spec lifts them to).
pub(super) fn answer(
    emu: &mut crate::core::Emulator,
    name: &str,
    op: &fission_pcode_ir::ir::PcodeOp,
    out: &fission_pcode_ir::ir::Varnode,
) -> bool {
    use super::super::{read_bytes, read_const_u64};
    let explicit = is_explicit(name);
    if op.inputs.len() != if explicit { 6 } else { 4 } {
        return false;
    }
    let (Ok(a), Ok(b), Some(imm)) = (
        read_bytes(emu, op, 1),
        read_bytes(emu, op, 2),
        read_const_u64(op, 3),
    ) else {
        return false;
    };
    let (Ok(a), Ok(b)) = (<[u8; 16]>::try_from(a), <[u8; 16]>::try_from(b)) else {
        return false;
    };
    let signed = |bytes: Vec<u8>| -> Option<i64> {
        match bytes.len() {
            4 => Some(i64::from(i32::from_le_bytes(bytes.try_into().ok()?))),
            8 => Some(i64::from_le_bytes(bytes.try_into().ok()?)),
            _ => None,
        }
    };
    let lengths = if explicit {
        let (Ok(la), Ok(lb)) = (read_bytes(emu, op, 4), read_bytes(emu, op, 5)) else {
            return false;
        };
        let (Some(la), Some(lb)) = (signed(la), signed(lb)) else {
            return false;
        };
        Some((la, lb))
    } else {
        None
    };
    let result = compute(&a, &b, imm as u8, lengths);
    let bytes: Vec<u8> = if name.ends_with("_flags") {
        vec![result.flags]
    } else if name.contains("strm") {
        result.mask.to_vec()
    } else {
        u64::from(result.index).to_le_bytes().to_vec()
    };
    let width = out.size as usize;
    if width == 0 || width > bytes.len() {
        return false;
    }
    super::write_sse_result(
        emu,
        out,
        &bytes[..width],
        super::UpperBitsPolicy::PreserveUpper,
    )
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use std::arch::x86_64::*;

    /// A deterministic xorshift, so a failure reproduces.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// A string-ish operand: random bytes, a small alphabet so equal elements
    /// are common, and nulls at random places (the interesting case).
    fn operand(rng: &mut Rng) -> [u8; 16] {
        let mut v = [0u8; 16];
        let alphabet_mask = [0xffu8, 0x03, 0x0f, 0x81][(rng.next() % 4) as usize];
        for byte in &mut v {
            *byte = (rng.next() as u8) & alphabet_mask;
            if rng.next() % 9 == 0 {
                *byte = 0;
            }
        }
        // Sometimes a clean terminated string, sometimes full length.
        match rng.next() % 3 {
            0 => {
                let at = (rng.next() % 17) as usize;
                for byte in v.iter_mut().skip(at) {
                    *byte = 0;
                }
            }
            1 => {
                for byte in &mut v {
                    if *byte == 0 {
                        *byte = 1;
                    }
                }
            }
            _ => {}
        }
        v
    }

    fn load(v: &[u8; 16]) -> __m128i {
        // SAFETY: `v` is 16 readable bytes; the load is unaligned.
        unsafe { _mm_loadu_si128(v.as_ptr().cast()) }
    }

    fn store(x: __m128i) -> [u8; 16] {
        let mut out = [0u8; 16];
        // SAFETY: `out` is 16 writable bytes; the store is unaligned.
        unsafe { _mm_storeu_si128(out.as_mut_ptr().cast(), x) };
        out
    }

    /// The host's answer for one imm8, as `(index, mask, flags)`.
    macro_rules! host {
        ($imm:literal, $a:expr, $b:expr, $lens:expr) => {{
            let (a, b) = (load($a), load($b));
            // SAFETY: the caller checked `sse4.2`.
            unsafe {
                match $lens {
                    None => (
                        _mm_cmpistri::<$imm>(a, b) as u32,
                        store(_mm_cmpistrm::<$imm>(a, b)),
                        u8::from(_mm_cmpistrc::<$imm>(a, b) != 0)
                            | u8::from(_mm_cmpistrz::<$imm>(a, b) != 0) << 1
                            | u8::from(_mm_cmpistrs::<$imm>(a, b) != 0) << 2
                            | u8::from(_mm_cmpistro::<$imm>(a, b) != 0) << 3,
                    ),
                    Some((la, lb)) => {
                        let (la, lb) = (la as i32, lb as i32);
                        (
                            _mm_cmpestri::<$imm>(a, la, b, lb) as u32,
                            store(_mm_cmpestrm::<$imm>(a, la, b, lb)),
                            u8::from(_mm_cmpestrc::<$imm>(a, la, b, lb) != 0)
                                | u8::from(_mm_cmpestrz::<$imm>(a, la, b, lb) != 0) << 1
                                | u8::from(_mm_cmpestrs::<$imm>(a, la, b, lb) != 0) << 2
                                | u8::from(_mm_cmpestro::<$imm>(a, la, b, lb) != 0) << 3,
                        )
                    }
                }
            }
        }};
    }

    macro_rules! host_dispatch {
        ($imm:expr, $a:expr, $b:expr, $lens:expr; $($v:literal)*) => {
            match $imm {
                $($v => host!($v, $a, $b, $lens),)*
                other => unreachable!("imm8 {other:#x} has the reserved bit set"),
            }
        };
    }

    fn host(imm: u8, a: &[u8; 16], b: &[u8; 16], lens: Option<(i64, i64)>) -> (u32, [u8; 16], u8) {
        host_dispatch!(imm, a, b, lens;
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
            32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60
            61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89
            90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113
            114 115 116 117 118 119 120 121 122 123 124 125 126 127)
    }

    #[test]
    fn matches_the_host_cpu() {
        if !is_x86_feature_detected!("sse4.2") {
            eprintln!("host has no SSE4.2: nothing to compare against");
            return;
        }
        let mut rng = Rng(0x5eed_5742_0001);
        let mut compared = 0u64;
        for imm in 0u8..128 {
            for _ in 0..400 {
                let (a, b) = (operand(&mut rng), operand(&mut rng));
                // Implicit length.
                let got = compute(&a, &b, imm, None);
                let want = host(imm, &a, &b, None);
                assert_eq!(
                    (got.index, got.mask, got.flags),
                    want,
                    "istr imm8={imm:#04x} a={a:02x?} b={b:02x?}"
                );
                // Explicit length: in range, past the end, and negative.
                let n = if imm & 1 != 0 { 8 } else { 16 } as i64;
                let pick = |r: u64| match r % 5 {
                    0 => (r >> 8) as i64 % (n + 1),
                    1 => n,
                    2 => -((r >> 8) as i64 % (n + 1)),
                    3 => n + 1 + (r >> 8) as i64 % 40,
                    _ => -(n + 1 + (r >> 8) as i64 % 40),
                };
                let lens = (pick(rng.next()), pick(rng.next()));
                let got = compute(&a, &b, imm, Some(lens));
                let want = host(imm, &a, &b, Some(lens));
                assert_eq!(
                    (got.index, got.mask, got.flags),
                    want,
                    "estr imm8={imm:#04x} lens={lens:?} a={a:02x?} b={b:02x?}"
                );
                compared += 2;
            }
        }
        assert_eq!(compared, 128 * 400 * 2);
    }
}
