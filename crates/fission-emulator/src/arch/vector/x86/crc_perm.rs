//! `CRC32` (SSE4.2) and `VPERMD` (AVX2) userops.

use fission_pcode_ir::ir::{PcodeOp, Varnode};

use super::{UpperBitsPolicy, read_bytes, write_sse_result};
use crate::core::Emulator;

/// CRC-32C (Castagnoli), reflected: the polynomial `CRC32` uses
/// (Intel SDM `CRC32`: `0x11EDC6F41`, bit-reflected `0x82F63B78`).
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

/// `CRC32 r, r/m`: fold `data` (1/2/4/8 bytes, low byte first) into the
/// accumulator's low 32 bits. No initial or final inversion; that is the
/// caller's job, as on hardware.
pub(super) fn crc32c_update(acc: u32, data: &[u8]) -> u32 {
    let mut crc = acc;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC32C_POLY_REFLECTED
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// `VPERMD ymm1, ymm2, ymm3/m256`: `dst[i] = src[idx[i] & 7]`, where `idx` is
/// the first operand and `src` the second (the order the SLEIGH userop gets
/// them in).
pub(super) fn vpermd(idx: &[u8], src: &[u8]) -> Option<Vec<u8>> {
    if idx.len() != 32 || src.len() != 32 {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    for lane in idx.chunks_exact(4) {
        let n = (u32::from_le_bytes([lane[0], lane[1], lane[2], lane[3]]) & 7) as usize;
        out.extend_from_slice(&src[n * 4..n * 4 + 4]);
    }
    Some(out)
}

pub(super) fn is_known(name: &str) -> bool {
    matches!(name, "crc32" | "vpermd_avx2")
}

pub(super) fn answer(emu: &mut Emulator, name: &str, op: &PcodeOp, out: &Varnode) -> bool {
    match name {
        "crc32" => {
            if op.inputs.len() != 3
                || !matches!(out.size, 4 | 8)
                || op.inputs[1].size != out.size
                || !matches!(op.inputs[2].size, 1 | 2 | 4 | 8)
            {
                return false;
            }
            let (Ok(acc), Ok(data)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            let crc = crc32c_update(u32::from_le_bytes([acc[0], acc[1], acc[2], acc[3]]), &data);
            let mut res = vec![0u8; out.size as usize];
            res[..4].copy_from_slice(&crc.to_le_bytes());
            write_sse_result(emu, out, &res, UpperBitsPolicy::PreserveUpper)
        }
        "vpermd_avx2" => {
            if op.inputs.len() != 3 || out.size != 32 {
                return false;
            }
            let (Ok(idx), Ok(src)) = (read_bytes(emu, op, 1), read_bytes(emu, op, 2)) else {
                return false;
            };
            vpermd(&idx, &src)
                .is_some_and(|res| write_sse_result(emu, out, &res, UpperBitsPolicy::PreserveUpper))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The standard CRC-32C check value: crc("123456789") = 0xE3069283 with
    /// the usual init/final inversion around the raw update.
    #[test]
    fn crc32c_matches_the_standard_check_value() {
        assert_eq!(!crc32c_update(!0, b"123456789"), 0xE306_9283);
    }

    /// Intel SDM example shape: wider operands are the same bytes folded low
    /// first, so a 4-byte update equals four 1-byte updates.
    #[test]
    fn a_wide_update_is_the_bytes_in_order() {
        let v = 0x1234_5678_9ABC_DEF0u64.to_le_bytes();
        let by_byte = v
            .iter()
            .fold(0xFFFF_FFFFu32, |c, b| crc32c_update(c, &[*b]));
        assert_eq!(crc32c_update(0xFFFF_FFFF, &v), by_byte);
        assert_eq!(crc32c_update(0, &[]), 0);
    }

    #[test]
    fn vpermd_selects_source_dwords_by_the_low_three_index_bits() {
        let dwords = |w: &[u32]| w.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        let src = dwords(&[10, 11, 12, 13, 14, 15, 16, 17]);
        // Index bits above the low three are ignored (8 -> 0, 0xFFFFFFFF -> 7).
        let idx = dwords(&[7, 6, 5, 4, 3, 8, 1, 0xFFFF_FFFF]);
        assert_eq!(
            vpermd(&idx, &src).unwrap(),
            dwords(&[17, 16, 15, 14, 13, 10, 11, 17])
        );
        assert_eq!(vpermd(&idx[..16], &src), None);
    }
}
