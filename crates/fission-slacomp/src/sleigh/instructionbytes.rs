// Modified for Fission from kuna's decompiler/crates/kuna-sleigh/src/kuna_instructionbytes.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! Packed instruction reads with the parser's zero-filled buffer tail.

#[inline]
pub(crate) fn little_endian(value: i64, size: i32) -> i64 {
    match size {
        1 => i64::from(value as u8),
        2 => i64::from((value as u16).swap_bytes()),
        3 => i64::from((value as u32).swap_bytes() >> 8),
        4 => i64::from((value as u32).swap_bytes()),
        5..=8 => ((value as u64).swap_bytes() >> (8 * (8 - size))) as i64,
        _ => {
            let mut value = value;
            crate::base::address::byte_swap_inplace(&mut value, size);
            value
        }
    }
}
