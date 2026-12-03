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

