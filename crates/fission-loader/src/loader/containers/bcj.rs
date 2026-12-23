//! The x86 branch converter ("BCJ") that xz and 7z put before LZMA: the encoder
//! turns the relative operand of E8/E9 (call/jmp) into an absolute address,
//! which compresses better; this puts the relative operands back.
//!
//! This is the algorithm of the LZMA SDK's `x86_Convert` (and liblzma's
//! `x86.c`), run once over the whole buffer with the stream starting at `ip`.

const MASK_TO_ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
const MASK_TO_BIT_NUMBER: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];

fn is_ms_byte(b: u8) -> bool {
    b == 0 || b == 0xff
}

pub(super) fn x86_decode(data: &mut [u8], ip: u32) {
    if data.len() < 5 {
        return;
    }
    let ip = ip.wrapping_add(5);
    let limit = data.len() - 4;
    let mut pos = 0usize;
    let mut prev_mask = 0u32;
    // Position of the last E8/E9 seen, `usize::MAX` before the first.
    let mut prev_pos = usize::MAX;
    loop {
        while pos < limit && data[pos] & 0xfe != 0xe8 {
            pos += 1;
        }
        if pos >= limit {
            break;
        }
        let gap = pos.wrapping_sub(prev_pos);
        if gap > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (gap - 1)) & 7;
            if prev_mask != 0 {
                let b = data[pos + 4 - MASK_TO_BIT_NUMBER[prev_mask as usize] as usize];
                if !MASK_TO_ALLOWED[prev_mask as usize] || is_ms_byte(b) {
                    prev_pos = pos;
                    prev_mask = ((prev_mask << 1) & 7) | 1;
                    pos += 1;
                    continue;
                }
            }
        }
        prev_pos = pos;
        if is_ms_byte(data[pos + 4]) {
            let mut src =
                u32::from_le_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
            let mut dest;
            loop {
                dest = src.wrapping_sub(ip.wrapping_add(pos as u32));
                if prev_mask == 0 {
                    break;
                }
                let index = MASK_TO_BIT_NUMBER[prev_mask as usize] * 8;
                let b = (dest >> (24 - index)) as u8;
                if !is_ms_byte(b) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - index)) - 1);
            }
            data[pos + 4] = !(((dest >> 24) & 1) as u8).wrapping_sub(1);
            data[pos + 3] = (dest >> 16) as u8;
            data[pos + 2] = (dest >> 8) as u8;
            data[pos + 1] = dest as u8;
            pos += 5;
        } else {
            prev_mask = ((prev_mask << 1) & 7) | 1;
            pos += 1;
        }
    }
}
