//! Inverse of UPX's x86 branch-operand filters ("call tricks").
//!
//! Before compressing code, UPX rewrites the rel32 operand of `call`/`jmp`
//! (and, for some ids, `jcc rel32`) into an absolute, big-endian form so
//! that repeated calls to one target compress better. Undoing it is a
//! single forward walk that must make the same skip decisions the packer
//! made, so the walk below is position-exact:
//!
//! * scan opcode positions `i` in `0 .. len-5` (a full operand always fits);
//! * after a converted site, resume at `i + 5`, otherwise at `i + 1`.
//!
//! Operand positions are relative to the filtered buffer; `addvalue` is the
//! buffer's offset inside the image the packer measured from (0 for ELF
//! blocks, `BaseOfCode - rvamin` for PE).

use super::UpxError;

/// Buffers at or above this length are never cto-filtered by the packer.
const CTO_MAX_LEN: usize = 0x00ff_ffff;
const MIN_LEN: usize = 6;

/// Undo filter `id` in place.
pub fn unfilter(buf: &mut [u8], id: u8, cto: u8, addvalue: u32) -> Result<(), UpxError> {
    match id {
        0 => Ok(()),
        _ if buf.len() < MIN_LEN => Ok(()),
        0x11..=0x16 => {
            naive(buf, id, addvalue);
            Ok(())
        }
        0x24..=0x26 | 0x36 | 0x46 | 0x49 => {
            if buf.len() <= CTO_MAX_LEN {
                unfilter_cto(buf, id, cto, addvalue);
            }
            Ok(())
        }
        other => Err(UpxError::UnsupportedFilter(other)),
    }
}

fn read_be(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn read_le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn write_le(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// 0x11..0x16: every matching opcode was converted, no marker byte.
fn naive(buf: &mut [u8], id: u8, addvalue: u32) {
    let (e8, e9) = match id {
        0x11 | 0x14 => (true, false),
        0x12 | 0x15 => (false, true),
        _ => (true, true),
    };
    let stored_be = id >= 0x14;
    let end = buf.len() - 5;
    let mut i = 0;
    while i < end {
        let op = buf[i];
        if (e8 && op == 0xe8) || (e9 && op == 0xe9) {
            let a = i + 1;
            let v = if stored_be {
                read_be(buf, a)
            } else {
                read_le(buf, a)
            };
            write_le(buf, a, v.wrapping_sub(a as u32).wrapping_sub(addvalue));
            i += 5;
        } else {
            i += 1;
        }
    }
}

/// 0x24..0x26, 0x36, 0x46 and 0x49: only sites whose first stored operand
/// byte equals `cto` were converted. 0x49 also converts `0F 8x` (jcc rel32),
/// except at the byte right after a converted operand, where the packer's
/// walk and this one would read different bytes for `b[x-1]`.
fn unfilter_cto(buf: &mut [u8], id: u8, cto: u8, addvalue: u32) {
    let (e8, e9) = match id {
        0x24 => (true, false),
        0x25 => (false, true),
        _ => (true, true),
    };
    let jcc = id == 0x49;
    let cto_bias = u32::from(cto) << 24;
    let end = buf.len() - 5;
    let mut last_call = 0usize;
    let mut i = 0;
    while i < end {
        let op = buf[i];
        let matches = (e8 && op == 0xe8)
            || (e9 && op == 0xe9)
            || (jcc
                && i != last_call
                && i > 0
                && buf[i - 1] == 0x0f
                && (0x80..=0x8f).contains(&op));
        if matches && buf[i + 1] == cto {
            let a = i + 1;
            let v = read_be(buf, a);
            write_le(
                buf,
                a,
                v.wrapping_sub(a as u32)
                    .wrapping_sub(addvalue)
                    .wrapping_sub(cto_bias),
            );
            i += 5;
            last_call = i;
            continue;
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cto_filter_restores_relative_call() {
        // call at 0 to target 0x20: rel32 = 0x20 - 5 = 0x1b.
        // Packer stores BE32(j + addvalue + cto<<24) with j = rel + 1.
        let cto = 0x42u8;
        let j = 0x1bu32 + 1;
        let mut buf = vec![0xe8];
        buf.extend_from_slice(&(j + (u32::from(cto) << 24)).to_be_bytes());
        buf.extend_from_slice(&[0x90; 8]);
        unfilter(&mut buf, 0x49, cto, 0).unwrap();
        assert_eq!(&buf[..5], &[0xe8, 0x1b, 0, 0, 0]);
    }

    #[test]
    fn jcc_right_after_converted_site_is_not_rewritten() {
        let cto = 0x07u8;
        // Converted call whose stored operand ends in 0x0f, followed by a byte
        // 0x85 at last_call: must not be read as `0f 85`.
        let j = 0x0000_000fu32;
        let mut buf = vec![0xe8];
        buf.extend_from_slice(&(j + (u32::from(cto) << 24)).to_be_bytes());
        // last stored byte is 0x0f; next is 0x85 then cto marker.
        buf.extend_from_slice(&[0x85, cto, 1, 2, 3, 0x90, 0x90, 0x90]);
        let tail_before = buf[5..].to_vec();
        unfilter(&mut buf, 0x49, cto, 0).unwrap();
        assert_eq!(&buf[5..], &tail_before[..]);
        assert_eq!(read_le(&buf, 1), j - 1);
    }

    #[test]
    fn naive_filter_round_trips_le_and_be() {
        let mut buf = vec![0xe8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0, 0x90, 0x90];
        // forward 0x16 by hand: v = rel + a + addvalue, stored BE
        for (i, a) in [(0usize, 1u32), (5, 6)] {
            let v = 0x10u32 + a + 0x100;
            buf[i + 1..i + 5].copy_from_slice(&v.to_be_bytes());
        }
        unfilter(&mut buf, 0x16, 0, 0x100).unwrap();
        assert_eq!(read_le(&buf, 1), 0x10);
        assert_eq!(read_le(&buf, 6), 0x10);
    }

    #[test]
    fn unknown_filter_is_typed_error() {
        let mut buf = vec![0u8; 16];
        assert_eq!(
            unfilter(&mut buf, 0x80, 0, 0),
            Err(UpxError::UnsupportedFilter(0x80))
        );
    }
}
