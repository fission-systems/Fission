//! ZIP: the central directory is the index, so a member is found without
//! walking the file. Stored (0) and deflated (8) members are read; an
//! encrypted member or another method is listed and refused on extraction.
//! Names are labels only: nothing here ever writes a file.

use super::members::{Entry, How};
use crate::prelude::*;

const EOCD_SIG: [u8; 4] = *b"PK\x05\x06";
const ZIP64_LOCATOR_SIG: [u8; 4] = *b"PK\x06\x07";
const ZIP64_EOCD_SIG: [u8; 4] = *b"PK\x06\x06";
const CENTRAL_SIG: [u8; 4] = *b"PK\x01\x02";
const LOCAL_SIG: [u8; 4] = *b"PK\x03\x04";
/// An archive comment is at most 65,535 bytes, so the end record is within
/// that distance of the end of the file.
const EOCD_SEARCH: usize = 22 + 65_535;

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| malformed("record is truncated"))
}
fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| malformed("record is truncated"))
}
fn u64_at(b: &[u8], at: usize) -> Result<u64> {
    b.get(at..at + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("8 bytes")))
        .ok_or_else(|| malformed("record is truncated"))
}
fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: ZIP {what}")
}

pub(super) fn entries(bytes: &[u8]) -> Result<Vec<Entry>> {
    let start = bytes.len().saturating_sub(EOCD_SEARCH);
    let eocd = bytes[start..]
        .windows(4)
        .rposition(|w| w == EOCD_SIG)
        .map(|p| start + p)
        .ok_or_else(|| malformed("has no end-of-central-directory record"))?;
    let mut count = u64::from(u16_at(bytes, eocd + 10)?);
    let mut dir_size = u64::from(u32_at(bytes, eocd + 12)?);
    let mut dir_off = u64::from(u32_at(bytes, eocd + 16)?);
    if (count == 0xffff || dir_size == 0xffff_ffff || dir_off == 0xffff_ffff)
        && eocd >= 20
        && bytes[eocd - 20..eocd - 16] == ZIP64_LOCATOR_SIG
    {
        let z64 = u64_at(bytes, eocd - 20 + 8)? as usize;
        if bytes.get(z64..z64 + 4) != Some(&ZIP64_EOCD_SIG[..]) {
            return Err(malformed("zip64 end record is missing"));
        }
        count = u64_at(bytes, z64 + 32)?;
        dir_size = u64_at(bytes, z64 + 40)?;
        dir_off = u64_at(bytes, z64 + 48)?;
    }
    let dir_off =
        usize::try_from(dir_off).map_err(|_| malformed("directory offset is too large"))?;
    let dir_end = usize::try_from(dir_size)
        .ok()
        .and_then(|n| dir_off.checked_add(n))
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| malformed("central directory runs past the end of the file"))?;
    // Each central record is at least 46 bytes, which bounds the count.
    if count > ((dir_end - dir_off) / 46) as u64 {
        return Err(malformed("claims more members than its directory can hold"));
    }

    let mut out = Vec::new();
    let mut at = dir_off;
    for _ in 0..count {
        if bytes.get(at..at + 4) != Some(&CENTRAL_SIG[..]) || at + 46 > dir_end {
            return Err(malformed("central directory entry is malformed"));
        }
        let flags = u16_at(bytes, at + 8)?;
        let method = u16_at(bytes, at + 10)?;
        let crc = u32_at(bytes, at + 16)?;
        let mut csize = u64::from(u32_at(bytes, at + 20)?);
        let mut usize_ = u64::from(u32_at(bytes, at + 24)?);
        let name_len = u16_at(bytes, at + 28)? as usize;
        let extra_len = u16_at(bytes, at + 30)? as usize;
        let comment_len = u16_at(bytes, at + 32)? as usize;
        let mut local = u64::from(u32_at(bytes, at + 42)?);
        let name_at = at + 46;
        let extra_at = name_at + name_len;
        let next = extra_at + extra_len + comment_len;
        if next > dir_end {
            return Err(malformed("central directory entry runs past the directory"));
        }
        let name = String::from_utf8_lossy(&bytes[name_at..extra_at]).into_owned();
        // zip64 extended information: the fields that overflowed, in order.
        let mut x = extra_at;
        while x + 4 <= extra_at + extra_len {
            let id = u16_at(bytes, x)?;
            let len = u16_at(bytes, x + 2)? as usize;
            if id == 0x0001 {
                let mut f = x + 4;
                if usize_ == 0xffff_ffff {
                    usize_ = u64_at(bytes, f)?;
                    f += 8;
                }
                if csize == 0xffff_ffff {
                    csize = u64_at(bytes, f)?;
                    f += 8;
                }
                if local == 0xffff_ffff {
                    local = u64_at(bytes, f)?;
                }
            }
            x += 4 + len;
        }
        at = next;
        if name.ends_with('/') {
            continue; // a directory has no bytes
        }
        let local = usize::try_from(local).map_err(|_| malformed("member offset is too large"))?;
        if bytes.get(local..local + 4) != Some(&LOCAL_SIG[..]) {
            return Err(malformed(
                "local header is missing where the directory says",
            ));
        }
        let data =
            local + 30 + u16_at(bytes, local + 26)? as usize + u16_at(bytes, local + 28)? as usize;
        let csize = usize::try_from(csize).map_err(|_| malformed("member is too large"))?;
        let usize_ = usize::try_from(usize_).map_err(|_| malformed("member is too large"))?;
        if data.checked_add(csize).is_none_or(|end| end > bytes.len()) {
            return Err(malformed("member data runs past the end of the file"));
        }
        let how = if flags & 1 != 0 {
            How::Unsupported("is encrypted".to_string())
        } else {
            match method {
                0 => How::Stored {
                    len: csize,
                    crc: Some(crc),
                },
                8 => How::Deflate {
                    len: csize,
                    crc: Some(crc),
                },
                other => How::Unsupported(format!("uses compression method {other}")),
            }
        };
        out.push(Entry {
            name,
            offset: data,
            size: usize_,
            how,
        });
    }
    Ok(out)
}
