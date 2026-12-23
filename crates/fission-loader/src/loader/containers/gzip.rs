//! gzip (RFC 1952): one deflated payload after a header that may name it. The
//! trailer's CRC-32 and length are checked on extraction.

use super::members::{Entry, How};
use crate::prelude::*;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: gzip {what}")
}

/// The single member of a gzip file. `stem` names it when the header does not.
pub(super) fn entries(bytes: &[u8], stem: &str) -> Result<Vec<Entry>> {
    if bytes.len() < 18 || bytes[..3] != [0x1f, 0x8b, 0x08] {
        return Err(malformed("header is not valid"));
    }
    let flags = bytes[3];
    if flags & 0xe0 != 0 {
        return Err(malformed("header sets reserved flags"));
    }
    let mut at = 10usize;
    if flags & 0x04 != 0 {
        let xlen = bytes
            .get(at..at + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
            .ok_or_else(|| malformed("extra field is truncated"))?;
        at += 2 + xlen;
    }
    let mut name = None;
    if flags & 0x08 != 0 {
        let end = bytes
            .get(at..)
            .and_then(|rest| rest.iter().position(|b| *b == 0))
            .ok_or_else(|| malformed("file name is not terminated"))?;
        name = Some(String::from_utf8_lossy(&bytes[at..at + end]).into_owned());
        at += end + 1;
    }
    if flags & 0x10 != 0 {
        let end = bytes
            .get(at..)
            .and_then(|rest| rest.iter().position(|b| *b == 0))
            .ok_or_else(|| malformed("comment is not terminated"))?;
        at += end + 1;
    }
    if flags & 0x02 != 0 {
        at += 2;
    }
    if at + 8 > bytes.len() {
        return Err(malformed("header runs past the file"));
    }
    let trailer = bytes.len() - 8;
    let crc = u32::from_le_bytes(bytes[trailer..trailer + 4].try_into().expect("4 bytes"));
    let isize_ = u32::from_le_bytes(bytes[trailer + 4..].try_into().expect("4 bytes")) as usize;
    let name = name
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| stem.to_string());
    Ok(vec![Entry {
        name,
        offset: at,
        size: isize_,
        how: How::Deflate {
            len: trailer - at,
            crc: Some(crc),
        },
    }])
}
