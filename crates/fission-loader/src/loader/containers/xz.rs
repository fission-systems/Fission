//! xz (`.xz`): one stream of blocks, each an LZMA2 payload, with a CRC-32,
//! CRC-64 or SHA-256 per block and an index that must agree with the blocks.
//! The payload is the file's single member, named by the file stem minus
//! `.xz`. Only LZMA2, optionally behind the x86 branch (BCJ) filter, is read;
//! a block naming any other filter is refused by that filter's id.
//!
//! The decoder is the LZMA decoder UPX unpacking already uses
//! (`packers::upx::lzma`), driven chunk by chunk.

use super::inflate::{MAX_INFLATED_BYTES, crc32};
use super::members::{Entry, How};
use crate::loader::packers::upx::lzma::{LzmaDecoder, LzmaProps, RangeDecoder};
use crate::prelude::*;

const MAGIC: [u8; 6] = [0xfd, b'7', b'z', b'X', b'Z', 0];
const FOOTER_MAGIC: [u8; 2] = *b"YZ";
const FILTER_LZMA2: u64 = 0x21;
const FILTER_X86: u64 = 0x04;
const MAX_BLOCKS: u64 = 1 << 20;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: xz {what}")
}

fn varint(bytes: &[u8], at: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for i in 0..9 {
        let b = *bytes.get(*at).ok_or_else(|| malformed("is truncated"))?;
        *at += 1;
        value |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            if b == 0 && i > 0 {
                return Err(malformed("has a non-minimal number"));
            }
            return Ok(value);
        }
    }
    Err(malformed("has an over-long number"))
}

fn check_size(id: u8) -> Option<usize> {
    match id {
        0 => Some(0),
        1 => Some(4),
        4 => Some(8),
        10 => Some(32),
        _ => None,
    }
}

struct Stream {
    check: u8,
    /// (unpadded size, uncompressed size) per block, from the index.
    records: Vec<(u64, u64)>,
    /// Where the index starts.
    index_at: usize,
}

fn parse_stream(bytes: &[u8]) -> Result<Stream> {
    if bytes.len() < 12 + 12 + 8 || bytes[..6] != MAGIC {
        return Err(malformed("header is not valid"));
    }
    let flags = [bytes[6], bytes[7]];
    if flags[0] != 0 || flags[1] & 0xf0 != 0 {
        return Err(malformed("stream flags are reserved"));
    }
    if crc32(&flags) != u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes")) {
        return Err(malformed("header fails its CRC-32 check"));
    }
    let check = flags[1] & 0x0f;
    // Footer: CRC-32, backward size, stream flags, `YZ`.
    let end = bytes.len();
    if bytes[end - 2..] != FOOTER_MAGIC {
        // Stream padding (zeros, multiple of 4) may follow the footer; and a
        // second stream would too, which is not read.
        return Err(malformed(
            "footer is missing (padding or concatenated streams are not read)",
        ));
    }
    let footer = &bytes[end - 12..];
    if footer[8..10] != flags {
        return Err(malformed("footer flags differ from the header"));
    }
    if crc32(&footer[4..10]) != u32::from_le_bytes(footer[..4].try_into().expect("4 bytes")) {
        return Err(malformed("footer fails its CRC-32 check"));
    }
    let backward = (u64::from(u32::from_le_bytes(
        footer[4..8].try_into().expect("4 bytes"),
    )) + 1)
        * 4;
    let index_at = (end - 12)
        .checked_sub(backward as usize)
        .filter(|at| *at >= 12)
        .ok_or_else(|| malformed("index lies outside the file"))?;
    let index = &bytes[index_at..end - 12];
    if index.first() != Some(&0) {
        return Err(malformed("index does not start with its indicator"));
    }
    if index.len() < 8
        || crc32(&index[..index.len() - 4])
            != u32::from_le_bytes(index[index.len() - 4..].try_into().expect("4 bytes"))
    {
        return Err(malformed("index fails its CRC-32 check"));
    }
    let mut at = 1;
    let n = varint(index, &mut at)?;
    if n > MAX_BLOCKS {
        return Err(malformed("has too many blocks"));
    }
    let mut records = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let unpadded = varint(index, &mut at)?;
        let uncompressed = varint(index, &mut at)?;
        records.push((unpadded, uncompressed));
    }
    if index[at..index.len() - 4].iter().any(|&b| b != 0) || (at + 3) / 4 * 4 + 4 != index.len() {
        return Err(malformed("index padding is wrong"));
    }
    Ok(Stream {
        check,
        records,
        index_at,
    })
}

pub(super) fn entries(bytes: &[u8], stem: &str) -> Result<Vec<Entry>> {
    let stream = parse_stream(bytes)?;
    let total: u64 = stream.records.iter().map(|r| r.1).sum();
    let name = stem
        .strip_suffix(".xz")
        .filter(|n| !n.is_empty())
        .unwrap_or(stem)
        .to_string();
    let how = if check_size(stream.check).is_none() {
        How::Unsupported(format!(
            "uses integrity check type {} (only none, CRC-32, CRC-64 and SHA-256 are read)",
            stream.check
        ))
    } else {
        How::Xz
    };
    Ok(vec![Entry {
        name,
        offset: 12,
        size: total as usize,
        how,
    }])
}

/// The payload, or its first `want` bytes (the index and the checks of blocks
/// after that are then not read).
pub(super) fn decode(bytes: &[u8], want: usize) -> Result<Vec<u8>> {
    let stream = parse_stream(bytes)?;
    let csize =
        check_size(stream.check).ok_or_else(|| malformed("uses an unknown integrity check"))?;
    let mut out: Vec<u8> = Vec::new();
    let mut at = 12usize;
    for &(unpadded, uncompressed) in &stream.records {
        if out.len() >= want {
            break;
        }
        let block = decode_block(bytes, at, stream.index_at, csize, stream.check)?;
        let (data, used) = block;
        if used as u64 != unpadded || data.len() as u64 != uncompressed {
            return Err(malformed("has a block whose size differs from the index"));
        }
        if out.len() + data.len() > MAX_INFLATED_BYTES {
            return Err(malformed("expands past the 512 MiB limit"));
        }
        out.extend_from_slice(&data);
        at += (used + 3) / 4 * 4;
    }
    if want == usize::MAX && at != stream.index_at {
        return Err(malformed("has bytes between its last block and the index"));
    }
    out.truncate(want.min(out.len()));
    Ok(out)
}

/// One block at `at`: its payload, and its unpadded size (header + data + check).
fn decode_block(
    bytes: &[u8],
    at: usize,
    limit: usize,
    csize: usize,
    check: u8,
) -> Result<(Vec<u8>, usize)> {
    let size_byte = *bytes
        .get(at)
        .filter(|_| at < limit)
        .ok_or_else(|| malformed("block runs into the index"))?;
    if size_byte == 0 {
        return Err(malformed("has fewer blocks than its index lists"));
    }
    let header_len = (usize::from(size_byte) + 1) * 4;
    let header = bytes
        .get(at..at + header_len)
        .filter(|_| at + header_len <= limit)
        .ok_or_else(|| malformed("block header is truncated"))?;
    if crc32(&header[..header_len - 4])
        != u32::from_le_bytes(header[header_len - 4..].try_into().expect("4 bytes"))
    {
        return Err(malformed("block header fails its CRC-32 check"));
    }
    let flags = header[1];
    if flags & 0x3c != 0 {
        return Err(malformed("block header sets reserved flags"));
    }
    let n_filters = usize::from(flags & 3) + 1;
    let mut x86_start: Option<u32> = None;
    let mut p = 2usize;
    let body = &header[..header_len - 4];
    let compressed = if flags & 0x40 != 0 {
        Some(varint(body, &mut p)?)
    } else {
        None
    };
    let uncompressed = if flags & 0x80 != 0 {
        Some(varint(body, &mut p)?)
    } else {
        None
    };
    for i in 0..n_filters {
        let id = varint(body, &mut p)?;
        let props_len = varint(body, &mut p)? as usize;
        let props = body
            .get(p..p + props_len)
            .ok_or_else(|| malformed("filter properties are truncated"))?;
        p += props_len;
        let last = i == n_filters - 1;
        if id == FILTER_LZMA2 && last && props_len == 1 && props[0] <= 40 {
            // read below
        } else if id == FILTER_X86 && !last && (props_len == 0 || props_len == 4) {
            x86_start = Some(if props_len == 4 {
                u32::from_le_bytes([props[0], props[1], props[2], props[3]])
            } else {
                0
            });
        } else {
            return Err(err!(
                loader,
                "UnsupportedFormat: xz block uses filter 0x{id:x}; only LZMA2 and the x86 branch filter are read"
            ));
        }
    }
    if body[p..].iter().any(|&b| b != 0) {
        return Err(malformed("block header padding is not zero"));
    }
    let data_at = at + header_len;
    let (mut data, consumed) = lzma2(&bytes[data_at..limit.min(bytes.len())])?;
    if let Some(start) = x86_start {
        // The integrity check covers the original data, so run it after.
        super::bcj::x86_decode(&mut data, start);
    }
    if let Some(c) = compressed {
        if c as usize != consumed {
            return Err(malformed("block compressed size differs from its header"));
        }
    }
    if let Some(u) = uncompressed {
        if u as usize != data.len() {
            return Err(malformed("block uncompressed size differs from its header"));
        }
    }
    let padded = (header_len + consumed + 3) / 4 * 4;
    let check_at = at + padded;
    if bytes[data_at + consumed..check_at.min(limit)]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(malformed("block padding is not zero"));
    }
    let stored = bytes
        .get(check_at..check_at + csize)
        .filter(|_| check_at + csize <= limit)
        .ok_or_else(|| malformed("block check is truncated"))?;
    let ok = match check {
        0 => true,
        1 => crc32(&data).to_le_bytes() == stored,
        4 => crc64(&data).to_le_bytes() == stored,
        _ => sha256(&data) == stored,
    };
    if !ok {
        return Err(malformed("block fails its integrity check"));
    }
    Ok((data, header_len + consumed + csize))
}

/// An LZMA2 stream: its output and the input bytes it used (control bytes
/// included, up to and with the terminating `0x00`).
pub(super) fn lzma2(src: &[u8]) -> Result<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0usize;
    let mut decoder: Option<LzmaDecoder> = None;
    let mut need_dict_reset = true;
    let mut need_props = true;
    let mut dict_start = 0usize;
    loop {
        let control = *src
            .get(at)
            .ok_or_else(|| malformed("LZMA2 stream is truncated"))?;
        at += 1;
        if control == 0 {
            return Ok((out, at));
        }
        if control < 0x80 {
            if control > 2 {
                return Err(malformed("LZMA2 chunk type is invalid"));
            }
            let len = src
                .get(at..at + 2)
                .map(|s| usize::from(u16::from_be_bytes([s[0], s[1]])) + 1)
                .ok_or_else(|| malformed("LZMA2 chunk is truncated"))?;
            at += 2;
            if control == 1 {
                need_dict_reset = false;
                dict_start = out.len();
            } else if need_dict_reset {
                return Err(malformed(
                    "LZMA2 stream does not start with a dictionary reset",
                ));
            }
            let data = src
                .get(at..at + len)
                .ok_or_else(|| malformed("LZMA2 chunk is truncated"))?;
            if control == 1 {
                // A dictionary reset also resets the LZMA state.
                if let Some(d) = decoder.as_mut() {
                    d.reset_state();
                }
            }
            out.extend_from_slice(data);
            at += len;
        } else {
            let hdr = src
                .get(at..at + 4)
                .ok_or_else(|| malformed("LZMA2 chunk is truncated"))?;
            let unpacked = ((usize::from(control & 0x1f) << 16)
                | (usize::from(hdr[0]) << 8)
                | usize::from(hdr[1]))
                + 1;
            let packed = ((usize::from(hdr[2]) << 8) | usize::from(hdr[3])) + 1;
            at += 4;
            let reset = (control >> 5) & 3;
            if reset == 3 {
                need_dict_reset = false;
                dict_start = out.len();
            } else if need_dict_reset {
                return Err(malformed(
                    "LZMA2 stream does not start with a dictionary reset",
                ));
            }
            if reset >= 2 {
                let b = *src
                    .get(at)
                    .ok_or_else(|| malformed("LZMA2 chunk is truncated"))?;
                at += 1;
                let props = LzmaProps::from_byte(b)
                    .ok_or_else(|| malformed("LZMA2 properties are invalid"))?;
                if props.lc + props.lp > 4 {
                    return Err(malformed("LZMA2 properties are invalid"));
                }
                match decoder.as_mut() {
                    Some(d) => d.reset(props).map_err(|e| malformed(&e.to_string()))?,
                    None => {
                        decoder =
                            Some(LzmaDecoder::new(props).map_err(|e| malformed(&e.to_string()))?)
                    }
                }
                need_props = false;
            } else if need_props {
                return Err(malformed("LZMA2 chunk has no properties"));
            } else if reset == 1 {
                decoder.as_mut().expect("props were set").reset_state();
            }
            let decoder = decoder.as_mut().expect("props were set");
            let chunk = src
                .get(at..at + packed)
                .ok_or_else(|| malformed("LZMA2 chunk is truncated"))?;
            if out.len() + unpacked > MAX_INFLATED_BYTES {
                return Err(malformed("expands past the 512 MiB limit"));
            }
            // The dictionary starts at the last dictionary reset: `out` is
            // this block's output only, which began with one.
            let mut rc = RangeDecoder::new(chunk).map_err(|e| malformed(&e.to_string()))?;
            let target = out.len() + unpacked;
            let marker = decoder
                .decode(&mut rc, &mut out, dict_start, target)
                .map_err(|e| malformed(&e.to_string()))?;
            if marker || out.len() != target {
                return Err(malformed("LZMA2 chunk ends before its declared size"));
            }
            at += packed;
        }
    }
}

/// CRC-64/XZ (ECMA-182, reflected).
fn crc64(data: &[u8]) -> u64 {
    const POLY: u64 = 0xc96c_5795_d787_0f42;
    let mut table = [0u64; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u64;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = !0u64;
    for &b in data {
        crc = table[((crc ^ u64::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().expect("4 bytes"));
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
