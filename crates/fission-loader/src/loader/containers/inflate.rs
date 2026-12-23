//! RFC 1951 DEFLATE, in safe Rust, with a hard cap on the output.
//!
//! The container readers (ZIP, gzip, CAB MSZIP) hand it untrusted bytes, so
//! every loop is bounded by the input length or by `limit`: a stream that would
//! expand past `limit` is an error, not an allocation.

use crate::prelude::*;

/// Most bytes any one member may expand to (a decompression-bomb guard).
pub const MAX_INFLATED_BYTES: usize = 512 * 1024 * 1024;

const MAX_BITS: usize = 15;

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn need(&mut self, n: u32) -> Result<()> {
        while self.bit_count < n {
            let Some(&byte) = self.data.get(self.pos) else {
                return Err(err!(loader, "MalformedHeader: deflate stream is truncated"));
            };
            self.pos += 1;
            self.bit_buf |= u64::from(byte) << self.bit_count;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let value = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(value)
    }

    fn align_to_byte(&mut self) {
        let drop = self.bit_count % 8;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }

    /// Bytes the reader has consumed, whole bytes only (the partial byte holds
    /// bits already taken).
    fn bytes_consumed(&self) -> usize {
        self.pos - (self.bit_count / 8) as usize
    }
}

/// A canonical Huffman code, decoded bit by bit (`count`/`symbol` form).
struct Huffman {
    count: [u16; MAX_BITS + 1],
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; MAX_BITS + 1];
        for &length in lengths {
            count[length as usize] += 1;
        }
        count[0] = 0;
        // An over-subscribed code is invalid; an incomplete one is allowed
        // only where the caller accepts it (a single distance code).
        let mut left: i32 = 1;
        for &c in &count[1..] {
            left <<= 1;
            left -= i32::from(c);
            if left < 0 {
                return Err(err!(
                    loader,
                    "MalformedHeader: deflate Huffman code is over-subscribed"
                ));
            }
        }
        let mut offsets = [0u16; MAX_BITS + 2];
        for bits in 1..=MAX_BITS {
            offsets[bits + 1] = offsets[bits] + count[bits];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &length) in lengths.iter().enumerate() {
            if length != 0 {
                symbol[offsets[length as usize] as usize] = sym as u16;
                offsets[length as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for length in 1..=MAX_BITS {
            code |= reader.bits(1)? as i32;
            let count = i32::from(self.count[length]);
            if code - count < first {
                return Ok(self.symbol[(index + (code - first)) as usize]);
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(err!(
            loader,
            "MalformedHeader: deflate Huffman code is not valid"
        ))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn fixed_tables() -> Result<(Huffman, Huffman)> {
    let mut lengths = [0u8; 288];
    lengths[..144].fill(8);
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths[280..].fill(8);
    Ok((Huffman::new(&lengths)?, Huffman::new(&[5u8; 30])?))
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let nlen = reader.bits(5)? as usize + 257;
    let ndist = reader.bits(5)? as usize + 1;
    let ncode = reader.bits(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err(err!(
            loader,
            "MalformedHeader: deflate block declares too many codes"
        ));
    }
    let mut lengths = [0u8; 19];
    for &slot in ORDER.iter().take(ncode) {
        lengths[slot] = reader.bits(3)? as u8;
    }
    let code_lengths = Huffman::new(&lengths)?;
    let mut all = vec![0u8; nlen + ndist];
    let mut index = 0usize;
    while index < nlen + ndist {
        let symbol = code_lengths.decode(reader)?;
        if symbol < 16 {
            all[index] = symbol as u8;
            index += 1;
            continue;
        }
        let (value, repeat) = match symbol {
            16 => {
                if index == 0 {
                    return Err(err!(
                        loader,
                        "MalformedHeader: deflate repeats a missing length"
                    ));
                }
                (all[index - 1], 3 + reader.bits(2)? as usize)
            }
            17 => (0, 3 + reader.bits(3)? as usize),
            _ => (0, 11 + reader.bits(7)? as usize),
        };
        if index + repeat > nlen + ndist {
            return Err(err!(
                loader,
                "MalformedHeader: deflate length run overflows"
            ));
        }
        all[index..index + repeat].fill(value);
        index += repeat;
    }
    if all[256] == 0 {
        return Err(err!(
            loader,
            "MalformedHeader: deflate block has no end-of-block code"
        ));
    }
    Ok((Huffman::new(&all[..nlen])?, Huffman::new(&all[nlen..])?))
}

/// Inflate a raw DEFLATE stream. Returns the output and the number of input
/// bytes the stream occupied. `limit` bounds the output.
pub fn inflate(input: &[u8], limit: usize) -> Result<(Vec<u8>, usize)> {
    inflate_inner(input, limit, false)
}

/// The first `want` bytes of a DEFLATE stream (fewer when it is shorter): what
/// a listing needs to recognise a member without expanding all of it.
pub fn inflate_prefix(input: &[u8], want: usize) -> Result<Vec<u8>> {
    inflate_inner(input, want, true).map(|(out, _)| out)
}

/// Inflate a raw DEFLATE stream whose back-references may reach into `history`
/// (the preceding output of the same stream of blocks, as CAB's MSZIP does).
/// Returns only the bytes this stream produced.
pub fn inflate_with_history(input: &[u8], history: &[u8], limit: usize) -> Result<Vec<u8>> {
    let skip = history.len();
    let (mut out, _) = inflate_from(input, history.to_vec(), skip.saturating_add(limit), false)?;
    out.drain(..skip);
    Ok(out)
}

fn inflate_inner(input: &[u8], limit: usize, prefix: bool) -> Result<(Vec<u8>, usize)> {
    inflate_from(input, Vec::new(), limit, prefix)
}

fn inflate_from(
    input: &[u8],
    mut out: Vec<u8>,
    limit: usize,
    prefix: bool,
) -> Result<(Vec<u8>, usize)> {
    let mut reader = BitReader::new(input);
    loop {
        let last = reader.bits(1)?;
        match reader.bits(2)? {
            0 => {
                reader.align_to_byte();
                let len = reader.bits(16)? as usize;
                let nlen = reader.bits(16)? as usize;
                if len != (!nlen & 0xffff) {
                    return Err(err!(
                        loader,
                        "MalformedHeader: stored deflate block length check failed"
                    ));
                }
                for _ in 0..len {
                    if out.len() >= limit {
                        if prefix {
                            return Ok((out, reader.bytes_consumed()));
                        }
                        return Err(err!(loader, "container member expands past {limit} bytes"));
                    }
                    out.push(reader.bits(8)? as u8);
                }
            }
            kind @ (1 | 2) => {
                let (lit, dist) = if kind == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(&mut reader)?
                };
                loop {
                    let symbol = lit.decode(&mut reader)?;
                    match symbol {
                        0..=255 => {
                            if out.len() >= limit {
                                if prefix {
                                    return Ok((out, reader.bytes_consumed()));
                                }
                                return Err(err!(
                                    loader,
                                    "container member expands past {limit} bytes"
                                ));
                            }
                            out.push(symbol as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let s = (symbol - 257) as usize;
                            let length = LENGTH_BASE[s] as usize
                                + reader.bits(u32::from(LENGTH_EXTRA[s]))? as usize;
                            let d = dist.decode(&mut reader)? as usize;
                            if d >= 30 {
                                return Err(err!(
                                    loader,
                                    "MalformedHeader: deflate distance code out of range"
                                ));
                            }
                            let distance = DIST_BASE[d] as usize
                                + reader.bits(u32::from(DIST_EXTRA[d]))? as usize;
                            if distance > out.len() {
                                return Err(err!(
                                    loader,
                                    "MalformedHeader: deflate distance reaches before the output"
                                ));
                            }
                            for _ in 0..length {
                                if out.len() >= limit {
                                    if prefix {
                                        return Ok((out, reader.bytes_consumed()));
                                    }
                                    return Err(err!(
                                        loader,
                                        "container member expands past {limit} bytes"
                                    ));
                                }
                                let byte = out[out.len() - distance];
                                out.push(byte);
                            }
                        }
                        _ => {
                            return Err(err!(
                                loader,
                                "MalformedHeader: deflate literal/length symbol out of range"
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(err!(
                    loader,
                    "MalformedHeader: deflate block type is reserved"
                ));
            }
        }
        if last == 1 {
            break;
        }
    }
    reader.align_to_byte();
    Ok((out, reader.bytes_consumed()))
}

/// CRC-32 (IEEE, reflected), as ZIP and gzip carry it.
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (n, slot) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc = table[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}
