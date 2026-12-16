//! 7z archives: the signature header, the (possibly LZMA-packed) header, the
//! folders (solid blocks) and the files inside them. Read: Copy, LZMA, LZMA2
//! and Deflate coders, chained through bind pairs. Refused by method id:
//! encryption, BZip2, PPMd, BCJ/BCJ2 and the other filters.
//!
//! A member is a byte range of a folder's expansion. A solid folder is
//! expanded from its start up to the end of the wanted range.

use super::inflate::{MAX_INFLATED_BYTES, crc32, inflate};
use super::members::{Entry, How};
use super::{bcj, xz};
use crate::loader::packers::upx::lzma::{LzmaProps, decompress_raw};
use crate::prelude::*;

const SIGNATURE: [u8; 6] = [b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c];
const MAX_ITEMS: u64 = 1 << 20;
const MAX_CODERS: usize = 8;

const END: u64 = 0x00;
const HEADER: u64 = 0x01;
const MAIN_STREAMS: u64 = 0x04;
const FILES_INFO: u64 = 0x05;
const PACK_INFO: u64 = 0x06;
const UNPACK_INFO: u64 = 0x07;
const SUBSTREAMS: u64 = 0x08;
const SIZE: u64 = 0x09;
const CRC: u64 = 0x0a;
const FOLDER: u64 = 0x0b;
const CODERS_UNPACK_SIZE: u64 = 0x0c;
const NUM_UNPACK_STREAM: u64 = 0x0d;
const EMPTY_STREAM: u64 = 0x0e;
const EMPTY_FILE: u64 = 0x0f;
const NAMES: u64 = 0x11;
const ENCODED_HEADER: u64 = 0x17;

/// Where a member's bytes are: its folder, and the range in the folder's
/// expansion.
#[derive(Clone, Debug)]
pub(super) struct SevenRef {
    pub folder: usize,
    pub start: u64,
    pub len: u64,
    pub crc: Option<u32>,
}

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: 7z {what}")
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        let v = *self
            .b
            .get(self.at)
            .ok_or_else(|| malformed("header is truncated"))?;
        self.at += 1;
        Ok(v)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let s = self
            .b
            .get(
                self.at
                    ..self
                        .at
                        .checked_add(n)
                        .ok_or_else(|| malformed("header is truncated"))?,
            )
            .ok_or_else(|| malformed("header is truncated"))?;
        self.at += n;
        Ok(s)
    }
    /// 7z's variable-length number.
    fn number(&mut self) -> Result<u64> {
        let first = self.byte()?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                return Ok(value | (u64::from(first & (mask - 1)) << (8 * i)));
            }
            value |= u64::from(self.byte()?) << (8 * i);
            mask >>= 1;
        }
        Ok(value)
    }
    fn count(&mut self) -> Result<usize> {
        let n = self.number()?;
        if n > MAX_ITEMS {
            return Err(malformed("has too many items"));
        }
        Ok(n as usize)
    }
    fn bit_vector(&mut self, n: usize) -> Result<Vec<bool>> {
        let mut out = Vec::with_capacity(n);
        let (mut cur, mut mask) = (0u8, 0u8);
        for _ in 0..n {
            if mask == 0 {
                cur = self.byte()?;
                mask = 0x80;
            }
            out.push(cur & mask != 0);
            mask >>= 1;
        }
        Ok(out)
    }
    /// A digests record: which items have a CRC, and the CRCs.
    fn digests(&mut self, n: usize) -> Result<Vec<Option<u32>>> {
        let all = self.byte()?;
        let defined = if all != 0 {
            vec![true; n]
        } else {
            self.bit_vector(n)?
        };
        defined
            .into_iter()
            .map(|d| {
                if d {
                    Ok(Some(u32::from_le_bytes(
                        self.bytes(4)?.try_into().expect("4 bytes"),
                    )))
                } else {
                    Ok(None)
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
struct Coder {
    method: Vec<u8>,
    props: Vec<u8>,
    complex: bool,
}

#[derive(Clone, Debug, Default)]
struct Folder {
    coders: Vec<Coder>,
    /// (in index, out index)
    bind_pairs: Vec<(usize, usize)>,
    packed_streams: Vec<usize>,
    unpack_sizes: Vec<u64>,
    crc: Option<u32>,
    /// First pack stream of this folder among all of them.
    first_pack: usize,
}

impl Folder {
    fn total_in(&self) -> usize {
        self.coders
            .iter()
            .map(|c| if c.complex { 2 } else { 1 })
            .sum::<usize>()
            .max(self.coders.len())
    }
    /// The out stream no bind pair consumes: the folder's result.
    fn main_out(&self) -> Option<usize> {
        (0..self.coders.len()).find(|o| !self.bind_pairs.iter().any(|&(_, out)| out == *o))
    }
    fn unpack_size(&self) -> u64 {
        self.main_out()
            .and_then(|o| self.unpack_sizes.get(o))
            .copied()
            .unwrap_or(0)
    }
}

#[derive(Default)]
struct Streams {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    folders: Vec<Folder>,
    /// Per folder, the sizes (and CRCs) of the files it holds.
    substreams: Vec<Vec<(u64, Option<u32>)>>,
}

fn pack_info(r: &mut Reader<'_>, s: &mut Streams) -> Result<()> {
    s.pack_pos = r.number()?;
    let n = r.count()?;
    loop {
        match r.number()? {
            END => break,
            SIZE => {
                s.pack_sizes = (0..n).map(|_| r.number()).collect::<Result<_>>()?;
            }
            CRC => {
                r.digests(n)?;
            }
            _ => return Err(malformed("has an unknown pack-info property")),
        }
    }
    if s.pack_sizes.len() != n {
        return Err(malformed("pack info has no sizes"));
    }
    Ok(())
}

fn folder(r: &mut Reader<'_>) -> Result<Folder> {
    let n_coders = r.count()?;
    if n_coders == 0 || n_coders > MAX_CODERS {
        return Err(malformed("has an unsupported number of coders"));
    }
    let mut f = Folder::default();
    let (mut total_in, mut total_out) = (0usize, 0usize);
    for _ in 0..n_coders {
        let flag = r.byte()?;
        if flag & 0x80 != 0 {
            return Err(malformed("uses an alternative-method coder"));
        }
        let method = r.bytes(usize::from(flag & 0x0f))?.to_vec();
        let complex = flag & 0x10 != 0;
        let (n_in, n_out) = if complex {
            (r.count()?, r.count()?)
        } else {
            (1, 1)
        };
        if n_in > 8 || n_out > 8 {
            return Err(malformed("has a coder with too many streams"));
        }
        let props = if flag & 0x20 != 0 {
            let len = r.count()?;
            r.bytes(len)?.to_vec()
        } else {
            Vec::new()
        };
        total_in += n_in;
        total_out += n_out;
        f.coders.push(Coder {
            method,
            props,
            complex: complex && (n_in != 1 || n_out != 1),
        });
    }
    if total_out == 0 {
        return Err(malformed("has a folder without output"));
    }
    for _ in 0..total_out - 1 {
        let (i, o) = (r.count()?, r.count()?);
        f.bind_pairs.push((i, o));
    }
    let n_packed = total_in
        .checked_sub(f.bind_pairs.len())
        .ok_or_else(|| malformed("has more bind pairs than streams"))?;
    if n_packed == 1 {
        let i = (0..total_in)
            .find(|i| !f.bind_pairs.iter().any(|&(bi, _)| bi == *i))
            .ok_or_else(|| malformed("has no packed stream"))?;
        f.packed_streams.push(i);
    } else {
        for _ in 0..n_packed {
            f.packed_streams.push(r.count()?);
        }
    }
    f.unpack_sizes = vec![0; total_out];
    Ok(f)
}

fn unpack_info(r: &mut Reader<'_>, s: &mut Streams) -> Result<()> {
    if r.number()? != FOLDER {
        return Err(malformed("unpack info has no folders"));
    }
    let n = r.count()?;
    if r.byte()? != 0 {
        return Err(malformed("uses external folder data"));
    }
    let mut next_pack = 0usize;
    for _ in 0..n {
        let mut f = folder(r)?;
        f.first_pack = next_pack;
        next_pack += f.packed_streams.len();
        s.folders.push(f);
    }
    if r.number()? != CODERS_UNPACK_SIZE {
        return Err(malformed("unpack info has no sizes"));
    }
    for f in &mut s.folders {
        for size in &mut f.unpack_sizes {
            *size = r.number()?;
        }
    }
    loop {
        match r.number()? {
            END => break,
            CRC => {
                let crcs = r.digests(n)?;
                for (f, c) in s.folders.iter_mut().zip(crcs) {
                    f.crc = c;
                }
            }
            _ => return Err(malformed("has an unknown unpack-info property")),
        }
    }
    Ok(())
}

fn substreams(r: &mut Reader<'_>, s: &mut Streams) -> Result<()> {
    let mut counts = vec![1usize; s.folders.len()];
    let mut id = r.number()?;
    if id == NUM_UNPACK_STREAM {
        for c in &mut counts {
            *c = r.count()?;
        }
        id = r.number()?;
    }
    let mut sizes: Vec<Vec<u64>> = Vec::new();
    for (f, &c) in s.folders.iter().zip(&counts) {
        let mut v = Vec::new();
        if c > 0 {
            let mut sum = 0u64;
            if id == SIZE {
                for _ in 0..c - 1 {
                    let n = r.number()?;
                    sum = sum
                        .checked_add(n)
                        .ok_or_else(|| malformed("has overflowing sizes"))?;
                    v.push(n);
                }
            } else if c > 1 {
                return Err(malformed("has streams without sizes"));
            }
            v.push(
                f.unpack_size()
                    .checked_sub(sum)
                    .ok_or_else(|| malformed("has streams larger than their folder"))?,
            );
        }
        sizes.push(v);
    }
    if id == SIZE {
        id = r.number()?;
    }
    // CRCs are listed for streams whose CRC the folder does not already give.
    let unknown: usize = s
        .folders
        .iter()
        .zip(&counts)
        .map(|(f, &c)| if c == 1 && f.crc.is_some() { 0 } else { c })
        .sum();
    let mut crcs: Vec<Option<u32>> = vec![None; unknown];
    loop {
        match id {
            END => break,
            CRC => crcs = r.digests(unknown)?,
            _ => return Err(malformed("has an unknown substream property")),
        }
        id = r.number()?;
    }
    let mut next = crcs.into_iter();
    for ((f, v), &c) in s.folders.iter().zip(&sizes).zip(&counts) {
        let mut out = Vec::new();
        for &size in v {
            let crc = if c == 1 && f.crc.is_some() {
                f.crc
            } else {
                next.next().flatten()
            };
            out.push((size, crc));
        }
        s.substreams.push(out);
    }
    Ok(())
}

fn streams_info(r: &mut Reader<'_>) -> Result<Streams> {
    let mut s = Streams::default();
    let mut have_sub = false;
    loop {
        match r.number()? {
            END => break,
            PACK_INFO => pack_info(r, &mut s)?,
            UNPACK_INFO => unpack_info(r, &mut s)?,
            SUBSTREAMS => {
                substreams(r, &mut s)?;
                have_sub = true;
            }
            _ => return Err(malformed("has an unknown streams property")),
        }
    }
    if !have_sub {
        s.substreams = s
            .folders
            .iter()
            .map(|f| vec![(f.unpack_size(), f.crc)])
            .collect();
    }
    Ok(s)
}

/// Run one coder over its input.
fn run_coder(c: &Coder, input: &[u8], out_len: u64) -> Result<Vec<u8>> {
    if out_len > MAX_INFLATED_BYTES as u64 {
        return Err(malformed("folder expands past the 512 MiB limit"));
    }
    let out_len = out_len as usize;
    match c.method.as_slice() {
        [0x00] => Ok(input
            .get(..out_len)
            .ok_or_else(|| malformed("stored folder is truncated"))?
            .to_vec()),
        [0x21] => {
            let (out, _) = xz::lzma2(input)?;
            if out.len() != out_len {
                return Err(malformed("LZMA2 folder has the wrong size"));
            }
            Ok(out)
        }
        [0x03, 0x01, 0x01] => {
            let b = *c
                .props
                .first()
                .ok_or_else(|| malformed("LZMA coder has no properties"))?;
            let props =
                LzmaProps::from_byte(b).ok_or_else(|| malformed("LZMA properties are invalid"))?;
            decompress_raw(input, props, out_len).map_err(|e| malformed(&e.to_string()))
        }
        [0x04, 0x01, 0x08] => {
            let (out, _) = inflate(input, out_len)?;
            if out.len() != out_len {
                return Err(malformed("Deflate folder has the wrong size"));
            }
            Ok(out)
        }
        [0x03, 0x03, 0x01, 0x03] | [0x04] => {
            let mut out = input
                .get(..out_len)
                .ok_or_else(|| malformed("BCJ folder is truncated"))?
                .to_vec();
            bcj::x86_decode(&mut out, 0);
            Ok(out)
        }
        [0x06, 0xf1, 0x07, 0x01] => Err(err!(
            loader,
            "UnsupportedFormat: 7z folder is encrypted (AES-256)"
        )),
        other => Err(err!(
            loader,
            "UnsupportedFormat: 7z coder {} is not read (only Copy, LZMA, LZMA2, Deflate and x86 BCJ are)",
            other.iter().map(|b| format!("{b:02x}")).collect::<String>()
        )),
    }
}

/// The folder's expansion: follow bind pairs back from the main output.
fn decode_folder(bytes: &[u8], s: &Streams, k: usize) -> Result<Vec<u8>> {
    let f = &s.folders[k];
    let pack_base: u64 = s.pack_sizes[..f.first_pack].iter().sum();
    let mut stream_at = 32u64
        .checked_add(s.pack_pos)
        .and_then(|v| v.checked_add(pack_base))
        .ok_or_else(|| malformed("has an overflowing offset"))?;
    let mut packs: Vec<&[u8]> = Vec::new();
    for i in 0..f.packed_streams.len() {
        let len = *s
            .pack_sizes
            .get(f.first_pack + i)
            .ok_or_else(|| malformed("folder has no pack stream"))?;
        let end = stream_at
            .checked_add(len)
            .ok_or_else(|| malformed("has an overflowing offset"))?;
        packs.push(
            bytes
                .get(stream_at as usize..end as usize)
                .ok_or_else(|| malformed("pack stream runs past the file"))?,
        );
        stream_at = end;
    }
    if f.coders.iter().any(|c| c.complex) || f.total_in() != f.coders.len() {
        return Err(err!(
            loader,
            "UnsupportedFormat: 7z folder uses a coder with several streams (BCJ2)"
        ));
    }
    // Every coder has one input and one output, so an in-stream index is its
    // coder's index. Walk from the folder's result back to the coder that
    // reads a pack stream, then run the chain forwards.
    let main = f
        .main_out()
        .ok_or_else(|| malformed("folder has no output"))?;
    let mut order = vec![main];
    let mut cur = main;
    while let Some(&(_, out)) = f.bind_pairs.iter().find(|&&(i, _)| i == cur) {
        if order.len() >= f.coders.len() {
            return Err(malformed("has a coder loop"));
        }
        order.push(out);
        cur = out;
    }
    let pack_idx = f
        .packed_streams
        .iter()
        .position(|&p| p == cur)
        .ok_or_else(|| malformed("coder chain does not reach a pack stream"))?;
    let mut data = packs[pack_idx].to_vec();
    for &c in order.iter().rev() {
        data = run_coder(&f.coders[c], &data, f.unpack_sizes[c])?;
    }
    if let Some(crc) = f.crc {
        if crc32(&data) != crc {
            return Err(malformed("folder fails its CRC-32 check"));
        }
    }
    Ok(data)
}

struct Archive {
    streams: Streams,
    /// Names and empty-stream flags, from FilesInfo.
    files: Vec<FileInfo>,
}

struct FileInfo {
    name: String,
    has_stream: bool,
    is_empty_file: bool,
}

fn files_info(r: &mut Reader<'_>) -> Result<Vec<FileInfo>> {
    let n = r.count()?;
    let mut empty_stream = vec![false; n];
    let mut empty_file: Vec<bool> = Vec::new();
    let mut names: Vec<String> = vec![String::new(); n];
    loop {
        let id = r.number()?;
        if id == END {
            break;
        }
        let size = r.number()? as usize;
        let body = r.bytes(size)?;
        let mut p = Reader { b: body, at: 0 };
        match id {
            EMPTY_STREAM => empty_stream = p.bit_vector(n)?,
            EMPTY_FILE => {
                let k = empty_stream.iter().filter(|e| **e).count();
                empty_file = p.bit_vector(k)?;
            }
            NAMES => {
                if p.byte()? != 0 {
                    return Err(malformed("uses external names"));
                }
                let units: Vec<u16> = body[1..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let mut it = units.split(|&u| u == 0);
                for name in &mut names {
                    let unit = it
                        .next()
                        .ok_or_else(|| malformed("has fewer names than files"))?;
                    *name = String::from_utf16_lossy(unit);
                }
            }
            _ => {}
        }
    }
    let mut empty_i = 0usize;
    Ok(names
        .into_iter()
        .zip(empty_stream)
        .map(|(name, empty)| {
            let is_empty_file = if empty {
                let v = empty_file.get(empty_i).copied().unwrap_or(false);
                empty_i += 1;
                v
            } else {
                false
            };
            FileInfo {
                name,
                has_stream: !empty,
                is_empty_file,
            }
        })
        .collect())
}

fn parse(bytes: &[u8]) -> Result<Archive> {
    if bytes.len() < 32 || bytes[..6] != SIGNATURE {
        return Err(malformed("signature is not valid"));
    }
    if bytes[6] != 0 {
        return Err(malformed("major version is unsupported"));
    }
    let start_crc = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
    if crc32(&bytes[12..32]) != start_crc {
        return Err(malformed("start header fails its CRC-32 check"));
    }
    let off = u64::from_le_bytes(bytes[12..20].try_into().expect("8 bytes"));
    let len = u64::from_le_bytes(bytes[20..28].try_into().expect("8 bytes"));
    let crc = u32::from_le_bytes(bytes[28..32].try_into().expect("4 bytes"));
    if len == 0 {
        return Ok(Archive {
            streams: Streams::default(),
            files: Vec::new(),
        });
    }
    let begin = 32u64
        .checked_add(off)
        .ok_or_else(|| malformed("header offset overflows"))?;
    let end = begin
        .checked_add(len)
        .ok_or_else(|| malformed("header offset overflows"))?;
    let mut header = bytes
        .get(begin as usize..end as usize)
        .ok_or_else(|| malformed("header lies outside the file"))?
        .to_vec();
    if crc32(&header) != crc {
        return Err(malformed("header fails its CRC-32 check"));
    }
    for _ in 0..4 {
        let mut r = Reader { b: &header, at: 0 };
        match r.number()? {
            HEADER => break,
            ENCODED_HEADER => {
                let s = streams_info(&mut r)?;
                if s.folders.is_empty() {
                    return Err(malformed("encoded header has no folder"));
                }
                header = decode_folder(bytes, &s, 0)?;
            }
            _ => return Err(malformed("header is not recognised")),
        }
    }
    let mut r = Reader { b: &header, at: 0 };
    if r.number()? != HEADER {
        return Err(malformed("header is nested too deeply"));
    }
    let mut streams = Streams::default();
    let mut files = Vec::new();
    loop {
        match r.number()? {
            END => break,
            MAIN_STREAMS => streams = streams_info(&mut r)?,
            FILES_INFO => files = files_info(&mut r)?,
            0x02 | 0x03 => return Err(malformed("has archive properties that are not read")),
            _ => return Err(malformed("has an unknown header property")),
        }
    }
    Ok(Archive { streams, files })
}

pub(super) fn entries(bytes: &[u8]) -> Result<Vec<Entry>> {
    let a = parse(bytes)?;
    let mut flat: Vec<(usize, u64, u64, Option<u32>)> = Vec::new(); // folder, start, len, crc
    for (k, subs) in a.streams.substreams.iter().enumerate() {
        let mut at = 0u64;
        for &(len, crc) in subs {
            flat.push((k, at, len, crc));
            at += len;
        }
    }
    let mut next = flat.into_iter();
    let mut out = Vec::new();
    for f in &a.files {
        if f.has_stream {
            let (k, start, len, crc) = next
                .next()
                .ok_or_else(|| malformed("has more files than streams"))?;
            let folder = &a.streams.folders[k];
            let unsupported = folder
                .coders
                .iter()
                .find_map(|c| match c.method.as_slice() {
                    [0x00]
                    | [0x21]
                    | [0x03, 0x01, 0x01]
                    | [0x04, 0x01, 0x08]
                    | [0x03, 0x03, 0x01, 0x03]
                    | [0x04] => None,
                    [0x06, 0xf1, 0x07, 0x01] => Some("is encrypted (AES-256)".to_string()),
                    other => Some(format!(
                        "uses coder {} (only Copy, LZMA, LZMA2, Deflate and x86 BCJ are read)",
                        other.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    )),
                });
            let how = match unsupported {
                Some(why) => How::Unsupported(why),
                None if folder.unpack_size() > MAX_INFLATED_BYTES as u64 => {
                    How::Unsupported("is in a folder larger than 512 MiB".to_string())
                }
                None => How::SevenZip(SevenRef {
                    folder: k,
                    start,
                    len,
                    crc,
                }),
            };
            out.push(Entry {
                name: f.name.replace('\\', "/"),
                offset: 32,
                size: len as usize,
                how,
            });
        } else if f.is_empty_file {
            out.push(Entry {
                name: f.name.replace('\\', "/"),
                offset: 32,
                size: 0,
                how: How::SevenZip(SevenRef {
                    folder: usize::MAX,
                    start: 0,
                    len: 0,
                    crc: None,
                }),
            });
        }
    }
    Ok(out)
}

/// The first `want` bytes of a member.
pub(super) fn read(bytes: &[u8], r: &SevenRef, want: usize) -> Result<Vec<u8>> {
    if r.folder == usize::MAX {
        return Ok(Vec::new());
    }
    let a = parse(bytes)?;
    let data = decode_folder(bytes, &a.streams, r.folder)?;
    let end = r
        .start
        .checked_add(r.len)
        .filter(|e| *e <= data.len() as u64)
        .ok_or_else(|| malformed("member runs past its folder"))?;
    let out = &data[r.start as usize..end as usize];
    if let Some(crc) = r.crc {
        if crc32(out) != crc {
            return Err(malformed("member fails its CRC-32 check"));
        }
    }
    Ok(out[..out.len().min(want)].to_vec())
}
