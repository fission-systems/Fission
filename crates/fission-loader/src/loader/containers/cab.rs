//! Microsoft Cabinet (`MSCF`) files: stored (type 0) and MSZIP (type 1)
//! folders. Quantum and LZX folders, and files continued from another
//! cabinet, are listed but not read.
//!
//! A cabinet keeps its files in folders; a folder is one run of CFDATA blocks
//! whose expansions are concatenated, and a file is a byte range of that run.
//! MSZIP compresses each block as its own DEFLATE stream, but a block may refer
//! back up to 32 KiB into the blocks before it, so a folder is expanded from
//! its first block up to the end of the wanted range.

use super::inflate::{MAX_INFLATED_BYTES, inflate_with_history};
use super::members::{Entry, How};
use crate::prelude::*;

const HEADER_LEN: usize = 36;
const FLAG_PREV: u16 = 1;
const FLAG_NEXT: u16 = 2;
const FLAG_RESERVE: u16 = 4;
const ATTR_NAME_IS_UTF: u16 = 0x80;
const WINDOW: usize = 32 * 1024;

/// Where a file's bytes are: its folder's blocks, and the range in their
/// expansion.
#[derive(Clone, Debug)]
pub(super) struct CabRef {
    pub data_offset: usize,
    pub blocks: usize,
    pub compression: u16,
    pub cb_data_reserve: usize,
    pub start: usize,
    pub len: usize,
}

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: Cabinet {what}")
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| malformed("is truncated"))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| malformed("is truncated"))
}

fn c_string(b: &[u8], at: usize) -> Result<(&[u8], usize)> {
    let tail = b.get(at..).ok_or_else(|| malformed("is truncated"))?;
    let end = tail
        .iter()
        .take(256)
        .position(|&c| c == 0)
        .ok_or_else(|| malformed("has an unterminated string"))?;
    Ok((&tail[..end], at + end + 1))
}

pub(super) fn entries(bytes: &[u8]) -> Result<Vec<Entry>> {
    if bytes.len() < HEADER_LEN || !bytes.starts_with(b"MSCF") {
        return Err(malformed("header is invalid"));
    }
    let cb_cabinet = u32_at(bytes, 8)? as usize;
    let bytes = bytes
        .get(..cb_cabinet)
        .ok_or_else(|| malformed("is shorter than its header says"))?;
    let coff_files = u32_at(bytes, 16)? as usize;
    let n_folders = u16_at(bytes, 26)? as usize;
    let n_files = u16_at(bytes, 28)? as usize;
    let flags = u16_at(bytes, 30)?;
    let mut at = HEADER_LEN;
    let (mut cb_folder_reserve, mut cb_data_reserve) = (0usize, 0usize);
    if flags & FLAG_RESERVE != 0 {
        let cb_header = u16_at(bytes, at)? as usize;
        cb_folder_reserve = *bytes.get(at + 2).ok_or_else(|| malformed("is truncated"))? as usize;
        cb_data_reserve = *bytes.get(at + 3).ok_or_else(|| malformed("is truncated"))? as usize;
        at += 4 + cb_header;
    }
    if flags & FLAG_PREV != 0 {
        at = c_string(bytes, at)?.1;
        at = c_string(bytes, at)?.1;
    }
    if flags & FLAG_NEXT != 0 {
        at = c_string(bytes, at)?.1;
        at = c_string(bytes, at)?.1;
    }
    // Folders: where its blocks start, how many, how they are compressed.
    let mut folders = Vec::with_capacity(n_folders);
    for _ in 0..n_folders {
        let data_offset = u32_at(bytes, at)? as usize;
        let blocks = u16_at(bytes, at + 4)? as usize;
        let compression = u16_at(bytes, at + 6)?;
        if data_offset > bytes.len() {
            return Err(malformed("has a folder that starts past its end"));
        }
        folders.push((data_offset, blocks, compression));
        at += 8 + cb_folder_reserve;
    }
    let mut at = coff_files;
    let mut out = Vec::with_capacity(n_files);
    for _ in 0..n_files {
        let size = u32_at(bytes, at)? as usize;
        let start = u32_at(bytes, at + 4)? as usize;
        let folder = u16_at(bytes, at + 8)?;
        let attribs = u16_at(bytes, at + 14)?;
        let (raw, next) = c_string(bytes, at + 16)?;
        at = next;
        let name = if attribs & ATTR_NAME_IS_UTF != 0 {
            String::from_utf8_lossy(raw).into_owned()
        } else {
            // The legacy name is in the OEM code page; Latin-1 keeps every byte.
            raw.iter().map(|&c| c as char).collect()
        };
        // Cabinets separate directories with `\`; members here use `/`, as a
        // ZIP's do and as `cabextract` prints them.
        let name = name.replace('\\', "/");
        let how = match folders.get(folder as usize) {
            _ if folder >= 0xfffd => How::Unsupported(
                "continues from or into another cabinet (a cabinet set is not read)".to_string(),
            ),
            None => How::Unsupported("names a folder that does not exist".to_string()),
            Some(&(_, _, compression)) if compression & 0xff > 1 => How::Unsupported(format!(
                "is {}-compressed (only stored and MSZIP folders are read)",
                match compression & 0xff {
                    2 => "Quantum",
                    3 => "LZX",
                    _ => "unknown",
                }
            )),
            Some(&(data_offset, blocks, compression)) => How::Cab(CabRef {
                data_offset,
                blocks,
                compression,
                cb_data_reserve,
                start,
                len: size,
            }),
        };
        let offset = folders.get(folder as usize).map_or(0, |f| f.0);
        out.push(Entry {
            name,
            offset,
            size,
            how,
        });
    }
    Ok(out)
}

/// The checksum a CFDATA block carries: XOR of little-endian words, seeded
/// with the same over the two size fields.
fn checksum(data: &[u8], seed: u32) -> u32 {
    let mut sum = seed;
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        sum ^= u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    let rest = chunks.remainder();
    let mut word = 0u32;
    for (i, &b) in rest.iter().enumerate() {
        word |= u32::from(b) << (8 * (rest.len() - 1 - i));
    }
    sum ^ word
}

/// The first `want` bytes of a file (or all of it when `want` is `usize::MAX`).
pub(super) fn read(bytes: &[u8], file: &CabRef, want: usize) -> Result<Vec<u8>> {
    let len = file.len.min(want);
    let end = file
        .start
        .checked_add(len)
        .filter(|e| *e <= MAX_INFLATED_BYTES)
        .ok_or_else(|| malformed("has a file too large to read"))?;
    let mut stream: Vec<u8> = Vec::new();
    let mut at = file.data_offset;
    for _ in 0..file.blocks {
        if stream.len() >= end {
            break;
        }
        let csum = u32_at(bytes, at)?;
        let cb_data = u16_at(bytes, at + 4)? as usize;
        let cb_uncomp = u16_at(bytes, at + 6)? as usize;
        let data_at = at + 8 + file.cb_data_reserve;
        let data = bytes
            .get(data_at..data_at + cb_data)
            .ok_or_else(|| malformed("has a data block that runs past the file"))?;
        if csum != 0 {
            let header = [bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]];
            if checksum(data, checksum(&header, 0)) != csum {
                return Err(malformed("has a data block that fails its checksum"));
            }
        }
        if cb_uncomp == 0 {
            return Err(malformed("has a block continued in another cabinet"));
        }
        match file.compression & 0xff {
            0 => {
                if cb_data != cb_uncomp {
                    return Err(malformed("has a stored block whose sizes differ"));
                }
                stream.extend_from_slice(data);
            }
            _ => {
                let deflate = data
                    .strip_prefix(b"CK")
                    .ok_or_else(|| malformed("has an MSZIP block without its `CK` signature"))?;
                let history = &stream[stream.len().saturating_sub(WINDOW)..];
                let block = inflate_with_history(deflate, history, cb_uncomp)?;
                if block.len() != cb_uncomp {
                    return Err(malformed("has a block that expands to the wrong size"));
                }
                stream.extend_from_slice(&block);
            }
        }
        at = data_at + cb_data;
    }
    stream
        .get(file.start..end)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| malformed("has a file that runs past its folder"))
}
