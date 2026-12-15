//! Compound File Binary (OLE2 / Structured Storage) files: `.doc`, `.xls`,
//! `.msi`, `.msg`... Each stream is a member, named by its path from the root
//! (`Storage/Stream`). Streams of at least 4096 bytes live in the FAT, shorter
//! ones in the mini stream.
//!
//! Every chain is walked with a step bound of the number of sectors in the
//! file, so a loop in a damaged FAT ends in an error.

use super::members::{Entry, How};
use crate::prelude::*;

const ENDOFCHAIN: u32 = 0xffff_fffe;
const MAXREGSECT: u32 = 0xffff_fffa;
const NOSTREAM: u32 = 0xffff_ffff;
const DIR_ENTRY: usize = 128;
const MAX_STREAMS: usize = 65_536;
const MAX_DEPTH: usize = 64;
/// Streams are read whole; this bounds one (the format allows 2^63).
const MAX_STREAM: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(super) struct CfbRef {
    pub start: u32,
    pub size: u64,
}

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: CompoundDocument {what}")
}

struct Cfb<'a> {
    bytes: &'a [u8],
    sector_size: usize,
    sector_count: u32,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_cutoff: u64,
    dir_start: u32,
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

impl<'a> Cfb<'a> {
    fn sector(&self, id: u32) -> Result<&'a [u8]> {
        if id >= self.sector_count {
            return Err(malformed("has a sector id past the end of the file"));
        }
        let at = (id as usize + 1) * self.sector_size;
        self.bytes
            .get(at..at + self.sector_size)
            .ok_or_else(|| malformed("has a sector past the end of the file"))
    }

    /// The sector ids of a chain, in order.
    fn chain(&self, table: &[u32], start: u32, limit: usize) -> Result<Vec<u32>> {
        let mut ids = Vec::new();
        let mut id = start;
        while id != ENDOFCHAIN {
            if id > MAXREGSECT || ids.len() >= limit {
                return Err(malformed("has a sector chain that is broken or loops"));
            }
            ids.push(id);
            id = *table
                .get(id as usize)
                .ok_or_else(|| malformed("has a chain that leaves its allocation table"))?;
        }
        Ok(ids)
    }

    fn open(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() < 512 {
            return Err(malformed("header is truncated"));
        }
        let sector_shift = u16_at(bytes, 0x1e)? as u32;
        if !(9..=12).contains(&sector_shift) {
            return Err(malformed("sector size is invalid"));
        }
        let sector_size = 1usize << sector_shift;
        let sector_count = (bytes.len().saturating_sub(sector_size) / sector_size) as u32;
        let n_fat = u32_at(bytes, 0x2c)? as usize;
        let dir_start = u32_at(bytes, 0x30)?;
        let mini_cutoff = u64::from(u32_at(bytes, 0x38)?);
        let mini_start = u32_at(bytes, 0x3c)?;
        let mut difat_next = u32_at(bytes, 0x44)?;
        let n_difat = u32_at(bytes, 0x48)? as usize;
        if n_fat > sector_count as usize || n_difat > sector_count as usize {
            return Err(malformed("allocation table is larger than the file"));
        }
        let mut cfb = Cfb {
            bytes,
            sector_size,
            sector_count,
            fat: Vec::new(),
            mini_fat: Vec::new(),
            mini_cutoff,
            dir_start,
        };
        // FAT sector ids: 109 in the header, then the DIFAT chain.
        let mut fat_ids: Vec<u32> = Vec::new();
        for i in 0..109 {
            fat_ids.push(u32_at(bytes, 0x4c + 4 * i)?);
        }
        for _ in 0..n_difat {
            if difat_next > MAXREGSECT {
                break;
            }
            let s = cfb.sector(difat_next)?;
            let per = sector_size / 4 - 1;
            for i in 0..per {
                fat_ids.push(u32_at(s, 4 * i)?);
            }
            difat_next = u32_at(s, 4 * per)?;
        }
        fat_ids.retain(|&id| id <= MAXREGSECT);
        fat_ids.truncate(n_fat);
        for id in fat_ids {
            let s = cfb.sector(id)?;
            for chunk in s.chunks_exact(4) {
                cfb.fat
                    .push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
        let mini_ids = cfb.chain(&cfb.fat, mini_start, sector_count as usize)?;
        let mut mini_fat = Vec::new();
        for id in mini_ids {
            for chunk in cfb.sector(id)?.chunks_exact(4) {
                mini_fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
        cfb.mini_fat = mini_fat;
        Ok(cfb)
    }

    /// The bytes of a FAT-chained stream, `size` of them.
    fn fat_stream(&self, start: u32, size: u64, want: usize) -> Result<Vec<u8>> {
        let size = size.min(want as u64) as usize;
        let mut out = Vec::with_capacity(size.min(1 << 20));
        for id in self.chain(&self.fat, start, self.sector_count as usize)? {
            if out.len() >= size {
                break;
            }
            out.extend_from_slice(self.sector(id)?);
        }
        if out.len() < size {
            return Err(malformed("has a stream shorter than its size"));
        }
        out.truncate(size);
        Ok(out)
    }

    fn directory(&self) -> Result<Vec<u8>> {
        let ids = self.chain(&self.fat, self.dir_start, self.sector_count as usize)?;
        let mut out = Vec::with_capacity(ids.len() * self.sector_size);
        for id in ids {
            out.extend_from_slice(self.sector(id)?);
        }
        Ok(out)
    }

    fn stream(&self, root_start: u32, root_size: u64, r: &CfbRef, want: usize) -> Result<Vec<u8>> {
        if r.size >= self.mini_cutoff {
            return self.fat_stream(r.start, r.size, want);
        }
        let mini = self.fat_stream(root_start, root_size, usize::MAX)?;
        let size = (r.size as usize).min(want);
        let mut out = Vec::with_capacity(size);
        let ids = self.chain(&self.mini_fat, r.start, self.mini_fat.len())?;
        for id in ids {
            if out.len() >= size {
                break;
            }
            let at = id as usize * 64;
            out.extend_from_slice(
                mini.get(at..at + 64)
                    .ok_or_else(|| malformed("has a mini stream sector past its end"))?,
            );
        }
        if out.len() < size {
            return Err(malformed("has a stream shorter than its size"));
        }
        out.truncate(size);
        Ok(out)
    }
}

fn dir_name(entry: &[u8]) -> String {
    let len = (u16::from_le_bytes([entry[64], entry[65]]) as usize).min(64);
    let units: Vec<u16> = entry[..len.saturating_sub(2)]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

pub(super) fn entries(bytes: &[u8]) -> Result<Vec<Entry>> {
    let cfb = Cfb::open(bytes)?;
    let dir = cfb.directory()?;
    let n = dir.len() / DIR_ENTRY;
    let entry = |i: usize| &dir[i * DIR_ENTRY..(i + 1) * DIR_ENTRY];
    if n == 0 || entry(0)[66] != 5 {
        return Err(malformed("has no root entry"));
    }
    let mut out = Vec::new();
    // Each storage's children form a tree of siblings (left/right ids); `seen`
    // stops a cycle in a damaged directory. Pre-order, left sibling first.
    let mut seen = vec![false; n];
    let mut stack: Vec<(u32, String, usize)> = vec![(u32_at(entry(0), 76)?, String::new(), 0)];
    while let Some((id, prefix, depth)) = stack.pop() {
        if id == NOSTREAM {
            continue;
        }
        let i = id as usize;
        if i >= n || seen[i] || depth > MAX_DEPTH {
            return Err(malformed("directory tree is damaged"));
        }
        seen[i] = true;
        let e = entry(i);
        stack.push((u32_at(e, 72)?, prefix.clone(), depth));
        stack.push((u32_at(e, 68)?, prefix.clone(), depth));
        let name = dir_name(e);
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if e[66] == 1 {
            stack.push((u32_at(e, 76)?, path, depth + 1));
        } else if e[66] == 2 {
            if out.len() >= MAX_STREAMS {
                return Err(malformed("has too many streams"));
            }
            let size = if cfb_major(bytes) == 3 {
                u64::from(u32_at(e, 120)?)
            } else {
                u64::from_le_bytes(e[120..128].try_into().expect("8 bytes"))
            };
            let start = u32_at(e, 116)?;
            let how = if size > MAX_STREAM {
                How::Unsupported("is larger than 512 MiB".to_string())
            } else {
                How::Cfb(CfbRef { start, size })
            };
            let offset = if start <= MAXREGSECT {
                (start as usize + 1) * (1usize << u16_at(bytes, 0x1e)?)
            } else {
                0
            };
            out.push(Entry {
                name: path,
                offset,
                size: size as usize,
                how,
            });
        }
    }
    Ok(out)
}

fn cfb_major(bytes: &[u8]) -> u16 {
    u16_at(bytes, 0x1a).unwrap_or(3)
}

/// The first `want` bytes of a stream.
pub(super) fn read(bytes: &[u8], r: &CfbRef, want: usize) -> Result<Vec<u8>> {
    let cfb = Cfb::open(bytes)?;
    let dir = cfb.directory()?;
    let root = dir
        .get(..DIR_ENTRY)
        .ok_or_else(|| malformed("has no root entry"))?;
    let root_start = u32_at(root, 116)?;
    let root_size = if cfb_major(bytes) == 3 {
        u64::from(u32_at(root, 120)?)
    } else {
        u64::from_le_bytes(root[120..128].try_into().expect("8 bytes"))
    };
    cfb.stream(root_start, root_size, r, want)
}
