//! UPX-packed Linux ELF executables (i386 and amd64) back to the original file.
//!
//! The packed file keeps the original file as a sequence of `b_info` blocks:
//!
//! * stream A, right after `l_info`/`p_info`: the original ELF header and
//!   program headers, then the file contents of every `PT_LOAD`, in program
//!   header order, each split into blocks of at most `p_blocksize` bytes;
//! * the runtime stub;
//! * stream B: the "gaps" — for each `PT_LOAD`, the bytes from its end to
//!   the next `PT_LOAD` (or end of file): section headers, symbol tables,
//!   debug info;
//! * an end-of-blocks marker.
//!
//! Each block is written back at its original file offset, so for a main
//! executable the result is the original file byte for byte; the Adler-32
//! chains UPX recorded in the pack header verify that.

use super::header::{LocatedHeader, PACK_HEADER_SIZE, UPX_MAGIC, format};
use super::{UpxError, adler32, decompress, filter, malformed};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const B_INFO_SIZE: usize = 12;
/// UPX's own unpacker re-synchronises on a gap block within this distance.
const RESYNC_WINDOW: usize = 32;

#[derive(Debug, Clone, Copy)]
struct Phdr {
    p_type: u32,
    offset: u64,
    filesz: u64,
    memsz: u64,
}

struct Layout {
    is64: bool,
    phdrs: Vec<Phdr>,
    phoff: u64,
}

fn rd16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn rd64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn parse_elf(b: &[u8]) -> Option<Layout> {
    if b.get(..4)? != b"\x7fELF" || *b.get(5)? != 1 {
        return None;
    }
    let is64 = match b[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let (phoff, entsize, phnum) = if is64 {
        (rd64(b, 0x20)?, rd16(b, 0x36)?, rd16(b, 0x38)?)
    } else {
        (u64::from(rd32(b, 0x1c)?), rd16(b, 0x2a)?, rd16(b, 0x2c)?)
    };
    let expect = if is64 { 56 } else { 32 };
    if entsize != expect {
        return None;
    }
    let mut phdrs = Vec::with_capacity(phnum as usize);
    for k in 0..phnum as usize {
        let o = usize::try_from(phoff).ok()? + k * entsize as usize;
        let ph = if is64 {
            Phdr {
                p_type: rd32(b, o)?,
                offset: rd64(b, o + 8)?,
                filesz: rd64(b, o + 32)?,
                memsz: rd64(b, o + 40)?,
            }
        } else {
            Phdr {
                p_type: rd32(b, o)?,
                offset: u64::from(rd32(b, o + 4)?),
                filesz: u64::from(rd32(b, o + 16)?),
                memsz: u64::from(rd32(b, o + 20)?),
            }
        };
        phdrs.push(ph);
    }
    Some(Layout { is64, phdrs, phoff })
}

#[derive(Debug, Clone, Copy)]
struct BInfo {
    sz_unc: u32,
    sz_cpr: u32,
    method: u8,
    ftid: u8,
    cto: u8,
}

fn read_b_info(b: &[u8], at: usize) -> Option<BInfo> {
    let h = b.get(at..at + B_INFO_SIZE)?;
    Some(BInfo {
        sz_unc: u32::from_le_bytes(h[0..4].try_into().ok()?),
        sz_cpr: u32::from_le_bytes(h[4..8].try_into().ok()?),
        method: h[8],
        ftid: h[9],
        cto: h[10],
    })
}

struct Reader<'a> {
    packed: &'a [u8],
    pos: usize,
    u_adler: u32,
    c_adler: u32,
    /// Size of the original file: no single block may unpack to more.
    filesize: u64,
    /// Bytes still allowed across all blocks. A well-formed stream unpacks
    /// exactly `filesize` bytes; overlapping segments may repeat some, so
    /// twice that is the ceiling before the input is treated as a bomb.
    budget: u64,
}

impl Reader<'_> {
    /// Read the next block and return its unfiltered contents.
    fn next_block(&mut self, max_unc: u64) -> Result<Vec<u8>, UpxError> {
        // `max_unc` comes from file-controlled fields (p_blocksize, p_filesz);
        // the declared original size and the running budget bound it.
        let max_unc = max_unc.min(self.filesize).min(self.budget);
        let bi = read_b_info(self.packed, self.pos)
            .ok_or_else(|| malformed(format!("b_info at {:#x} is truncated", self.pos)))?;
        let data_at = self.pos + B_INFO_SIZE;
        let sz_unc = bi.sz_unc as usize;
        let sz_cpr = bi.sz_cpr as usize;
        if sz_unc == 0 || u64::from(bi.sz_unc) > max_unc || sz_cpr > sz_unc {
            return Err(malformed(format!(
                "b_info at {:#x}: {sz_cpr} stored / {sz_unc} unpacked bytes (at most {max_unc} expected)",
                self.pos
            )));
        }
        let payload = self
            .packed
            .get(data_at..data_at + sz_cpr)
            .ok_or_else(|| malformed(format!("block at {data_at:#x} runs past end of file")))?;
        let out = if sz_cpr == sz_unc {
            payload.to_vec()
        } else {
            let mut out = decompress(bi.method, payload, sz_unc)?;
            filter::unfilter(&mut out, bi.ftid, bi.cto, 0)?;
            out
        };
        self.c_adler = adler32(payload, self.c_adler);
        self.u_adler = adler32(&out, self.u_adler);
        self.pos = data_at + sz_cpr;
        self.budget -= out.len() as u64;
        Ok(out)
    }

    /// Before a gap block, UPX tolerates small drifts in where the stub
    /// ends; find the b_info that announces exactly `expect` bytes.
    fn resync(&mut self, expect: u64, prev_method: u8) {
        let plausible = |at: usize| {
            read_b_info(self.packed, at).is_some_and(|bi| {
                u64::from(bi.sz_unc) == expect
                    && ((bi.sz_cpr == bi.sz_unc && bi.method == 0 && bi.ftid == 0)
                        || (bi.sz_cpr < bi.sz_unc
                            && bi.ftid == 0
                            && bi.cto == 0
                            && (bi.method == prev_method
                                || bi.method == super::header::method::NRV2B_LE32)))
            })
        };
        if plausible(self.pos) {
            return;
        }
        let lo = self.pos.saturating_sub(RESYNC_WINDOW);
        let hi = self.pos + RESYNC_WINDOW;
        if let Some(at) = (lo..=hi).step_by(4).find(|&at| plausible(at)) {
            self.pos = at;
        }
    }
}

pub fn unpack(packed: &[u8], found: &LocatedHeader) -> Result<(Vec<u8>, Vec<String>), UpxError> {
    let packed_layout = parse_elf(packed).ok_or_else(|| malformed("packed file is not ELF"))?;
    let want64 = found.header.format == format::LINUX_ELF64_AMD64;
    if packed_layout.is64 != want64 {
        return Err(malformed("ELF class disagrees with the UPX format id"));
    }
    if packed_layout.phdrs.iter().any(|p| p.p_type == PT_DYNAMIC) {
        return Err(UpxError::Malformed(
            "UPX-packed shared libraries are not supported yet".to_string(),
        ));
    }

    let trailer_at = found.offset + PACK_HEADER_SIZE;
    let overlay_offset = rd32(packed, trailer_at)
        .ok_or_else(|| malformed("pack header has no overlay offset after it"))?
        as usize;
    if overlay_offset < B_INFO_SIZE || overlay_offset >= packed.len() {
        return Err(malformed(format!(
            "overlay offset {overlay_offset:#x} out of range"
        )));
    }
    // A blank l_info means an extra one was written; everything moves up 12.
    let mut l_info = overlay_offset - 12;
    if packed[l_info..l_info + 12].iter().all(|&b| b == 0) {
        l_info = overlay_offset;
    }
    if packed.get(l_info + 4..l_info + 8) != Some(&UPX_MAGIC[..]) {
        return Err(malformed("l_info magic missing"));
    }
    let p_info = l_info + 12;
    let filesize = rd32(packed, p_info + 4).ok_or_else(|| malformed("p_info truncated"))? as usize;
    let blocksize =
        u64::from(rd32(packed, p_info + 8).ok_or_else(|| malformed("p_info truncated"))?);
    let ceiling = super::max_unpacked_size(packed.len());
    if filesize > ceiling {
        return Err(malformed(format!(
            "declared original size {filesize} exceeds the {ceiling}-byte ceiling for a \
             {}-byte input",
            packed.len()
        )));
    }
    if filesize == 0 || filesize != found.header.u_len as usize {
        return Err(malformed(format!(
            "p_info file size {filesize} disagrees with pack header {}",
            found.header.u_len
        )));
    }

    let mut rd = Reader {
        packed,
        pos: p_info + 12,
        u_adler: 1,
        c_adler: 1,
        filesize: filesize as u64,
        budget: 2 * filesize as u64,
    };

    // The header block holds the original Ehdr + Phdrs. Peek at it, then
    // replay it as the first part of the first PT_LOAD.
    let header_start = rd.pos;
    let header_block = rd.next_block(blocksize)?;
    let orig =
        parse_elf(&header_block).ok_or_else(|| malformed("first block is not an ELF header"))?;
    if orig.is64 != want64 {
        return Err(malformed("original ELF class disagrees with packed file"));
    }
    let h_len = header_block.len() as u64;
    let ph_end = orig.phoff + orig.phdrs.len() as u64 * if orig.is64 { 56 } else { 32 };
    if ph_end > h_len {
        return Err(malformed("header block does not cover the program headers"));
    }
    rd.pos = header_start;
    rd.u_adler = 1;
    rd.c_adler = 1;

    let mut out = vec![0u8; filesize];
    let put = |out: &mut Vec<u8>, at: u64, bytes: &[u8]| -> Result<(), UpxError> {
        let at = usize::try_from(at).map_err(|_| malformed("offset overflow"))?;
        let dst = out
            .get_mut(at..at + bytes.len())
            .ok_or_else(|| malformed(format!("block at {at:#x} lands past the original size")))?;
        dst.copy_from_slice(bytes);
        Ok(())
    };

    let loads: Vec<Phdr> = orig
        .phdrs
        .iter()
        .copied()
        .filter(|p| p.p_type == PT_LOAD && p.filesz != 0)
        .collect();
    if loads.first().is_some_and(|p| p.offset != 0) {
        return Err(malformed("first PT_LOAD does not start at file offset 0"));
    }

    // Stream A.
    let mut last_method = found.header.method;
    for ph in &loads {
        let mut want = ph.filesz;
        let mut w = ph.offset;
        while want > 0 {
            let method_at = rd.pos + 8;
            let block = rd.next_block(want.min(blocksize))?;
            last_method = packed[method_at];
            put(&mut out, w, &block)?;
            w += block.len() as u64;
            want -= block.len() as u64;
        }
    }

    // Skip the stub: in the current layout stream B starts at the
    // 4-aligned end of the packed text segment.
    let p0 = packed_layout.phdrs.first();
    let p1 = packed_layout.phdrs.get(1);
    match (p0, p1) {
        (Some(p0), Some(p1))
            if p0.p_type == PT_LOAD
                && p1.p_type == PT_LOAD
                && p0.offset == 0
                && p1.offset == 0
                && p1.filesz == p1.memsz =>
        {
            rd.pos =
                usize::try_from((p1.memsz + 3) & !3).map_err(|_| malformed("stub end overflow"))?;
        }
        _ => {
            return Err(malformed(
                "legacy UPX (3.9x) ELF layout is not supported yet",
            ));
        }
    }

    // Stream B: the gaps after each PT_LOAD.
    for (k, ph) in orig.phdrs.iter().enumerate() {
        if ph.p_type != PT_LOAD || ph.filesz == 0 {
            continue;
        }
        let hi = ph.offset + ph.filesz;
        let mut lo = filesize as u64;
        for (j, other) in orig.phdrs.iter().enumerate() {
            if j == k || other.p_type != PT_LOAD || other.filesz == 0 {
                continue;
            }
            let t = other.offset;
            if t.wrapping_sub(hi) < lo.wrapping_sub(hi) {
                lo = t;
            }
        }
        let mut want = lo.saturating_sub(hi);
        let mut w = hi;
        while want > 0 {
            rd.resync(want.min(blocksize), last_method);
            let block = rd.next_block(want.min(blocksize))?;
            put(&mut out, w, &block)?;
            w += block.len() as u64;
            want -= block.len() as u64;
        }
    }

    let end = read_b_info(packed, rd.pos).ok_or_else(|| malformed("end marker missing"))?;
    if end.sz_unc != 0 || end.sz_cpr != u32::from_le_bytes(*UPX_MAGIC) {
        return Err(malformed(format!(
            "no end-of-blocks marker at {:#x}",
            rd.pos
        )));
    }
    if rd.u_adler != found.header.u_adler {
        return Err(UpxError::ChecksumMismatch {
            expected: found.header.u_adler,
            actual: rd.u_adler,
        });
    }
    if rd.c_adler != found.header.c_adler {
        return Err(UpxError::ChecksumMismatch {
            expected: found.header.c_adler,
            actual: rd.c_adler,
        });
    }
    Ok((out, Vec::new()))
}
