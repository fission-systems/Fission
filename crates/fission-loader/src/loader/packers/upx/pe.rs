//! UPX-packed PE32 (i386) and PE32+ (amd64) executables back to a loadable PE.
//!
//! The packed file holds one compressed blob, right after the pack header,
//! that decompresses to:
//!
//! * the original image from the lowest section RVA (`rvamin`) on;
//! * UPX's compact import list and relocation stream;
//! * "extra info": a copy of the original PE header and section table,
//!   followed by the offsets of the import list and relocation stream;
//! * a final 32-bit offset of that extra info.
//!
//! The rebuild restores the original header, undoes the code filter, writes
//! import descriptors and thunks back, re-applies the relocation values and
//! re-emits a `.reloc` table, then lays the sections out at their original
//! file offsets. The result is a working equivalent of the original, not a
//! byte copy: thunk hints are zero, `OriginalFirstThunk` is zero and the
//! checksum is zero, as with `upx -d`.

use super::header::{LocatedHeader, format};
use super::{UpxError, adler32, decompress, filter, malformed};

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_RESOURCE: usize = 2;
const DIR_SECURITY: usize = 4;
const DIR_BASERELOC: usize = 5;
const DIR_DEBUG: usize = 6;
const DIR_BOUND_IMPORT: usize = 11;
const DIR_IAT: usize = 12;
const FILE_RELOCS_STRIPPED: u16 = 0x0001;
const REL_HIGH: u16 = 1;
const REL_LOW: u16 = 2;
const REL_HIGHLOW: u16 = 3;
const REL_DIR64: u16 = 10;

fn rd16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn wr16(b: &mut [u8], at: usize, v: u16) -> Result<(), UpxError> {
    b.get_mut(at..at + 2)
        .ok_or_else(|| malformed(format!("write at {at:#x} out of range")))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn wr32(b: &mut [u8], at: usize, v: u32) -> Result<(), UpxError> {
    b.get_mut(at..at + 4)
        .ok_or_else(|| malformed(format!("write at {at:#x} out of range")))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn wr64(b: &mut [u8], at: usize, v: u64) -> Result<(), UpxError> {
    b.get_mut(at..at + 8)
        .ok_or_else(|| malformed(format!("write at {at:#x} out of range")))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn cstr(b: &[u8], at: usize) -> Option<&[u8]> {
    let tail = b.get(at..)?;
    let n = tail.iter().position(|&c| c == 0)?;
    Some(&tail[..n])
}
fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

#[derive(Debug, Clone, Copy)]
struct Section {
    va: u32,
    vsize: u32,
    raw_size: u32,
    raw_ptr: u32,
}

/// Offsets inside a `Signature + FileHeader + OptionalHeader` block.
#[derive(Debug, Clone, Copy)]
struct HeaderShape {
    pe64: bool,
    /// Offset of the data directory array.
    dirs: usize,
    ndirs: usize,
    nsections: usize,
    /// Size of the whole block (signature through last directory).
    size: usize,
}

impl HeaderShape {
    fn of(nt: &[u8]) -> Option<Self> {
        if nt.get(..4)? != b"PE\0\0" {
            return None;
        }
        let nsections = rd16(nt, 6)? as usize;
        let magic = rd16(nt, 24)?;
        let pe64 = match magic {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let dirs = if pe64 { 24 + 112 } else { 24 + 96 };
        let ndirs = (rd32(nt, dirs - 4)? as usize).min(16);
        Some(Self {
            pe64,
            dirs,
            ndirs,
            nsections,
            size: dirs + 8 * ndirs,
        })
    }
    fn dir(&self, nt: &[u8], k: usize) -> (u32, u32) {
        if k >= self.ndirs {
            return (0, 0);
        }
        let at = self.dirs + 8 * k;
        (rd32(nt, at).unwrap_or(0), rd32(nt, at + 4).unwrap_or(0))
    }
    fn set_dir(&self, nt: &mut [u8], k: usize, va: u32, size: u32) -> Result<(), UpxError> {
        if k >= self.ndirs {
            return Ok(());
        }
        wr32(nt, self.dirs + 8 * k, va)?;
        wr32(nt, self.dirs + 8 * k + 4, size)
    }
    fn image_base(&self, nt: &[u8]) -> u64 {
        if self.pe64 {
            rd64(nt, 24 + 24).unwrap_or(0)
        } else {
            u64::from(rd32(nt, 24 + 28).unwrap_or(0))
        }
    }
}

fn sections(table: &[u8], n: usize) -> Option<Vec<Section>> {
    (0..n)
        .map(|k| {
            let o = k * 40;
            Some(Section {
                vsize: rd32(table, o + 8)?,
                va: rd32(table, o + 12)?,
                raw_size: rd32(table, o + 16)?,
                raw_ptr: rd32(table, o + 20)?,
            })
        })
        .collect()
}

/// The packed file, parsed just far enough to map RVAs to file offsets.
struct Packed<'a> {
    file: &'a [u8],
    e_lfanew: usize,
    shape: HeaderShape,
    nt: &'a [u8],
    sections: Vec<Section>,
}

impl<'a> Packed<'a> {
    fn parse(file: &'a [u8]) -> Option<Self> {
        if file.get(..2)? != b"MZ" {
            return None;
        }
        let e_lfanew = rd32(file, 0x3c)? as usize;
        let nt = file.get(e_lfanew..)?;
        let shape = HeaderShape::of(nt)?;
        let opt_size = rd16(nt, 20)? as usize;
        let table = nt.get(24 + opt_size..24 + opt_size + shape.nsections * 40)?;
        let sections = sections(table, shape.nsections)?;
        Some(Self {
            file,
            e_lfanew,
            shape,
            nt,
            sections,
        })
    }

    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        self.sections.iter().find_map(|s| {
            let span = s.raw_size.max(s.vsize);
            (rva >= s.va && rva < s.va.checked_add(span)?)
                .then(|| (s.raw_ptr + (rva - s.va)) as usize)
                .filter(|&o| o < self.file.len())
        })
    }
}

pub fn unpack(packed: &[u8], found: &LocatedHeader) -> Result<(Vec<u8>, Vec<String>), UpxError> {
    let h = &found.header;
    let p = Packed::parse(packed).ok_or_else(|| malformed("packed file is not a PE"))?;
    if p.shape.pe64 != (h.format == format::WIN64_PE_AMD64) {
        return Err(malformed("PE32/PE32+ disagrees with the UPX format id"));
    }
    if h.version >= 14 {
        return Err(malformed(
            "UPX --exact PE layout (header v14) is not supported yet",
        ));
    }
    if p.sections.len() < 2 {
        return Err(malformed("packed PE has fewer than two sections"));
    }

    // Decompress and check both Adler-32 values UPX recorded. For PE the
    // uncompressed checksum covers the still-filtered bytes.
    let blob_at = found.offset + super::header::PACK_HEADER_SIZE;
    let blob = packed
        .get(blob_at..blob_at + h.c_len as usize)
        .ok_or_else(|| malformed("compressed blob runs past end of file"))?;
    if adler32(blob, 1) != h.c_adler {
        return Err(UpxError::ChecksumMismatch {
            expected: h.c_adler,
            actual: adler32(blob, 1),
        });
    }
    let ceiling = super::max_unpacked_size(packed.len());
    if h.u_len as usize > ceiling {
        return Err(malformed(format!(
            "declared image size {} exceeds the {ceiling}-byte ceiling for a {}-byte input",
            h.u_len,
            packed.len()
        )));
    }
    let obuf = decompress(h.method, blob, h.u_len as usize)?;
    let actual = adler32(&obuf, 1);
    if actual != h.u_adler {
        return Err(UpxError::ChecksumMismatch {
            expected: h.u_adler,
            actual,
        });
    }
    rebuild(packed, &p, h, obuf)
}

/// Rebuild a PE from the decompressed buffer. Everything in `obuf` is
/// treated as untrusted: the checksums only prove the packer wrote it, and a
/// hand-made file can carry valid checksums over any contents.
fn rebuild(
    packed: &[u8],
    p: &Packed<'_>,
    h: &super::header::PackHeader,
    mut obuf: Vec<u8>,
) -> Result<(Vec<u8>, Vec<String>), UpxError> {
    let rvamin = p.sections[0].va;
    // Extra info: original header + section table, then optional fields.
    let xi = rd32(&obuf, obuf.len().saturating_sub(4))
        .ok_or_else(|| malformed("decompressed image too short"))? as usize;
    let nt_probe = obuf
        .get(xi..)
        .ok_or_else(|| malformed("extra-info offset out of range"))?;
    let mut shape =
        HeaderShape::of(nt_probe).ok_or_else(|| malformed("no PE header copy in extra info"))?;
    // UPX stores as many directories as the packed header declares.
    shape.ndirs = p.shape.ndirs;
    shape.size = shape.dirs + 8 * shape.ndirs;
    let mut oh = obuf
        .get(xi..xi + shape.size)
        .ok_or_else(|| malformed("PE header copy truncated"))?
        .to_vec();
    let table_at = xi + shape.size;
    let sec_table = obuf
        .get(table_at..table_at + shape.nsections * 40)
        .ok_or_else(|| malformed("section table copy truncated"))?
        .to_vec();
    let osections = sections(&sec_table, shape.nsections)
        .ok_or_else(|| malformed("section table copy unreadable"))?;
    let mut cursor = table_at + shape.nsections * 40;
    let take32 = |obuf: &[u8], cursor: &mut usize| -> Result<u32, UpxError> {
        let v = rd32(obuf, *cursor).ok_or_else(|| malformed("extra info truncated"))?;
        *cursor += 4;
        Ok(v)
    };

    // Undo the code filter over [BaseOfCode, BaseOfCode + SizeOfCode).
    if h.filter != 0 {
        let base_of_code = rd32(&oh, 24 + 20).unwrap_or(0);
        let size_of_code = rd32(&oh, 24 + 4).unwrap_or(0);
        let start = base_of_code
            .checked_sub(rvamin)
            .ok_or_else(|| malformed("BaseOfCode below rvamin"))? as usize;
        let region = obuf
            .get_mut(start..start + size_of_code as usize)
            .ok_or_else(|| malformed("code range outside decompressed image"))?;
        filter::unfilter(region, h.filter, h.filter_cto, base_of_code - rvamin)?;
    }

    let packed_characteristics = rd16(p.nt, 22).unwrap_or(0);
    if packed_characteristics & FILE_RELOCS_STRIPPED != 0 {
        let c = rd16(&oh, 22).unwrap_or(0) | FILE_RELOCS_STRIPPED;
        wr16(&mut oh, 22, c)?;
        shape.set_dir(&mut oh, DIR_BASERELOC, 0, 0)?;
    }

    let at = |rva: u32| -> Result<usize, UpxError> {
        rva.checked_sub(rvamin)
            .map(|o| o as usize)
            .ok_or_else(|| malformed(format!("RVA {rva:#x} below image start")))
    };
    let ptr = if shape.pe64 { 8 } else { 4 };
    let mut limitations = Vec::new();

    // Imports.
    let (imp_va, imp_size) = shape.dir(&oh, DIR_IMPORT);
    if imp_va != 0 && imp_size > 20 {
        let cimports = take32(&obuf, &mut cursor)? as usize;
        let inamespos = take32(&obuf, &mut cursor)?;
        let (pimp_va, _) = p.shape.dir(p.nt, DIR_IMPORT);
        let ptable = p
            .rva_to_off(pimp_va)
            .ok_or_else(|| malformed("packed import table not in file"))?;
        rebuild_imports(
            &mut obuf,
            packed,
            ptable,
            cimports,
            inamespos,
            at(imp_va)?,
            rvamin,
            ptr,
        )?;
    }

    // Relocations.
    let (rel_va, rel_size) = shape.dir(&oh, DIR_BASERELOC);
    let stripped = rd16(&oh, 22).unwrap_or(0) & FILE_RELOCS_STRIPPED != 0;
    if rel_va != 0 && rel_size != 0 && !stripped {
        let crelocs = take32(&obuf, &mut cursor)? as usize;
        let big = *obuf
            .get(cursor)
            .ok_or_else(|| malformed("extra info truncated"))?;
        let image_base = shape.image_base(&oh);
        let table = rebuild_relocs(&mut obuf, crelocs, big, shape.pe64, image_base, rvamin)?;
        let dst = at(rel_va)?;
        obuf.get_mut(dst..dst + table.len())
            .ok_or_else(|| malformed("relocation directory outside image"))?
            .copy_from_slice(&table);
        shape.set_dir(&mut oh, DIR_BASERELOC, rel_va, table.len() as u32)?;
    } else if stripped {
        limitations
            .push("relocations were stripped by the packer and cannot be recovered".to_string());
    }

    // Resources and DLL exports live outside the blob in a re-serialised
    // form; they are not needed to decompile code and are not restored.
    let (res_va, res_size) = shape.dir(&oh, DIR_RESOURCE);
    if res_va != 0 && res_size != 0 {
        shape.set_dir(&mut oh, DIR_RESOURCE, 0, 0)?;
        limitations.push("resources were not restored".to_string());
    }
    let (exp_va, exp_size) = shape.dir(&oh, DIR_EXPORT);
    if exp_size != 0 && exp_va != p.shape.dir(p.nt, DIR_EXPORT).0 {
        shape.set_dir(&mut oh, DIR_EXPORT, 0, 0)?;
        limitations.push("relocated export directory was not restored".to_string());
    }

    for k in [DIR_IAT, DIR_BOUND_IMPORT, DIR_SECURITY, DIR_DEBUG] {
        shape.set_dir(&mut oh, k, 0, 0)?;
    }
    // CheckSum.
    wr32(&mut oh, 24 + 64, 0)?;

    // Lay the file out: DOS stub, header, section table, then each section
    // at its original raw offset.
    let file_align = u64::from(rd32(&oh, 24 + 36).unwrap_or(0x200).max(1));
    let header_len = p.e_lfanew + shape.size + sec_table.len();
    let size_of_headers = align_up(header_len as u64, file_align) as usize;
    wr32(&mut oh, 24 + 60, size_of_headers as u32)?;
    // Keep the optional header's declared size consistent with the copy.
    wr16(&mut oh, 20, (shape.size - 24) as u16)?;

    let mut end = size_of_headers;
    for s in &osections {
        if s.raw_ptr != 0 && s.raw_size != 0 {
            end = end
                .max((u64::from(s.raw_ptr) + align_up(u64::from(s.raw_size), file_align)) as usize);
        }
    }
    if end > super::max_unpacked_size(packed.len()) {
        return Err(malformed(format!(
            "section table places raw data up to {end:#x}, past the size ceiling"
        )));
    }
    let mut out = vec![0u8; end];
    out[..p.e_lfanew].copy_from_slice(&packed[..p.e_lfanew]);
    out[p.e_lfanew..p.e_lfanew + shape.size].copy_from_slice(&oh);
    let tab = p.e_lfanew + shape.size;
    // Sections whose raw data would overlap the header are pushed past it.
    for (k, s) in osections.iter().enumerate() {
        if s.raw_ptr != 0 && (s.raw_ptr as usize) < size_of_headers {
            return Err(malformed(format!(
                "section {k} raw data overlaps the headers"
            )));
        }
    }
    out[tab..tab + sec_table.len()].copy_from_slice(&sec_table);
    let image_len = obuf.len();
    for s in &osections {
        if s.raw_ptr == 0 || s.raw_size == 0 {
            continue;
        }
        let len = align_up(u64::from(s.raw_size), file_align) as usize;
        let src = at(s.va)?;
        if src >= image_len {
            return Err(malformed(format!(
                "section at RVA {:#x} lies outside the decompressed image",
                s.va
            )));
        }
        let dst = s.raw_ptr as usize;
        let avail = (image_len - src).min(len);
        let dst_slot = out
            .get_mut(dst..dst + avail)
            .ok_or_else(|| malformed("section raw data outside the rebuilt file"))?;
        dst_slot.copy_from_slice(&obuf[src..src + avail]);
    }

    let packed_last = p
        .sections
        .iter()
        .filter(|s| s.raw_ptr != 0)
        .map(|s| {
            u64::from(s.raw_ptr)
                + align_up(
                    u64::from(s.raw_size),
                    u64::from(rd32(p.nt, 24 + 36).unwrap_or(0x200)),
                )
        })
        .max()
        .unwrap_or(0);
    if (packed_last as usize) < packed.len() {
        limitations.push(format!(
            "{} overlay byte(s) after the packed sections were not carried over",
            packed.len() - packed_last as usize
        ));
    }
    Ok((out, limitations))
}

#[allow(clippy::too_many_arguments)]
fn rebuild_imports(
    obuf: &mut [u8],
    packed: &[u8],
    ptable: usize,
    cimports: usize,
    inamespos: u32,
    desc_at: usize,
    rvamin: u32,
    ptr: usize,
) -> Result<(), UpxError> {
    let at = |rva: u64| -> Result<usize, UpxError> {
        rva.checked_sub(u64::from(rvamin))
            .map(|o| o as usize)
            .ok_or_else(|| malformed(format!("RVA {rva:#x} below image start")))
    };

    // First pass: collect records so DLL-name space can be sized.
    struct Rec {
        name: Vec<u8>,
        iat_off: u32,
        entries: Vec<Entry>,
    }
    enum Entry {
        Name(Vec<u8>),
        Ordinal(u16),
        Raw(u64),
    }
    let mut recs = Vec::new();
    let mut p = cimports;
    loop {
        let name_off = rd32(obuf, p).ok_or_else(|| malformed("import list truncated"))? as usize;
        if name_off == 0 {
            break;
        }
        let iat_off = rd32(obuf, p + 4).ok_or_else(|| malformed("import list truncated"))?;
        p += 8;
        let name = cstr(packed, ptable + name_off)
            .ok_or_else(|| malformed("import DLL name outside packed file"))?
            .to_vec();
        let mut entries = Vec::new();
        loop {
            let tag = *obuf
                .get(p)
                .ok_or_else(|| malformed("import list truncated"))?;
            p += 1;
            match tag {
                0x00 => break,
                0x01 => {
                    let n = cstr(obuf, p)
                        .ok_or_else(|| malformed("import name unterminated"))?
                        .to_vec();
                    p += n.len() + 1;
                    entries.push(Entry::Name(n));
                }
                0xff => {
                    let o = rd16(obuf, p).ok_or_else(|| malformed("import list truncated"))?;
                    p += 2;
                    entries.push(Entry::Ordinal(o));
                }
                0xfe => {
                    let off =
                        rd32(obuf, p).ok_or_else(|| malformed("import list truncated"))? as usize;
                    p += 4;
                    let v = if ptr == 8 {
                        rd64(packed, ptable + off)
                    } else {
                        rd32(packed, ptable + off).map(u64::from)
                    }
                    .ok_or_else(|| malformed("kernel32 ordinal thunk outside packed file"))?;
                    entries.push(Entry::Raw(v));
                }
                other => {
                    return Err(malformed(format!("unknown import entry tag {other:#04x}")));
                }
            }
        }
        recs.push(Rec {
            name,
            iat_off,
            entries,
        });
    }

    let total_names: u64 = recs.iter().map(|r| r.name.len() as u64 + 1).sum();
    let mut dll_cursor = u64::from(inamespos);
    let mut name_cursor = u64::from(inamespos) + align_up(total_names, 2);
    let ord_flag = if ptr == 8 { 1u64 << 63 } else { 1u64 << 31 };

    for (k, rec) in recs.iter().enumerate() {
        let d = desc_at + k * 20;
        if inamespos != 0 {
            let dst = at(dll_cursor)?;
            obuf.get_mut(dst..dst + rec.name.len() + 1)
                .ok_or_else(|| malformed("DLL name area outside image"))?
                .copy_from_slice(&[rec.name.as_slice(), &[0]].concat());
            wr32(obuf, d + 12, dll_cursor as u32)?;
            dll_cursor += rec.name.len() as u64 + 1;
        } else {
            let name_rva = rd32(obuf, d + 12).ok_or_else(|| malformed("descriptor truncated"))?;
            let dst = at(u64::from(name_rva))?;
            obuf.get_mut(dst..dst + rec.name.len() + 1)
                .ok_or_else(|| malformed("DLL name outside image"))?
                .copy_from_slice(&[rec.name.as_slice(), &[0]].concat());
        }
        let first_thunk = rec
            .iat_off
            .checked_add(rvamin)
            .ok_or_else(|| malformed("import IAT offset overflows"))?;
        wr32(obuf, d + 16, first_thunk)?;
        let mut slot = at(u64::from(first_thunk))?;
        for e in &rec.entries {
            let value = match e {
                Entry::Name(n) => {
                    if inamespos != 0 {
                        name_cursor &= !1;
                        let dst = at(name_cursor)?;
                        let bytes = [&[0u8, 0][..], n.as_slice(), &[0]].concat();
                        obuf.get_mut(dst..dst + bytes.len())
                            .ok_or_else(|| malformed("import name area outside image"))?
                            .copy_from_slice(&bytes);
                        let v = name_cursor;
                        name_cursor += bytes.len() as u64;
                        v
                    } else {
                        let hint_rva = if ptr == 8 {
                            rd64(obuf, slot)
                        } else {
                            rd32(obuf, slot).map(u64::from)
                        }
                        .ok_or_else(|| malformed("thunk outside image"))?;
                        let dst = at(hint_rva + 2)?;
                        obuf.get_mut(dst..dst + n.len() + 1)
                            .ok_or_else(|| malformed("import name outside image"))?
                            .copy_from_slice(&[n.as_slice(), &[0]].concat());
                        hint_rva
                    }
                }
                Entry::Ordinal(o) => u64::from(*o) | ord_flag,
                Entry::Raw(v) => *v,
            };
            if ptr == 8 {
                wr64(obuf, slot, value)?;
            } else {
                wr32(obuf, slot, value as u32)?;
            }
            slot += ptr;
        }
        if ptr == 8 {
            wr64(obuf, slot, 0)?;
        } else {
            wr32(obuf, slot, 0)?;
        }
    }
    // Terminating null descriptor.
    obuf.get_mut(desc_at + recs.len() * 20..desc_at + recs.len() * 20 + 20)
        .ok_or_else(|| malformed("import descriptor array outside image"))?
        .fill(0);
    Ok(())
}

/// Decode UPX's relocation stream, restore the values it rewrote, and
/// return a standard base-relocation table covering every kept site.
fn rebuild_relocs(
    obuf: &mut [u8],
    crelocs: usize,
    big: u8,
    pe64: bool,
    image_base: u64,
    rvamin: u32,
) -> Result<Vec<u8>, UpxError> {
    let mut sites: Vec<(u32, u16)> = Vec::new();
    let mut p = crelocs;
    let mut pc: u32 = 0xffff_fffc;
    let byte = |p: usize| {
        obuf.get(p)
            .copied()
            .ok_or_else(|| malformed("relocation stream truncated"))
    };
    loop {
        let b = byte(p)?;
        p += 1;
        if b == 0 {
            break;
        }
        let delta = if b < 0xf0 {
            u32::from(b)
        } else {
            let lo = rd16(obuf, p).ok_or_else(|| malformed("relocation stream truncated"))?;
            p += 2;
            let d = (u32::from(b & 0x0f) << 16) | u32::from(lo);
            if d == 0 {
                let d = rd32(obuf, p).ok_or_else(|| malformed("relocation stream truncated"))?;
                p += 4;
                d
            } else {
                d
            }
        };
        if (delta as i32) < 4 {
            return Err(malformed("overlapping relocation sites"));
        }
        pc = pc.wrapping_add(delta);
        sites.push((pc, if pe64 { REL_DIR64 } else { REL_HIGHLOW }));
    }
    for (flag, ty) in [(4u8, REL_LOW), (2u8, REL_HIGH)] {
        if big & flag != 0 {
            loop {
                let pos = rd32(obuf, p).ok_or_else(|| malformed("relocation list truncated"))?;
                p += 4;
                if pos == 0 {
                    break;
                }
                sites.push((pos, ty));
            }
        }
    }

    let bias = image_base.wrapping_add(u64::from(rvamin));
    for &(pos, ty) in &sites {
        let at = pos as usize;
        match ty {
            REL_HIGHLOW => {
                let cell = obuf
                    .get_mut(at..at + 4)
                    .ok_or_else(|| malformed("relocation site outside image"))?;
                let v = u32::from_be_bytes([cell[0], cell[1], cell[2], cell[3]]);
                cell.copy_from_slice(&v.wrapping_add(bias as u32).to_le_bytes());
            }
            REL_DIR64 => {
                let cell = obuf
                    .get_mut(at..at + 8)
                    .ok_or_else(|| malformed("relocation site outside image"))?;
                let v = u64::from_be_bytes(cell.try_into().expect("8 bytes"));
                cell.copy_from_slice(&v.wrapping_add(bias).to_le_bytes());
            }
            _ => {}
        }
    }

    let mut entries: Vec<(u32, u16)> = sites
        .iter()
        .map(|&(pos, ty)| (pos.wrapping_add(rvamin), ty))
        .collect();
    entries.sort_unstable();
    entries.dedup();
    let mut table = Vec::new();
    let mut i = 0;
    while i < entries.len() {
        let page = entries[i].0 & !0xfff;
        let mut words: Vec<u16> = Vec::new();
        while i < entries.len() && entries[i].0 & !0xfff == page {
            words.push((entries[i].1 << 12) | (entries[i].0 & 0xfff) as u16);
            i += 1;
        }
        if words.len() % 2 == 1 {
            words.push(0);
        }
        table.extend_from_slice(&page.to_le_bytes());
        table.extend_from_slice(&(8 + 2 * words.len() as u32).to_le_bytes());
        for w in words {
            table.extend_from_slice(&w.to_le_bytes());
        }
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decompressed buffers of the repo's PE fixtures, plus what `rebuild`
    /// needs alongside them.
    fn fixture_obufs() -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upx");
        let mut out = Vec::new();
        for name in ["pe32.nrv2e.upx.exe", "pe64.lzma.upx.exe"] {
            let packed = std::fs::read(dir.join(name)).unwrap();
            let found = super::super::locate_pack_header(&packed).unwrap();
            let h = found.header;
            let at = found.offset + super::super::header::PACK_HEADER_SIZE;
            let blob = &packed[at..at + h.c_len as usize];
            let obuf = decompress(h.method, blob, h.u_len as usize).unwrap();
            out.push((name.to_string(), packed, obuf));
        }
        out
    }

    /// `rebuild` trusts nothing in the decompressed buffer: a file can carry
    /// valid checksums over any contents. Overwrite words in the stored
    /// header, section table and import/relocation data with hostile values
    /// and require an `Ok` or a typed error, never a panic.
    #[test]
    fn rebuild_never_panics_on_hostile_extra_info() {
        const ROUNDS: usize = 5_000;
        let hostile: [u32; 8] = [
            0,
            1,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0xffff_f000,
            0x0010_0000,
            0x0000_1001,
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for (name, packed, obuf) in fixture_obufs() {
            let p = Packed::parse(&packed).unwrap();
            let h = super::super::locate_pack_header(&packed).unwrap().header;
            let xi = rd32(&obuf, obuf.len() - 4).unwrap() as usize;
            // Baseline: the untouched buffer rebuilds.
            assert!(rebuild(&packed, &p, &h, obuf.clone()).is_ok(), "{name}");
            // Mutate the extra info (header copy, section table, offsets)
            // and everything between the image and it (import list, relocs).
            let lo = xi.saturating_sub(0x400);
            let span = obuf.len() - 4 - lo;
            for round in 0..ROUNDS {
                let mut buf = obuf.clone();
                for _ in 0..1 + (round % 3) {
                    let at = lo + (next() as usize % span.saturating_sub(4).max(1)) & !3;
                    // Half boundary values, half arbitrary words.
                    let r = next();
                    let v = if r & 1 == 0 {
                        hostile[(r >> 1) as usize % hostile.len()]
                    } else {
                        (r >> 32) as u32
                    };
                    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
                }
                let _ = rebuild(&packed, &p, &h, buf);
            }
        }
    }

    #[test]
    fn section_outside_the_image_is_an_error() {
        for (name, packed, mut obuf) in fixture_obufs() {
            let p = Packed::parse(&packed).unwrap();
            let h = super::super::locate_pack_header(&packed).unwrap().header;
            let xi = rd32(&obuf, obuf.len() - 4).unwrap() as usize;
            let shape = HeaderShape::of(&obuf[xi..]).unwrap();
            let size = shape.dirs + 8 * p.shape.ndirs;
            // First stored section header: VirtualAddress at +12.
            let va_at = xi + size + 12;
            obuf[va_at..va_at + 4].copy_from_slice(&0x7000_0000u32.to_le_bytes());
            let err = rebuild(&packed, &p, &h, obuf).unwrap_err();
            assert!(matches!(err, UpxError::Malformed(_)), "{name}: {err}");
        }
    }

    #[test]
    fn relocation_stream_decodes_short_long_and_escape_deltas() {
        // Sites (obuf offsets) 0x10, 0x20, 0x30010: deltas from -4 are 0x14,
        // 0x10 (one byte each) and 0x2fff0 (three-byte `F2 F0 FF` form).
        let mut big = vec![0u8; 0x31000];
        big[0x10..0x14].copy_from_slice(&0x0000_0100u32.to_be_bytes());
        big[0x20..0x24].copy_from_slice(&0x0000_0200u32.to_be_bytes());
        big[0x30010..0x30014].copy_from_slice(&0x0000_0300u32.to_be_bytes());
        let s = 0x30100;
        let stream = [0x14, 0x10, 0xf2, 0xf0, 0xff, 0];
        big[s..s + stream.len()].copy_from_slice(&stream);
        let table = rebuild_relocs(&mut big, s, 0, false, 0x40_0000, 0x1000).unwrap();
        // values restored to LE + ImageBase + rvamin
        assert_eq!(rd32(&big, 0x10), Some(0x0040_1100));
        assert_eq!(rd32(&big, 0x30010), Some(0x0040_1300));
        // two pages: 0x1000 (2 entries) and 0x31000 (1 entry + pad)
        assert_eq!(rd32(&table, 0), Some(0x1000));
        assert_eq!(rd32(&table, 4), Some(12));
        assert_eq!(rd16(&table, 8), Some((3 << 12) | 0x010));
        assert_eq!(rd32(&table, 12), Some(0x31000));
        assert_eq!(rd32(&table, 16), Some(12));
    }

    #[test]
    fn relocation_delta_below_four_is_rejected() {
        let mut buf = vec![0u8; 64];
        buf[32] = 0x02;
        assert!(rebuild_relocs(&mut buf, 32, 0, false, 0, 0).is_err());
    }
}
