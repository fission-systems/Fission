//! Intel/Microsoft OMF-86 object files (`.obj` from TASM, MASM, NASM `-f obj`,
//! Watcom): the record format of Intel's "8086 Relocatable Object Module
//! Formats" (1981) with the Microsoft 32-bit extensions.
//!
//! Segments are laid out one after another on 16-byte boundaries from
//! `0x1000`; public symbols name addresses in them, and each external symbol
//! gets a slot after the last segment so a `near` call reaches it. `LEDATA`
//! and `LIDATA` fill the segments, and `FIXUPP` records are applied:
//!
//! * a segment-relative offset in a 16-bit (`use16`) segment is counted from
//!   the base of its frame (`F0` segment, `F1` group, `F4` the fixup's own
//!   segment, `F5` the target's), as a real-mode offset is;
//! * in a 32-bit (`use32`) object the segments share one flat space, so the
//!   value is the linear address;
//! * a segment-base field gets the frame's paragraph number (`address >> 4`);
//! * a self-relative field gets `target - (field address + field size)`.
//!
//! Not read: libraries (`LIBHDR`, `0xF0`), `COMDEF`/`COMDAT` records,
//! OMF-51 and OMF-166, and overlays.

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;
use std::collections::HashMap;

const BASE: u64 = 0x1000;
const SLOT: u64 = 16;
const MAX_SEGMENT: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 64 * 1024 * 1024;

const THEADR: u8 = 0x80;
const LHEADR: u8 = 0x82;
const MODEND: u8 = 0x8a;
const MODEND32: u8 = 0x8b;
const EXTDEF: u8 = 0x8c;
const PUBDEF: u8 = 0x90;
const PUBDEF32: u8 = 0x91;
const LNAMES: u8 = 0x96;
const SEGDEF: u8 = 0x98;
const SEGDEF32: u8 = 0x99;
const GRPDEF: u8 = 0x9a;
const FIXUPP: u8 = 0x9c;
const FIXUPP32: u8 = 0x9d;
const LEDATA: u8 = 0xa0;
const LEDATA32: u8 = 0xa1;
const LIDATA: u8 = 0xa2;
const LIDATA32: u8 = 0xa3;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: OMF {what}")
}

struct Record<'a> {
    kind: u8,
    data: &'a [u8],
}

/// Split the file into records; each is `type, length (LE16), data, checksum`
/// where `length` counts the data and the checksum byte.
fn records(bytes: &[u8]) -> Result<Vec<Record<'_>>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        if at + 3 > bytes.len() {
            return Err(malformed("record header is truncated"));
        }
        let kind = bytes[at];
        let len = u16::from_le_bytes([bytes[at + 1], bytes[at + 2]]) as usize;
        if len == 0 || at + 3 + len > bytes.len() {
            return Err(malformed("record runs past the end of the file"));
        }
        out.push(Record {
            kind,
            data: &bytes[at + 3..at + 2 + len],
        });
        at += 3 + len;
        if kind == MODEND || kind == MODEND32 {
            break;
        }
    }
    Ok(out)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn left(&self) -> usize {
        self.data.len() - self.pos
    }
    fn u8(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| malformed("record is truncated"))?;
        self.pos += 1;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u32> {
        Ok(u32::from(self.u8()?) | (u32::from(self.u8()?) << 8))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(self.u16()? | (self.u16()? << 16))
    }
    fn number(&mut self, wide: bool) -> Result<u32> {
        if wide { self.u32() } else { self.u16() }
    }
    /// An OMF index: one byte, or two when the first has its top bit set.
    fn index(&mut self) -> Result<usize> {
        let first = self.u8()?;
        if first & 0x80 != 0 {
            Ok((usize::from(first & 0x7f) << 8) | usize::from(self.u8()?))
        } else {
            Ok(usize::from(first))
        }
    }
    fn string(&mut self) -> Result<String> {
        let len = usize::from(self.u8()?);
        let s = self
            .data
            .get(self.pos..self.pos + len)
            .ok_or_else(|| malformed("name runs past its record"))?;
        self.pos += len;
        Ok(String::from_utf8_lossy(s).into_owned())
    }
}

struct Segment {
    name: String,
    class: String,
    use32: bool,
    length: u64,
    base: u64,
    data: Vec<u8>,
}

struct Group {
    segments: Vec<usize>, // 0-based indexes into segments
}

/// One fixup, with the thread state resolved.
#[derive(Clone, Copy, Default)]
struct Thread {
    method: u8,
    datum: usize,
    set: bool,
}

pub struct OmfLoader;

impl OmfLoader {
    /// A strict test: the first record is a module header, the records chain
    /// exactly to a `MODEND`, every record type is one this format defines.
    pub fn looks_like(bytes: &[u8]) -> bool {
        if bytes.len() < 8 || !matches!(bytes[0], THEADR | LHEADR) {
            return false;
        }
        let mut at = 0usize;
        while at + 3 <= bytes.len() {
            let kind = bytes[at];
            let len = u16::from_le_bytes([bytes[at + 1], bytes[at + 2]]) as usize;
            if len == 0 || at + 3 + len > bytes.len() || !is_known(kind) {
                return false;
            }
            let sum = bytes[at..at + 3 + len]
                .iter()
                .fold(0u8, |acc, b| acc.wrapping_add(*b));
            // Most tools write a checksum that makes the record sum to zero;
            // some write zero.
            if sum != 0 && bytes[at + 2 + len] != 0 {
                return false;
            }
            at += 3 + len;
            if kind == MODEND || kind == MODEND32 {
                return true;
            }
        }
        false
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if !Self::looks_like(bytes) {
            return Err(err!(loader, "Not an OMF object file"));
        }
        let recs = records(bytes)?;

        let mut lnames: Vec<String> = vec![String::new()];
        let mut segments: Vec<Segment> = Vec::new();
        let mut groups: Vec<Group> = Vec::new();
        let mut externs: Vec<String> = Vec::new();
        // (name, group idx, segment idx (1-based), offset)
        let mut publics: Vec<(String, usize, usize, u64)> = Vec::new();
        let mut total = 0u64;

        // First pass: names, segments, groups, publics, externals, data.
        let mut last_data: Option<(usize, u64, usize)> = None; // seg, offset, len
        struct PendingFixups<'a> {
            data: &'a [u8],
            wide: bool,
            target: Option<(usize, u64, usize)>,
        }
        let mut fixups: Vec<PendingFixups<'_>> = Vec::new();
        let mut entry: Option<(Vec<u8>, bool)> = None;
        for rec in &recs {
            let mut r = Reader {
                data: rec.data,
                pos: 0,
            };
            match rec.kind {
                LNAMES => {
                    while r.left() > 0 {
                        lnames.push(r.string()?);
                    }
                }
                SEGDEF | SEGDEF32 => {
                    let wide = rec.kind == SEGDEF32;
                    let attr = r.u8()?;
                    let align = attr >> 5;
                    if align == 0 {
                        r.u16()?; // frame number
                        r.u8()?; // offset
                    }
                    let big = attr & 2 != 0;
                    let use32 = attr & 1 != 0;
                    let mut length = u64::from(r.number(wide)?);
                    if big && length == 0 && !wide {
                        length = 0x1_0000;
                    }
                    let name = lnames.get(r.index()?).cloned().unwrap_or_default();
                    let class = lnames.get(r.index()?).cloned().unwrap_or_default();
                    if length > MAX_SEGMENT {
                        return Err(malformed("has a segment that is too large"));
                    }
                    total += length;
                    if total > MAX_TOTAL {
                        return Err(malformed("segments are too large in total"));
                    }
                    segments.push(Segment {
                        name,
                        class,
                        use32,
                        length,
                        base: 0,
                        data: vec![0; length as usize],
                    });
                }
                GRPDEF => {
                    r.index()?; // group name
                    let mut members = Vec::new();
                    while r.left() > 0 {
                        if r.u8()? == 0xff {
                            members.push(r.index()?.saturating_sub(1));
                        }
                    }
                    groups.push(Group { segments: members });
                }
                EXTDEF => {
                    while r.left() > 0 {
                        externs.push(r.string()?);
                        r.index()?; // type
                    }
                }
                PUBDEF | PUBDEF32 => {
                    let wide = rec.kind == PUBDEF32;
                    let group = r.index()?;
                    let segment = r.index()?;
                    if group == 0 && segment == 0 {
                        r.u16()?; // base frame
                    }
                    while r.left() > 0 {
                        let name = r.string()?;
                        let offset = u64::from(r.number(wide)?);
                        r.index()?; // type
                        publics.push((name, group, segment, offset));
                    }
                }
                LEDATA | LEDATA32 => {
                    let wide = rec.kind == LEDATA32;
                    let seg = r.index()?;
                    let offset = u64::from(r.number(wide)?);
                    let body = &rec.data[r.pos..];
                    let target = segments
                        .get_mut(seg.wrapping_sub(1))
                        .ok_or_else(|| malformed("fills a segment that was not defined"))?;
                    let end = offset
                        .checked_add(body.len() as u64)
                        .filter(|end| *end <= target.length)
                        .ok_or_else(|| malformed("has data past the end of its segment"))?;
                    target.data[offset as usize..end as usize].copy_from_slice(body);
                    last_data = Some((seg - 1, offset, body.len()));
                }
                LIDATA | LIDATA32 => {
                    let wide = rec.kind == LIDATA32;
                    let seg = r.index()?;
                    let offset = u64::from(r.number(wide)?);
                    let mut expanded = Vec::new();
                    while r.left() > 0 {
                        expand_block(&mut r, wide, &mut expanded, 0)?;
                    }
                    let target = segments
                        .get_mut(seg.wrapping_sub(1))
                        .ok_or_else(|| malformed("fills a segment that was not defined"))?;
                    let end = offset
                        .checked_add(expanded.len() as u64)
                        .filter(|end| *end <= target.length)
                        .ok_or_else(|| malformed("has data past the end of its segment"))?;
                    target.data[offset as usize..end as usize].copy_from_slice(&expanded);
                    last_data = Some((seg - 1, offset, expanded.len()));
                }
                FIXUPP | FIXUPP32 => fixups.push(PendingFixups {
                    data: rec.data,
                    wide: rec.kind == FIXUPP32,
                    target: last_data,
                }),
                MODEND | MODEND32 => {
                    if rec.data.first().is_some_and(|b| b & 0x40 != 0) {
                        entry = Some((rec.data.to_vec(), rec.kind == MODEND32));
                    }
                }
                _ => {}
            }
        }
        if segments.is_empty() {
            return Err(malformed("defines no segments"));
        }

        // Layout.
        let mut cursor = BASE;
        for seg in &mut segments {
            cursor = (cursor + 15) & !15;
            seg.base = cursor;
            cursor += seg.length.max(1);
        }
        let extern_base = (cursor + 15) & !15;
        let extern_addr = |i: usize| extern_base + i as u64 * SLOT;
        let group_base = |g: usize, segs: &[Segment]| -> u64 {
            groups
                .get(g.wrapping_sub(1))
                .and_then(|grp| {
                    grp.segments
                        .iter()
                        .filter_map(|s| segs.get(*s))
                        .map(|s| s.base)
                        .min()
                })
                .unwrap_or(0)
        };

        // Fixups.
        let mut relocation_symbols: HashMap<u64, String> = HashMap::new();
        for pending in &fixups {
            let mut r = Reader {
                data: pending.data,
                pos: 0,
            };
            let mut frame_threads = [Thread::default(); 4];
            let mut target_threads = [Thread::default(); 4];
            while r.left() > 0 {
                let first = r.u8()?;
                if first & 0x80 == 0 {
                    // THREAD subrecord.
                    let is_frame = first & 0x40 != 0;
                    let method = (first >> 2) & 7;
                    let slot = usize::from(first & 3);
                    let has_datum = if is_frame {
                        method < 3
                    } else {
                        (method & 3) < 3
                    };
                    let datum = if has_datum { r.index()? } else { 0 };
                    let thread = Thread {
                        method,
                        datum,
                        set: true,
                    };
                    if is_frame {
                        frame_threads[slot] = thread;
                    } else {
                        target_threads[slot] = thread;
                    }
                    continue;
                }
                let locat = (u32::from(first) << 8) | u32::from(r.u8()?);
                let self_relative = locat & 0x4000 == 0;
                let loc_type = ((locat >> 10) & 0xf) as u8;
                let record_offset = u64::from(locat & 0x3ff);
                let fix = r.u8()?;
                let (frame_method, frame_datum) = if fix & 0x80 != 0 {
                    let t = frame_threads[usize::from((fix >> 4) & 3)];
                    if !t.set {
                        return Err(malformed("uses a frame thread that was not defined"));
                    }
                    (t.method, t.datum)
                } else {
                    let method = (fix >> 4) & 7;
                    let datum = if method < 3 { r.index()? } else { 0 };
                    (method, datum)
                };
                let (target_method, target_datum) = if fix & 0x08 != 0 {
                    let t = target_threads[usize::from(fix & 3)];
                    if !t.set {
                        return Err(malformed("uses a target thread that was not defined"));
                    }
                    (t.method & 3, t.datum)
                } else {
                    let method = fix & 3;
                    (method, r.index()?)
                };
                let displacement = if fix & 0x04 == 0 {
                    i64::from(r.number(pending.wide)? as i32)
                } else {
                    0
                };

                let Some((seg_idx, base_offset, _)) = pending.target else {
                    return Err(malformed("has a fixup before any data"));
                };
                let field_offset = base_offset + record_offset;
                let (size, kind) = match loc_type {
                    0 | 4 => (1usize, Fix::Offset),
                    1 | 5 => (2, Fix::Offset),
                    2 => (2, Fix::Base),
                    3 => (4, Fix::Pointer),
                    9 | 13 => (4, Fix::Offset),
                    11 => (6, Fix::Pointer),
                    _ => continue, // an unknown location type is left as it is
                };
                if field_offset + size as u64 > segments[seg_idx].length {
                    return Err(malformed("has a fixup past the end of its segment"));
                }
                // Target address.
                let (target_addr, extern_name) = match target_method {
                    0 => {
                        let s = segments
                            .get(target_datum.wrapping_sub(1))
                            .ok_or_else(|| malformed("targets a missing segment"))?;
                        (s.base, None)
                    }
                    1 => (group_base(target_datum, &segments), None),
                    2 => {
                        let i = target_datum
                            .checked_sub(1)
                            .filter(|i| *i < externs.len())
                            .ok_or_else(|| malformed("targets a missing external"))?;
                        (extern_addr(i), Some(externs[i].clone()))
                    }
                    _ => (0, None),
                };
                let target_addr = (target_addr as i64 + displacement) as u64;
                let location = segments[seg_idx].base + field_offset;
                let frame_base = match frame_method {
                    0 => segments
                        .get(frame_datum.wrapping_sub(1))
                        .map_or(0, |s| s.base),
                    1 => group_base(frame_datum, &segments),
                    4 => segments[seg_idx].base,
                    5 => match target_method {
                        0 => segments
                            .get(target_datum.wrapping_sub(1))
                            .map_or(0, |s| s.base),
                        1 => group_base(target_datum, &segments),
                        _ => 0,
                    },
                    _ => 0,
                };
                let flat = segments[seg_idx].use32;
                let value: i64 = match kind {
                    _ if self_relative => target_addr as i64 - (location + size as u64) as i64,
                    Fix::Offset if flat => target_addr as i64,
                    Fix::Offset => target_addr as i64 - frame_base as i64,
                    Fix::Base => (frame_base >> 4) as i64,
                    Fix::Pointer => target_addr as i64 - frame_base as i64,
                };
                let field = &mut segments[seg_idx].data
                    [field_offset as usize..field_offset as usize + size];
                // Fixups add to what the assembler left in the field.
                let mut have = 0i64;
                for (i, b) in field.iter().take(size.min(4)).enumerate() {
                    have |= i64::from(*b) << (8 * i);
                }
                let sum = have.wrapping_add(value);
                for (i, b) in field.iter_mut().take(size.min(4)).enumerate() {
                    *b = (sum >> (8 * i)) as u8;
                }
                if kind == Fix::Pointer && size > 4 {
                    // 16:32 pointer: the selector half is the frame's paragraph.
                    let sel = (frame_base >> 4) as u16;
                    field[4..6].copy_from_slice(&sel.to_le_bytes());
                } else if kind == Fix::Pointer {
                    let sel = (frame_base >> 4) as u16;
                    let low = (target_addr as i64 - frame_base as i64) as u16;
                    field[0..2].copy_from_slice(&low.to_le_bytes());
                    field[2..4].copy_from_slice(&sel.to_le_bytes());
                }
                if let Some(name) = extern_name {
                    relocation_symbols.insert(location, name);
                }
            }
        }

        // Entry point.
        let mut entry_point = 0u64;
        if let Some((data, wide)) = entry {
            let mut r = Reader {
                data: &data,
                pos: 1,
            };
            let fix = r.u8()?;
            let frame_datum = if fix & 0x80 == 0 && (fix >> 4) & 7 < 3 {
                r.index()?
            } else {
                0
            };
            let _ = frame_datum;
            let method = fix & 3;
            let datum = if fix & 0x08 == 0 { r.index()? } else { 0 };
            let disp = if fix & 0x04 == 0 {
                r.number(wide)? as i32 as i64
            } else {
                0
            };
            if method == 0 {
                if let Some(s) = segments.get(datum.wrapping_sub(1)) {
                    entry_point = (s.base as i64 + disp) as u64;
                }
            }
        }

        // Assemble the image, one section per segment, then the external slots.
        let mut image: Vec<u8> = Vec::new();
        let mut sections = Vec::new();
        for seg in &segments {
            let off = image.len() as u64;
            image.extend_from_slice(&seg.data);
            let executable = is_code(seg);
            sections.push(SectionInfo {
                name: if seg.name.is_empty() {
                    ".seg".to_string()
                } else {
                    seg.name.clone()
                },
                virtual_address: seg.base,
                virtual_size: seg.length.max(1),
                file_offset: off,
                file_size: seg.length,
                is_executable: executable,
                is_readable: true,
                is_writable: !executable,
            });
            if seg.length == 0 {
                image.push(0);
            }
        }
        if !externs.is_empty() {
            let off = image.len() as u64;
            let size = externs.len() as u64 * SLOT;
            image.resize(image.len() + size as usize, 0);
            sections.push(SectionInfo {
                name: ".extern".to_string(),
                virtual_address: extern_base,
                virtual_size: size,
                file_offset: off,
                file_size: size,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            });
        }

        let mut functions = Vec::new();
        let mut global_symbols: HashMap<u64, String> = HashMap::new();
        for (name, group, segment, offset) in &publics {
            let base = if *segment != 0 {
                segments
                    .get(segment - 1)
                    .map(|s| (s.base, is_code(s), s.name.clone()))
            } else if *group != 0 {
                Some((group_base(*group, &segments), false, String::new()))
            } else {
                None
            };
            let Some((base, code, section)) = base else {
                continue;
            };
            let address = base + offset;
            global_symbols.insert(address, name.clone());
            if code {
                functions.push(FunctionInfo {
                    name: name.clone(),
                    address,
                    size: 0,
                    is_export: true,
                    is_import: false,
                    origin: Some("omf-pubdef".to_string()),
                    kind: Some("code".to_string()),
                    source_section: Some(section),
                    external_library: None,
                    is_thunk_like: false,
                    thunk_target: None,
                });
            }
        }
        for (i, name) in externs.iter().enumerate() {
            functions.push(FunctionInfo {
                name: name.clone(),
                address: extern_addr(i),
                size: 0,
                is_export: false,
                is_import: true,
                origin: Some("omf-extdef".to_string()),
                kind: Some("undefined_external".to_string()),
                source_section: None,
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            });
        }
        functions.sort_by_key(|f| f.address);

        let any32 = segments.iter().any(|s| s.use32);
        let (language, bits, variant) = if any32 {
            ("x86:LE:32:default", 32u8, "default")
        } else {
            ("x86:LE:16:Real Mode", 16u8, "Real Mode")
        };
        if entry_point == 0 {
            entry_point = segments
                .iter()
                .find(|s| is_code(s))
                .map_or(BASE, |s| s.base);
        }
        let load_spec = BinaryLoadSpec::new("OMF", BASE, language, variant, "omf-loader");
        let architecture = ArchitectureDescriptor {
            processor: "x86".to_string(),
            endian: "little".to_string(),
            bitness: bits,
            variant: variant.to_string(),
            abi: Some("omf".to_string()),
            raw_machine: "omf86".to_string(),
        };
        LoadedBinaryBuilder::new(path, DataBuffer::Heap(image))
            .format("OMF")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(BASE)
            .entry_point(entry_point)
            .is_64bit(false)
            .add_sections(sections)
            .add_functions(functions)
            .add_global_symbols(global_symbols)
            .add_relocation_symbols(relocation_symbols)
            .build()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fix {
    Offset,
    Base,
    Pointer,
}

fn is_code(seg: &Segment) -> bool {
    let class = seg.class.to_ascii_uppercase();
    class.contains("CODE") || seg.name.to_ascii_uppercase().contains("TEXT")
}

fn is_known(kind: u8) -> bool {
    matches!(
        kind,
        0x80 | 0x82
            | 0x84
            | 0x86
            | 0x88
            | 0x8a
            | 0x8b
            | 0x8c
            | 0x8e
            | 0x90
            | 0x91
            | 0x94
            | 0x95
            | 0x96
            | 0x98
            | 0x99
            | 0x9a
            | 0x9c
            | 0x9d
            | 0xa0
            | 0xa1
            | 0xa2
            | 0xa3
            | 0xb0
            | 0xb2
            | 0xb4
            | 0xb6
            | 0xb8
            | 0xba
            | 0xbc
            | 0xc2
            | 0xc3
            | 0xc4
            | 0xc5
    )
}

/// One `LIDATA` data block: a repeat count, then either literal bytes or
/// nested blocks. Bounded in depth and in the bytes it may produce.
fn expand_block(r: &mut Reader<'_>, wide: bool, out: &mut Vec<u8>, depth: u32) -> Result<()> {
    const MAX_EXPANDED: usize = 16 * 1024 * 1024;
    if depth > 16 {
        return Err(malformed("nests iterated data too deeply"));
    }
    let repeat = r.number(wide)? as usize;
    let blocks = r.u16()? as usize;
    let mut one = Vec::new();
    if blocks == 0 {
        let len = usize::from(r.u8()?);
        let body = r
            .data
            .get(r.pos..r.pos + len)
            .ok_or_else(|| malformed("iterated data runs past its record"))?;
        one.extend_from_slice(body);
        r.pos += len;
    } else {
        for _ in 0..blocks {
            expand_block(r, wide, &mut one, depth + 1)?;
        }
    }
    let total = one
        .len()
        .checked_mul(repeat)
        .filter(|n| out.len() + n <= MAX_EXPANDED)
        .ok_or_else(|| malformed("iterated data expands too far"))?;
    out.reserve(total);
    for _ in 0..repeat {
        out.extend_from_slice(&one);
    }
    Ok(())
}
