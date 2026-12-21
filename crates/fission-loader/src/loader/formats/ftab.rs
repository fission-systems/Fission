//! Apple C4000 FTAB firmware containers and GNS1 baseband segment images.
//!
//! A GNS1 image starts with a table of 12-byte little-endian
//! `(size, paddr, offset)` segment entries: the first entry is a text segment
//! with a known baseband region and its `offset` is where segment bytes begin;
//! entries continue until an erased or zero entry, then the table is padded
//! with zeros. Region A segments translate to `0x10000000 + (paddr & 0xffffff)`
//! and Region B segments keep their physical address.
//!
//! An FTAB container starts with `rkosftab` at 0x20, an entry count at 0x28 and
//! 16-byte `(tag, offset, size, zero)` entries from 0x30; a `GNS1` entry holds
//! a GNS1 image whose segments give the executable entry. FTAB entries are
//! mapped as readable sections at their file offsets, with known code tags RX.
//!
//! Neither format names its instruction set, so both require the caller's
//! explicit language (`--language`) and fail closed with `LoadSpecNotFound`
//! without one.

use crate::loader::pipeline::ExplicitLanguage;
use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct Gns1Loader;
pub struct FtabLoader;

const SEGMENT_ENTRY_SIZE: u64 = 12;
const GNS1_MIN_IMAGE_SIZE: u64 = 64;
const GNS1_MAX_SEGMENTS: usize = 1000;
const FTAB_HEADER_SIZE: usize = 0x30;
const FTAB_MAGIC_OFFSET: usize = 0x20;
const FTAB_ENTRY_COUNT_OFFSET: usize = 0x28;
const FTAB_ENTRY_OFFSET: usize = 0x30;
const FTAB_ENTRY_SIZE: usize = 16;
const FTAB_MAX_ENTRIES: usize = 4096;
const REGION1_BASE: u32 = 0x1200_0000;
const REGION2_BASE: u32 = 0x1500_0000;
const REGION2_END: u32 = 0x1600_0000;
const INTERNAL_BASE: u64 = 0x1000_0000;
const ADDR_MASK: u32 = 0x00ff_ffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Region {
    Unknown,
    A,
    B,
}

#[derive(Clone, Copy, Debug)]
struct Gns1Segment {
    size: u64,
    paddr: u32,
    offset: u64,
    text: bool,
    region: Region,
}

#[derive(Clone, Copy, Debug)]
struct FtabEntry {
    tag: [u8; 4],
    offset: u64,
    size: u64,
}

fn malformed(format: &str, what: &str) -> FissionError {
    err!(loader, "MalformedHeader: {format} {what}")
}

fn region_type(paddr: u32) -> Region {
    if (REGION1_BASE..REGION2_BASE).contains(&paddr) {
        Region::A
    } else if (REGION2_BASE..REGION2_END).contains(&paddr) {
        Region::B
    } else {
        Region::Unknown
    }
}

fn translate_vaddr(paddr: u32) -> u64 {
    if region_type(paddr) == Region::A {
        INTERNAL_BASE + u64::from(paddr & ADDR_MASK)
    } else {
        u64::from(paddr)
    }
}

fn is_erased(size: u32, paddr: u32, offset: u32) -> bool {
    size == u32::MAX && paddr == u32::MAX && offset == u32::MAX
}

fn valid_segment(segment: &Gns1Segment, image_size: u64, min_offset: u64) -> bool {
    if segment.size == 0 || segment.region == Region::Unknown {
        return false;
    }
    segment.size <= image_size
        && segment.offset >= min_offset
        && segment.offset < image_size
        && segment
            .offset
            .checked_add(segment.size)
            .is_some_and(|end| end <= image_size)
}

fn read_segment(bytes: &[u8], base: u64, off: u64) -> Result<Gns1Segment> {
    let at = base
        .checked_add(off)
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| malformed("GNS1", "segment entry offset overflows"))?;
    let reader = ByteReader::little(bytes);
    let size = reader.u32(at)?;
    let paddr = reader.u32(at + 4)?;
    let offset = reader.u32(at + 8)?;
    Ok(Gns1Segment {
        size: u64::from(size),
        paddr,
        offset: u64::from(offset),
        text: paddr & ADDR_MASK == 0,
        region: region_type(paddr),
    })
}

fn zero_filled(bytes: &[u8], base: u64, start: u64, end: u64) -> bool {
    let (Ok(start), Ok(end)) = (
        usize::try_from(base.saturating_add(start)),
        usize::try_from(base.saturating_add(end)),
    ) else {
        return false;
    };
    bytes
        .get(start..end)
        .is_some_and(|slice| slice.iter().all(|&b| b == 0))
}

fn parse_segment_table(bytes: &[u8], base: u64, image_size: u64) -> Result<Vec<Gns1Segment>> {
    if image_size < GNS1_MIN_IMAGE_SIZE {
        return Err(malformed("GNS1", "image is smaller than 64 bytes"));
    }
    let file_len = bytes.len() as u64;
    if base > file_len || image_size > file_len - base {
        return Err(err!(
            loader,
            "SectionOutOfBounds: GNS1 image {base:#x}..+{image_size:#x} exceeds the file"
        ));
    }
    let first_raw = read_segment(bytes, base, 0)?;
    if !first_raw.text || first_raw.region == Region::Unknown {
        return Err(malformed(
            "GNS1",
            "first segment is not text in a known baseband region",
        ));
    }
    let data_start = first_raw.offset;
    if data_start < 0x64 || !valid_segment(&first_raw, image_size, data_start) {
        return Err(malformed(
            "GNS1",
            "first segment data start or bounds are invalid",
        ));
    }
    let mut segments = Vec::new();
    let mut off = 0u64;
    let mut terminated = false;
    while off < data_start {
        if segments.len() > GNS1_MAX_SEGMENTS {
            return Err(malformed("GNS1", "too many segments"));
        }
        if data_start - off < SEGMENT_ENTRY_SIZE {
            if !zero_filled(bytes, base, off, data_start) {
                return Err(malformed("GNS1", "segment table tail is not zero-filled"));
            }
            off = data_start;
            terminated = true;
            break;
        }
        let raw = read_segment(bytes, base, off)?;
        let next = off + SEGMENT_ENTRY_SIZE;
        if next > data_start {
            return Err(malformed("GNS1", "segment entry crosses the table end"));
        }
        off = next;
        let some_erased = is_erased(raw.size as u32, raw.paddr, raw.offset as u32);
        if some_erased {
            terminated = true;
            break;
        }
        if raw.size == 0 {
            if raw.paddr != 0 || raw.offset != 0 {
                return Err(malformed(
                    "GNS1",
                    "zero-size terminator has nonzero paddr or offset",
                ));
            }
            terminated = true;
            break;
        }
        if !valid_segment(&raw, image_size, data_start) {
            return Err(err!(
                loader,
                "SectionOutOfBounds: GNS1 segment at table offset {off:#x} is outside the image"
            ));
        }
        segments.push(raw);
    }
    if !terminated || segments.is_empty() {
        return Err(malformed("GNS1", "segment table has no terminated entries"));
    }
    if off < data_start && !zero_filled(bytes, base, off, data_start) {
        return Err(malformed(
            "GNS1",
            "segment table padding is not zero-filled",
        ));
    }
    Ok(segments)
}

fn segment_sections(segments: &[Gns1Segment], base_offset: u64) -> Vec<SectionInfo> {
    segments
        .iter()
        .enumerate()
        .map(|(idx, segment)| {
            let seg_type = if segment.text { "text" } else { "data" };
            let region = match segment.region {
                Region::A => "region_a",
                Region::B => "region_b",
                Region::Unknown => "unknown",
            };
            SectionInfo {
                name: format!("{region}_{seg_type}_{idx}"),
                virtual_address: translate_vaddr(segment.paddr),
                virtual_size: segment.size,
                file_offset: base_offset + segment.offset,
                file_size: segment.size,
                is_executable: segment.text,
                is_readable: true,
                is_writable: !segment.text,
            }
        })
        .collect()
}

fn lowest_text_entry(segments: &[Gns1Segment]) -> Option<(u64, usize)> {
    let candidates = segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.text);
    let mut best: Option<(u64, usize)> = None;
    for (idx, segment) in candidates {
        let region_rank = |r: Region| match r {
            Region::A => 0u8,
            Region::B => 1u8,
            Region::Unknown => 2u8,
        };
        let candidate = (u64::from(segment.paddr), idx);
        let better = match best {
            None => true,
            Some((best_addr, best_idx)) => {
                let best_seg = &segments[best_idx];
                (region_rank(segment.region), candidate.0)
                    < (region_rank(best_seg.region), best_addr)
            }
        };
        if better {
            best = Some(candidate);
        }
    }
    best.map(|(_, idx)| (translate_vaddr(segments[idx].paddr), idx))
}

fn segment_entry_function(address: u64, section: &str) -> FunctionInfo {
    FunctionInfo {
        name: "entry".to_string(),
        address,
        size: 0,
        is_export: false,
        is_import: false,
        origin: Some("gns1-entry".to_string()),
        kind: Some("entry".to_string()),
        source_section: Some(section.to_string()),
        external_library: None,
        is_thunk_like: false,
        thunk_target: None,
    }
}

fn load_with_language(
    format: &str,
    path: String,
    data: DataBuffer,
    sections: Vec<SectionInfo>,
    entry: Option<(u64, String)>,
    language: Option<&ExplicitLanguage>,
) -> Result<LoadedBinary> {
    let Some(language) = language else {
        return Err(err!(
            loader,
            "LoadSpecNotFound: {format} names no processor; an explicit language is required"
        ));
    };
    let image_base = sections
        .iter()
        .map(|section| section.virtual_address)
        .min()
        .unwrap_or(0);
    let compiler_spec =
        fission_core::architecture::preferred_compiler_spec_id(language.language_id.as_str())
            .unwrap_or_else(|| "default".to_string());
    let load_spec = BinaryLoadSpec::new(
        format,
        image_base,
        language.language_id.as_str(),
        compiler_spec,
        language.source.as_str(),
    );
    let architecture: ArchitectureDescriptor = language.architecture.clone();
    let mut builder = LoadedBinaryBuilder::new(path, data)
        .format(format)
        .architecture(architecture)
        .load_spec(load_spec)
        .image_base(image_base)
        .add_sections(sections);
    if let Some((address, section)) = entry {
        builder = builder
            .entry_point(address)
            .add_function(segment_entry_function(address, &section));
    }
    builder.build()
}

impl Gns1Loader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        parse_segment_table(bytes, 0, bytes.len() as u64).is_ok()
    }

    pub fn parse_with_language(
        data: DataBuffer,
        path: String,
        language: Option<&ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let segments = parse_segment_table(bytes, 0, bytes.len() as u64)?;
        let sections = segment_sections(&segments, 0);
        let entry = lowest_text_entry(&segments)
            .map(|(address, idx)| (address, sections[idx].name.clone()));
        load_with_language("GNS1", path, data, sections, entry, language)
    }
}

fn parse_ftab_entries(bytes: &[u8]) -> Result<Vec<FtabEntry>> {
    if bytes.len() < FTAB_ENTRY_OFFSET + FTAB_ENTRY_SIZE {
        return Err(malformed("FTAB", "header is truncated"));
    }
    if bytes.get(FTAB_MAGIC_OFFSET..FTAB_MAGIC_OFFSET + 8) != Some(&b"rkosftab"[..]) {
        return Err(malformed("FTAB", "is missing the rkosftab magic"));
    }
    let reader = ByteReader::little(bytes);
    let count = reader.u32(FTAB_ENTRY_COUNT_OFFSET)? as usize;
    let zero = reader.u32(FTAB_ENTRY_COUNT_OFFSET + 4)?;
    if count == 0 || count > FTAB_MAX_ENTRIES || zero != 0 {
        return Err(malformed("FTAB", "invalid entry count"));
    }
    let table_size = count
        .checked_mul(FTAB_ENTRY_SIZE)
        .ok_or_else(|| malformed("FTAB", "entry table size overflows"))?;
    if table_size > bytes.len() - FTAB_ENTRY_OFFSET {
        return Err(err!(
            loader,
            "SectionOutOfBounds: FTAB entry table extends past the file"
        ));
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let at = FTAB_ENTRY_OFFSET + index * FTAB_ENTRY_SIZE;
        let tag_slice = &bytes[at..at + 4];
        if !tag_slice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return Err(malformed("FTAB", "entry tag is not printable ASCII"));
        }
        let mut tag = [0u8; 4];
        tag.copy_from_slice(tag_slice);
        let offset = u64::from(reader.u32(at + 4)?);
        let size = u64::from(reader.u32(at + 8)?);
        let entry_zero = reader.u32(at + 12)?;
        if entry_zero != 0 {
            return Err(malformed("FTAB", "entry has a nonzero reserved word"));
        }
        if offset
            .checked_add(size)
            .is_none_or(|end| end > bytes.len() as u64)
        {
            return Err(err!(
                loader,
                "SectionOutOfBounds: FTAB entry {index} range exceeds the file"
            ));
        }
        entries.push(FtabEntry { tag, offset, size });
    }
    Ok(entries)
}

const FTAB_CODE_TAGS: &[&[u8; 4]] = &[
    b"illb", b"rkos", b"rkol", b"l1cs", b"cdpd", b"cdpu", b"sbd1", b"cdph", b"pmfw", b"apmu",
];

impl FtabLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.len() >= FTAB_ENTRY_OFFSET + FTAB_ENTRY_SIZE
            && bytes.get(FTAB_MAGIC_OFFSET..FTAB_MAGIC_OFFSET + 8) == Some(&b"rkosftab"[..])
    }

    pub fn parse_with_language(
        data: DataBuffer,
        path: String,
        language: Option<&ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let entries = parse_ftab_entries(bytes)?;
        let mut sections = vec![
            SectionInfo {
                name: ".ftab_header".to_string(),
                virtual_address: 0,
                virtual_size: FTAB_HEADER_SIZE as u64,
                file_offset: 0,
                file_size: FTAB_HEADER_SIZE as u64,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            },
            SectionInfo {
                name: ".ftab_entries".to_string(),
                virtual_address: FTAB_ENTRY_OFFSET as u64,
                virtual_size: (entries.len() * FTAB_ENTRY_SIZE) as u64,
                file_offset: FTAB_ENTRY_OFFSET as u64,
                file_size: (entries.len() * FTAB_ENTRY_SIZE) as u64,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            },
        ];
        let mut gns1_sections = Vec::new();
        let mut entry = None;
        for (idx, entry_desc) in entries.iter().enumerate() {
            let tag = String::from_utf8_lossy(&entry_desc.tag);
            let sanitized: String = tag
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let executable = FTAB_CODE_TAGS.contains(&&entry_desc.tag);
            sections.push(SectionInfo {
                name: format!(".ftab_{sanitized}_{idx}"),
                virtual_address: entry_desc.offset,
                virtual_size: entry_desc.size,
                file_offset: entry_desc.offset,
                file_size: entry_desc.size,
                is_executable: executable,
                is_readable: true,
                is_writable: false,
            });
            if &entry_desc.tag == b"GNS1" {
                if entry_desc.size == 0 {
                    return Err(malformed("FTAB", "GNS1 entry has zero size"));
                }
                let segments = parse_segment_table(bytes, entry_desc.offset, entry_desc.size)?;
                gns1_sections = segment_sections(&segments, entry_desc.offset);
                entry = lowest_text_entry(&segments)
                    .map(|(address, idx)| (address, gns1_sections[idx].name.clone()));
            }
        }
        sections.extend(gns1_sections);
        load_with_language("FTAB", path, data, sections, entry, language)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gns1_region_translation_matches_spec() {
        assert_eq!(region_type(0x1200_0000), Region::A);
        assert_eq!(region_type(0x1500_0000), Region::B);
        assert_eq!(translate_vaddr(0x1200_1234), 0x1000_1234);
        assert_eq!(translate_vaddr(0x1500_1234), 0x1500_1234);
        assert_eq!(region_type(0x1000_0000), Region::Unknown);
    }
}
