//! Nintendo GameCube / Wii DOL executables.
//!
//! A DOL is a 0x100-byte big-endian header with no magic: 7 text section file
//! offsets, 11 data section file offsets, then the same counts of load
//! addresses and sizes, followed by the BSS address/size and the entry point.
//! Non-empty sections are mapped at their listed addresses (`text_0`.. as RX,
//! `data_0`.. as RW), a non-empty BSS as an unbacked RW `.bss`, and the entry
//! function at the header's entry point. The image loads as
//! `PowerPC:BE:32:default`. Detection requires zero header padding, at least
//! one shaped text section and a non-zero entry point, then the parser
//! enforces file and 32-bit memory bounds and that the entry lies in a text
//! section.

use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct DolLoader;

const HEADER_SIZE: usize = 0x100;
const TEXT_SECTIONS: usize = 7;
const DATA_SECTIONS: usize = 11;
const ADDRESS_SPACE: u64 = 1u64 << 32;
const TEXT_FILE_OFFSETS: usize = 0x00;
const DATA_FILE_OFFSETS: usize = 0x1c;
const TEXT_ADDRESSES: usize = 0x48;
const DATA_ADDRESSES: usize = 0x64;
const TEXT_SIZES: usize = 0x90;
const DATA_SIZES: usize = 0xac;
const BSS_ADDRESS: usize = 0xd8;
const BSS_SIZE: usize = 0xdc;
const ENTRY_POINT: usize = 0xe0;
/// Reserved to the end of the header; DOL writers leave it zero.
const PADDING: usize = 0xe4;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: DOL {what}")
}

#[derive(Clone, Debug)]
struct DolSection {
    name: String,
    file_offset: u64,
    virtual_address: u64,
    size: u64,
    executable: bool,
    writable: bool,
}

#[derive(Clone, Debug)]
struct DolHeader {
    sections: Vec<DolSection>,
    bss: Option<(u64, u64)>,
    entry: u64,
    image_base: u64,
}

fn read_sections(
    reader: &ByteReader<'_>,
    bytes_len: u64,
    count: usize,
    prefix: &str,
    offsets_base: usize,
    addresses_base: usize,
    sizes_base: usize,
    executable: bool,
    writable: bool,
) -> Result<Vec<DolSection>> {
    let mut sections = Vec::new();
    for index in 0..count {
        let offset = u64::from(reader.u32(offsets_base + index * 4)?);
        let address = u64::from(reader.u32(addresses_base + index * 4)?);
        let size = u64::from(reader.u32(sizes_base + index * 4)?);
        if offset == 0 && address == 0 && size == 0 {
            continue;
        }
        if size == 0 {
            return Err(malformed(&format!(
                "{prefix}_{index} has no size but a non-zero offset or address"
            )));
        }
        if offset < HEADER_SIZE as u64 {
            return Err(malformed(&format!(
                "{prefix}_{index} file offset 0x{offset:x} lies inside the 0x{HEADER_SIZE:x}-byte header"
            )));
        }
        if address == 0 {
            return Err(malformed(&format!("{prefix}_{index} has no load address")));
        }
        let file_end = offset.checked_add(size).ok_or_else(|| {
            err!(
                loader,
                "SectionOutOfBounds: DOL {prefix}_{index} file range overflows"
            )
        })?;
        if file_end > bytes_len {
            return Err(err!(
                loader,
                "SectionOutOfBounds: DOL {prefix}_{index} ends at file offset 0x{file_end:x}, past the 0x{bytes_len:x}-byte file"
            ));
        }
        let memory_end = address
            .checked_add(size)
            .filter(|end| *end <= ADDRESS_SPACE)
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: DOL {prefix}_{index} 0x{address:x}..+0x{size:x} exceeds the 32-bit address space"
                )
            })?;
        let _ = memory_end;
        sections.push(DolSection {
            name: format!("{prefix}_{index}"),
            file_offset: offset,
            virtual_address: address,
            size,
            executable,
            writable,
        });
    }
    Ok(sections)
}

fn parse_dol_header(bytes: &[u8]) -> Result<DolHeader> {
    if bytes.len() < HEADER_SIZE {
        return Err(malformed("header is truncated"));
    }
    let reader = ByteReader::big(bytes);
    let mut sections = read_sections(
        &reader,
        bytes.len() as u64,
        TEXT_SECTIONS,
        "text",
        TEXT_FILE_OFFSETS,
        TEXT_ADDRESSES,
        TEXT_SIZES,
        true,
        false,
    )?;
    sections.extend(read_sections(
        &reader,
        bytes.len() as u64,
        DATA_SECTIONS,
        "data",
        DATA_FILE_OFFSETS,
        DATA_ADDRESSES,
        DATA_SIZES,
        false,
        true,
    )?);
    let bss_address = u64::from(reader.u32(BSS_ADDRESS)?);
    let bss_size = u64::from(reader.u32(BSS_SIZE)?);
    let entry = u64::from(reader.u32(ENTRY_POINT)?);

    let bss = if bss_size != 0 {
        if bss_address == 0 {
            return Err(malformed("BSS has a size but no address"));
        }
        bss_address
            .checked_add(bss_size)
            .filter(|end| *end <= ADDRESS_SPACE)
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: DOL BSS 0x{bss_address:x}..+0x{bss_size:x} exceeds the 32-bit address space"
                )
            })?;
        Some((bss_address, bss_size))
    } else {
        None
    };

    let text_sections: Vec<&DolSection> = sections.iter().filter(|s| s.executable).collect();
    if text_sections.is_empty() {
        return Err(malformed("has no active text section"));
    }
    let entry_in_text = text_sections.iter().any(|section| {
        entry >= section.virtual_address
            && entry < section.virtual_address.saturating_add(section.size)
    });
    if !entry_in_text {
        return Err(err!(
            loader,
            "SectionOutOfBounds: DOL entry 0x{entry:x} lies in no text section"
        ));
    }
    let image_base = sections
        .iter()
        .map(|section| section.virtual_address)
        .chain(bss.map(|(address, _)| address))
        .min()
        .ok_or_else(|| malformed("maps no sections"))?;

    Ok(DolHeader {
        sections,
        bss,
        entry,
        image_base,
    })
}

/// A raw header-shaped check used for routing. `parse` validates the full
/// section bounds and entry; this requires the shape a DOL header has before
/// accepting the route, so arbitrary files do not fall through here.
fn looks_like_dol(bytes: &[u8]) -> bool {
    // The zero padding is what keeps text out: with no magic, the section
    // shape alone accepts nearly every file longer than the header.
    if bytes.len() < HEADER_SIZE || bytes[PADDING..HEADER_SIZE].iter().any(|byte| *byte != 0) {
        return false;
    }
    let reader = ByteReader::big(bytes);
    let mut any_text = false;
    for index in 0..TEXT_SECTIONS {
        let (Ok(offset), Ok(address), Ok(size)) = (
            reader.u32(TEXT_FILE_OFFSETS + index * 4),
            reader.u32(TEXT_ADDRESSES + index * 4),
            reader.u32(TEXT_SIZES + index * 4),
        ) else {
            return false;
        };
        if offset == 0 && address == 0 && size == 0 {
            continue;
        }
        if size == 0 || offset < HEADER_SIZE as u32 || address == 0 {
            return false;
        }
        any_text = true;
    }
    any_text && reader.u32(ENTRY_POINT).is_ok_and(|entry| entry != 0)
}

impl DolLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        looks_like_dol(bytes)
    }

    /// Whether every text section of the header lies inside the file. A file
    /// with the DOL shape that fails this is either a truncated DOL or another
    /// format: an AVR flash image begins with `JMP` vectors whose words pass
    /// as section offsets.
    pub fn text_sections_fit(bytes: &[u8]) -> bool {
        let reader = ByteReader::big(bytes);
        (0..TEXT_SECTIONS).all(|index| {
            let (Ok(offset), Ok(size)) = (
                reader.u32(TEXT_FILE_OFFSETS + index * 4),
                reader.u32(TEXT_SIZES + index * 4),
            ) else {
                return false;
            };
            u64::from(offset) + u64::from(size) <= bytes.len() as u64
        })
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let header = parse_dol_header(data.as_slice())?;
        let mut section_infos: Vec<SectionInfo> = header
            .sections
            .iter()
            .map(|section| SectionInfo {
                name: section.name.clone(),
                virtual_address: section.virtual_address,
                virtual_size: section.size,
                file_offset: section.file_offset,
                file_size: section.size,
                is_executable: section.executable,
                is_readable: true,
                is_writable: section.writable,
            })
            .collect();
        if let Some((address, size)) = header.bss {
            section_infos.push(SectionInfo {
                name: ".bss".to_string(),
                virtual_address: address,
                virtual_size: size,
                file_offset: 0,
                file_size: 0,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }
        let entry_section = header
            .sections
            .iter()
            .find(|section| {
                section.executable
                    && header.entry >= section.virtual_address
                    && header.entry < section.virtual_address.saturating_add(section.size)
            })
            .map(|section| section.name.clone());
        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: header.entry,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("dol-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: entry_section,
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "DOL",
            header.image_base,
            "PowerPC:BE:32:default",
            "default",
            "dol-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "PowerPC",
            "big",
            32,
            "default",
            Some("dol".to_string()),
            "dol",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("DOL")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(header.image_base)
            .entry_point(header.entry)
            .add_sections(section_infos)
            .add_function(entry)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_dol() -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_SIZE + 8];
        let put = |bytes: &mut [u8], at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
        };
        put(&mut bytes, TEXT_FILE_OFFSETS, 0x100);
        put(&mut bytes, TEXT_ADDRESSES, 0x8000_3100);
        put(&mut bytes, TEXT_SIZES, 8);
        put(&mut bytes, ENTRY_POINT, 0x8000_3100);
        bytes[0x100..0x108].copy_from_slice(&[0x38, 0x60, 0x00, 0x2a, 0x4e, 0x80, 0x00, 0x20]);
        bytes
    }

    #[test]
    fn dol_maps_text_and_entry() {
        let binary = DolLoader::parse(DataBuffer::Heap(synthetic_dol()), "test.dol".to_string())
            .expect("DOL loads");
        assert_eq!(binary.format, "DOL");
        assert_eq!(binary.arch_spec, "PowerPC:BE:32:default");
        assert_eq!(binary.entry_point, 0x8000_3100);
        assert_eq!(binary.image_base, 0x8000_3100);
        assert_eq!(binary.sections.len(), 1);
        assert_eq!(binary.sections[0].name, "text_0");
        assert_eq!(binary.sections[0].file_offset, 0x100);
    }

    #[test]
    fn dol_refuses_entry_outside_text() {
        let mut bytes = synthetic_dol();
        bytes[ENTRY_POINT..ENTRY_POINT + 4].copy_from_slice(&0x8000_3200u32.to_be_bytes());
        let err = DolLoader::parse(DataBuffer::Heap(bytes), "test.dol".to_string())
            .expect_err("entry outside text must be refused");
        assert!(format!("{err}").contains("SectionOutOfBounds"));
    }
}
