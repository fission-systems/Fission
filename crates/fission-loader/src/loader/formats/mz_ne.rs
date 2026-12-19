//! DOS MZ executables and Win16/OS2 NE headers.
//!
//! An MZ file is a DOS header followed by one contiguous load module. The
//! header is not part of the loaded image: `e_cparhdr` gives its length in
//! 16-byte paragraphs and `e_cp`/`e_cblp` give the declared file size, which
//! bounds the load module. This loader maps the module at linear address
//! 0x10000 (load segment 0x1000), and the entry is `image_base + e_ip`.
//!
//! Only `e_cs == 0` is loaded. The `x86:LE:16:Real Mode` language derives
//! `currentCS` from the linear address (`(addr >> 4) & 0xf000`), so a flat
//! mapping represents the code segment `0x1000` and no other. A nonzero
//! `e_cs` would make the real DOS `CS` (`0x1000 + e_cs`) differ from the
//! lifted one and silently mis-target CS-relative jumps and reads, so it is
//! refused instead of guessed.
//!
//! `e_crlc`/`e_lfarlc` name a table of `(offset, segment)` words inside the
//! image. A DOS loader adds the load segment to each word; this loader applies
//! the same addition to the mapped bytes and records each target in the
//! relocation database (the table has one kind, a 16-bit segment word).
//! `e_minalloc`/`e_maxalloc` are allocation requests to DOS, not file-backed
//! image bytes, so they are not mapped. NE is still parsed and refuses with a
//! load spec error.

use crate::loader::reader::{ByteReader, Endian};
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, InferredFieldInfo,
    InferredTypeInfo, LoadedBinary, LoadedBinaryBuilder, RelocationEntry, SectionInfo,
};
use crate::prelude::*;

pub struct MzLoader;
pub struct NeLoader;

const MZ_HEADER_MIN: u64 = 0x1c;
const MZ_RELOC_SIZE: u64 = 4;
/// Paragraph this flat model loads an MZ module at (linear 0x10000).
const MZ_LOAD_SEGMENT: u16 = 0x1000;
/// `RelocationEntry::r_type` for the only MZ relocation kind: a 16-bit segment
/// word that gets the load segment added.
const MZ_RELOC_SEGMENT_WORD: u32 = 1;

#[derive(Clone, Copy, Debug)]
struct MzHeader {
    header_size: u64,
    image_size: u64,
    entry_offset: u64,
    relocation_table_offset: u64,
    relocation_count: u64,
}

impl MzLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.starts_with(b"MZ") && !NeLoader::looks_like(bytes) && !looks_like_pe(bytes)
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let header = parse_mz_header(data.as_slice())?;
        let image_base = u64::from(MZ_LOAD_SEGMENT) << 4;
        let entry_point = image_base
            .checked_add(header.entry_offset)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: MZ entry address overflows"))?;

        let mut relocations = Vec::with_capacity(header.relocation_count as usize);
        let mut data = data;
        {
            let patched = data.to_mut_vec();
            for index in 0..header.relocation_count {
                let entry_at = header
                    .relocation_table_offset
                    .checked_add(index.checked_mul(MZ_RELOC_SIZE).ok_or_else(|| {
                        err!(
                            loader,
                            "MalformedHeader: MZ relocation table offset overflows"
                        )
                    })?)
                    .ok_or_else(|| {
                        err!(
                            loader,
                            "MalformedHeader: MZ relocation table offset overflows"
                        )
                    })?;
                let entry_start = usize::try_from(entry_at)
                    .map_err(|_| err!(loader, "MalformedHeader: MZ relocation entry offset"))?;
                let entry = patched.get(entry_start..entry_start + 4).ok_or_else(|| {
                    err!(
                        loader,
                        "MalformedHeader: MZ relocation entry {index} is outside the file"
                    )
                })?;
                let offset = u64::from(u16::from_le_bytes([entry[0], entry[1]]));
                let segment = u64::from(u16::from_le_bytes([entry[2], entry[3]]));
                let target = offset
                    .checked_add(segment << 4)
                    .ok_or_else(|| err!(loader, "SectionOutOfBounds: MZ relocation overflows"))?;
                let target_end = target.checked_add(2).ok_or_else(|| {
                    err!(loader, "SectionOutOfBounds: MZ relocation target overflows")
                })?;
                if target_end > header.image_size {
                    return Err(err!(
                        loader,
                        "SectionOutOfBounds: MZ relocation {index} targets image offset 0x{target:x}, past the {}-byte image",
                        header.image_size
                    ));
                }
                let file_at = header
                    .header_size
                    .checked_add(target)
                    .and_then(|value| usize::try_from(value).ok())
                    .ok_or_else(|| {
                        err!(
                            loader,
                            "SectionOutOfBounds: MZ relocation file offset overflows"
                        )
                    })?;
                let slot = patched.get_mut(file_at..file_at + 2).ok_or_else(|| {
                    err!(
                        loader,
                        "SectionOutOfBounds: MZ relocation {index} lies outside the file"
                    )
                })?;
                let current = u16::from_le_bytes([slot[0], slot[1]]);
                let adjusted = current.wrapping_add(u16::from(MZ_LOAD_SEGMENT));
                slot.copy_from_slice(&adjusted.to_le_bytes());
                relocations.push(RelocationEntry {
                    address: image_base.checked_add(target).ok_or_else(|| {
                        err!(
                            loader,
                            "SectionOutOfBounds: MZ relocation address overflows"
                        )
                    })?,
                    r_type: MZ_RELOC_SEGMENT_WORD,
                    size: 2,
                    addend: 0,
                    symbol_name: None,
                    symbol_address: None,
                });
            }
        }

        let section = SectionInfo {
            name: "dos_image".to_string(),
            virtual_address: image_base,
            virtual_size: header.image_size,
            file_offset: header.header_size,
            file_size: header.image_size,
            is_executable: true,
            is_readable: true,
            is_writable: true,
        };
        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: entry_point,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("mz-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(section.name.clone()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "MZ",
            image_base,
            "x86:LE:16:Real Mode",
            "default",
            "mz-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "x86",
            "little",
            16,
            "Real Mode",
            Some("dos".to_string()),
            "mz",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("MZ")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(image_base)
            .entry_point(entry_point)
            .add_section(section)
            .add_function(entry)
            .add_inferred_types([dos_header_type()])
            .add_relocations(relocations)
            .build()
    }
}

/// `IMAGE_DOS_HEADER` as read from the file. The header precedes the load
/// module and is not mapped, so the type carries no metadata address.
fn dos_header_type() -> InferredTypeInfo {
    const FIELDS: [&str; 14] = [
        "e_magic",
        "e_cblp",
        "e_cp",
        "e_crlc",
        "e_cparhdr",
        "e_minalloc",
        "e_maxalloc",
        "e_ss",
        "e_sp",
        "e_csum",
        "e_ip",
        "e_cs",
        "e_lfarlc",
        "e_ovno",
    ];
    InferredTypeInfo {
        name: "IMAGE_DOS_HEADER".to_string(),
        mangled_name: String::new(),
        kind: "struct".to_string(),
        source: "mz_header".to_string(),
        fields: FIELDS
            .iter()
            .enumerate()
            .map(|(index, name)| InferredFieldInfo {
                name: (*name).to_string(),
                type_name: "WORD".to_string(),
                offset: (index * 2) as u32,
                size: 2,
            })
            .collect(),
        size: MZ_HEADER_MIN as u32,
        metadata_address: 0,
        vtables: Vec::new(),
        bases: Vec::new(),
    }
}

fn parse_mz_header(bytes: &[u8]) -> Result<MzHeader> {
    if bytes.len() < MZ_HEADER_MIN as usize {
        return Err(err!(
            loader,
            "MalformedHeader: MZ header is {0} bytes, shorter than the {MZ_HEADER_MIN}-byte DOS header",
            bytes.len()
        ));
    }
    let reader = ByteReader::little(bytes);
    let last_page_bytes = u64::from(reader.u16(0x02)?);
    let pages = u64::from(reader.u16(0x04)?);
    let relocation_count = u64::from(reader.u16(0x06)?);
    let header_paragraphs = u64::from(reader.u16(0x08)?);
    let ip = u64::from(reader.u16(0x14)?);
    let cs = u64::from(reader.u16(0x16)?);
    let relocation_table_offset = u64::from(reader.u16(0x18)?);

    if pages == 0 {
        return Err(err!(loader, "MalformedHeader: MZ declares zero pages"));
    }
    if last_page_bytes > 512 {
        return Err(err!(
            loader,
            "MalformedHeader: MZ last page size {last_page_bytes} exceeds 512"
        ));
    }
    let declared_size = (pages - 1)
        .checked_mul(512)
        .and_then(|size| {
            size.checked_add(if last_page_bytes == 0 {
                512
            } else {
                last_page_bytes
            })
        })
        .ok_or_else(|| err!(loader, "MalformedHeader: MZ declared size overflows"))?;
    let actual_size = bytes.len() as u64;
    if declared_size > actual_size {
        return Err(err!(
            loader,
            "MalformedHeader: MZ declares {declared_size} bytes but the file has {actual_size}"
        ));
    }
    let header_size = header_paragraphs
        .checked_mul(16)
        .ok_or_else(|| err!(loader, "MalformedHeader: MZ header size overflows"))?;
    if header_size < MZ_HEADER_MIN {
        return Err(err!(
            loader,
            "MalformedHeader: MZ header size 0x{header_size:x} is smaller than 0x{MZ_HEADER_MIN:x}"
        ));
    }
    if header_size >= declared_size {
        return Err(err!(
            loader,
            "MalformedHeader: MZ header ends at 0x{header_size:x}, leaving no image before 0x{declared_size:x}"
        ));
    }
    let image_size = declared_size - header_size;

    if relocation_count != 0 {
        if relocation_table_offset < MZ_HEADER_MIN {
            return Err(err!(
                loader,
                "MalformedHeader: MZ relocation table offset 0x{relocation_table_offset:x} lies inside the DOS header"
            ));
        }
        let table_end = relocation_count
            .checked_mul(MZ_RELOC_SIZE)
            .and_then(|size| relocation_table_offset.checked_add(size))
            .ok_or_else(|| {
                err!(
                    loader,
                    "MalformedHeader: MZ relocation table size overflows"
                )
            })?;
        if table_end > header_size {
            return Err(err!(
                loader,
                "MalformedHeader: MZ relocation table ends at 0x{table_end:x}, past the 0x{header_size:x}-byte header"
            ));
        }
    }

    if cs != 0 {
        return Err(err!(
            loader,
            "UnsupportedFormat: MZ entry segment e_cs=0x{cs:x} is not representable in the flat load model (only e_cs=0)"
        ));
    }
    let entry_offset = ip;
    if entry_offset >= image_size {
        return Err(err!(
            loader,
            "SectionOutOfBounds: MZ entry CS:IP offset 0x{entry_offset:x} lies outside the {image_size}-byte image"
        ));
    }

    Ok(MzHeader {
        header_size,
        image_size,
        entry_offset,
        relocation_table_offset,
        relocation_count,
    })
}

impl NeLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        has_dos_extended_header(bytes, b"NE")
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if !Self::looks_like(bytes) {
            return Err(err!(loader, "MalformedHeader: invalid NE executable"));
        }
        let _ = path;
        let reader = ByteReader::little(bytes);
        let ne_offset = reader.u32(0x3c)? as usize;
        let segment_count = reader.u16(ne_offset + 0x1c)? as usize;
        let segment_table_offset = reader.u16(ne_offset + 0x22)? as usize;
        let alignment_shift = reader.u16(ne_offset + 0x32).unwrap_or(0).min(31);
        let cs = reader.u16(ne_offset + 0x14).unwrap_or(0) as u64;
        let ip = reader.u16(ne_offset + 0x16).unwrap_or(0) as u64;
        let entry_point = cs
            .saturating_sub(1)
            .saturating_mul(0x10000)
            .saturating_add(ip);
        let segments = parse_ne_segments(
            &reader,
            ne_offset + segment_table_offset,
            segment_count,
            alignment_shift,
        )?;
        let _ = (entry_point, segments);
        Err(err!(
            loader,
            "LoadSpecNotFound: NE requires an exact load spec"
        ))
    }
}

fn parse_ne_segments(
    reader: &ByteReader<'_>,
    mut offset: usize,
    count: usize,
    alignment_shift: u16,
) -> Result<Vec<SectionInfo>> {
    let mut sections = Vec::new();
    for index in 0..count {
        let sector = reader.u16(offset)? as u64;
        let length = reader.u16(offset + 2)? as u64;
        let flags = reader.u16(offset + 4)?;
        let file_offset = sector << alignment_shift;
        let size = if length == 0 { 0x10000 } else { length };
        sections.push(SectionInfo {
            name: format!("segment_{:02}", index + 1),
            virtual_address: (index as u64) << 16,
            virtual_size: size,
            file_offset,
            file_size: size,
            is_executable: (flags & 0x0008) == 0,
            is_readable: true,
            is_writable: (flags & 0x0001) != 0,
        });
        offset += 8;
    }
    Ok(sections)
}

fn has_dos_extended_header(bytes: &[u8], signature: &[u8; 2]) -> bool {
    if bytes.len() <= 0x3f || !bytes.starts_with(b"MZ") {
        return false;
    }
    let reader = ByteReader::new(bytes, Endian::Little);
    let Ok(offset) = reader.u32(0x3c) else {
        return false;
    };
    offset
        .checked_add(2)
        .and_then(|end| bytes.get(offset as usize..end as usize))
        .is_some_and(|sig| sig == signature)
}

fn looks_like_pe(bytes: &[u8]) -> bool {
    has_dos_extended_header(bytes, b"PE")
        && bytes.get(
            ByteReader::little(bytes)
                .u32(0x3c)
                .unwrap_or(usize::MAX as u32) as usize
                + 2,
        ) == Some(&0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_mz() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x60];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x02..0x04].copy_from_slice(&0x60u16.to_le_bytes());
        bytes[0x04..0x06].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x08..0x0a].copy_from_slice(&4u16.to_le_bytes());
        bytes[0x14..0x16].copy_from_slice(&0x10u16.to_le_bytes());
        bytes[0x16..0x18].copy_from_slice(&0u16.to_le_bytes());
        bytes
    }

    #[test]
    fn mz_loader_maps_entry_and_applies_relocations() {
        let mut bytes = minimal_mz();
        bytes[0x06..0x08].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x18..0x1a].copy_from_slice(&0x1eu16.to_le_bytes());
        bytes[0x1e..0x20].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x20..0x22].copy_from_slice(&0u16.to_le_bytes());
        bytes[0x40..0x44].copy_from_slice(&[0xb8, 0x00, 0x00, 0xc3]);
        let binary =
            MzLoader::parse(DataBuffer::Heap(bytes), "test.exe".to_string()).expect("MZ loads");
        assert_eq!(binary.format, "MZ");
        assert_eq!(binary.arch_spec, "x86:LE:16:Real Mode");
        assert_eq!(binary.image_base, 0x1_0000);
        assert_eq!(binary.entry_point, 0x1_0010);
        assert_eq!(
            binary.data.as_slice()[0x41..0x43],
            [0x00, 0x10],
            "relocation word at image offset 1"
        );
        assert_eq!(binary.relocations.len(), 1);
        assert_eq!(binary.relocations[0].address, 0x1_0001);
    }

    #[test]
    fn ne_loader_detects_extended_header() {
        let mut bytes = minimal_mz();
        bytes.resize(0x100, 0);
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x82].copy_from_slice(b"NE");
        bytes[0x80 + 0x1c..0x80 + 0x1e].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x80 + 0x22..0x80 + 0x24].copy_from_slice(&0x40u16.to_le_bytes());
        bytes[0x80 + 0x32..0x80 + 0x34].copy_from_slice(&4u16.to_le_bytes());
        bytes[0xc0..0xc2].copy_from_slice(&8u16.to_le_bytes());
        bytes[0xc2..0xc4].copy_from_slice(&0x20u16.to_le_bytes());
        let err = NeLoader::parse(DataBuffer::Heap(bytes), "test.ne".to_string())
            .expect_err("NE needs an exact load spec");
        assert!(format!("{err}").contains("LoadSpecNotFound"));
    }
}
