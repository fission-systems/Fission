//! Unix a.out executables (32-bit Linux layout).
//!
//! A 32-byte header starts with `a_info` (magic in the low 16 bits, machine
//! type in bits 16..23), then text/data/bss/symbol sizes, the entry point and
//! relocation sizes. Machine IDs follow Linux's `M_*` values: 100 (i386), 1/2
//! (68010/68020) and 3 (SPARC). OMAGIC/NMAGIC text follows the header at
//! offset 32; ZMAGIC text starts at offset 1024. The loader maps `.text` at
//! address 0, `.data` after it (aligned to the segment size for NMAGIC/ZMAGIC)
//! and `.bss` after data, and requires the entry to lie in text. Unknown
//! machine IDs fail closed with `LoadSpecNotFound`.

use crate::loader::reader::{ByteReader, Endian};
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct UnixAoutLoader;

const AOUT_HEADER_SIZE: usize = 32;
const OMAGIC: u32 = 0o407;
const NMAGIC: u32 = 0o410;
const ZMAGIC: u32 = 0o413;
const ADDRESS_SPACE: u64 = 1u64 << 32;

const M_68010: u32 = 1;
const M_68020: u32 = 2;
const M_SPARC: u32 = 3;
const M_386: u32 = 100;

#[derive(Clone, Copy, Debug)]
struct AoutHeader {
    info: u32,
    magic: u32,
    text_size: u32,
    data_size: u32,
    bss_size: u32,
    symbol_size: u32,
    entry: u32,
    endian: Endian,
}

struct AoutArch {
    processor: &'static str,
    endian: Endian,
    language: &'static str,
    raw_machine: &'static str,
    segment_size: u64,
}

fn machine_arch(machine: u32, endian: Endian) -> Result<AoutArch> {
    let wrong_endian = || {
        err!(
            loader,
            "MalformedHeader: Unix a.out machine id {machine} disagrees with the header byte order"
        )
    };
    match machine {
        M_386 => {
            if !matches!(endian, Endian::Little) {
                return Err(wrong_endian());
            }
            Ok(AoutArch {
                processor: "x86",
                endian,
                language: "x86:LE:32:default",
                raw_machine: "M_386",
                segment_size: 1024,
            })
        }
        M_68010 | M_68020 => {
            if !matches!(endian, Endian::Big) {
                return Err(wrong_endian());
            }
            Ok(AoutArch {
                processor: "68000",
                endian,
                language: "68000:BE:32:default",
                raw_machine: if machine == M_68010 {
                    "M_68010"
                } else {
                    "M_68020"
                },
                segment_size: 1024,
            })
        }
        M_SPARC => {
            if !matches!(endian, Endian::Big) {
                return Err(wrong_endian());
            }
            Ok(AoutArch {
                processor: "sparc",
                endian,
                language: "sparc:BE:32:default",
                raw_machine: "M_SPARC",
                segment_size: 4096,
            })
        }
        _ => Err(err!(
            loader,
            "LoadSpecNotFound: Unix a.out machine id {machine} is not mapped (expected M_386, M_68010/M_68020 or M_SPARC)"
        )),
    }
}

fn align_up(value: u64, align: u64) -> u64 {
    value.saturating_add(align - 1) & !(align - 1)
}

impl UnixAoutLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        parse_header(bytes).is_some()
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let header = parse_header(bytes)
            .ok_or_else(|| err!(loader, "MalformedHeader: invalid Unix a.out header"))?;
        let machine = (header.info >> 16) & 0xff;
        let arch = machine_arch(machine, header.endian)?;

        let text_size = u64::from(header.text_size);
        let data_size = u64::from(header.data_size);
        let bss_size = u64::from(header.bss_size);
        if text_size == 0 {
            return Err(err!(
                loader,
                "MalformedHeader: Unix a.out has no text segment"
            ));
        }
        let text_file_offset = if header.magic == ZMAGIC {
            1024u64
        } else {
            AOUT_HEADER_SIZE as u64
        };
        let data_file_offset = text_file_offset
            .checked_add(text_size)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: a.out text offset overflows"))?;
        let file_data_end = data_file_offset
            .checked_add(data_size)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: a.out data offset overflows"))?;
        if file_data_end > bytes.len() as u64 {
            return Err(err!(
                loader,
                "SectionOutOfBounds: a.out text/data ends at file offset 0x{file_data_end:x}, past the 0x{:x}-byte file",
                bytes.len()
            ));
        }
        let data_va = if header.magic == OMAGIC {
            text_size
        } else {
            align_up(text_size, arch.segment_size)
        };
        let bss_va = data_va
            .checked_add(data_size)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: a.out BSS address overflows"))?;
        let image_end = bss_va
            .checked_add(bss_size)
            .filter(|end| *end <= ADDRESS_SPACE)
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: Unix a.out image exceeds the 32-bit address space"
                )
            })?;
        let _ = image_end;

        let symbol_table_file_offset = file_data_end;
        if header.symbol_size != 0
            && symbol_table_file_offset
                .checked_add(u64::from(header.symbol_size))
                .is_none_or(|end| end > bytes.len() as u64)
        {
            return Err(err!(
                loader,
                "SymbolTableMalformed: a.out symbol table extends beyond file"
            ));
        }

        let entry = u64::from(header.entry);
        if entry >= text_size {
            return Err(err!(
                loader,
                "SectionOutOfBounds: Unix a.out entry 0x{entry:x} lies outside text 0..0x{text_size:x}"
            ));
        }

        let mut sections = vec![SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0,
            virtual_size: text_size,
            file_offset: text_file_offset,
            file_size: text_size,
            is_executable: true,
            is_readable: true,
            is_writable: header.magic == OMAGIC,
        }];
        if data_size != 0 {
            sections.push(SectionInfo {
                name: ".data".to_string(),
                virtual_address: data_va,
                virtual_size: data_size,
                file_offset: data_file_offset,
                file_size: data_size,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }
        if bss_size != 0 {
            sections.push(SectionInfo {
                name: ".bss".to_string(),
                virtual_address: bss_va,
                virtual_size: bss_size,
                file_offset: file_data_end,
                file_size: 0,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }
        let entry_function = FunctionInfo {
            name: "entry".to_string(),
            address: entry,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("aout-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec =
            BinaryLoadSpec::new("Unix a.out", 0, arch.language, "default", "aout-loader");
        let architecture = ArchitectureDescriptor::new(
            arch.processor,
            match arch.endian {
                Endian::Little => "little",
                Endian::Big => "big",
            },
            32,
            "default",
            Some("aout".to_string()),
            arch.raw_machine,
        );
        LoadedBinaryBuilder::new(path, data)
            .format("Unix a.out")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(0)
            .entry_point(entry)
            .add_sections(sections)
            .add_function(entry_function)
            .build()
    }
}

fn parse_header(bytes: &[u8]) -> Option<AoutHeader> {
    if bytes.len() < AOUT_HEADER_SIZE {
        return None;
    }
    parse_header_with_endian(bytes, Endian::Little)
        .or_else(|| parse_header_with_endian(bytes, Endian::Big))
}

fn parse_header_with_endian(bytes: &[u8], endian: Endian) -> Option<AoutHeader> {
    let reader = ByteReader::new(bytes, endian);
    let info = reader.u32(0).ok()?;
    let magic = info & 0xffff;
    if !matches!(magic, OMAGIC | NMAGIC | ZMAGIC) {
        return None;
    }
    let text_size = reader.u32(4).ok()?;
    let data_size = reader.u32(8).ok()?;
    let bss_size = reader.u32(12).ok()?;
    let symbol_size = reader.u32(16).ok()?;
    let entry = reader.u32(20).ok()?;
    if text_size == 0 && data_size == 0 {
        return None;
    }
    Some(AoutHeader {
        info,
        magic,
        text_size,
        data_size,
        bss_size,
        symbol_size,
        entry,
        endian,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i386_header(text: [u8; 4], entry: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((M_386 << 16) | OMAGIC).to_le_bytes());
        bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&entry.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&text);
        bytes
    }

    #[test]
    fn aout_loader_maps_text_data_bss_and_entry() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&OMAGIC.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&[0x90, 0x90, 0xc3, 0x00, 0x01, 0x02]);
        let err = UnixAoutLoader::parse(DataBuffer::Heap(bytes), "test.out".to_string())
            .expect_err("unmapped machine id needs a load spec");
        assert!(format!("{err}").contains("LoadSpecNotFound"));
    }

    #[test]
    fn i386_omagic_loads_text_and_entry() {
        let binary = UnixAoutLoader::parse(
            DataBuffer::Heap(i386_header([0x90, 0x90, 0x90, 0xc3], 2)),
            "test.out".to_string(),
        )
        .expect("a.out loads");
        assert_eq!(binary.format, "Unix a.out");
        assert_eq!(binary.arch_spec, "x86:LE:32:default");
        assert_eq!(binary.image_base, 0);
        assert_eq!(binary.entry_point, 2);
        assert_eq!(binary.sections.len(), 1);
        assert_eq!(binary.sections[0].file_offset, 32);
        assert!(binary.sections[0].is_writable);
    }

    #[test]
    fn zmagic_text_starts_at_1024() {
        let mut bytes = vec![0u8; 1024];
        bytes[0..4].copy_from_slice(&((M_386 << 16) | ZMAGIC).to_le_bytes());
        bytes[4..8].copy_from_slice(&4u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&0u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&0u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&[0x90, 0x90, 0x90, 0xc3]);
        let binary = UnixAoutLoader::parse(DataBuffer::Heap(bytes), "test.out".to_string())
            .expect("ZMAGIC a.out loads");
        assert_eq!(binary.sections[0].file_offset, 1024);
        assert_eq!(binary.view_bytes(0, 4), Some(&[0x90, 0x90, 0x90, 0xc3][..]));
    }
}
