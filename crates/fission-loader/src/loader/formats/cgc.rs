//! DARPA Cyber Grand Challenge (CGC) executables.
//!
//! A CGC executable uses the 32-bit little-endian ELF header and program
//! headers with the `\x7fCGC` magic in place of ELF's. The loader reads the
//! ELF32 header and maps each `PT_LOAD` segment as a section (`.text` for
//! executable segments, `.data` for writable ones, `.rodata` otherwise) for
//! `x86:LE:32:default`; the entry must lie in an executable segment.

use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct CgcLoader;

const MAGIC: &[u8; 4] = b"\x7fCGC";
const HEADER_SIZE: u64 = 52;
const PHDR_SIZE: u64 = 32;
const ADDRESS_SPACE: u64 = 1u64 << 32;
const ET_EXEC: u16 = 2;
const EM_386: u16 = 3;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: CGC {what}")
}

struct CgcSegment {
    name: String,
    file_offset: u64,
    virtual_address: u64,
    file_size: u64,
    virtual_size: u64,
    flags: u32,
}

impl CgcLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < HEADER_SIZE as usize {
            return Err(malformed("header is truncated"));
        }
        if !Self::looks_like(bytes) {
            return Err(malformed("is missing its magic"));
        }
        if bytes[4] != 1 || bytes[5] != 1 {
            return Err(malformed("is not a 32-bit little-endian ELF-class header"));
        }
        let reader = ByteReader::little(bytes);
        let e_type = reader.u16(16)?;
        if e_type != ET_EXEC {
            return Err(malformed(&format!("e_type {e_type} is not ET_EXEC")));
        }
        let e_machine = reader.u16(18)?;
        if e_machine != EM_386 {
            return Err(malformed(&format!("e_machine {e_machine} is not EM_386")));
        }
        let entry = u64::from(reader.u32(24)?);
        let phoff = u64::from(reader.u32(28)?);
        let phentsize = u64::from(reader.u16(42)?);
        let phnum = u64::from(reader.u16(44)?);
        if phnum == 0 {
            return Err(malformed("has no program headers"));
        }
        if phentsize < PHDR_SIZE {
            return Err(malformed(&format!(
                "program header size {phentsize} is smaller than {PHDR_SIZE}"
            )));
        }
        let table_end = phnum
            .checked_mul(phentsize)
            .and_then(|size| phoff.checked_add(size))
            .filter(|end| *end <= bytes.len() as u64)
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: CGC program header table ends past the {}-byte file",
                    bytes.len()
                )
            })?;
        let _ = table_end;

        let mut segments = Vec::new();
        for index in 0..phnum {
            let at = phoff + index * phentsize;
            let at =
                usize::try_from(at).map_err(|_| malformed("program header offset overflows"))?;
            let p_type = reader.u32(at)?;
            if p_type != PT_LOAD {
                continue;
            }
            let p_offset = u64::from(reader.u32(at + 4)?);
            let p_vaddr = u64::from(reader.u32(at + 8)?);
            let p_filesz = u64::from(reader.u32(at + 16)?);
            let p_memsz = u64::from(reader.u32(at + 20)?);
            let p_flags = reader.u32(at + 24)?;
            if p_filesz > p_memsz {
                return Err(malformed(&format!(
                    "PT_LOAD {index} has file size 0x{p_filesz:x} larger than memory size 0x{p_memsz:x}"
                )));
            }
            if p_filesz == 0 && p_memsz == 0 {
                continue;
            }
            let file_end = p_offset
                .checked_add(p_filesz)
                .filter(|end| *end <= bytes.len() as u64)
                .ok_or_else(|| {
                    err!(
                        loader,
                        "SectionOutOfBounds: CGC PT_LOAD {index} file range 0x{p_offset:x}..+0x{p_filesz:x} exceeds the {}-byte file",
                        bytes.len()
                    )
                })?;
            let memory_end = p_vaddr
                .checked_add(p_memsz)
                .filter(|end| *end <= ADDRESS_SPACE)
                .ok_or_else(|| {
                    err!(
                        loader,
                        "SectionOutOfBounds: CGC PT_LOAD {index} 0x{p_vaddr:x}..+0x{p_memsz:x} exceeds the 32-bit address space"
                    )
                })?;
            let _ = (file_end, memory_end);
            let (prefix, sequence) = if p_flags & PF_X != 0 {
                (
                    ".text",
                    segments
                        .iter()
                        .filter(|s: &&CgcSegment| s.name.starts_with(".text"))
                        .count(),
                )
            } else if p_flags & PF_W != 0 {
                (
                    ".data",
                    segments
                        .iter()
                        .filter(|s: &&CgcSegment| s.name.starts_with(".data"))
                        .count(),
                )
            } else {
                (
                    ".rodata",
                    segments
                        .iter()
                        .filter(|s: &&CgcSegment| s.name.starts_with(".rodata"))
                        .count(),
                )
            };
            let name = if sequence == 0 {
                prefix.to_string()
            } else {
                format!("{prefix}_{sequence}")
            };
            segments.push(CgcSegment {
                name,
                file_offset: p_offset,
                virtual_address: p_vaddr,
                file_size: p_filesz,
                virtual_size: p_memsz,
                flags: p_flags,
            });
        }
        if segments.is_empty() {
            return Err(malformed("has no PT_LOAD segments"));
        }
        let entry_section = segments
            .iter()
            .find(|segment| {
                segment.flags & PF_X != 0
                    && entry >= segment.virtual_address
                    && entry < segment.virtual_address + segment.virtual_size
            })
            .map(|segment| segment.name.clone())
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: CGC entry 0x{entry:x} lies in no executable PT_LOAD segment"
                )
            })?;
        let image_base = segments
            .iter()
            .map(|segment| segment.virtual_address)
            .min()
            .ok_or_else(|| malformed("maps no segments"))?;
        let sections: Vec<SectionInfo> = segments
            .iter()
            .map(|segment| SectionInfo {
                name: segment.name.clone(),
                virtual_address: segment.virtual_address,
                virtual_size: segment.virtual_size,
                file_offset: segment.file_offset,
                file_size: segment.file_size,
                is_executable: segment.flags & PF_X != 0,
                is_readable: segment.flags & PF_R != 0,
                is_writable: segment.flags & PF_W != 0,
            })
            .collect();
        let entry_function = FunctionInfo {
            name: "entry".to_string(),
            address: entry,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("cgc-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(entry_section),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "CGC",
            image_base,
            "x86:LE:32:default",
            "default",
            "cgc-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "x86",
            "little",
            32,
            "default",
            Some("cgc".to_string()),
            "cgc",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("CGC")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(image_base)
            .entry_point(entry)
            .add_sections(sections)
            .add_function(entry_function)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_cgc() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x106];
        bytes[0..4].copy_from_slice(MAGIC);
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        bytes[18..20].copy_from_slice(&EM_386.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&0x0804_8000u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
        let p = 52;
        bytes[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bytes[p + 4..p + 8].copy_from_slice(&0x100u32.to_le_bytes());
        bytes[p + 8..p + 12].copy_from_slice(&0x0804_8000u32.to_le_bytes());
        bytes[p + 16..p + 20].copy_from_slice(&6u32.to_le_bytes());
        bytes[p + 20..p + 24].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[p + 24..p + 28].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        bytes[0x100..0x106].copy_from_slice(&[0xb8, 0x2a, 0, 0, 0, 0xc3]);
        bytes
    }

    #[test]
    fn cgc_maps_the_load_segment_and_entry() {
        let binary = CgcLoader::parse(DataBuffer::Heap(synthetic_cgc()), "test.cgc".to_string())
            .expect("CGC loads");
        assert_eq!(binary.format, "CGC");
        assert_eq!(binary.arch_spec, "x86:LE:32:default");
        assert_eq!(binary.image_base, 0x0804_8000);
        assert_eq!(binary.entry_point, 0x0804_8000);
        assert_eq!(binary.sections.len(), 1);
        assert_eq!(binary.sections[0].name, ".text");
        assert_eq!(binary.sections[0].file_offset, 0x100);
    }

    #[test]
    fn cgc_refuses_entry_outside_executable_segment() {
        let mut bytes = synthetic_cgc();
        bytes[24..28].copy_from_slice(&0x0900_0000u32.to_le_bytes());
        let err = CgcLoader::parse(DataBuffer::Heap(bytes), "test.cgc".to_string())
            .expect_err("entry outside executable PT_LOAD must be refused");
        assert!(format!("{err}").contains("SectionOutOfBounds"));
    }
}
