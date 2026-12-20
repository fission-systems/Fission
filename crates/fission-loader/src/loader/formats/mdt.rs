//! Qualcomm MDT peripheral firmware layout descriptors and their split
//! `.bNN` parts.
//!
//! An MDT image is an ELF32 program-header descriptor: its first program
//! header carries the Qualcomm layout type in `p_flags` bits 24..26, and each
//! program header describes a loadable firmware part (`.b00`, `.b01`, ...).
//! A non-split `.mdt` embeds the parts at `p_offset`; a split firmware keeps
//! the descriptor separate and stores each part in `<base>.bNN` next to the
//! file passed to the loader. The loader maps each program header as a
//! section at `p_vaddr` (permissions from the low `p_flags` bits and the
//! unbacked tail from `p_memsz - p_filesz`), translates the ELF header entry
//! from `p_paddr` to `p_vaddr`, and selects the architecture from the ELF
//! machine via the shared ELF opinion path.
//!
//! Because split parts are read from the descriptor's directory, loading a
//! split MDT depends on the path given to the loader: a descriptor supplied
//! without real sibling files fails closed with `MissingCompanionFile`.

use crate::loader::reader::{ByteReader, Endian};
use crate::loader::types::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;
use fission_core::architecture::select_elf_load_spec;
use std::path::{Path, PathBuf};

pub struct MdtLoader;

const ELF32_HEADER_SIZE: u64 = 52;
const PHDR_SIZE: usize = 32;
const ADDRESS_SPACE: u64 = 1u64 << 32;
const PT_LOAD: u32 = 1;
const TYPE_MASK: u32 = 7 << 24;
const TYPE_LAYOUT: u32 = 7 << 24;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

#[derive(Clone, Copy, Debug)]
struct MdtPhdr {
    p_type: u32,
    p_offset: u32,
    p_vaddr: u32,
    p_paddr: u32,
    p_filesz: u32,
    p_memsz: u32,
    p_flags: u32,
}

#[derive(Debug)]
struct MdtHeader {
    data_encoding: u8,
    machine: u16,
    flags: u32,
    entry: u32,
    phdrs: Vec<MdtPhdr>,
}

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: MDT {what}")
}

fn probe(bytes: &[u8]) -> Option<(Endian, u32, u16)> {
    if bytes.len() < ELF32_HEADER_SIZE as usize || !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    if bytes.get(4) != Some(&1) {
        return None;
    }
    let endian = match bytes.get(5) {
        Some(1) => Endian::Little,
        Some(2) => Endian::Big,
        _ => return None,
    };
    let reader = ByteReader::new(bytes, endian);
    let phoff = reader.u32(0x1c).ok()?;
    let phentsize = reader.u16(0x2a).ok()?;
    let phnum = reader.u16(0x2c).ok()?;
    if phentsize as usize != PHDR_SIZE || phnum == 0 {
        return None;
    }
    if phoff < ELF32_HEADER_SIZE as u32 {
        return None;
    }
    let flags_at = usize::try_from(phoff).ok()?.checked_add(0x18)?;
    let flags = reader.u32(flags_at).ok()?;
    ((flags & TYPE_MASK) == TYPE_LAYOUT).then_some((endian, phoff, phnum))
}

fn parse_header(bytes: &[u8]) -> Result<MdtHeader> {
    if bytes.len() < ELF32_HEADER_SIZE as usize {
        return Err(malformed("header is truncated"));
    }
    if !bytes.starts_with(b"\x7fELF") {
        return Err(malformed("is missing its ELF magic"));
    }
    if bytes.get(4) != Some(&1) {
        return Err(malformed("is not ELF32"));
    }
    let (endian, data_encoding) = match bytes.get(5) {
        Some(1) => (Endian::Little, 1u8),
        Some(2) => (Endian::Big, 2u8),
        _ => return Err(malformed("has an unsupported ELF byte order")),
    };
    let reader = ByteReader::new(bytes, endian);
    let machine = reader.u16(0x12)?;
    let entry = reader.u32(0x18)?;
    let phoff = reader.u32(0x1c)?;
    let flags = reader.u32(0x24)?;
    let phentsize = reader.u16(0x2a)?;
    let phnum = reader.u16(0x2c)?;

    if phentsize as usize != PHDR_SIZE {
        return Err(malformed(&format!(
            "program header entry size {phentsize} is not {PHDR_SIZE}"
        )));
    }
    if phnum == 0 {
        return Err(malformed("declares no program headers"));
    }
    if u64::from(phoff) < ELF32_HEADER_SIZE {
        return Err(malformed("program header table overlaps the ELF header"));
    }
    let table_end = u64::from(phoff)
        .checked_add(
            u64::from(phnum)
                .checked_mul(PHDR_SIZE as u64)
                .ok_or_else(|| malformed("program header table size overflows"))?,
        )
        .ok_or_else(|| malformed("program header table end overflows"))?;
    if table_end > bytes.len() as u64 {
        return Err(err!(
            loader,
            "SectionOutOfBounds: MDT program header table ends at 0x{table_end:x}, past the 0x{:x}-byte file",
            bytes.len()
        ));
    }

    let table_start = usize::try_from(phoff).map_err(|_| {
        err!(
            loader,
            "SectionOutOfBounds: MDT program header offset overflows"
        )
    })?;
    let mut phdrs = Vec::with_capacity(usize::from(phnum));
    for index in 0..usize::from(phnum) {
        let at = table_start + index * PHDR_SIZE;
        let p_type = reader.u32(at)?;
        let p_offset = reader.u32(at + 0x04)?;
        let p_vaddr = reader.u32(at + 0x08)?;
        let p_paddr = reader.u32(at + 0x0c)?;
        let p_filesz = reader.u32(at + 0x10)?;
        let p_memsz = reader.u32(at + 0x14)?;
        let p_flags = reader.u32(at + 0x18)?;
        if p_filesz > p_memsz {
            return Err(malformed(&format!(
                "program header {index} has p_filesz 0x{p_filesz:x} larger than p_memsz 0x{p_memsz:x}"
            )));
        }
        if u64::from(p_vaddr)
            .checked_add(u64::from(p_memsz))
            .is_none_or(|end| end > ADDRESS_SPACE)
        {
            return Err(err!(
                loader,
                "SectionOutOfBounds: MDT segment {index} 0x{p_vaddr:x}..+0x{p_memsz:x} exceeds the 32-bit address space"
            ));
        }
        phdrs.push(MdtPhdr {
            p_type,
            p_offset,
            p_vaddr,
            p_paddr,
            p_filesz,
            p_memsz,
            p_flags,
        });
    }
    let first = phdrs
        .first()
        .ok_or_else(|| malformed("declares no program headers"))?;
    if (first.p_flags & TYPE_MASK) != TYPE_LAYOUT {
        return Err(malformed(
            "first program header is not a Qualcomm layout segment",
        ));
    }
    Ok(MdtHeader {
        data_encoding,
        machine,
        flags,
        entry,
        phdrs,
    })
}

fn part_section_name(base_path: &str, index: usize) -> String {
    let sibling = format!("{base_path}.b{index:02}");
    Path::new(&sibling)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("part.b{index:02}"))
}

impl MdtLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        probe(bytes).is_some()
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let header = parse_header(bytes)?;
        let base_path = path.strip_suffix(".mdt").unwrap_or(path.as_str());
        let is_split = header.phdrs.iter().any(|phdr| {
            phdr.p_filesz != 0
                && u64::from(phdr.p_offset)
                    .checked_add(u64::from(phdr.p_filesz))
                    .is_none_or(|end| end > bytes.len() as u64)
        });

        let mut combined = bytes.to_vec();
        let mut sections = Vec::new();
        for (index, phdr) in header.phdrs.iter().enumerate() {
            if phdr.p_filesz == 0 && phdr.p_memsz == 0 {
                continue;
            }
            let (file_offset, file_size) = if phdr.p_filesz == 0 {
                (0, 0)
            } else if is_split {
                let sibling = PathBuf::from(format!("{base_path}.b{index:02}"));
                let part_name = sibling
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("part.b{index:02}"));
                let metadata = std::fs::metadata(&sibling).map_err(|error| {
                    err!(
                        loader,
                        "MissingCompanionFile: MDT split part {part_name} cannot be read: {error}"
                    )
                })?;
                if !metadata.is_file() {
                    return Err(err!(
                        loader,
                        "MissingCompanionFile: MDT split part {part_name} is not a regular file"
                    ));
                }
                let expected = u64::from(phdr.p_filesz);
                if metadata.len() != expected {
                    return Err(malformed(&format!(
                        "split part {part_name} is {} bytes, program header {index} expects {expected}",
                        metadata.len()
                    )));
                }
                let part_bytes = std::fs::read(&sibling).map_err(|error| {
                    err!(
                        loader,
                        "MissingCompanionFile: MDT split part {part_name} cannot be read: {error}"
                    )
                })?;
                if part_bytes.len() as u64 != expected {
                    return Err(malformed(&format!(
                        "split part {part_name} changed size while loading"
                    )));
                }
                let start = combined.len() as u64;
                combined.extend_from_slice(&part_bytes);
                (start, expected)
            } else {
                let start = usize::try_from(phdr.p_offset).map_err(|_| {
                    err!(
                        loader,
                        "SectionOutOfBounds: MDT segment {index} p_offset overflows"
                    )
                })?;
                let size = usize::try_from(phdr.p_filesz).map_err(|_| {
                    err!(
                        loader,
                        "SectionOutOfBounds: MDT segment {index} p_filesz overflows"
                    )
                })?;
                let end = start.checked_add(size).filter(|end| *end <= bytes.len());
                if end.is_none() {
                    return Err(err!(
                        loader,
                        "SectionOutOfBounds: MDT segment {index} file range 0x{:x}..+0x{:x} exceeds the 0x{:x}-byte file",
                        phdr.p_offset,
                        phdr.p_filesz,
                        bytes.len()
                    ));
                }
                (u64::from(phdr.p_offset), u64::from(phdr.p_filesz))
            };
            sections.push(SectionInfo {
                name: part_section_name(base_path, index),
                virtual_address: u64::from(phdr.p_vaddr),
                virtual_size: u64::from(phdr.p_memsz),
                file_offset,
                file_size,
                is_executable: (phdr.p_flags & PF_X) != 0,
                is_readable: (phdr.p_flags & PF_R) != 0,
                is_writable: (phdr.p_flags & PF_W) != 0,
            });
        }
        if sections.is_empty() {
            return Err(malformed("maps no program-header segments"));
        }

        let entry_raw = u64::from(header.entry);
        let mut entry_va = entry_raw;
        for phdr in &header.phdrs {
            if phdr.p_type != PT_LOAD {
                continue;
            }
            let paddr = u64::from(phdr.p_paddr);
            let memsz = u64::from(phdr.p_memsz);
            if entry_raw >= paddr && entry_raw < paddr.saturating_add(memsz) {
                entry_va = u64::from(phdr.p_vaddr) + (entry_raw - paddr);
                break;
            }
        }
        let entry_section = sections
            .iter()
            .find(|section| {
                entry_va >= section.virtual_address
                    && entry_va < section.virtual_address.saturating_add(section.virtual_size)
            })
            .map(|section| section.name.clone());

        let image_base = sections
            .iter()
            .map(|section| section.virtual_address)
            .filter(|&address| address != 0)
            .min()
            .unwrap_or(0);
        let (architecture, mut load_spec) = select_elf_load_spec(
            header.machine,
            1,
            header.data_encoding,
            header.flags,
            image_base,
        )
        .map_err(|error| err!(loader, "{error}"))?;
        load_spec.format = "MDT".to_string();
        load_spec.source = "mdt-loader".to_string();

        let mut functions = Vec::new();
        if entry_va != 0 {
            functions.push(FunctionInfo {
                name: "entry".to_string(),
                address: entry_va,
                size: 0,
                is_export: false,
                is_import: false,
                origin: Some("mdt-entry".to_string()),
                kind: Some("entry".to_string()),
                source_section: entry_section,
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            });
        }

        LoadedBinaryBuilder::new(path, DataBuffer::Heap(combined))
            .format("MDT")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(image_base)
            .entry_point(entry_va)
            .add_sections(sections)
            .add_functions(functions)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn synthetic_descriptor(embedded: bool) -> Vec<u8> {
        let data_at = 52 + PHDR_SIZE;
        let mut bytes = vec![0u8; data_at + if embedded { 8 } else { 0 }];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
        bytes[0x12..0x14].copy_from_slice(&40u16.to_le_bytes());
        put(&mut bytes, 0x14, 1);
        put(&mut bytes, 0x18, 0x1000);
        put(&mut bytes, 0x1c, 52);
        put(&mut bytes, 0x24, 0);
        bytes[0x28..0x2a].copy_from_slice(&52u16.to_le_bytes());
        bytes[0x2a..0x2c].copy_from_slice(&32u16.to_le_bytes());
        bytes[0x2c..0x2e].copy_from_slice(&1u16.to_le_bytes());
        let ph = 52;
        put(&mut bytes, ph, 1);
        put(
            &mut bytes,
            ph + 4,
            if embedded { data_at as u32 } else { 0x1000 },
        );
        put(&mut bytes, ph + 8, 0x8000);
        put(&mut bytes, ph + 12, 0x1000);
        put(&mut bytes, ph + 16, 8);
        put(&mut bytes, ph + 20, 8);
        put(&mut bytes, ph + 24, TYPE_LAYOUT | PF_R | PF_X);
        if embedded {
            bytes[data_at..data_at + 8].copy_from_slice(&[1; 8]);
        }
        bytes
    }

    #[test]
    fn probe_requires_elf32_and_a_layout_first_program_header() {
        let embedded = synthetic_descriptor(true);
        assert!(MdtLoader::looks_like(&embedded));

        let mut truncated = embedded.clone();
        truncated.truncate(20);
        assert!(!MdtLoader::looks_like(&truncated));

        let mut flags = embedded.clone();
        flags[52 + 24..52 + 28].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        assert!(!MdtLoader::looks_like(&flags));

        let mut class64 = embedded;
        class64[4] = 2;
        assert!(!MdtLoader::looks_like(&class64));
    }

    #[test]
    fn header_validates_program_header_table_bounds_and_sizes() {
        let embedded = synthetic_descriptor(true);
        let header = parse_header(&embedded).expect("header");
        assert_eq!(header.phdrs.len(), 1);

        let mut bad = embedded.clone();
        bad[0x2c..0x2e].copy_from_slice(&2u16.to_le_bytes());
        assert!(parse_header(&bad).is_err());

        let mut bad = embedded.clone();
        bad[52 + 16..52 + 20].copy_from_slice(&9u32.to_le_bytes());
        assert!(parse_header(&bad).is_err());

        let mut bad = embedded;
        bad[52 + 8..52 + 12].copy_from_slice(&0xffff_fffcu32.to_le_bytes());
        assert!(parse_header(&bad).is_err());
    }
}
