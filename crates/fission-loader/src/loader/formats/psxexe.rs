//! Sony PlayStation 1 executables (PS-X EXE).
//!
//! A PS-X EXE is a 0x800-byte header followed by the one load module it
//! describes. The header is not mapped: `T_ADDR` (0x18) is the load address of
//! the bytes at file offset 0x800, `T_SIZE` (0x1c) is their length, and `PC0`
//! (0x10) is the entry address, which must lie inside the loaded text. The
//! image is mapped as one `.text` section and loads as `MIPS:LE:32:default`
//! (the PlayStation's little-endian R3000A). The remaining header fields hold
//! initial register/stack state for the BIOS and name no file-backed image.

use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct PsxExeLoader;

const MAGIC: &[u8; 8] = b"PS-X EXE";
const HEADER_SIZE: u64 = 0x800;
const ADDRESS_SPACE: u64 = 1u64 << 32;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: PSX EXE {what}")
}

impl PsxExeLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < HEADER_SIZE as usize {
            return Err(err!(
                loader,
                "MalformedHeader: PSX EXE is {0} bytes, shorter than its 0x{HEADER_SIZE:x}-byte header",
                bytes.len()
            ));
        }
        if !Self::looks_like(bytes) {
            return Err(malformed("is missing its magic"));
        }

        let reader = ByteReader::little(bytes);
        let pc0 = u64::from(reader.u32(0x10)?);
        let t_addr = u64::from(reader.u32(0x18)?);
        let t_size = u64::from(reader.u32(0x1c)?);
        if t_size == 0 {
            return Err(malformed("declares a zero-length text section"));
        }
        let text_end = t_addr
            .checked_add(t_size)
            .filter(|end| *end <= ADDRESS_SPACE)
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: PSX EXE text 0x{t_addr:x}..+0x{t_size:x} exceeds the 32-bit address space"
                )
            })?;
        let available = (bytes.len() as u64) - HEADER_SIZE;
        if t_size > available {
            return Err(err!(
                loader,
                "SectionOutOfBounds: PSX EXE text size 0x{t_size:x} exceeds the {available} bytes after the 0x{HEADER_SIZE:x}-byte header"
            ));
        }
        if pc0 < t_addr || pc0 >= text_end {
            return Err(err!(
                loader,
                "SectionOutOfBounds: PSX EXE entry 0x{pc0:x} lies outside text 0x{t_addr:x}..0x{text_end:x}"
            ));
        }

        let section = SectionInfo {
            name: ".text".to_string(),
            virtual_address: t_addr,
            virtual_size: t_size,
            file_offset: HEADER_SIZE,
            file_size: t_size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        };
        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: pc0,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("psxexe-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(section.name.clone()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "PSX EXE",
            t_addr,
            "MIPS:LE:32:default",
            "default",
            "psxexe-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "MIPS",
            "little",
            32,
            "default",
            Some("psx".to_string()),
            "psx",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("PSX EXE")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(t_addr)
            .entry_point(pc0)
            .add_section(section)
            .add_function(entry)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn psx_file() -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_SIZE as usize + 8];
        bytes[0..8].copy_from_slice(MAGIC);
        bytes[0x10..0x14].copy_from_slice(&0x8001_0000u32.to_le_bytes());
        bytes[0x18..0x1c].copy_from_slice(&0x8001_0000u32.to_le_bytes());
        bytes[0x1c..0x20].copy_from_slice(&8u32.to_le_bytes());
        bytes[0x800..0x808].copy_from_slice(&[0x2a, 0x00, 0x02, 0x24, 0x08, 0x00, 0xe0, 0x03]);
        bytes
    }

    #[test]
    fn psxexe_maps_text_and_entry() {
        let binary = PsxExeLoader::parse(DataBuffer::Heap(psx_file()), "test.psx".to_string())
            .expect("PSX EXE loads");
        assert_eq!(binary.format, "PSX EXE");
        assert_eq!(binary.arch_spec, "MIPS:LE:32:default");
        assert_eq!(binary.entry_point, 0x8001_0000);
        assert_eq!(binary.image_base, 0x8001_0000);
        assert_eq!(binary.sections.len(), 1);
        assert_eq!(binary.sections[0].name, ".text");
        assert_eq!(binary.sections[0].file_offset, 0x800);
        assert_eq!(binary.sections[0].virtual_size, 8);
    }

    #[test]
    fn psxexe_refuses_entry_outside_text() {
        let mut bytes = psx_file();
        bytes[0x10..0x14].copy_from_slice(&0x8001_0008u32.to_le_bytes());
        let err = PsxExeLoader::parse(DataBuffer::Heap(bytes), "test.psx".to_string())
            .expect_err("entry outside text must be refused");
        assert!(format!("{err}").contains("SectionOutOfBounds"));
    }
}
