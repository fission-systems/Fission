//! Nintendo Game Boy cartridge ROMs.
//!
//! A Game Boy ROM starts at CPU address 0 and has a 0x150-byte header area:
//! entry at 0x100 and the 48-byte Nintendo logo at 0x104..0x134. This loader
//! maps the whole ROM as one read-only executable `.text` section at address 0
//! and loads it as `SM83:LE:16:default` with the entry at 0x100.

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct GameBoyLoader;

const HEADER_SIZE: usize = 0x150;
const ENTRY_POINT: u64 = 0x100;
const LOGO_OFFSET: usize = 0x104;

/// The 48-byte Nintendo logo at header offset 0x104.
const GB_LOGO: [u8; 48] = [
    0xce, 0xed, 0x66, 0x66, 0xcc, 0x0d, 0x00, 0x0b, 0x03, 0x73, 0x00, 0x83, 0x00, 0x0c, 0x00, 0x0d,
    0x00, 0x08, 0x11, 0x1f, 0x88, 0x89, 0x00, 0x0e, 0xdc, 0xcc, 0x6e, 0xe6, 0xdd, 0xdd, 0xd9, 0x99,
    0xbb, 0xbb, 0x67, 0x63, 0x6e, 0x0e, 0xec, 0xcc, 0xdd, 0xdc, 0x99, 0x9f, 0xbb, 0xb9, 0x33, 0x3e,
];

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: Game Boy ROM {what}")
}

impl GameBoyLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.len() >= HEADER_SIZE
            && bytes.get(LOGO_OFFSET..LOGO_OFFSET + GB_LOGO.len()) == Some(&GB_LOGO[..])
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < HEADER_SIZE {
            return Err(malformed("header is truncated"));
        }
        if !Self::looks_like(bytes) {
            return Err(malformed("is missing the Nintendo logo"));
        }
        let size = bytes.len() as u64;
        let section = SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        };
        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: ENTRY_POINT,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("gb-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec =
            BinaryLoadSpec::new("GB ROM", 0, "SM83:LE:16:default", "default", "gb-loader");
        let architecture = ArchitectureDescriptor::new(
            "SM83",
            "little",
            16,
            "default",
            Some("gb".to_string()),
            "gb",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("GB ROM")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(0)
            .entry_point(ENTRY_POINT)
            .add_section(section)
            .add_function(entry)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_gb() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x150];
        bytes[LOGO_OFFSET..LOGO_OFFSET + GB_LOGO.len()].copy_from_slice(&GB_LOGO);
        bytes[ENTRY_POINT as usize..ENTRY_POINT as usize + 3].copy_from_slice(&[0x3e, 0x2a, 0xc9]);
        bytes
    }

    #[test]
    fn gb_maps_the_rom_at_zero_with_entry_at_0100() {
        let binary = GameBoyLoader::parse(DataBuffer::Heap(synthetic_gb()), "test.gb".to_string())
            .expect("GB loads");
        assert_eq!(binary.format, "GB ROM");
        assert_eq!(binary.arch_spec, "SM83:LE:16:default");
        assert_eq!(binary.image_base, 0);
        assert_eq!(binary.entry_point, ENTRY_POINT);
        assert_eq!(binary.sections.len(), 1);
        assert_eq!(binary.sections[0].virtual_size, 0x150);
    }

    #[test]
    fn gb_refuses_a_corrupt_logo() {
        let mut bytes = synthetic_gb();
        bytes[LOGO_OFFSET] ^= 0xff;
        assert!(GameBoyLoader::parse(DataBuffer::Heap(bytes), "test.gb".to_string()).is_err());
    }
}
