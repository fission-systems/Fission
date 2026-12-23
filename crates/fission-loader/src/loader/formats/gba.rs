//! Nintendo Game Boy Advance (GBA) cartridge ROMs.
//!
//! A GBA ROM is a cartridge image mapped at 0x08000000. Its 0xC0-byte header
//! opens with the ARM entry branch at offset 0 and the 156-byte Nintendo logo
//! at offset 4 (offset 0xB2 is the fixed 0x96 byte); the entry point is the
//! start of the image. This loader maps the whole ROM as one read-only
//! executable `.text` section and loads it as `ARM:LE:32:v4t`.

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct GbaLoader;

const HEADER_SIZE: usize = 0xc0;
const IMAGE_BASE: u64 = 0x0800_0000;
const LOGO_OFFSET: usize = 4;
const FIXED_BYTE_OFFSET: usize = 0xb2;
const FIXED_BYTE: u8 = 0x96;

/// The 156-byte Nintendo logo at header offset 4.
const GBA_LOGO: [u8; 156] = [
    0x24, 0xff, 0xae, 0x51, 0x69, 0x9a, 0xa2, 0x21, 0x3d, 0x84, 0x82, 0x0a, 0x84, 0xe4, 0x09, 0xad,
    0x11, 0x24, 0x8b, 0x98, 0xc0, 0x81, 0x7f, 0x21, 0xa3, 0x52, 0xbe, 0x19, 0x93, 0x09, 0xce, 0x20,
    0x10, 0x46, 0x4a, 0x4a, 0xf8, 0x27, 0x31, 0xec, 0x58, 0xc7, 0xe8, 0x33, 0x82, 0xe3, 0xce, 0xbf,
    0x85, 0xf4, 0xdf, 0x94, 0xce, 0x4b, 0x09, 0xc1, 0x94, 0x56, 0x8a, 0xc0, 0x13, 0x72, 0xa7, 0xfc,
    0x9f, 0x84, 0x4d, 0x73, 0xa3, 0xca, 0x9a, 0x61, 0x58, 0x97, 0xa3, 0x27, 0xfc, 0x03, 0x98, 0x76,
    0x23, 0x1d, 0xc7, 0x61, 0x03, 0x04, 0xae, 0x56, 0xbf, 0x38, 0x84, 0x00, 0x40, 0xa7, 0x0e, 0xfd,
    0xff, 0x52, 0xfe, 0x03, 0x6f, 0x95, 0x30, 0xf1, 0x97, 0xfb, 0xc0, 0x85, 0x60, 0xd6, 0x80, 0x25,
    0xa9, 0x63, 0xbe, 0x03, 0x01, 0x4e, 0x38, 0xe2, 0xf9, 0xa2, 0x34, 0xff, 0xbb, 0x3e, 0x03, 0x44,
    0x78, 0x00, 0x90, 0xcb, 0x88, 0x11, 0x3a, 0x94, 0x65, 0xc0, 0x7c, 0x63, 0x87, 0xf0, 0x3c, 0xaf,
    0xd6, 0x25, 0xe4, 0x8b, 0x38, 0x0a, 0xac, 0x72, 0x21, 0xd4, 0xf8, 0x07,
];

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: GBA ROM {what}")
}

impl GbaLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.get(LOGO_OFFSET..LOGO_OFFSET + GBA_LOGO.len()) == Some(&GBA_LOGO[..])
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < HEADER_SIZE {
            return Err(malformed("header is truncated"));
        }
        if bytes.len() == HEADER_SIZE {
            return Err(malformed("has no bytes after its 0xc0-byte header"));
        }
        if !Self::looks_like(bytes) {
            return Err(malformed("is missing the Nintendo logo"));
        }
        if bytes[FIXED_BYTE_OFFSET] != FIXED_BYTE {
            return Err(malformed(&format!(
                "fixed header byte is 0x{:02x}, not 0x{FIXED_BYTE:02x}",
                bytes[FIXED_BYTE_OFFSET]
            )));
        }
        let size = bytes.len() as u64;
        let section = SectionInfo {
            name: ".text".to_string(),
            virtual_address: IMAGE_BASE,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        };
        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: IMAGE_BASE,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("gba-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "GBA ROM",
            IMAGE_BASE,
            "ARM:LE:32:v4t",
            "default",
            "gba-loader",
        );
        let architecture =
            ArchitectureDescriptor::new("ARM", "little", 32, "v4t", Some("gba".to_string()), "gba");
        LoadedBinaryBuilder::new(path, data)
            .format("GBA ROM")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(IMAGE_BASE)
            .entry_point(IMAGE_BASE)
            .add_section(section)
            .add_function(entry)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_gba() -> Vec<u8> {
        let mut bytes = vec![0u8; 0xc8];
        bytes[LOGO_OFFSET..LOGO_OFFSET + GBA_LOGO.len()].copy_from_slice(&GBA_LOGO);
        bytes[FIXED_BYTE_OFFSET] = FIXED_BYTE;
        bytes[0..4].copy_from_slice(&0xea00_002eu32.to_le_bytes());
        bytes[0xc0..0xc8].copy_from_slice(&[0x2a, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]);
        bytes
    }

    #[test]
    fn gba_maps_the_rom_at_08000000() {
        let binary = GbaLoader::parse(DataBuffer::Heap(synthetic_gba()), "test.gba".to_string())
            .expect("GBA loads");
        assert_eq!(binary.format, "GBA ROM");
        assert_eq!(binary.arch_spec, "ARM:LE:32:v4t");
        assert_eq!(binary.image_base, IMAGE_BASE);
        assert_eq!(binary.entry_point, IMAGE_BASE);
        assert_eq!(binary.sections.len(), 1);
        assert_eq!(binary.sections[0].virtual_size, 0xc8);
    }

    #[test]
    fn gba_refuses_a_bad_fixed_header_byte() {
        let mut bytes = synthetic_gba();
        bytes[FIXED_BYTE_OFFSET] = 0;
        let err = GbaLoader::parse(DataBuffer::Heap(bytes), "test.gba".to_string())
            .expect_err("bad fixed byte must be refused");
        assert!(format!("{err}").contains("MalformedHeader"));
    }
}
