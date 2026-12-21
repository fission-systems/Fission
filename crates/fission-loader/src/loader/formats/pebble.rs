//! Pebble watch app binaries (PBLAPP process images).
//!
//! A Pebble app image is loaded at address 0 and relocated by the firmware:
//! the 0x80-byte process-info header starts with `PBLAPP\0\0`, and the
//! `app_size` field (0x0e) bounds the loaded image including the header. The
//! entry offset at 0x10 is relative to the image base and is reached in Thumb
//! state. This loader maps the file's `app_size` bytes at address 0 as one
//! `.text` section and loads it as ARM (`ARM:LE:32:v7`) with the entry marked
//! low-bit/Thumb mode. A resource pack (not an executable image) is not
//! detected here.

use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct PebbleLoader;

const MAGIC: &[u8; 8] = b"PBLAPP\0\0";
const MIN_HEADER_SIZE: u64 = 0x80;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: Pebble app {what}")
}

impl PebbleLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < MIN_HEADER_SIZE as usize {
            return Err(malformed("header is truncated"));
        }
        if !Self::looks_like(bytes) {
            return Err(malformed("is missing its magic"));
        }
        let reader = ByteReader::little(bytes);
        let app_size = u64::from(reader.u16(0x0e)?);
        if app_size < MIN_HEADER_SIZE {
            return Err(malformed(&format!(
                "declares image size 0x{app_size:x}, smaller than its 0x{MIN_HEADER_SIZE:x}-byte header"
            )));
        }
        if app_size > bytes.len() as u64 {
            return Err(err!(
                loader,
                "SectionOutOfBounds: Pebble app declares 0x{app_size:x} bytes, larger than the 0x{:x}-byte file",
                bytes.len()
            ));
        }
        let entry_offset = u64::from(reader.u32(0x10)?);
        let entry = entry_offset & !1;
        if entry < MIN_HEADER_SIZE || entry >= app_size {
            return Err(err!(
                loader,
                "SectionOutOfBounds: Pebble app entry offset 0x{entry_offset:x} (address 0x{entry:x}) lies outside the image after the header"
            ));
        }

        let section = SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0,
            virtual_size: app_size,
            file_offset: 0,
            file_size: app_size,
            is_executable: true,
            is_readable: true,
            is_writable: true,
        };
        let entry_function = FunctionInfo {
            name: "entry".to_string(),
            address: entry,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("pebble-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec =
            BinaryLoadSpec::new("Pebble App", 0, "ARM:LE:32:v7", "default", "pebble-loader");
        let architecture = ArchitectureDescriptor::new(
            "ARM",
            "little",
            32,
            "v7",
            Some("pebble".to_string()),
            "pebble",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("Pebble App")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(0)
            .entry_point(entry)
            .add_section(section)
            .add_function(entry_function)
            .low_bit_mode_starts([entry])
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_pebble() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x84];
        bytes[0..8].copy_from_slice(MAGIC);
        bytes[0x0e..0x10].copy_from_slice(&0x84u16.to_le_bytes());
        bytes[0x10..0x14].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(&[0x2a, 0x20, 0x70, 0x47]);
        bytes
    }

    #[test]
    fn pebble_maps_the_app_image_at_zero_and_marks_thumb_entry() {
        let binary = PebbleLoader::parse(
            DataBuffer::Heap(synthetic_pebble()),
            "test.pbapp".to_string(),
        )
        .expect("Pebble app loads");
        assert_eq!(binary.format, "Pebble App");
        assert_eq!(binary.arch_spec, "ARM:LE:32:v7");
        assert_eq!(binary.image_base, 0);
        assert_eq!(binary.entry_point, 0x80);
        assert!(binary.holds_low_bit_mode_code());
        assert!(binary.decodes_in_low_bit_mode(0x80));
        assert_eq!(binary.sections.len(), 1);
    }

    #[test]
    fn pebble_refuses_entry_outside_the_image() {
        let mut bytes = synthetic_pebble();
        bytes[0x10..0x14].copy_from_slice(&0x84u32.to_le_bytes());
        let err = PebbleLoader::parse(DataBuffer::Heap(bytes), "test.pbapp".to_string())
            .expect_err("entry outside image must be refused");
        assert!(format!("{err}").contains("SectionOutOfBounds"));
    }
}
