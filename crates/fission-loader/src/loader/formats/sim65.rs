//! Images for cc65's `sim65` simulator.
//!
//! The 12-byte header is the magic `sim65`, the format version (2), the CPU
//! (0: 6502, 1: 65C02), the zero-page address of the C stack pointer, and the
//! little-endian load and reset addresses. The rest of the file is loaded at
//! the load address as one writable, executable block. The simulator's
//! paravirtual calls (`$FFF4`..`$FFF9`) are not part of the image.

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct Sim65Loader;

const MAGIC: &[u8; 5] = b"sim65";
const HEADER_SIZE: usize = 12;
const VERSION: u8 = 2;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: sim65 {what}")
}

impl Sim65Loader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() <= HEADER_SIZE {
            return Err(malformed("image is truncated"));
        }
        if !Self::looks_like(bytes) {
            return Err(malformed("is missing its magic"));
        }
        if bytes[5] != VERSION {
            return Err(err!(
                loader,
                "UnsupportedFormat: sim65 header version {} is not read",
                bytes[5]
            ));
        }
        let (processor, language) = match bytes[6] {
            0 => ("6502", "6502:LE:16:default"),
            1 => ("65C02", "65C02:LE:16:default"),
            cpu => {
                return Err(err!(
                    loader,
                    "UnsupportedFormat: sim65 CPU type {cpu} is not read"
                ));
            }
        };
        let load = u64::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        let reset = u64::from(u16::from_le_bytes([bytes[10], bytes[11]]));
        let size = (bytes.len() - HEADER_SIZE) as u64;
        if load + size > 0x1_0000 {
            return Err(err!(
                loader,
                "SectionOutOfBounds: sim65 image of {size} bytes at 0x{load:04x} passes the 64 KiB space"
            ));
        }
        if reset < load || reset >= load + size {
            return Err(err!(
                loader,
                "SectionOutOfBounds: sim65 reset address 0x{reset:04x} is outside the image"
            ));
        }
        let section = SectionInfo {
            name: ".image".to_string(),
            virtual_address: load,
            virtual_size: size,
            file_offset: HEADER_SIZE as u64,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: true,
        };
        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: reset,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("sim65-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".image".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new("sim65", load, language, "default", "sim65-loader");
        let architecture = ArchitectureDescriptor::new(
            processor,
            "little",
            16,
            "default",
            Some("sim65".to_string()),
            "sim65",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("sim65")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(load)
            .entry_point(reset)
            .add_sections(vec![section])
            .add_function(entry)
            .build()
    }
}
