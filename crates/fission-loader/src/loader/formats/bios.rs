//! Real-mode Intel PC BIOS flash images.
//!
//! A BIOS image has no magic. The loader recognizes a last-64-KiB segment
//! whose reset vector at offset 0xFFF0 starts with a far jump (`EA`, with an
//! `F000` target segment) or a near jump (`E9`). The final 64 KiB maps at
//! 0xF0000 as `.text`, and a preceding 64 KiB (when the image is at least
//! 128 KiB) maps at 0xE0000; the entry is the x86 reset vector 0xFFFF0. Loads
//! as `x86:LE:16:Real Mode`. Other files, including MZ and DEX, are not
//! claimed by this heuristic.

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct BiosLoader;

const MIN_SIZE: u64 = 0x1_0000;
const CHUNK: u64 = 0x1_0000;
const LAST_BASE: u64 = 0xF_0000;
const PREV_BASE: u64 = 0xE_0000;
const RESET_VECTOR_OFFSET: u64 = 0xFFF0;
const RESET_VECTOR_VA: u64 = 0xF_FFF0;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: BIOS {what}")
}

fn reset_vector_file_offset(bytes: &[u8]) -> Option<u64> {
    let size = bytes.len() as u64;
    if size <= MIN_SIZE - 1 {
        return None;
    }
    if matches!(bytes.first(), Some(0xcf | 0x7f)) {
        return None;
    }
    if bytes.starts_with(b"MZ") || bytes.starts_with(b"dex") {
        return None;
    }
    let offset = size.checked_sub(CHUNK)?.checked_add(RESET_VECTOR_OFFSET)?;
    let at = usize::try_from(offset).ok()?;
    let opcode = *bytes.get(at)?;
    match opcode {
        0xea => {
            let instruction = bytes.get(at..at + 5)?;
            let segment = u16::from_le_bytes([instruction[3], instruction[4]]);
            if segment == 0xF000 {
                Some(offset)
            } else {
                None
            }
        }
        0xe9 => bytes.get(at..at + 3).map(|_| offset),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_bios(size: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; size];
        let ep = size - CHUNK as usize + RESET_VECTOR_OFFSET as usize;
        bytes[ep..ep + 5].copy_from_slice(&[0xea, 0x5b, 0xe0, 0x00, 0xf0]);
        bytes
    }

    #[test]
    fn bios_recognizes_far_and_near_reset_jumps() {
        assert_eq!(
            reset_vector_file_offset(&synthetic_bios(0x10000)),
            Some(0xfff0)
        );
        let mut near = synthetic_bios(0x10000);
        let ep = 0xfff0;
        near[ep..ep + 5].copy_from_slice(&[0xe9, 0x00, 0x00, 0, 0]);
        assert_eq!(reset_vector_file_offset(&near), Some(0xfff0));
        assert_eq!(reset_vector_file_offset(&vec![0u8; 0xffff]), None);
        let mut bad_seg = synthetic_bios(0x10000);
        bad_seg[0xfff4] = 0x00;
        assert_eq!(reset_vector_file_offset(&bad_seg), None);
        let mut mz = synthetic_bios(0x10000);
        mz[0..2].copy_from_slice(b"MZ");
        assert_eq!(reset_vector_file_offset(&mz), None);
    }
}

impl BiosLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        reset_vector_file_offset(bytes).is_some()
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        reset_vector_file_offset(bytes)
            .ok_or_else(|| malformed("is not a reset-vector BIOS image"))?;
        let size = bytes.len() as u64;
        let mut sections = Vec::new();
        if size >= MIN_SIZE * 2 {
            sections.push(SectionInfo {
                name: ".bios_e000".to_string(),
                virtual_address: PREV_BASE,
                virtual_size: CHUNK,
                file_offset: size - MIN_SIZE * 2,
                file_size: CHUNK,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            });
        }
        sections.push(SectionInfo {
            name: ".text".to_string(),
            virtual_address: LAST_BASE,
            virtual_size: CHUNK,
            file_offset: size - MIN_SIZE,
            file_size: CHUNK,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        });
        let image_base = sections
            .iter()
            .map(|section| section.virtual_address)
            .min()
            .ok_or_else(|| malformed("maps no sections"))?;
        let entry_function = FunctionInfo {
            name: "entry".to_string(),
            address: RESET_VECTOR_VA,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("bios-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "BIOS",
            image_base,
            "x86:LE:16:Real Mode",
            "default",
            "bios-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "x86",
            "little",
            16,
            "Real Mode",
            Some("bios".to_string()),
            "bios",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("BIOS")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(image_base)
            .entry_point(RESET_VECTOR_VA)
            .add_sections(sections)
            .add_function(entry_function)
            .build()
    }
}
