//! Atmel AVR MCU flash images.
//!
//! An AVR program image begins with its interrupt vector table: the reset
//! vector at offset 0 and the following vectors are `RJMP` (2-byte) or `JMP`
//! (4-byte) instructions. Detection requires the first four vectors to decode
//! as jump instructions with in-image targets; the first vector's byte address
//! is the entry. The image maps at address 0 as one RX `.text` section and
//! loads as `avr8:LE:16:default` (flash is byte-addressed here, following the
//! AVR toolchain's byte-address targets).

use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct AvrLoader;

const MIN_FILE_SIZE: usize = 32;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: AVR {what}")
}

/// Decode one `RJMP` or `JMP` at `offset`, returning `(size, byte target)`.
fn decode_jump(bytes: &[u8], offset: usize) -> Option<(usize, u64)> {
    let word = u16::from_le_bytes([*bytes.get(offset)?, *bytes.get(offset + 1)?]);
    if word & 0xf000 == 0xc000 {
        let raw = word & 0x0fff;
        let k = if raw & 0x0800 != 0 {
            i64::from(raw) - 0x1000
        } else {
            i64::from(raw)
        };
        let dest = i64::try_from(offset).ok()? + 2 + 2 * k;
        if dest < 0 {
            return None;
        }
        return Some((2, dest as u64));
    }
    if word & 0xfe0e == 0x940c {
        let word1 = u16::from_le_bytes([*bytes.get(offset + 2)?, *bytes.get(offset + 3)?]);
        let k =
            (u32::from(word & 0x01f0) << 13) | (u32::from(word & 0x0001) << 16) | u32::from(word1);
        return Some((4, u64::from(k) * 2));
    }
    None
}

fn parse_vector_table(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < MIN_FILE_SIZE {
        return None;
    }
    let len = bytes.len() as u64;
    let mut pos = 0usize;
    let mut entry = None;
    for vector in 0..4 {
        let (size, dest) = decode_jump(bytes, pos)?;
        if dest >= len || dest & 1 != 0 {
            return None;
        }
        if vector == 0 {
            if dest == 0 {
                return None;
            }
            entry = Some(dest);
        }
        pos += size;
    }
    entry
}

impl AvrLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        parse_vector_table(bytes).is_some()
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < MIN_FILE_SIZE {
            return Err(malformed(
                "image is shorter than the 32-byte vector table check",
            ));
        }
        let entry = parse_vector_table(bytes)
            .ok_or_else(|| malformed("does not start with four valid RJMP/JMP vectors"))?;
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
        let entry_function = FunctionInfo {
            name: "entry".to_string(),
            address: entry,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("avr-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec =
            BinaryLoadSpec::new("AVR ROM", 0, "avr8:LE:16:default", "gcc", "avr-loader");
        let architecture = ArchitectureDescriptor::new(
            "avr8",
            "little",
            16,
            "default",
            Some("avr".to_string()),
            "avr8",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("AVR ROM")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(0)
            .entry_point(entry)
            .add_section(section)
            .add_function(entry_function)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rjmp_word(from: usize, to: usize) -> [u8; 2] {
        let k = ((to as i64 - (from as i64 + 2)) / 2) as i32;
        (((k as u16) & 0x0fff) | 0xc000).to_le_bytes()
    }

    fn synthetic_avr() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x40];
        let targets = [0x20usize, 0x30, 0x34, 0x38];
        let mut at = 0usize;
        for target in targets {
            bytes[at..at + 2].copy_from_slice(&rjmp_word(at, target));
            at += 2;
        }
        bytes[0x20..0x24].copy_from_slice(&[0x0a, 0xe2, 0x08, 0x95]); // ldi r16, 42; ret
        bytes
    }

    #[test]
    fn avr_decodes_rjmp_and_jmp_vectors() {
        assert_eq!(decode_jump(&[0x0f, 0xc0], 0), Some((2, 0x20)));
        // jmp 0x100 -> word 0 = 0x940c, word 1 = 0x0080
        assert_eq!(decode_jump(&[0x0c, 0x94, 0x80, 0x00], 0), Some((4, 0x100)));
    }

    #[test]
    fn avr_maps_image_and_entries_at_reset_target() {
        let binary = AvrLoader::parse(DataBuffer::Heap(synthetic_avr()), "test.avr".to_string())
            .expect("AVR loads");
        assert_eq!(binary.format, "AVR ROM");
        assert_eq!(binary.arch_spec, "avr8:LE:16:default");
        assert_eq!(binary.image_base, 0);
        assert_eq!(binary.entry_point, 0x20);
        assert_eq!(binary.sections.len(), 1);
    }
}
