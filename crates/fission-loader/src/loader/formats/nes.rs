//! Nintendo Entertainment System iNES / NROM cartridge images.
//!
//! An iNES file starts with the 16-byte `NES\x1a` header, an optional 512-byte
//! trainer, PRG ROM and CHR ROM. This loader reads mapper 0 (NROM) only:
//! 16 KiB PRG is mapped at 0x8000 and mirrored at 0xC000; 32 KiB PRG is mapped
//! contiguously at 0x8000; CHR ROM (if present) is mapped at 0x0000 and a
//! trainer at 0x7000. The reset vector in the last PRG bytes gives the entry,
//! which must lie in PRG space. Loads as `6502:LE:16:default`; other mappers
//! are refused by number rather than bank-switching guessed.

use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct NesLoader;

const MAGIC: &[u8; 4] = b"NES\x1a";
const HEADER_SIZE: u64 = 16;
const TRAINER_SIZE: u64 = 0x200;
const PRG_BANK: u64 = 0x4000;
const CHR_BANK: u64 = 0x2000;
const PRG_BASE: u64 = 0x8000;
const TRAINER_BASE: u64 = 0x7000;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: NES {what}")
}

impl NesLoader {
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
        let reader = ByteReader::little(bytes);
        let prg_banks = u64::from(bytes[4]);
        let chr_banks = u64::from(bytes[5]);
        let flags6 = bytes[6];
        let flags7 = bytes[7];
        let mapper = (flags6 >> 4) | (flags7 & 0xf0);
        if mapper != 0 {
            return Err(err!(
                loader,
                "UnsupportedFormat: NES mapper {mapper} is not mapped (only mapper 0 NROM is read)"
            ));
        }
        if prg_banks == 0 || prg_banks > 2 {
            return Err(malformed(&format!(
                "declares {prg_banks} PRG banks (NROM needs 1 or 2)"
            )));
        }
        if chr_banks > 1 {
            return Err(malformed(&format!(
                "declares {chr_banks} CHR banks (NROM needs 0 or 1)"
            )));
        }
        let has_trainer = flags6 & 0x04 != 0;
        let trainer_size = if has_trainer { TRAINER_SIZE } else { 0 };
        let prg_offset = HEADER_SIZE + trainer_size;
        let prg_size = prg_banks * PRG_BANK;
        let chr_size = chr_banks * CHR_BANK;
        let chr_offset = prg_offset + prg_size;
        let required = chr_offset + chr_size;
        if required > bytes.len() as u64 {
            return Err(err!(
                loader,
                "SectionOutOfBounds: NES file is {0} bytes, smaller than the {required}-byte header/trainer/ROM layout",
                bytes.len()
            ));
        }
        let reset_offset = (prg_offset + prg_size - 4) as usize;
        let reset_vector = u64::from(reader.u16(reset_offset)?);
        if reset_vector < PRG_BASE {
            return Err(err!(
                loader,
                "SectionOutOfBounds: NES reset vector 0x{reset_vector:04x} does not lie in PRG space"
            ));
        }

        let mut sections = Vec::new();
        if has_trainer {
            sections.push(SectionInfo {
                name: ".trainer".to_string(),
                virtual_address: TRAINER_BASE,
                virtual_size: TRAINER_SIZE,
                file_offset: HEADER_SIZE,
                file_size: TRAINER_SIZE,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }
        let entry_section = if prg_banks == 1 {
            sections.push(SectionInfo {
                name: ".prg0".to_string(),
                virtual_address: PRG_BASE,
                virtual_size: PRG_BANK,
                file_offset: prg_offset,
                file_size: PRG_BANK,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            });
            sections.push(SectionInfo {
                name: ".prg1".to_string(),
                virtual_address: PRG_BASE + PRG_BANK,
                virtual_size: PRG_BANK,
                file_offset: prg_offset,
                file_size: PRG_BANK,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            });
            if reset_vector < PRG_BASE + PRG_BANK {
                ".prg0"
            } else {
                ".prg1"
            }
        } else {
            sections.push(SectionInfo {
                name: ".prg".to_string(),
                virtual_address: PRG_BASE,
                virtual_size: prg_size,
                file_offset: prg_offset,
                file_size: prg_size,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            });
            ".prg"
        };
        if chr_size != 0 {
            sections.push(SectionInfo {
                name: ".chr".to_string(),
                virtual_address: 0,
                virtual_size: chr_size,
                file_offset: chr_offset,
                file_size: chr_size,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            });
        }
        let image_base = sections
            .iter()
            .map(|section| section.virtual_address)
            .min()
            .ok_or_else(|| malformed("maps no sections"))?;
        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: reset_vector,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("nes-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(entry_section.to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "NES ROM",
            image_base,
            "6502:LE:16:default",
            "default",
            "nes-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "6502",
            "little",
            16,
            "default",
            Some("nes".to_string()),
            "nes",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("NES ROM")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(image_base)
            .entry_point(reset_vector)
            .add_sections(sections)
            .add_function(entry)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_nes() -> Vec<u8> {
        let mut bytes = vec![0u8; 16 + 0x4000];
        bytes[0..4].copy_from_slice(MAGIC);
        bytes[4] = 1;
        bytes[16..19].copy_from_slice(&[0xa9, 0x2a, 0x60]);
        bytes[16 + 0x3ffc..16 + 0x3ffe].copy_from_slice(&0x8000u16.to_le_bytes());
        bytes
    }

    #[test]
    fn nes_maps_nrom16k_at_8000_and_c000_with_reset_entry() {
        let binary = NesLoader::parse(DataBuffer::Heap(synthetic_nes()), "test.nes".to_string())
            .expect("NES loads");
        assert_eq!(binary.format, "NES ROM");
        assert_eq!(binary.arch_spec, "6502:LE:16:default");
        assert_eq!(binary.image_base, 0x8000);
        assert_eq!(binary.entry_point, 0x8000);
        assert_eq!(binary.sections.len(), 2);
    }

    #[test]
    fn nes_refuses_a_non_nrom_mapper() {
        let mut bytes = synthetic_nes();
        bytes[6] = 0x10; // mapper 1 (MMC1)
        let err = NesLoader::parse(DataBuffer::Heap(bytes), "test.nes".to_string())
            .expect_err("non-NROM mapper must be refused");
        assert!(format!("{err}").contains("UnsupportedFormat"));
    }
}
