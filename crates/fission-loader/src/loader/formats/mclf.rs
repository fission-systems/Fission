//! Samsung MobiCore Load Format (MCLF) trustlets and drivers.
//!
//! An MCLF image starts with a 0x48-byte header (little-endian when the magic
//! is `MCLF`, big-endian when it is `FLCM`) that describes the loaded text,
//! data and BSS. The text segment is the image from file offset 0 (header
//! included) at `text_va`; data follows it in the file at `data_va`; BSS is
//! unbacked after data. The entry is a virtual address, with bit 0 marking a
//! Thumb entry, and must lie inside `.text`. Loads as ARM (`ARM:LE:32:v7` or
//! `ARM:BE:32:v7`).

use crate::loader::reader::{ByteReader, Endian};
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct MclfLoader;

const HEADER_SIZE: u64 = 0x48;
const MIN_VERSION: u32 = 0x0002_0001;
const ADDRESS_SPACE: u64 = 1u64 << 32;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: MCLF {what}")
}

impl MclfLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.starts_with(b"MCLF") || bytes.starts_with(b"FLCM")
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < HEADER_SIZE as usize {
            return Err(malformed("header is truncated"));
        }
        let big_endian = match bytes.get(0..4) {
            Some(b"MCLF") => false,
            Some(b"FLCM") => true,
            _ => return Err(malformed("is missing its magic")),
        };
        let reader = ByteReader::new(
            bytes,
            if big_endian {
                Endian::Big
            } else {
                Endian::Little
            },
        );
        let version = reader.u32(0x04)?;
        if version < MIN_VERSION {
            return Err(malformed(&format!(
                "version 0x{version:x} is below 0x{MIN_VERSION:x}"
            )));
        }
        let text_va = u64::from(reader.u32(0x30)?);
        let text_len = u64::from(reader.u32(0x34)?);
        let data_va = u64::from(reader.u32(0x38)?);
        let data_len = u64::from(reader.u32(0x3c)?);
        let bss_len = u64::from(reader.u32(0x40)?);
        let entry = u64::from(reader.u32(0x44)?);

        if text_len == 0 {
            return Err(malformed("declares a zero-length text segment"));
        }
        if text_va == 0 || entry == 0 {
            return Err(malformed("declares a zero text address or entry"));
        }
        let file_span = text_len
            .checked_add(data_len)
            .filter(|end| *end <= bytes.len() as u64)
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: MCLF text+data size 0x{:x} exceeds the {}-byte file",
                    text_len.saturating_add(data_len),
                    bytes.len()
                )
            })?;
        let _ = file_span;
        let text_end = text_va
            .checked_add(text_len)
            .filter(|end| *end <= ADDRESS_SPACE)
            .ok_or_else(|| {
                err!(
                    loader,
                    "SectionOutOfBounds: MCLF text 0x{text_va:x}..+0x{text_len:x} exceeds the 32-bit address space"
                )
            })?;
        if data_len != 0 {
            if data_va == 0 {
                return Err(malformed("data has a size but no address"));
            }
            data_va
                .checked_add(data_len)
                .filter(|end| *end <= ADDRESS_SPACE)
                .ok_or_else(|| {
                    err!(
                        loader,
                        "SectionOutOfBounds: MCLF data 0x{data_va:x}..+0x{data_len:x} exceeds the 32-bit address space"
                    )
                })?;
        }
        let bss_va = data_va
            .checked_add(data_len)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: MCLF BSS address overflows"))?;
        if bss_len != 0 {
            if bss_va == 0 {
                return Err(malformed("BSS has a size but no address"));
            }
            bss_va
                .checked_add(bss_len)
                .filter(|end| *end <= ADDRESS_SPACE)
                .ok_or_else(|| {
                    err!(
                        loader,
                        "SectionOutOfBounds: MCLF BSS 0x{bss_va:x}..+0x{bss_len:x} exceeds the 32-bit address space"
                    )
                })?;
        }

        let thumb = entry & 1 == 1;
        let entry_address = entry & !1;
        if entry_address < text_va || entry_address >= text_end {
            return Err(err!(
                loader,
                "SectionOutOfBounds: MCLF entry 0x{entry_address:x} lies outside text 0x{text_va:x}..0x{text_end:x}"
            ));
        }

        let mut sections = vec![SectionInfo {
            name: ".text".to_string(),
            virtual_address: text_va,
            virtual_size: text_len,
            file_offset: 0,
            file_size: text_len,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }];
        if data_len != 0 {
            sections.push(SectionInfo {
                name: ".data".to_string(),
                virtual_address: data_va,
                virtual_size: data_len,
                file_offset: text_len,
                file_size: data_len,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }
        if bss_len != 0 {
            sections.push(SectionInfo {
                name: ".bss".to_string(),
                virtual_address: bss_va,
                virtual_size: bss_len,
                file_offset: 0,
                file_size: 0,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }
        let image_base = sections
            .iter()
            .map(|section| section.virtual_address)
            .min()
            .ok_or_else(|| malformed("maps no sections"))?;
        let entry_function = FunctionInfo {
            name: "entry".to_string(),
            address: entry_address,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("mclf-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let language = if big_endian {
            "ARM:BE:32:v7"
        } else {
            "ARM:LE:32:v7"
        };
        let load_spec = BinaryLoadSpec::new("MCLF", image_base, language, "default", "mclf-loader");
        let architecture = ArchitectureDescriptor::new(
            "ARM",
            if big_endian { "big" } else { "little" },
            32,
            "v7",
            Some("mobicore".to_string()),
            "mclf",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("MCLF")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(image_base)
            .entry_point(entry_address)
            .add_sections(sections)
            .add_function(entry_function)
            .low_bit_mode_starts(thumb.then_some(entry_address))
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_mclf(big_endian: bool) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x118];
        let endian = if big_endian {
            Endian::Big
        } else {
            Endian::Little
        };
        let put = |bytes: &mut [u8], at: usize, value: u32| {
            let raw = match endian {
                Endian::Big => value.to_be_bytes(),
                Endian::Little => value.to_le_bytes(),
            };
            bytes[at..at + 4].copy_from_slice(&raw);
        };
        bytes[0..4].copy_from_slice(if big_endian { b"FLCM" } else { b"MCLF" });
        put(&mut bytes, 0x04, 0x0002_0001);
        put(&mut bytes, 0x30, 0x0010_0000); // text_va
        put(&mut bytes, 0x34, 0x110); // text_len
        put(&mut bytes, 0x38, 0x0020_0000); // data_va
        put(&mut bytes, 0x3c, 8); // data_len
        put(&mut bytes, 0x40, 0x20); // bss_len
        put(&mut bytes, 0x44, 0x0010_0101); // Thumb entry
        bytes[0x100..0x104].copy_from_slice(&[0x2a, 0x20, 0x70, 0x47]);
        bytes
    }

    #[test]
    fn mclf_maps_text_data_bss_and_thumb_entry() {
        let binary = MclfLoader::parse(
            DataBuffer::Heap(synthetic_mclf(false)),
            "test.mclf".to_string(),
        )
        .expect("MCLF loads");
        assert_eq!(binary.format, "MCLF");
        assert_eq!(binary.arch_spec, "ARM:LE:32:v7");
        assert_eq!(binary.image_base, 0x0010_0000);
        assert_eq!(binary.entry_point, 0x0010_0100);
        assert!(binary.holds_low_bit_mode_code());
        assert!(binary.decodes_in_low_bit_mode(0x0010_0100));
        assert_eq!(binary.sections.len(), 3);
    }

    #[test]
    fn mclf_big_endian_header_uses_be_arm() {
        let binary = MclfLoader::parse(
            DataBuffer::Heap(synthetic_mclf(true)),
            "test.mclf".to_string(),
        )
        .expect("big-endian MCLF loads");
        assert_eq!(binary.arch_spec, "ARM:BE:32:v7");
        assert_eq!(binary.entry_point, 0x0010_0100);
    }
}
