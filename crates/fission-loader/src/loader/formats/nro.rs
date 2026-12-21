//! Nintendo Switch homebrew NRO0 executables.
//!
//! An NRO is a position-independent Switch executable: a 0x10-byte NroStart
//! (entry branch + MOD0 offset), a 0x70-byte NroHeader starting at 0x10 with
//! magic `NRO0`, then text/rodata/data segments at image offsets. The ABI
//! enters at image base + 0, which is the branch instruction at file offset 0
//! when the text segment covers the header (`text_off == 0`, the libnx /
//! switch-tools layout). This loader maps that layout at linear base
//! 0x08000000 as `AARCH64:LE:64:v8A`: `.text` (RX), `.rodata` (R), `.data`
//! (RW), and an unbacked `.bss` (RW) after `.data`.
//!
//! Other text offsets are refused rather than guessing where the ABI entry
//! lands; the file's trailing assets past the declared image size are ignored.

use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct NroLoader;

const HEADER_SIZE: u64 = 0x80;
const MAGIC: &[u8; 4] = b"NRO0";
const MAGIC_OFFSET: usize = 0x10;
/// Position-independent NROs have no preferred base; this flat model uses the
/// common homebrew code base so the ABI entry at offset 0 is a non-zero VA.
const NRO_IMAGE_BASE: u64 = 0x0800_0000;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: NRO {what}")
}

fn check_segment(name: &str, offset: u64, size: u64, declared_size: u64) -> Result<(u64, u64)> {
    let end = offset
        .checked_add(size)
        .filter(|end| *end <= declared_size)
        .ok_or_else(|| {
            err!(
                loader,
                "SectionOutOfBounds: NRO {name} segment 0x{offset:x}..+0x{size:x} exceeds the declared image size 0x{declared_size:x}"
            )
        })?;
    Ok((offset, end))
}

fn check_disjoint(mut ranges: Vec<(&str, u64, u64)>) -> Result<()> {
    ranges.retain(|(_, start, end)| end > start);
    ranges.sort_unstable_by_key(|(_, start, _)| *start);
    for pair in ranges.windows(2) {
        let (first_name, _, first_end) = pair[0];
        let (second_name, second_start, _) = pair[1];
        if second_start < first_end {
            return Err(malformed(&format!("{second_name} overlaps {first_name}")));
        }
    }
    Ok(())
}

impl NroLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        bytes.get(MAGIC_OFFSET..MAGIC_OFFSET + MAGIC.len()) == Some(&MAGIC[..])
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        if bytes.len() < HEADER_SIZE as usize {
            return Err(malformed("header is truncated"));
        }
        if !Self::looks_like(bytes) {
            return Err(malformed("is missing its NRO0 magic"));
        }
        let reader = ByteReader::little(bytes);
        let version = reader.u32(0x14)?;
        if version > 1 {
            return Err(malformed(&format!(
                "declares unsupported header version {version}"
            )));
        }
        let declared_size = u64::from(reader.u32(0x18)?);
        if declared_size < HEADER_SIZE {
            return Err(malformed(&format!(
                "declares image size 0x{declared_size:x}, smaller than its 0x{HEADER_SIZE:x}-byte header"
            )));
        }
        if declared_size > bytes.len() as u64 {
            return Err(err!(
                loader,
                "SectionOutOfBounds: NRO declares image size 0x{declared_size:x}, larger than the 0x{:x}-byte file",
                bytes.len()
            ));
        }
        let text_offset = u64::from(reader.u32(0x20)?);
        let text_size = u64::from(reader.u32(0x24)?);
        let ro_offset = u64::from(reader.u32(0x28)?);
        let ro_size = u64::from(reader.u32(0x2c)?);
        let data_offset = u64::from(reader.u32(0x30)?);
        let data_size = u64::from(reader.u32(0x34)?);
        let bss_size = u64::from(reader.u32(0x38)?);

        if text_offset != 0 {
            return Err(err!(
                loader,
                "UnsupportedFormat: NRO text segment starts at file offset 0x{text_offset:x}; only the offset-0 ABI image layout is read"
            ));
        }
        if text_size == 0 {
            return Err(malformed("declares a zero-length text segment"));
        }
        let (text_start, text_end) = check_segment("text", text_offset, text_size, declared_size)?;
        let (ro_start, ro_end) = check_segment("rodata", ro_offset, ro_size, declared_size)?;
        let (data_start, data_end) = check_segment("data", data_offset, data_size, declared_size)?;
        check_disjoint(vec![
            ("text", text_start, text_end),
            ("rodata", ro_start, ro_end),
            ("data", data_start, data_end),
        ])?;

        let bss_start = data_end;
        let bss_end = bss_start
            .checked_add(bss_size)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: NRO BSS range overflows"))?;
        let _ = bss_end;

        let mut sections = vec![SectionInfo {
            name: ".text".to_string(),
            virtual_address: NRO_IMAGE_BASE,
            virtual_size: text_size,
            file_offset: text_start,
            file_size: text_size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }];
        if ro_size != 0 {
            sections.push(SectionInfo {
                name: ".rodata".to_string(),
                virtual_address: NRO_IMAGE_BASE.checked_add(ro_start).ok_or_else(|| {
                    err!(loader, "SectionOutOfBounds: NRO rodata address overflows")
                })?,
                virtual_size: ro_size,
                file_offset: ro_start,
                file_size: ro_size,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            });
        }
        if data_size != 0 {
            sections.push(SectionInfo {
                name: ".data".to_string(),
                virtual_address: NRO_IMAGE_BASE.checked_add(data_start).ok_or_else(|| {
                    err!(loader, "SectionOutOfBounds: NRO data address overflows")
                })?,
                virtual_size: data_size,
                file_offset: data_start,
                file_size: data_size,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }
        if bss_size != 0 {
            sections.push(SectionInfo {
                name: ".bss".to_string(),
                virtual_address: NRO_IMAGE_BASE
                    .checked_add(bss_start)
                    .ok_or_else(|| err!(loader, "SectionOutOfBounds: NRO BSS address overflows"))?,
                virtual_size: bss_size,
                file_offset: 0,
                file_size: 0,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            });
        }

        let entry = FunctionInfo {
            name: "entry".to_string(),
            address: NRO_IMAGE_BASE,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("nro-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "NRO",
            NRO_IMAGE_BASE,
            "AARCH64:LE:64:v8A",
            "default",
            "nro-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "AARCH64",
            "little",
            64,
            "v8A",
            Some("nro".to_string()),
            "nro",
        );
        LoadedBinaryBuilder::new(path, data)
            .format("NRO")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(NRO_IMAGE_BASE)
            .entry_point(NRO_IMAGE_BASE)
            .add_sections(sections)
            .add_function(entry)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_nro() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x90];
        bytes[0..4].copy_from_slice(&0x1400_0020u32.to_le_bytes()); // b #0x80
        bytes[0x10..0x14].copy_from_slice(MAGIC);
        bytes[0x18..0x1c].copy_from_slice(&0x90u32.to_le_bytes());
        bytes[0x24..0x28].copy_from_slice(&0x88u32.to_le_bytes()); // text_size
        bytes[0x28..0x2c].copy_from_slice(&0x88u32.to_le_bytes()); // ro_offset
        bytes[0x2c..0x30].copy_from_slice(&4u32.to_le_bytes()); // ro_size
        bytes[0x30..0x34].copy_from_slice(&0x8cu32.to_le_bytes()); // data_offset
        bytes[0x34..0x38].copy_from_slice(&4u32.to_le_bytes()); // data_size
        bytes[0x80..0x84].copy_from_slice(&0x5280_0540u32.to_le_bytes()); // mov w0,#42
        bytes[0x84..0x88].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
        bytes[0x88..0x8c].copy_from_slice(b"RO!!");
        bytes[0x8c..0x90].copy_from_slice(b"DATA");
        bytes
    }

    #[test]
    fn nro_maps_segments_and_entry() {
        let binary = NroLoader::parse(DataBuffer::Heap(synthetic_nro()), "test.nro".to_string())
            .expect("NRO loads");
        assert_eq!(binary.format, "NRO");
        assert_eq!(binary.arch_spec, "AARCH64:LE:64:v8A");
        assert_eq!(binary.image_base, NRO_IMAGE_BASE);
        assert_eq!(binary.entry_point, NRO_IMAGE_BASE);
        assert_eq!(binary.sections.len(), 3);
    }

    #[test]
    fn nro_refuses_nonzero_text_offset() {
        let mut bytes = synthetic_nro();
        bytes[0x20..0x24].copy_from_slice(&0x80u32.to_le_bytes());
        let err = NroLoader::parse(DataBuffer::Heap(bytes), "test.nro".to_string())
            .expect_err("non-zero text offset must be refused");
        assert!(format!("{err}").contains("UnsupportedFormat"));
    }
}
