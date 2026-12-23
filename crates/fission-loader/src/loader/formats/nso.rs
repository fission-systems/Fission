//! Nintendo Switch NSO0 executables.
//!
//! An NSO starts with a 0x100-byte header (`NSO0` magic) describing `.text`,
//! `.rodata` and `.data` file ranges, memory offsets, uncompressed sizes, BSS
//! size and optional per-segment flags (LZ4 compression, SHA-256 verification,
//! execute-only, zbic/zstd). This loader reads the offset-0 text layout at flat
//! base 0x08000000 as `AARCH64:LE:64:v8A` (the ABI entry is base + 0), verifies
//! requested SHA-256 hashes, decompresses LZ4 block segments, and maps
//! `.text` (RX), `.rodata` (R), `.data` (RW) and unbacked `.bss` (RW). Segments
//! are stored decompressed in the loaded image; the original file is not kept.
//! zbic/zstd compression is refused rather than guessed.

use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct NsoLoader;

const HEADER_SIZE: u64 = 0x100;
const MAGIC: &[u8; 4] = b"NSO0";
const NSO_IMAGE_BASE: u64 = 0x0800_0000;
const MAX_UNCOMPRESSED_SIZE: u64 = 128 * 1024 * 1024;

const FLAG_TEXT_COMPRESS: u32 = 1 << 0;
const FLAG_RO_COMPRESS: u32 = 1 << 1;
const FLAG_DATA_COMPRESS: u32 = 1 << 2;
const FLAG_TEXT_HASH: u32 = 1 << 3;
const FLAG_RO_HASH: u32 = 1 << 4;
const FLAG_DATA_HASH: u32 = 1 << 5;
const FLAG_ZBIC_COMPRESS: u32 = 1 << 7;

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: NSO {what}")
}

fn read_segment_file_range(
    name: &str,
    file_offset: u64,
    stored_size: u64,
    file_len: u64,
) -> Result<(usize, usize)> {
    let end = file_offset
        .checked_add(stored_size)
        .filter(|end| *end <= file_len)
        .ok_or_else(|| {
            err!(
                loader,
                "SectionOutOfBounds: NSO {name} file range 0x{file_offset:x}..+0x{stored_size:x} exceeds the 0x{file_len:x}-byte file"
            )
        })?;
    let start = usize::try_from(file_offset)
        .map_err(|_| malformed(&format!("{name} file offset overflows")))?;
    let end = usize::try_from(end).map_err(|_| malformed(&format!("{name} file end overflows")))?;
    Ok((start, end))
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

/// Decode one raw LZ4 block, requiring exactly `expected` output bytes.
fn lz4_decompress(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    if expected as u64 > MAX_UNCOMPRESSED_SIZE {
        return Err(err!(
            loader,
            "SectionOutOfBounds: NSO LZ4 output size 0x{expected:x} exceeds the 0x{MAX_UNCOMPRESSED_SIZE:x}-byte loader limit"
        ));
    }
    let mut out = Vec::with_capacity(expected.min(1 << 20));
    let mut pos = 0usize;
    while pos < input.len() {
        let token = input[pos];
        pos += 1;
        let mut literal_len = usize::from(token >> 4);
        if literal_len == 15 {
            loop {
                let byte = *input
                    .get(pos)
                    .ok_or_else(|| malformed("LZ4 literal length is truncated"))?;
                pos += 1;
                literal_len = literal_len
                    .checked_add(usize::from(byte))
                    .ok_or_else(|| malformed("LZ4 literal length overflows"))?;
                if literal_len > expected || literal_len > MAX_UNCOMPRESSED_SIZE as usize {
                    return Err(err!(
                        loader,
                        "SectionOutOfBounds: NSO LZ4 literal run exceeds the expected output size"
                    ));
                }
                if byte != 255 {
                    break;
                }
            }
        }
        let literal_end = pos
            .checked_add(literal_len)
            .filter(|end| *end <= input.len())
            .ok_or_else(|| malformed("LZ4 literal run is truncated"))?;
        if out.len().saturating_add(literal_len) > expected {
            return Err(err!(
                loader,
                "SectionOutOfBounds: NSO LZ4 literal run exceeds the expected output size"
            ));
        }
        out.extend_from_slice(&input[pos..literal_end]);
        pos = literal_end;
        if pos == input.len() {
            break;
        }
        let offset_bytes = input
            .get(pos..pos + 2)
            .ok_or_else(|| malformed("LZ4 match offset is truncated"))?;
        pos += 2;
        let offset = usize::from(u16::from_le_bytes([offset_bytes[0], offset_bytes[1]]));
        if offset == 0 || offset > out.len() {
            return Err(malformed(&format!(
                "LZ4 match offset {offset} is outside the {} decoded bytes",
                out.len()
            )));
        }
        let mut match_len = usize::from(token & 0x0f) + 4;
        if token & 0x0f == 15 {
            loop {
                let byte = *input
                    .get(pos)
                    .ok_or_else(|| malformed("LZ4 match length is truncated"))?;
                pos += 1;
                match_len = match_len
                    .checked_add(usize::from(byte))
                    .ok_or_else(|| malformed("LZ4 match length overflows"))?;
                if match_len > expected || match_len > MAX_UNCOMPRESSED_SIZE as usize {
                    return Err(err!(
                        loader,
                        "SectionOutOfBounds: NSO LZ4 match exceeds the expected output size"
                    ));
                }
                if byte != 255 {
                    break;
                }
            }
        }
        if out.len().saturating_add(match_len) > expected {
            return Err(err!(
                loader,
                "SectionOutOfBounds: NSO LZ4 match exceeds the expected output size"
            ));
        }
        for _ in 0..match_len {
            let byte = out[out.len() - offset];
            out.push(byte);
        }
    }
    if out.len() != expected {
        return Err(malformed(&format!(
            "LZ4 block decoded {} bytes, expected {expected}",
            out.len()
        )));
    }
    Ok(out)
}

struct NsoSegment {
    name: &'static str,
    memory_offset: u64,
    size: u64,
    compressed: bool,
    verify_hash: bool,
    hash: [u8; 32],
}

impl NsoLoader {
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
        let flags = reader.u32(0x0c)?;
        if flags & FLAG_ZBIC_COMPRESS != 0 {
            return Err(err!(
                loader,
                "UnsupportedFormat: NSO uses zbic/zstd compression, which is not read"
            ));
        }
        let text_file_offset = u64::from(reader.u32(0x10)?);
        let text_memory_offset = u64::from(reader.u32(0x14)?);
        let text_size = u64::from(reader.u32(0x18)?);
        let ro_file_offset = u64::from(reader.u32(0x20)?);
        let ro_memory_offset = u64::from(reader.u32(0x24)?);
        let ro_size = u64::from(reader.u32(0x28)?);
        let data_file_offset = u64::from(reader.u32(0x30)?);
        let data_memory_offset = u64::from(reader.u32(0x34)?);
        let data_size = u64::from(reader.u32(0x38)?);
        let bss_size = u64::from(reader.u32(0x3c)?);

        if text_memory_offset != 0 {
            return Err(err!(
                loader,
                "UnsupportedFormat: NSO text memory offset is 0x{text_memory_offset:x}; only the offset-0 ABI layout is read"
            ));
        }
        if text_size == 0 {
            return Err(malformed("declares a zero-length text segment"));
        }
        let mut segments = Vec::new();
        let specs = [
            (
                ".text",
                text_file_offset,
                text_memory_offset,
                text_size,
                flags & FLAG_TEXT_COMPRESS != 0,
                flags & FLAG_TEXT_HASH != 0,
                0x60usize,
                0xa0usize,
            ),
            (
                ".rodata",
                ro_file_offset,
                ro_memory_offset,
                ro_size,
                flags & FLAG_RO_COMPRESS != 0,
                flags & FLAG_RO_HASH != 0,
                0x64usize,
                0xc0usize,
            ),
            (
                ".data",
                data_file_offset,
                data_memory_offset,
                data_size,
                flags & FLAG_DATA_COMPRESS != 0,
                flags & FLAG_DATA_HASH != 0,
                0x68usize,
                0xe0usize,
            ),
        ];
        let mut file_ranges: Vec<(&str, u64, u64)> = Vec::new();
        let mut memory_ranges: Vec<(&str, u64, u64)> = Vec::new();
        for (
            name,
            file_offset,
            memory_offset,
            size,
            compressed,
            verify_hash,
            file_size_at,
            hash_at,
        ) in specs
        {
            if size == 0 {
                continue;
            }
            if size > MAX_UNCOMPRESSED_SIZE {
                return Err(err!(
                    loader,
                    "SectionOutOfBounds: NSO {name} size 0x{size:x} exceeds the 0x{MAX_UNCOMPRESSED_SIZE:x}-byte loader limit"
                ));
            }
            let file_size_field = u64::from(reader.u32(file_size_at)?);
            let stored_size = if compressed {
                if file_size_field == 0 {
                    return Err(malformed(&format!(
                        "{name} is compressed but its compressed file size is zero"
                    )));
                }
                file_size_field
            } else {
                size
            };
            let (start, end) =
                read_segment_file_range(name, file_offset, stored_size, bytes.len() as u64)?;
            let (start64, end64) = (file_offset, file_offset + stored_size);
            file_ranges.push((name, start64, end64));
            memory_ranges.push((name, memory_offset, memory_offset + size));
            let mut hash = [0u8; 32];
            if verify_hash {
                let hash_start = hash_at;
                hash.copy_from_slice(
                    bytes
                        .get(hash_start..hash_start + 32)
                        .ok_or_else(|| malformed("segment hash is truncated"))?,
                );
            }
            segments.push((
                NsoSegment {
                    name,
                    memory_offset,
                    size,
                    compressed,
                    verify_hash,
                    hash,
                },
                start,
                end,
            ));
        }
        check_disjoint(file_ranges)?;
        check_disjoint(memory_ranges)?;
        let bss_memory_offset = data_memory_offset
            .checked_add(data_size)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: NSO BSS address overflows"))?;
        bss_memory_offset
            .checked_add(bss_size)
            .ok_or_else(|| err!(loader, "SectionOutOfBounds: NSO BSS range overflows"))?;

        let mut flat = Vec::new();
        let mut sections = Vec::new();
        for (segment, start, end) in segments {
            let input = &bytes[start..end];
            let decoded = if segment.compressed {
                lz4_decompress(input, segment.size as usize)?
            } else {
                input.to_vec()
            };
            if segment.verify_hash {
                let digest = fission_util::sha256::sha256(&decoded);
                if digest != segment.hash {
                    return Err(malformed(&format!("{} SHA-256 mismatch", segment.name)));
                }
            }
            let file_offset = flat.len() as u64;
            flat.extend_from_slice(&decoded);
            let (executable, writable) = match segment.name {
                ".text" => (true, false),
                ".data" => (false, true),
                _ => (false, false),
            };
            sections.push(SectionInfo {
                name: segment.name.to_string(),
                virtual_address: NSO_IMAGE_BASE
                    .checked_add(segment.memory_offset)
                    .ok_or_else(|| {
                        err!(loader, "SectionOutOfBounds: NSO section address overflows")
                    })?,
                virtual_size: segment.size,
                file_offset,
                file_size: segment.size,
                is_executable: executable,
                is_readable: true,
                is_writable: writable,
            });
        }
        if !sections.iter().any(|section| section.name == ".text") {
            return Err(malformed("maps no text segment"));
        }
        if bss_size != 0 {
            sections.push(SectionInfo {
                name: ".bss".to_string(),
                virtual_address: NSO_IMAGE_BASE
                    .checked_add(bss_memory_offset)
                    .ok_or_else(|| err!(loader, "SectionOutOfBounds: NSO BSS address overflows"))?,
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
            address: NSO_IMAGE_BASE,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("nso-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let load_spec = BinaryLoadSpec::new(
            "NSO",
            NSO_IMAGE_BASE,
            "AARCH64:LE:64:v8A",
            "default",
            "nso-loader",
        );
        let architecture = ArchitectureDescriptor::new(
            "AARCH64",
            "little",
            64,
            "v8A",
            Some("nso".to_string()),
            "nso",
        );
        LoadedBinaryBuilder::new(path, DataBuffer::Heap(flat))
            .format("NSO")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(NSO_IMAGE_BASE)
            .entry_point(NSO_IMAGE_BASE)
            .add_sections(sections)
            .add_function(entry)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_decodes_literals_and_matches() {
        // literal "abcd", offset 4 match length 4 -> "abcdabcd"
        let block = [0x40, b'a', b'b', b'c', b'd', 0x04, 0x00, 0x10, b'e'];
        assert_eq!(lz4_decompress(&block, 9).unwrap(), b"abcdabcde");
    }

    #[test]
    fn lz4_rejects_bad_offsets_and_wrong_lengths() {
        assert!(lz4_decompress(&[0x10, b'a', 0x00, 0x00], 2).is_err());
        assert!(lz4_decompress(&[0x40, b'a', b'b', b'c', b'd'], 3).is_err());
    }
}
