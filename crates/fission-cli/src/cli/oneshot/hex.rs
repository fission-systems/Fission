//! The bytes at an address.
//!
//! Every other command speaks virtual addresses -- `list` gives one, `xrefs`
//! points at one, `disasm` annotates one -- and none of them could show what
//! is actually stored there. Reading a jump table an instruction indexes into,
//! checking a struct's layout, confirming what a data reference points at: all
//! of it meant leaving the tool.

use crate::cli::contract::AddressUnmapped;
use fission_loader::loader::LoadedBinary;
use std::io::{self, Write};

/// The error a read at an address with no stored bytes returns; the contract
/// reports it as `address_unmapped`.
fn unmapped(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, AddressUnmapped(message))
}

fn stored_size(section: &fission_core::common::types::SectionInfo) -> u64 {
    match section.virtual_size {
        0 => section.file_size,
        virtual_size => virtual_size.min(section.file_size),
    }
}

pub(super) fn print_hex(
    binary: &LoadedBinary,
    address: u64,
    count: usize,
    json: bool,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();

    let Some(section) = binary.sections.iter().find(|section| {
        let mapped = stored_size(section);
        section
            .virtual_address
            .checked_add(mapped)
            .is_some_and(|end| (section.virtual_address..end).contains(&address))
    }) else {
        // An address outside every mapped section has no bytes to show, and
        // guessing a file offset from the image base would print whatever
        // happened to sit there.
        //
        // Reported as a failure, the way `disasm` reports the same mistake:
        // an operator who mistyped an address should not have to notice that
        // the output was empty.
        let message = format!("0x{address:x} is not inside any mapped section");
        if json {
            writeln!(stdout, "{}", serde_json::json!({ "error": message }))?;
        }
        return Err(unmapped(message));
    };

    let offset_in_section = address - section.virtual_address;
    let Some(file_offset) = section
        .file_offset
        .checked_add(offset_in_section)
        .and_then(|offset| usize::try_from(offset).ok())
    else {
        let message = format!("0x{address:x} maps outside file bounds");
        if json {
            writeln!(stdout, "{}", serde_json::json!({ "error": message }))?;
        }
        return Err(unmapped(message));
    };
    let mapped_end = section
        .file_offset
        .checked_add(stored_size(section))
        .and_then(|end| usize::try_from(end).ok())
        .unwrap_or(usize::MAX);
    let data = binary.data.as_slice();
    let end = file_offset
        .saturating_add(count)
        .min(mapped_end)
        .min(data.len());
    let bytes = data.get(file_offset..end).unwrap_or(&[]);

    if json {
        writeln!(
            stdout,
            "{}",
            hex_json(address, &section.name, file_offset, count, bytes)
        )?;
        return Ok(());
    }

    writeln!(
        stdout,
        "0x{address:x} in {} (file offset 0x{file_offset:x}), {} bytes:",
        section.name,
        bytes.len()
    )?;
    if bytes.len() < count {
        writeln!(
            stdout,
            "  (stopped at the end of {}; {count} requested)",
            section.name
        )?;
    }
    for (row, chunk) in bytes.chunks(16).enumerate() {
        writeln!(
            stdout,
            "  {}",
            hex_row(address.saturating_add((row * 16) as u64), chunk)
        )?;
    }
    Ok(())
}

/// The `--json` payload. A read stops at the end of the section the address
/// is in, so `length` can be less than `requested`; that is said in
/// `warnings` (the contract envelope lifts it into its own `warnings`), so a
/// reader that wanted the whole range does not take a short read for it.
fn hex_json(
    address: u64,
    section: &str,
    file_offset: usize,
    requested: usize,
    bytes: &[u8],
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "address": format!("0x{address:x}"),
        "section": section,
        "file_offset": format!("0x{file_offset:x}"),
        "requested": requested,
        "length": bytes.len(),
        "bytes": bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(""),
    });
    if bytes.len() < requested {
        payload["warnings"] = serde_json::json!([{
            "code": "truncated_at_section_end",
            "message": format!(
                "stopped at the end of {section}: {} of {requested} requested bytes read",
                bytes.len()
            ),
        }]);
    }
    payload
}

/// One `ADDRESS  hex…  ascii` line.
fn hex_row(address: u64, chunk: &[u8]) -> String {
    let hex: String = chunk
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            // An extra space at the halfway mark, the way every hex dump
            // splits a row -- and it is *extra*: replacing the trailing space
            // rather than adding to it glues the pair together as `6c64 2d`.
            if index == 8 {
                format!(" {byte:02x} ")
            } else {
                format!("{byte:02x} ")
            }
        })
        .collect();
    let ascii: String = chunk
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            }
        })
        .collect();
    format!("{address:012x}  {hex:<50}  {ascii}")
}

#[cfg(test)]
mod tests {
    use super::hex_row;

    #[test]
    fn the_halfway_split_separates_the_bytes_it_splits() {
        let row = hex_row(0x140004000, b"realworld-fixtu");
        // The byte after the gap must still be its own column: the first
        // version of this borrowed the GUI's dump, which replaced the
        // trailing space instead of adding one, and printed `6f 72  6c64 2d`.
        assert!(row.contains("6f 72 6c  64 2d 66"), "{row}");
        assert!(row.ends_with("realworld-fixtu"), "{row}");
    }

    #[test]
    fn a_short_final_row_keeps_the_ascii_column_aligned() {
        let full = hex_row(0, &[0x41; 16]);
        let short = hex_row(0, &[0x41; 3]);
        let column = |row: &str| row.rfind("  ").map(|i| i + 2);
        assert_eq!(
            column(&full),
            column(&short),
            "full:\n{full}\nshort:\n{short}"
        );
    }

    #[test]
    fn a_short_read_says_so_and_a_full_read_does_not() {
        let full = super::hex_json(0x1000, ".text", 0x10, 2, &[0x90, 0xc3]);
        assert_eq!(full["requested"], 2);
        assert_eq!(full["length"], 2);
        assert_eq!(full["bytes"], "90c3");
        assert!(full.get("warnings").is_none(), "{full}");

        let short = super::hex_json(0x1000, ".text", 0x10, 16, &[0x90, 0xc3]);
        assert_eq!(short["requested"], 16);
        assert_eq!(short["length"], 2);
        assert_eq!(short["warnings"][0]["code"], "truncated_at_section_end");
    }

    #[test]
    fn an_unmapped_address_carries_the_unmapped_error() {
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0x42; 64]))
            .format("TEST")
            .image_base(0x1000)
            .add_section(SectionInfo {
                name: ".data".into(),
                virtual_address: 0x1000,
                virtual_size: 0x20,
                file_offset: 0,
                file_size: 0x20,
                is_readable: true,
                is_writable: true,
                is_executable: false,
            })
            .build()
            .expect("build fixture");

        let err = super::print_hex(&binary, 0x9000, 16, false).unwrap_err();
        let error = anyhow::Error::new(err);
        assert_eq!(
            crate::cli::contract::classify_error(&error),
            "address_unmapped"
        );
    }

    #[test]
    fn hex_reads_section_with_zero_virtual_size() {
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0x42; 64]))
            .format("TEST")
            .image_base(0x1000)
            .add_section(SectionInfo {
                name: ".data".into(),
                virtual_address: 0x1000,
                virtual_size: 0,
                file_offset: 0,
                file_size: 64,
                is_readable: true,
                is_writable: true,
                is_executable: false,
            })
            .build()
            .expect("build fixture");

        assert!(super::print_hex(&binary, 0x1000, 16, true).is_ok());
    }

    #[test]
    fn hex_rejects_overflowing_section_file_offset_without_panicking() {
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0x42; 64]))
            .format("TEST")
            .image_base(0x1000)
            .add_section(SectionInfo {
                name: ".data".into(),
                virtual_address: 0x1000,
                virtual_size: 0x20,
                file_offset: u64::MAX - 4,
                file_size: 0x20,
                is_readable: true,
                is_writable: true,
                is_executable: false,
            })
            .build()
            .expect("build fixture");

        let err = super::print_hex(&binary, 0x1008, 16, true).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn hex_clamps_when_section_end_overflows_u64() {
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0x42; 64]))
            .format("TEST")
            .image_base(0)
            .add_section(SectionInfo {
                name: ".data".into(),
                virtual_address: 0,
                virtual_size: u64::MAX,
                file_offset: 8,
                file_size: u64::MAX,
                is_readable: true,
                is_writable: true,
                is_executable: false,
            })
            .build()
            .expect("build fixture");

        assert!(super::print_hex(&binary, 0, 16, true).is_ok());
    }
}
