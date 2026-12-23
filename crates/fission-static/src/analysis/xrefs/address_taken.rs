//! Proving that a function's address is not held anywhere but where the
//! reference scan recorded it.
//!
//! [`XrefDatabase`] records one reference per instruction operand and per
//! aligned pointer slot. A consumer that needs *every* way into a function (to
//! prove something about all of its callers) also has to know that no other
//! form of the address exists.

use fission_loader::loader::LoadedBinary;
use rustc_hash::FxHashSet;

use super::{XrefDatabase, XrefType};

const ELF64_LITTLE_ENDIAN: &[u8] = b"\x7fELF\x02\x01";
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const MAX_RELATIVE_TABLE_ENTRIES: usize = 4096;

/// Whether the reference scan sees every way this image's code forms an
/// address: linked x86-64 ELF, whose instructions name an address with a single
/// immediate or RIP-relative operand, and whose section headers give the
/// relocations.
///
/// Everywhere else an address can exist without any reference (`adrp`+`add`,
/// `lui`+`addiu`, `auipc`+`addi`, literal pools, image-relative words, chained
/// fixups), so nothing there can be proven unreferenced.
#[must_use]
pub fn reference_scan_sees_every_address_formation(binary: &LoadedBinary) -> bool {
    let data = binary.data.as_slice();
    let half = |at: usize| u16::from_le_bytes([data[at], data[at + 1]]);
    data.len() >= 64
        && data.starts_with(ELF64_LITTLE_ENDIAN)
        && matches!(half(16), ET_EXEC | ET_DYN)
        && half(18) == EM_X86_64
        // e_shnum: without section headers the relocations are unknown.
        && half(60) != 0
}

/// Function entries whose address the image holds in a form `xrefs` does not
/// record: unaligned or 32-bit data words, a pointer embedded in code,
/// relocation values, and table-relative 32-bit offsets.
///
/// Only meaningful when [`reference_scan_sees_every_address_formation`] holds.
/// It errs towards listing a function: a chance byte match counts.
#[must_use]
pub fn functions_with_unrecorded_address(
    binary: &LoadedBinary,
    xrefs: &XrefDatabase,
) -> FxHashSet<u64> {
    let entries: FxHashSet<u64> = binary
        .functions
        .iter()
        .filter(|function| !function.is_import)
        .map(|function| function.address)
        .collect();
    let mut held = FxHashSet::default();
    let mut note = |address: u64| {
        if entries.contains(&address) {
            held.insert(address);
        }
    };
    let data = binary.data.as_slice();
    let section_bytes = |offset: u64, size: u64| {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        data.get(start..end)
    };

    for section in binary.sections.iter().filter(|section| section.is_readable) {
        let Some(bytes) = section_bytes(section.file_offset, section.file_size) else {
            continue;
        };
        for window in bytes.windows(8) {
            note(u64::from_le_bytes(
                window.try_into().expect("8-byte window"),
            ));
        }
        // A 32-bit word in code is an operand, which the decoder reports.
        if !section.is_executable {
            for window in bytes.windows(4) {
                note(u64::from(u32::from_le_bytes(
                    window.try_into().expect("4-byte window"),
                )));
            }
        }
    }

    for relocation in &binary.relocations {
        note(match relocation.symbol_address {
            Some(symbol) => symbol.wrapping_add_signed(relocation.addend),
            None => relocation.addend as u64,
        });
    }

    // `.long function - table`: the only reference to the function is the
    // instruction that takes the table's address.
    let in_code = |address: u64| {
        binary.sections.iter().any(|section| {
            section.is_executable
                && address >= section.virtual_address
                && address - section.virtual_address < section.virtual_size
        })
    };
    let tables: FxHashSet<u64> = xrefs
        .iter()
        .filter(|xref| xref.xref_type == XrefType::Data)
        .map(|xref| xref.to_addr)
        .collect();
    for table in tables {
        let Some((section, start)) = binary.sections.iter().find_map(|section| {
            let start = table.checked_sub(section.virtual_address)?;
            (!section.is_executable && section.is_readable && start < section.file_size)
                .then_some((section, start))
        }) else {
            continue;
        };
        let Some(bytes) = section_bytes(section.file_offset, section.file_size) else {
            continue;
        };
        for entry in bytes[start as usize..]
            .chunks_exact(4)
            .take(MAX_RELATIVE_TABLE_ENTRIES)
        {
            let offset = i32::from_le_bytes(entry.try_into().expect("4-byte chunk"));
            let target = table.wrapping_add_signed(i64::from(offset));
            if !in_code(target) {
                break;
            }
            note(target);
        }
    }

    held
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::xrefs::{OPERAND_INDEX_MNEMONIC, Xref};
    use fission_loader::loader::{
        DataBuffer, FunctionInfo, LoadedBinaryBuilder, RelocationEntry, SectionInfo,
    };

    const TEXT: u64 = 0x40_1000;
    const DATA: u64 = 0x40_2000;
    const CALLEE: u64 = TEXT + 0x10;

    fn header(machine: u16, kind: u16) -> Vec<u8> {
        let mut bytes = vec![0; 64];
        bytes[..6].copy_from_slice(ELF64_LITTLE_ENDIAN);
        bytes[16..18].copy_from_slice(&kind.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
        bytes
    }

    /// An image with a 0x40-byte `.text` and a `.data` holding `data`.
    fn image(data: &[u8], relocations: Vec<RelocationEntry>) -> LoadedBinary {
        let mut bytes = header(EM_X86_64, ET_EXEC);
        bytes.extend_from_slice(&[0x90; 0x40]);
        bytes.extend_from_slice(data);
        let section = |name: &str, address, offset, size, executable| SectionInfo {
            name: name.into(),
            virtual_address: address,
            virtual_size: size,
            file_offset: offset,
            file_size: size,
            is_executable: executable,
            is_readable: true,
            is_writable: !executable,
        };
        LoadedBinaryBuilder::new("synthetic".into(), DataBuffer::Heap(bytes))
            .format("ELF")
            .is_64bit(true)
            .add_section(section(".text", TEXT, 64, 0x40, true))
            .add_section(section(".data", DATA, 128, data.len() as u64, false))
            .add_function(FunctionInfo {
                name: "callee".into(),
                address: CALLEE,
                size: 1,
                ..Default::default()
            })
            .add_relocations(relocations)
            .build()
            .expect("build image")
    }

    fn held(data: &[u8], relocations: Vec<RelocationEntry>, xrefs: &XrefDatabase) -> bool {
        functions_with_unrecorded_address(&image(data, relocations), xrefs).contains(&CALLEE)
    }

    #[test]
    fn only_linked_x86_64_elf_has_every_address_formation_visible() {
        let visible = |bytes: Vec<u8>| {
            reference_scan_sees_every_address_formation(
                &LoadedBinaryBuilder::new("synthetic".into(), DataBuffer::Heap(bytes))
                    .format("ELF")
                    .build()
                    .expect("build image"),
            )
        };
        assert!(visible(header(EM_X86_64, ET_EXEC)));
        assert!(visible(header(EM_X86_64, ET_DYN)));
        // AArch64, ARM, MIPS, RISC-V and i386 form addresses in pieces.
        for machine in [183, 40, 8, 243, 3] {
            assert!(!visible(header(machine, ET_EXEC)), "machine {machine}");
        }
        // Relocatable objects, and images without section headers.
        assert!(!visible(header(EM_X86_64, 1)));
        let mut stripped = header(EM_X86_64, ET_EXEC);
        stripped[60..62].copy_from_slice(&0u16.to_le_bytes());
        assert!(!visible(stripped));
    }

    #[test]
    fn data_words_and_relocations_hold_an_address() {
        let none = XrefDatabase::new();
        assert!(!held(&[0; 16], Vec::new(), &none));
        let mut unaligned = vec![0; 16];
        unaligned[3..11].copy_from_slice(&CALLEE.to_le_bytes());
        assert!(held(&unaligned, Vec::new(), &none));
        let mut narrow = vec![0; 16];
        narrow[5..9].copy_from_slice(&(CALLEE as u32).to_le_bytes());
        assert!(held(&narrow, Vec::new(), &none));
        let relative = RelocationEntry {
            address: DATA,
            r_type: 8, // R_X86_64_RELATIVE
            size: 8,
            addend: CALLEE as i64,
            symbol_name: None,
            symbol_address: None,
        };
        assert!(held(&[0; 16], vec![relative], &none));
    }

    #[test]
    fn a_table_relative_offset_holds_an_address() {
        let mut table = vec![0; 16];
        let offset = (CALLEE as i64 - DATA as i64) as i32;
        table[..4].copy_from_slice(&offset.to_le_bytes());
        assert!(!held(&table, Vec::new(), &XrefDatabase::new()));
        let mut xrefs = XrefDatabase::new();
        xrefs.add_xref(Xref {
            from_addr: TEXT,
            to_addr: DATA,
            xref_type: XrefType::Data,
            operand_index: OPERAND_INDEX_MNEMONIC,
            sleigh_kind: None,
            flow_kind: None,
        });
        assert!(held(&table, Vec::new(), &xrefs));
    }
}
