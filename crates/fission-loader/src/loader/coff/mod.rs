use crate::loader::types::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;
use fission_core::architecture::select_coff_load_spec;
use fission_core::core_constants::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386,
};

mod relocations;

pub struct CoffLoader;

const COFF_HEADER_SIZE: usize = 20;
const COFF_SECTION_HEADER_SIZE: usize = 40;
const COFF_SYMBOL_SIZE: usize = 18;
const COFF_BIGOBJ_HEADER_SIZE: usize = 56;
const COFF_BIGOBJ_SYMBOL_SIZE: usize = 20;
const COFF_RELOCATION_SIZE: usize = 10;
const COFF_OBJECT_IMAGE_BASE: u64 = 0x2000;
/// Undefined externals get one pointer-sized slot each, in a block after the
/// last section, so a `rel32` from the object's code reaches them (a block
/// far above the image cannot be reached by a 32-bit displacement).
const COFF_EXTERNAL_SLOT_SIZE: u64 = 8;
const COFF_EXTERNAL_BLOCK_ALIGN: u64 = 0x1000;
/// `ClassID` of an `ANON_OBJECT_HEADER_BIGOBJ` (`0x0000 0xFFFF`, version >= 2).
const COFF_BIGOBJ_CLASS_ID: [u8; 16] = [
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
];

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const C_EXT: u8 = 2;
const C_STAT: u8 = 3;
const C_LABEL: u8 = 6;
const DT_FCN: u16 = 2;

#[derive(Clone, Copy, Debug)]
struct CoffHeader {
    machine: u16,
    number_of_sections: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    size_of_optional_header: u16,
    /// `ANON_OBJECT_HEADER_BIGOBJ`: a 56-byte header, 32-bit section numbers
    /// and 20-byte symbol records.
    bigobj: bool,
}

impl CoffHeader {
    fn header_size(&self) -> usize {
        if self.bigobj {
            COFF_BIGOBJ_HEADER_SIZE
        } else {
            COFF_HEADER_SIZE
        }
    }

    fn symbol_size(&self) -> usize {
        if self.bigobj {
            COFF_BIGOBJ_SYMBOL_SIZE
        } else {
            COFF_SYMBOL_SIZE
        }
    }
}

#[derive(Clone, Debug)]
struct CoffSection {
    name: String,
    virtual_size: u32,
    file_size: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
    assigned_address: u64,
    pointer_to_relocations: u32,
    number_of_relocations: u32,
}

#[derive(Clone, Debug)]
struct CoffSymbol {
    /// Index in the symbol table, counting auxiliary records; what an
    /// `IMAGE_RELOCATION` names.
    index: u32,
    name: String,
    value: u32,
    section_number: i32,
    symbol_type: u16,
    storage_class: u8,
    number_of_aux_symbols: u8,
    total_size: u32,
}

impl CoffLoader {
    pub fn looks_like_coff_object(bytes: &[u8]) -> bool {
        Self::looks_like_coff_prefix(bytes, bytes.len() as u64)
    }

    /// [`Self::looks_like_coff_object`] for a file of `len` bytes that starts
    /// with `bytes`: the check reads the header and compares it with the
    /// length, so the rest need not be read.
    pub(crate) fn looks_like_coff_prefix(bytes: &[u8], len: u64) -> bool {
        if bytes.len() < COFF_HEADER_SIZE {
            return false;
        }
        if bytes.starts_with(b"MZ") || bytes.starts_with(b"\x7fELF") {
            return false;
        }
        let Some(header) = parse_header(bytes) else {
            return false;
        };
        if !matches!(
            header.machine,
            IMAGE_FILE_MACHINE_AMD64
                | IMAGE_FILE_MACHINE_I386
                | IMAGE_FILE_MACHINE_ARM
                | IMAGE_FILE_MACHINE_ARMNT
                | IMAGE_FILE_MACHINE_ARM64
        ) {
            return false;
        }
        // The section table must fit in the file (checked below), which bounds
        // a bigobj's count; a plain object's count is a 16-bit field anyway.
        if header.number_of_sections == 0 || (!header.bigobj && header.number_of_sections > 512) {
            return false;
        }
        let Some(section_table_bytes) =
            (header.number_of_sections as usize).checked_mul(COFF_SECTION_HEADER_SIZE)
        else {
            return false;
        };
        let Some(section_table_end) = header
            .header_size()
            .checked_add(header.size_of_optional_header as usize)
            .and_then(|start| start.checked_add(section_table_bytes))
        else {
            return false;
        };
        if section_table_end as u64 > len {
            return false;
        }
        if header.pointer_to_symbol_table != 0 || header.number_of_symbols != 0 {
            let sym_start = header.pointer_to_symbol_table as usize;
            let Some(sym_size) =
                (header.number_of_symbols as usize).checked_mul(header.symbol_size())
            else {
                return false;
            };
            let Some(sym_end) = sym_start.checked_add(sym_size) else {
                return false;
            };
            if sym_start == 0 || sym_end as u64 > len {
                return false;
            }
        }
        true
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let header = parse_header(bytes).ok_or_else(|| err!(loader, "Invalid COFF header"))?;
        let is_64bit = header.machine == IMAGE_FILE_MACHINE_AMD64
            || header.machine == IMAGE_FILE_MACHINE_ARM64;

        let string_table = parse_string_table(bytes, &header);
        let mut sections = parse_sections(bytes, &header, &string_table)?;
        assign_section_addresses(&mut sections);
        let section_infos: Vec<SectionInfo> = sections
            .iter()
            .map(|section| SectionInfo {
                name: section.name.clone(),
                virtual_address: section.assigned_address,
                virtual_size: section.virtual_size as u64,
                file_offset: section.pointer_to_raw_data as u64,
                file_size: section.file_size as u64,
                is_executable: section.is_executable(),
                is_readable: section.is_readable(),
                is_writable: section.is_writable(),
            })
            .collect();

        let symbols = parse_symbols(bytes, &header, &string_table);
        let external_slots = relocations::ExternalSlots::assign(&symbols, &sections);
        let functions = classify_symbols(&symbols, &sections, &external_slots);
        let (relocs, patches) =
            relocations::plan(bytes, &header, &sections, &symbols, &external_slots);
        let cfg_label_leaders = parse_cfg_label_leaders(&symbols, &sections);
        let entry_point = functions
            .iter()
            .find(|function| !function.is_import)
            .map(|function| function.address)
            .unwrap_or(0);
        let (architecture, load_spec) =
            select_coff_load_spec(header.machine, is_64bit, COFF_OBJECT_IMAGE_BASE)
                .map_err(|e| err!(loader, "{}", e))?;

        // The relocated fields now hold their linked values, so a call or a
        // `lea` decodes with the symbol it names as its target.
        let mut data = data;
        let patched = data.to_mut_vec();
        for patch in &patches {
            patch.apply(patched);
        }

        // ARMNT is Thumb-2 only: every function entry decodes in the low-bit
        // mode, though a COFF symbol value carries no mode bit.
        let low_bit_mode_starts: Vec<u64> = if header.machine == IMAGE_FILE_MACHINE_ARMNT {
            functions
                .iter()
                .filter(|function| !function.is_import)
                .map(|function| function.address)
                .collect()
        } else {
            Vec::new()
        };

        LoadedBinaryBuilder::new(path, data)
            .format("COFF Object")
            .architecture(architecture)
            .load_spec(load_spec)
            .entry_point(entry_point)
            .image_base(COFF_OBJECT_IMAGE_BASE)
            .is_64bit(is_64bit)
            .add_sections(section_infos)
            .add_functions(functions)
            .add_relocations(relocs)
            .low_bit_mode_starts(low_bit_mode_starts)
            .cfg_label_leaders(cfg_label_leaders)
            .build()
    }
}

impl CoffSection {
    fn is_executable(&self) -> bool {
        (self.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) != 0
    }

    fn is_readable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_READ) != 0 || !self.is_writable()
    }

    fn is_writable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_WRITE) != 0
    }
}

fn parse_header(bytes: &[u8]) -> Option<CoffHeader> {
    if bytes.len() < COFF_HEADER_SIZE {
        return None;
    }
    if is_bigobj_header(bytes) {
        return Some(CoffHeader {
            machine: read_u16(bytes, 6)?,
            number_of_sections: read_u32(bytes, 44)?,
            pointer_to_symbol_table: read_u32(bytes, 48)?,
            number_of_symbols: read_u32(bytes, 52)?,
            size_of_optional_header: 0,
            bigobj: true,
        });
    }
    Some(CoffHeader {
        machine: read_u16(bytes, 0)?,
        number_of_sections: u32::from(read_u16(bytes, 2)?),
        pointer_to_symbol_table: read_u32(bytes, 8)?,
        number_of_symbols: read_u32(bytes, 12)?,
        size_of_optional_header: read_u16(bytes, 16)?,
        bigobj: false,
    })
}

/// `Sig1 = 0`, `Sig2 = 0xFFFF`, version 2 or later, and the bigobj `ClassID`.
/// A plain header cannot begin so: its first field is a machine type.
fn is_bigobj_header(bytes: &[u8]) -> bool {
    bytes.len() >= COFF_BIGOBJ_HEADER_SIZE
        && read_u16(bytes, 0) == Some(0)
        && read_u16(bytes, 2) == Some(0xffff)
        && read_u16(bytes, 4).is_some_and(|version| version >= 2)
        && bytes[12..28] == COFF_BIGOBJ_CLASS_ID
}

fn parse_sections(
    bytes: &[u8],
    header: &CoffHeader,
    string_table: &[u8],
) -> Result<Vec<CoffSection>> {
    let mut sections = Vec::new();
    let mut offset = header
        .header_size()
        .checked_add(header.size_of_optional_header as usize)
        .ok_or_else(|| err!(loader, "COFF section table out of bounds"))?;
    for _ in 0..header.number_of_sections {
        let end = offset
            .checked_add(COFF_SECTION_HEADER_SIZE)
            .ok_or_else(|| err!(loader, "COFF section table out of bounds"))?;
        if end > bytes.len() {
            return Err(err!(loader, "COFF section table out of bounds"));
        }
        let name = parse_coff_name(&bytes[offset..offset + 8], string_table);
        let header_virtual_size = read_u32(bytes, offset + 8).unwrap_or(0);
        let size_of_raw_data = read_u32(bytes, offset + 16).unwrap_or(0);
        let pointer_to_raw_data = read_u32(bytes, offset + 20).unwrap_or(0);
        let characteristics = read_u32(bytes, offset + 36).unwrap_or(0);
        let pointer_to_relocations = read_u32(bytes, offset + 24).unwrap_or(0);
        let number_of_relocations = if (characteristics & IMAGE_SCN_LNK_NRELOC_OVFL) != 0 {
            // The 16-bit count overflowed: the real count is in the first
            // record's `VirtualAddress`, which that record then counts itself.
            read_u32(bytes, pointer_to_relocations as usize).unwrap_or(0)
        } else {
            u32::from(read_u16(bytes, offset + 32).unwrap_or(0))
        };
        let is_uninitialized = (characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0
            && (pointer_to_raw_data == 0 || size_of_raw_data == 0);
        let virtual_size =
            if size_of_raw_data == 0 && (characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0 {
                header_virtual_size
            } else {
                size_of_raw_data.max(header_virtual_size)
            };
        let file_size = if is_uninitialized {
            0
        } else {
            size_of_raw_data
        };
        sections.push(CoffSection {
            name,
            virtual_size,
            file_size,
            pointer_to_raw_data: if is_uninitialized {
                0
            } else {
                pointer_to_raw_data
            },
            characteristics,
            assigned_address: 0,
            pointer_to_relocations,
            number_of_relocations,
        });
        offset = end;
    }
    Ok(sections)
}

fn assign_section_addresses(sections: &mut [CoffSection]) {
    let mut next = COFF_OBJECT_IMAGE_BASE;
    for section in sections {
        let align_power = (section.characteristics >> 20) & 0x0f;
        let alignment = if (1..=14).contains(&align_power) {
            1u64 << (align_power - 1)
        } else if section.is_executable() {
            0x10
        } else {
            0x8
        };
        next = align_up(next, alignment);
        section.assigned_address = next;
        next = next.saturating_add(section.virtual_size.max(1) as u64);
    }
}

fn parse_symbols(bytes: &[u8], header: &CoffHeader, string_table: &[u8]) -> Vec<CoffSymbol> {
    let mut symbols = Vec::new();
    let mut index = 0u32;
    let mut offset = header.pointer_to_symbol_table as usize;
    let symbol_size = header.symbol_size();
    while index < header.number_of_symbols {
        let Some(entry_end) = offset.checked_add(symbol_size) else {
            break;
        };
        if entry_end > bytes.len() {
            break;
        }
        let name = parse_coff_name(&bytes[offset..offset + 8], string_table);
        let value = read_u32(bytes, offset + 8).unwrap_or(0);
        // A bigobj symbol has a 32-bit section number, which moves the rest.
        let (section_number, type_at, class_at) = if header.bigobj {
            (read_i32(bytes, offset + 12).unwrap_or(0), 16, 18)
        } else {
            (i32::from(read_i16(bytes, offset + 12).unwrap_or(0)), 14, 16)
        };
        let symbol_type = read_u16(bytes, offset + type_at).unwrap_or(0);
        let storage_class = bytes[offset + class_at];
        let number_of_aux_symbols = bytes[offset + class_at + 1];
        let is_function_definition = section_number > 0
            && ((symbol_type >> 4) & 0x0f) == DT_FCN
            && matches!(storage_class, C_EXT | C_STAT);
        let mut total_size = 0u32;
        if is_function_definition
            && number_of_aux_symbols > 0
            && entry_end
                .checked_add(8)
                .is_some_and(|aux_end| aux_end <= bytes.len())
        {
            total_size = read_u32(bytes, entry_end + 4).unwrap_or(0);
        }
        symbols.push(CoffSymbol {
            index,
            name,
            value,
            section_number,
            symbol_type,
            storage_class,
            number_of_aux_symbols,
            total_size,
        });
        let advance = 1u32 + number_of_aux_symbols as u32;
        let Some(next_index) = index.checked_add(advance) else {
            break;
        };
        let Some(advance_bytes) = (advance as usize).checked_mul(symbol_size) else {
            break;
        };
        let Some(next_offset) = offset.checked_add(advance_bytes) else {
            break;
        };
        index = next_index;
        offset = next_offset;
    }
    symbols
}

fn classify_symbols(
    symbols: &[CoffSymbol],
    sections: &[CoffSection],
    slots: &relocations::ExternalSlots,
) -> Vec<FunctionInfo> {
    let mut functions = Vec::new();
    for symbol in symbols {
        if symbol.name.is_empty() || symbol.name.starts_with('.') {
            continue;
        }
        if symbol.number_of_aux_symbols > 0
            && (symbol.name == ".bf" || symbol.name == ".ef" || symbol.name == ".lf")
        {
            continue;
        }
        if symbol.section_number == 0 && symbol.storage_class == C_EXT {
            // `section_number == 0` with `value > 0` is an uninitialized COMMON
            // data variable (`value` holds the byte size), not an imported function.
            if symbol.value > 0 {
                continue;
            }
            let Some(address) = slots.address(symbol.index) else {
                continue;
            };
            functions.push(FunctionInfo {
                name: symbol.name.clone(),
                address,
                size: 0,
                is_export: false,
                is_import: true,
                origin: Some("coff-symbol-table".to_string()),
                kind: Some("undefined_external".to_string()),
                source_section: None,
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            });
            continue;
        }
        if symbol.section_number <= 0 {
            continue;
        }
        let section_index = (symbol.section_number - 1) as usize;
        let Some(section) = sections.get(section_index) else {
            continue;
        };
        let is_function_type = ((symbol.symbol_type >> 4) & 0x0f) == DT_FCN;
        let is_defined_code = section.is_executable()
            && matches!(symbol.storage_class, C_EXT | C_STAT)
            && (is_function_type || symbol.value < section.virtual_size);
        if !is_defined_code {
            continue;
        }
        functions.push(FunctionInfo {
            name: symbol.name.clone(),
            address: section.assigned_address.saturating_add(symbol.value as u64),
            size: symbol.total_size as u64,
            is_export: symbol.storage_class == C_EXT,
            is_import: false,
            origin: Some("coff-symbol-table".to_string()),
            kind: Some("code".to_string()),
            source_section: Some(section.name.clone()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        });
    }
    functions.sort_by_key(|function| (function.is_import, function.address, function.name.clone()));
    functions
        .dedup_by(|a, b| a.address == b.address && a.name == b.name && a.is_import == b.is_import);
    functions
}

fn parse_cfg_label_leaders(symbols: &[CoffSymbol], sections: &[CoffSection]) -> Vec<u64> {
    let mut leaders = Vec::new();
    for symbol in symbols {
        if symbol.storage_class != C_LABEL || symbol.section_number <= 0 {
            continue;
        }
        let section_index = (symbol.section_number - 1) as usize;
        let Some(section) = sections.get(section_index) else {
            continue;
        };
        if !section.is_executable() {
            continue;
        }
        leaders.push(section.assigned_address.saturating_add(symbol.value as u64));
    }
    leaders.sort_unstable();
    leaders.dedup();
    leaders
}

fn parse_string_table<'a>(bytes: &'a [u8], header: &CoffHeader) -> &'a [u8] {
    if header.pointer_to_symbol_table == 0 {
        return &[];
    }
    let Some(symtab_size) = (header.number_of_symbols as usize).checked_mul(header.symbol_size())
    else {
        return &[];
    };
    let Some(start) = (header.pointer_to_symbol_table as usize).checked_add(symtab_size) else {
        return &[];
    };
    let Some(header_end) = start.checked_add(4) else {
        return &[];
    };
    if header_end > bytes.len() {
        return &[];
    }
    let Some(size) = read_u32(bytes, start).map(|value| value as usize) else {
        return &[];
    };
    let Some(end) = start.checked_add(size) else {
        return &[];
    };
    if size < 4 || end > bytes.len() {
        return &[];
    }
    &bytes[start..end]
}

fn parse_coff_name(raw: &[u8], string_table: &[u8]) -> String {
    if raw.len() == 8 && raw[0..4] == [0, 0, 0, 0] {
        let offset = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        return extract_string_table_name(string_table, offset);
    }
    if raw.first() == Some(&b'/') {
        if let Ok(offset_text) = std::str::from_utf8(&raw[1..]) {
            let trimmed = offset_text.trim_end_matches('\0').trim();
            if let Ok(offset) = trimmed.parse::<usize>() {
                return extract_string_table_name(string_table, offset);
            }
        }
    }
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).to_string()
}

/// The name at `offset` in a COFF string table.
///
/// The table starts with its own four-byte size; names begin after it. An
/// offset inside the size -- 0 is what an all-zero name field gives -- names
/// nothing, and used to return the size's bytes as a name.
fn extract_string_table_name(string_table: &[u8], offset: usize) -> String {
    const STRING_TABLE_SIZE_FIELD: usize = 4;
    if offset < STRING_TABLE_SIZE_FIELD || offset >= string_table.len() {
        return String::new();
    }
    let end = string_table[offset..]
        .iter()
        .position(|byte| *byte == 0)
        .map(|rel| offset + rel)
        .unwrap_or(string_table.len());
    String::from_utf8_lossy(&string_table[offset..end]).to_string()
}

fn align_up(value: u64, alignment: u64) -> u64 {
    let alignment = alignment.max(1);
    value.saturating_add(alignment - 1) & !(alignment - 1)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn read_i16(bytes: &[u8], offset: usize) -> Option<i16> {
    let end = offset.checked_add(2)?;
    Some(i16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    let end = offset.checked_add(4)?;
    Some(i32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A string table is its own size (four bytes) and then the names; an
    /// offset into the size is not a name. An all-zero name field -- offset
    /// 0 -- used to come back as the size's bytes, here `"\u{c}"`.
    #[test]
    fn a_string_table_offset_inside_the_size_field_is_no_name() {
        let mut table = 12u32.to_le_bytes().to_vec();
        table.extend_from_slice(b"foo\0bar\0");
        let long = |offset: u32| {
            let mut raw = [0u8; 8];
            raw[4..].copy_from_slice(&offset.to_le_bytes());
            raw
        };
        for offset in 0..4 {
            assert_eq!(
                parse_coff_name(&long(offset), &table),
                "",
                "offset {offset}"
            );
        }
        for slash in [*b"/0\0\0\0\0\0\0", *b"/3\0\0\0\0\0\0"] {
            assert_eq!(parse_coff_name(&slash, &table), "");
        }
        // The control: real offsets, and an inline name, still resolve.
        assert_eq!(parse_coff_name(&long(4), &table), "foo");
        assert_eq!(parse_coff_name(&long(8), &table), "bar");
        assert_eq!(parse_coff_name(b"/8\0\0\0\0\0\0", &table), "bar");
        assert_eq!(parse_coff_name(b".text\0\0\0", &table), ".text");
    }

    #[test]
    fn coff_loader_preserves_zero_file_size_for_bss_honors_alignment_and_skips_common_symbols() {
        let mut bytes = vec![0u8; 512];
        // COFF Header (20 bytes): machine = AMD64 (0x8664), 2 sections, symtab at 160, 4 symbols
        bytes[0..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&160u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&4u32.to_le_bytes());

        // Section 1 (.text at offset 20..60): size_of_raw_data = 16, ptr = 100, align = 16 (5 << 20)
        bytes[20..25].copy_from_slice(b".text");
        bytes[36..40].copy_from_slice(&16u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&100u32.to_le_bytes());
        let text_chars =
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | (5 << 20);
        bytes[56..60].copy_from_slice(&text_chars.to_le_bytes());

        // Section 2 (.bss at offset 60..100): virtual_size = 128, size_of_raw_data = 0, ptr = 0, align = 64 (7 << 20)
        bytes[60..64].copy_from_slice(b".bss");
        bytes[68..72].copy_from_slice(&128u32.to_le_bytes());
        let bss_chars =
            IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | (7 << 20);
        bytes[96..100].copy_from_slice(&bss_chars.to_le_bytes());

        // Symbol 0 (offset 160): static section symbol `.text` with 1 aux record holding reloc count
        bytes[160..165].copy_from_slice(b".text");
        bytes[172..174].copy_from_slice(&1i16.to_le_bytes());
        bytes[174..176].copy_from_slice(&0u16.to_le_bytes()); // not DT_FCN
        bytes[176] = C_STAT;
        bytes[177] = 1; // 1 aux symbol
        // Aux record at 178: fake reloc/linenumbers at +4
        bytes[182..186].copy_from_slice(&0xdead_beef_u32.to_le_bytes());

        // Symbol 2 (offset 196): COMMON variable `comm_var`, section 0, value = 64, C_EXT
        bytes[196..204].copy_from_slice(b"comm_var");
        bytes[204..208].copy_from_slice(&64u32.to_le_bytes());
        bytes[208..210].copy_from_slice(&0i16.to_le_bytes());
        bytes[212] = C_EXT;

        // Symbol 3 (offset 214): External function `ext_fn`, section 0, value = 0, C_EXT
        bytes[214..220].copy_from_slice(b"ext_fn");
        bytes[222..226].copy_from_slice(&0u32.to_le_bytes());
        bytes[226..228].copy_from_slice(&0i16.to_le_bytes());
        bytes[228..230].copy_from_slice(&(DT_FCN << 4).to_le_bytes());
        bytes[230] = C_EXT;

        // String table size = 4 at offset 232
        bytes[232..236].copy_from_slice(&4u32.to_le_bytes());

        let binary =
            CoffLoader::parse(DataBuffer::Heap(bytes), "test.obj".to_string()).expect("parse coff");
        let bss = binary
            .sections
            .iter()
            .find(|s| s.name == ".bss")
            .expect(".bss section");
        assert_eq!(bss.virtual_size, 128);
        assert_eq!(bss.file_size, 0);
        assert_eq!(bss.virtual_address % 64, 0);

        assert!(
            !binary.functions.iter().any(|f| f.name == "comm_var"),
            "COMMON symbol must not be classified as an imported function: {:?}",
            binary.functions
        );
        assert!(
            binary
                .functions
                .iter()
                .any(|f| f.name == "ext_fn" && f.is_import),
            "undefined external symbol with value == 0 should be imported: {:?}",
            binary.functions
        );
    }
}
