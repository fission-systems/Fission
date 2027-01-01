//! Read-only global symbol and string-literal resolution for `builder_v2`.
//!
//! Emits `FlatSideMetadata::{string_literal_addresses, string_literal_alternates}`
//! explicitly alongside the flat blocks with zero side channels (ADR 0046).

use std::collections::BTreeMap;

use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::{
    MlilPreviewOptions, StringLiteralWidth, Utf16LiteralPrefix, is_string_literal_name,
    narrow_string_literal, string_literal_width, utf16_string_literal,
};
use fission_midend_prehir::{FlatSideMetadata, PreHirExpr};

const MAX_INLINE_STRING_LEN: usize = 512;
const MIN_UTF16_UNITS_FROM_BYTES: usize = 2;

/// Resolves pointer-width constant addresses into named globals or read-only
/// string literals while recording their source addresses for downstream print.
pub(super) struct LiteralResolver<'a> {
    options: &'a MlilPreviewOptions,
    binary: Option<&'a LoadedBinary>,
    addresses: BTreeMap<String, Option<u64>>,
}

struct StringLiteralReadings {
    narrow: Option<String>,
    utf16: Option<(String, Utf16LiteralPrefix)>,
}

fn is_non_data_metadata_section(name: &str) -> bool {
    let name = name.trim();
    matches!(
        name,
        ".interp"
            | ".dynsym"
            | ".dynstr"
            | ".symtab"
            | ".strtab"
            | ".shstrtab"
            | ".comment"
            | ".eh_frame"
            | ".eh_frame_hdr"
            | ".gcc_except_table"
            | ".gnu.hash"
            | ".gnu.version"
            | ".gnu.version_r"
            | ".gnu.version_d"
            | ".hash"
    ) || name.starts_with(".note.")
        || name.starts_with(".rela.")
        || name.starts_with(".rel.")
        || name.starts_with(".gnu.")
}

fn read_narrow_string(bytes: &[u8], start: usize, max_len: usize) -> Option<String> {
    let limit = bytes.len().min(start.saturating_add(max_len));
    let mut end = start;
    while end < limit {
        match bytes[end] {
            0 => break,
            byte if matches!(byte, 0x09 | 0x0a | 0x0d) || (0x20..0x7f).contains(&byte) => end += 1,
            _ => return None,
        }
    }
    if end == start || bytes.get(end) != Some(&0) {
        return None;
    }
    std::str::from_utf8(&bytes[start..end])
        .ok()
        .map(str::to_string)
}

fn is_utf16_text_unit(unit: u16) -> bool {
    matches!(unit, 0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0xa0..=0x17f)
}

fn read_utf16le_string(bytes: &[u8], start: usize, max_units: usize) -> Option<String> {
    let unit_at = |offset: usize| -> Option<u16> {
        let pair = bytes.get(offset..offset.checked_add(2)?)?;
        Some(u16::from_le_bytes([pair[0], pair[1]]))
    };
    if bytes.get(start.checked_sub(1)?) != Some(&0) {
        return None;
    }
    let mut cursor = start;
    for walked in 0..=max_units {
        let Some(unit) = cursor.checked_sub(2).and_then(unit_at) else {
            break;
        };
        if unit == 0 {
            if walked == 0 {
                break;
            }
            return None;
        }
        if !is_utf16_text_unit(unit) {
            break;
        }
        cursor -= 2;
    }
    let mut units = Vec::new();
    loop {
        let unit = unit_at(start + 2 * units.len())?;
        if unit == 0 {
            break;
        }
        if units.len() == max_units || !is_utf16_text_unit(unit) {
            return None;
        }
        units.push(unit);
    }
    if units.is_empty() || !units.iter().any(|&unit| unit < 0x80) {
        return None;
    }
    String::from_utf16(&units).ok()
}

impl<'a> LiteralResolver<'a> {
    pub(super) fn new(options: &'a MlilPreviewOptions, binary: Option<&'a LoadedBinary>) -> Self {
        Self {
            options,
            binary,
            addresses: BTreeMap::new(),
        }
    }

    fn record_address(&mut self, literal: &str, address: u64) {
        self.addresses
            .entry(literal.to_string())
            .and_modify(|known| {
                if *known != Some(address) {
                    *known = None;
                }
            })
            .or_insert(Some(address));
    }

    fn string_literal_readings(&self, address: u64) -> Option<StringLiteralReadings> {
        let binary = self.binary?;
        let inner = binary.inner();
        let section = inner.sections.iter().find(|section| {
            let start = section.virtual_address;
            start != 0
                && start
                    .checked_add(section.file_size.min(section.virtual_size))
                    .is_some_and(|end| (start..end).contains(&address))
        })?;
        if !section.is_readable
            || section.is_writable
            || section.is_executable
            || is_non_data_metadata_section(&section.name)
        {
            return None;
        }
        let offset_in_section = address.checked_sub(section.virtual_address)?;
        let file_offset = section.file_offset.checked_add(offset_in_section)? as usize;
        let section_end = section.file_offset.saturating_add(section.file_size) as usize;
        let data = inner.data.as_slice();
        let bytes = data.get(..section_end.min(data.len()))?;
        let narrow = read_narrow_string(bytes, file_offset, MAX_INLINE_STRING_LEN);
        let utf16 = (binary.is_little_endian() && address.is_multiple_of(2))
            .then(|| read_utf16le_string(bytes, file_offset, MAX_INLINE_STRING_LEN))
            .flatten()
            .map(|text| {
                let prefix = if inner.format.starts_with("PE") || inner.format.contains("COFF") {
                    Utf16LiteralPrefix::WideChar
                } else {
                    Utf16LiteralPrefix::Char16
                };
                (text, prefix)
            });
        Some(StringLiteralReadings { narrow, utf16 })
    }

    fn read_string_literal(&self, address: u64) -> Option<String> {
        let readings = self.string_literal_readings(address)?;
        let narrow = readings.narrow.as_ref();
        if narrow.is_some_and(|text| text.len() >= 2) {
            return narrow.map(|text| narrow_string_literal(text));
        }
        if let Some((text, prefix)) = &readings.utf16
            && *prefix == Utf16LiteralPrefix::WideChar
            && text.chars().count() >= MIN_UTF16_UNITS_FROM_BYTES
        {
            return Some(utf16_string_literal(text, *prefix));
        }
        narrow.map(|text| narrow_string_literal(text))
    }

    fn read_string_literal_with_width(
        &self,
        address: u64,
        width: StringLiteralWidth,
    ) -> Option<String> {
        let readings = self.string_literal_readings(address)?;
        match width {
            StringLiteralWidth::Narrow => readings.narrow.map(|text| narrow_string_literal(&text)),
            StringLiteralWidth::Utf16 => readings
                .utf16
                .map(|(text, prefix)| utf16_string_literal(&text, prefix)),
        }
    }

    /// Resolve a pointer-width constant `address` to a named global or a
    /// read-only string literal expression.
    pub(super) fn resolve_constant(&mut self, address: u64, size: u32) -> Option<PreHirExpr> {
        if address == 0 || self.options.pointer_size == 0 || size != self.options.pointer_size {
            return None;
        }
        if let Some(name) = self.options.global_names.get(&address) {
            if is_string_literal_name(name) {
                self.record_address(name, address);
            }
            return Some(PreHirExpr::AddressOfGlobal(name.clone()));
        }
        if let Some(literal) = self.read_string_literal(address) {
            self.record_address(&literal, address);
            return Some(PreHirExpr::AddressOfGlobal(literal));
        }
        None
    }

    /// Finalize resolved string-literal metadata for `FlatPreHirFunction`.
    pub(super) fn into_metadata(self) -> FlatSideMetadata {
        let mut string_literal_alternates = BTreeMap::new();
        for (name, address) in &self.addresses {
            let Some(addr) = *address else {
                continue;
            };
            let Some(width) = string_literal_width(name) else {
                continue;
            };
            let other = match width {
                StringLiteralWidth::Narrow => StringLiteralWidth::Utf16,
                StringLiteralWidth::Utf16 => StringLiteralWidth::Narrow,
            };
            if let Some(alternate) = self.read_string_literal_with_width(addr, other) {
                string_literal_alternates.insert(name.clone(), alternate);
            }
        }
        FlatSideMetadata {
            string_literal_addresses: self.addresses,
            string_literal_alternates,
            ..FlatSideMetadata::default()
        }
    }
}
