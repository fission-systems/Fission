//! ASCII/UTF-8 string scanning for data sections.
//!
//! Scans `.rdata`, `.rodata` and similar read-only sections for null-terminated
//! strings to support string inlining in decompiled output (e.g. `printf(0x408020)`
//! → `printf("Hello")`).

use std::collections::HashMap;

use crate::loader::types::SectionInfo;

/// Section names that typically contain string literals (read-only data).
/// Matches DataSectionScanner / DecompilationPipeline conventions.
const DATA_SECTION_NAMES: &[&str] = &[
    ".rdata",       // PE read-only data
    ".rodata",      // ELF read-only data
    ".data",        // PE/ELF writable data (may contain string literals)
    "__const",      // Mach-O read-only constants
    "__DATA_CONST", // Mach-O data const
    "__cstring",    // Mach-O null-terminated string literals
    ".data.rel.ro", // ELF RELRO (read-only after relocation)
];

/// Minimum string length to consider (avoids noise from shorts like "AA", "x").
pub const MIN_STRING_LEN: usize = 4;

/// Maximum string length to consider (avoids huge bogus strings).
pub const MAX_STRING_LEN: usize = 1024;

/// Minimum ratio of printable ASCII bytes (0-127) to consider valid.
/// 80% matches DataSectionScanner / STRING_INLINING.md criteria.
const MIN_PRINTABLE_RATIO: f64 = 0.80;

/// Bytes considered printable: space through tilde (32-126), plus newline, cr, tab.
fn is_printable(b: u8) -> bool {
    matches!(b, 0x09 | 0x0a | 0x0d) || (b >= 0x20 && b <= 0x7e)
}

/// Scan a byte slice for null-terminated ASCII strings.
///
/// Only explicit `0x00` terminators inside `data` qualify; reaching the end of
/// `data` without a NUL byte does not fabricate a terminated string literal.
///
/// # Arguments
/// * `data` - Raw section bytes
/// * `base_addr` - Virtual address of the start of the section
///
/// # Returns
/// Map of virtual address → string content (without null terminator).
pub fn scan_ascii_strings(data: &[u8], base_addr: u64) -> HashMap<u64, String> {
    scan_ascii_strings_inner(data, base_addr, false)
}

fn scan_ascii_strings_inner(
    data: &[u8],
    base_addr: u64,
    trailing_nul_proven: bool,
) -> HashMap<u64, String> {
    let mut result = HashMap::new();
    let section_size = data.len();

    let mut null_indices = Vec::new();
    for (i, &b) in data.iter().enumerate() {
        if b == 0 {
            null_indices.push(i);
        }
    }
    if trailing_nul_proven && data.last() != Some(&0) {
        null_indices.push(section_size);
    }

    let mut start = 0usize;
    for &end in &null_indices {
        if end > start {
            let limit = start.max(end.saturating_sub(MAX_STRING_LEN - 1));
            let mut best_offset = None;
            let mut printable_count = 0usize;

            for i in (limit..end).rev() {
                if is_printable(data[i]) {
                    printable_count += 1;
                }
                let len = end - i;
                if len >= MIN_STRING_LEN {
                    let ratio = printable_count as f64 / len as f64;
                    if ratio >= MIN_PRINTABLE_RATIO {
                        best_offset = Some(i);
                    }
                }
            }

            let best_offset = best_offset.or_else(|| {
                // Below the minimum, but a format specifier is not something
                // pointer bytes produce -- see `is_short_format_string`.
                is_short_format_string(&data[start..end]).then_some(start)
            });

            if let Some(offset) = best_offset {
                let len = end - offset;
                let va = base_addr.wrapping_add(offset as u64);
                let bytes = &data[offset..offset + len];
                match std::str::from_utf8(bytes) {
                    Ok(s) => {
                        result.insert(va, s.to_string());
                    }
                    Err(_) => {
                        result.insert(va, String::from_utf8_lossy(bytes).into_owned());
                    }
                }
            }
        }
        start = end + 1;
    }

    result
}

/// Whether a run shorter than [`MIN_STRING_LEN`] is a format string anyway.
///
/// The minimum exists because a blind scan of a data section finds far more
/// coincidence than content: across twenty test binaries there are 9,120
/// null-delimited runs of three bytes or fewer, and nearly all of them are the
/// low halves of pointers in a jump table -- `pI`, `@0`, ` @`.
///
/// Twelve of those 9,120 contain a printf conversion specifier, and all twelve
/// are real: `%p`, `%d\n`, `%%`. Pointer bytes do not produce `%` followed by
/// a conversion character, so the specifier is what separates the two, not the
/// length. They are worth recovering because a format string says what a
/// function does: without this, `printf("%d\n", x)` prints as
/// `FUN_0x140002700(5368725523, x)`.
fn is_short_format_string(run: &[u8]) -> bool {
    if run.is_empty() || run.len() >= MIN_STRING_LEN || !run.iter().all(|&b| is_printable(b)) {
        return false;
    }
    let mut bytes = run.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            continue;
        }
        // Skip flags, width and precision to reach the conversion character.
        let mut next = bytes.next();
        while matches!(next, Some(b) if b.is_ascii_digit()
            || matches!(b, b'-' | b'+' | b' ' | b'#' | b'.' | b'*'
                | b'h' | b'l' | b'L' | b'q' | b'j' | b'z' | b't'))
        {
            next = bytes.next();
        }
        if matches!(
            next,
            Some(
                b'd' | b'i'
                    | b'o'
                    | b'u'
                    | b'x'
                    | b'X'
                    | b'e'
                    | b'E'
                    | b'f'
                    | b'g'
                    | b'G'
                    | b'a'
                    | b'A'
                    | b'c'
                    | b's'
                    | b'p'
                    | b'n'
                    | b'%'
            )
        ) {
            return true;
        }
    }
    false
}

/// Thread-local-storage NOBITS templates. They are SHF_ALLOC (so the loader marks
/// them readable) but occupy no address space of their own: their VA range
/// overlaps whatever follows, so they prove nothing about the byte at that VA.
fn is_tls_nobits(name: &str) -> bool {
    matches!(name.trim_matches('\0'), ".tbss" | "__thread_bss")
}

fn mapped_len(section: &SectionInfo) -> u64 {
    if section.virtual_size > 0 {
        section.virtual_size
    } else {
        section.file_size
    }
}

fn section_has_proven_trailing_nul(
    section: &SectionInfo,
    mapped_file_len: u64,
    sections: &[SectionInfo],
    data: &[u8],
) -> bool {
    // Explicit zero-filled tail inside the same mapped section (e.g. `.data`
    // where `virtual_size > file_size`).
    if section.virtual_size > mapped_file_len {
        return true;
    }
    let Some(va_after) = section.virtual_address.checked_add(mapped_file_len) else {
        return false;
    };
    let covering = |other: &&SectionInfo| {
        let other_mapped = mapped_len(other);
        other.is_readable
            && other_mapped > 0
            && va_after >= other.virtual_address
            && va_after < other.virtual_address.saturating_add(other_mapped)
    };
    // A file-backed section covering the address decides by its own byte; this
    // takes precedence over any zero-fill claim at the same address.
    let mut file_backed = false;
    let mut zero_fill = false;
    for other in sections.iter().filter(covering) {
        let rel = va_after - other.virtual_address;
        if rel < other.file_size {
            file_backed = true;
            let byte = other
                .file_offset
                .checked_add(rel)
                .and_then(|p| usize::try_from(p).ok())
                .and_then(|pos| data.get(pos).copied());
            if byte != Some(0) {
                return false;
            }
        } else if other.file_size > 0 {
            // Zero tail of a file-backed section.
            zero_fill = true;
        } else if !is_tls_nobits(&other.name) && !overlaps_other_section(other, sections) {
            // Plain NOBITS (`.bss`) that owns its address range.
            zero_fill = true;
        }
    }
    file_backed || zero_fill
}

fn overlaps_other_section(target: &SectionInfo, sections: &[SectionInfo]) -> bool {
    let start = target.virtual_address;
    let end = start.saturating_add(mapped_len(target));
    sections.iter().any(|other| {
        if std::ptr::eq(other, target) || !other.is_readable {
            return false;
        }
        let other_end = other.virtual_address.saturating_add(mapped_len(other));
        mapped_len(other) > 0 && other.virtual_address < end && start < other_end
    })
}

/// Scan all applicable data sections and merge results into a single map.
///
/// Sections whose names match `DATA_SECTION_NAMES` are scanned. Overlapping
/// addresses are resolved by first-come (lower address) wins.
pub fn scan_ascii_strings_from_sections(
    data: &[u8],
    sections: &[SectionInfo],
) -> HashMap<u64, String> {
    let mut merged = HashMap::new();
    for section in sections {
        if !is_data_section(&section.name) {
            continue;
        }
        let mapped_file_len = if section.virtual_size > 0 {
            section.file_size.min(section.virtual_size)
        } else {
            section.file_size
        };
        let Ok(file_start) = usize::try_from(section.file_offset) else {
            continue;
        };
        let Ok(mapped_len_usize) = usize::try_from(mapped_file_len) else {
            continue;
        };
        let Some(file_end) = file_start.checked_add(mapped_len_usize) else {
            continue;
        };
        if file_end > data.len() || file_start >= file_end {
            continue;
        }
        let slice = &data[file_start..file_end];
        let base_addr = section.virtual_address;
        // A last byte that is already NUL needs no boundary proof.
        let trailing_nul = slice.last() == Some(&0)
            || section_has_proven_trailing_nul(section, mapped_file_len, sections, data);
        let found = scan_ascii_strings_inner(slice, base_addr, trailing_nul);
        for (va, s) in found {
            merged.entry(va).or_insert(s);
        }
    }
    merged
}

fn is_data_section(name: &str) -> bool {
    let name = name.trim_matches('\0');
    DATA_SECTION_NAMES.iter().any(|&n| name == n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_basic() {
        let data = b"Hello\0World\0\x00\x00\x00\x00";
        let map = scan_ascii_strings(data, 0x1000);
        assert_eq!(map.get(&0x1000), Some(&"Hello".to_string()));
        assert_eq!(map.get(&0x1006), Some(&"World".to_string()));
    }

    #[test]
    fn test_scan_min_length() {
        let data = b"Hi\0"; // too short
        let map = scan_ascii_strings(data, 0);
        assert!(map.is_empty());
    }

    #[test]
    fn test_scan_with_newline() {
        let data = b"Line1\nLine2\0";
        let map = scan_ascii_strings(data, 0);
        assert_eq!(map.get(&0), Some(&"Line1\nLine2".to_string()));
    }

    #[test]
    fn does_not_invent_section_end_terminator() {
        let base = 0x1000;
        assert!(scan_ascii_strings(b"HELLO", base).is_empty());
        assert_eq!(
            scan_ascii_strings(b"HELLO\0", base)
                .get(&base)
                .map(String::as_str),
            Some("HELLO")
        );
        let mixed = scan_ascii_strings(b"OKAY\0TAIL", base);
        assert_eq!(mixed.get(&base).map(String::as_str), Some("OKAY"));
        assert!(!mixed.contains_key(&(base + 5)));
    }

    fn section_info(
        name: &str,
        va: u64,
        vsize: u64,
        file_offset: u64,
        file_size: u64,
    ) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: vsize,
            file_offset,
            file_size,
            is_executable: false,
            is_readable: true,
            is_writable: name == ".data" || name == ".bss",
        }
    }

    #[test]
    fn section_scan_requires_explicit_nul_or_proven_zero_boundary() {
        // 1. Standalone unterminated .rodata must not fabricate a trailing NUL.
        let unterm =
            scan_ascii_strings_from_sections(b"HELLO", &[section_info(".rodata", 0x2000, 5, 0, 5)]);
        assert!(unterm.is_empty(), "expected no strings, got {unterm:?}");

        // 2. Adjacent section starting with non-zero bytes does not terminate.
        let mut non_zero_next = Vec::new();
        non_zero_next.extend_from_slice(b"HELLO");
        non_zero_next.extend_from_slice(b"WORLD\0");
        let adj_nonzero = scan_ascii_strings_from_sections(
            &non_zero_next,
            &[
                section_info(".rodata", 0x2000, 5, 0, 5),
                section_info(".data", 0x2005, 6, 5, 6),
            ],
        );
        assert!(!adj_nonzero.contains_key(&0x2000));
        assert_eq!(adj_nonzero.get(&0x2005).map(String::as_str), Some("WORLD"));

        // 3. Explicit zero-fill tail in the same section (`virtual_size > file_size`) proves NUL.
        let zero_tail =
            scan_ascii_strings_from_sections(b"HELLO", &[section_info(".data", 0x2000, 16, 0, 5)]);
        assert_eq!(zero_tail.get(&0x2000).map(String::as_str), Some("HELLO"));

        // 4. Adjacent `.bss` zero-fill section at exact end proves NUL.
        let bss_adj = scan_ascii_strings_from_sections(
            b"HELLO",
            &[
                section_info(".rodata", 0x2000, 5, 0, 5),
                section_info(".bss", 0x2005, 16, 0, 0),
            ],
        );
        assert_eq!(bss_adj.get(&0x2000).map(String::as_str), Some("HELLO"));

        // 5. Adjacent readable section starting with 0x00 proves NUL.
        let mut zero_byte_next = Vec::new();
        zero_byte_next.extend_from_slice(b"HELLO");
        zero_byte_next.extend_from_slice(b"\0NEXT\0");
        let adj_zero = scan_ascii_strings_from_sections(
            &zero_byte_next,
            &[
                section_info(".rodata", 0x2000, 5, 0, 5),
                section_info(".data", 0x2005, 6, 5, 6),
            ],
        );
        assert_eq!(adj_zero.get(&0x2000).map(String::as_str), Some("HELLO"));
        assert_eq!(adj_zero.get(&0x2006).map(String::as_str), Some("NEXT"));

        // 6. Genuine NUL ending at the very last byte is preserved.
        let exact_end = scan_ascii_strings_from_sections(
            b"HELLO\0",
            &[section_info(".rodata", 0x2000, 6, 0, 6)],
        );
        assert_eq!(exact_end.get(&0x2000).map(String::as_str), Some("HELLO"));
    }

    #[test]
    fn tls_nobits_overlapping_file_backed_section_is_not_zero_fill_proof() {
        // .rodata "HELLO" | .data "WORLD\0" at 0x2005 | .tbss overlapping .data.
        let data = b"HELLOWORLD\0";
        let sections = [
            section_info(".rodata", 0x2000, 5, 0, 5),
            section_info(".data", 0x2005, 6, 5, 6),
            section_info(".tbss", 0x2005, 16, 0, 0),
        ];
        let map = scan_ascii_strings_from_sections(data, &sections);
        assert!(!map.contains_key(&0x2000), "got {map:?}");
        assert_eq!(map.get(&0x2005).map(String::as_str), Some("WORLD"));
        // A lone .tbss must not prove a boundary either.
        let lone = scan_ascii_strings_from_sections(
            b"HELLO",
            &[
                section_info(".rodata", 0x2000, 5, 0, 5),
                section_info(".tbss", 0x2005, 16, 0, 0),
            ],
        );
        assert!(lone.is_empty(), "got {lone:?}");
        // An overlapping non-TLS NOBITS section is not proof either.
        let overlap = scan_ascii_strings_from_sections(
            b"HELLO",
            &[
                section_info(".rodata", 0x2000, 5, 0, 5),
                section_info(".bss", 0x2005, 16, 0, 0),
                section_info(".other", 0x2008, 16, 0, 0),
            ],
        );
        assert!(overlap.is_empty(), "got {overlap:?}");
    }

    #[test]
    fn mapped_length_is_bounded_by_virtual_size() {
        // file_size 11 but only 5 bytes are mapped: the NUL at offset 10 is not
        // part of the mapped section, so "HELLO" is unterminated.
        let map = scan_ascii_strings_from_sections(
            b"HELLOWORLD\0",
            &[section_info(".rodata", 0x2000, 5, 0, 11)],
        );
        assert!(map.is_empty(), "got {map:?}");
    }

    #[test]
    fn unreadable_section_is_not_boundary_proof() {
        let mut bss = section_info(".bss", 0x2005, 16, 0, 0);
        bss.is_readable = false;
        let zero_fill = scan_ascii_strings_from_sections(
            b"HELLO",
            &[section_info(".rodata", 0x2000, 5, 0, 5), bss],
        );
        assert!(zero_fill.is_empty(), "got {zero_fill:?}");
        let mut zero_byte = section_info(".data", 0x2005, 6, 5, 6);
        zero_byte.is_readable = false;
        let file_backed = scan_ascii_strings_from_sections(
            b"HELLO\0NEXT\0",
            &[section_info(".rodata", 0x2000, 5, 0, 5), zero_byte],
        );
        assert!(!file_backed.contains_key(&0x2000), "got {file_backed:?}");
    }
}
