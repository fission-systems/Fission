//! ASCII/UTF-8 string scanning for data sections.
//!
//! Scans `.rdata`, `.rodata` and similar read-only sections for null-terminated
//! strings to support string inlining in decompiled output (e.g. `printf(0x408020)`
//! → `printf("Hello")`).

use std::collections::{BTreeMap, HashMap, btree_map::Entry};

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

/// Minimum share of printable ASCII bytes to consider valid: four in five.
/// 80% matches DataSectionScanner / STRING_INLINING.md criteria.
const MIN_PRINTABLE_SHARE: (usize, usize) = (4, 5);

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
    // The runs between terminators are taken as they are found: a section
    // of mostly zero bytes has a terminator per byte, and a list of them
    // all was most of what scanning it cost.
    let mut start = 0usize;
    while let Some(len) = data[start..].iter().position(|&byte| byte == 0) {
        let end = start + len;
        if end > start {
            scan_terminated_run(data, start, end, base_addr, &mut result);
        }
        start = end + 1;
    }
    // The bytes behind the last terminator, when the caller has shown that
    // one follows the section.
    if trailing_nul_proven && data.len() > start {
        scan_terminated_run(data, start, data.len(), base_addr, &mut result);
    }
    result
}

/// Record the string that ends at `end`, the offset of a terminator, in the
/// run `data[start..end]` that holds no terminator of its own.
fn scan_terminated_run(
    data: &[u8],
    start: usize,
    end: usize,
    base_addr: u64,
    result: &mut HashMap<u64, String>,
) {
    let limit = start.max(end.saturating_sub(MAX_STRING_LEN - 1));
    let mut best_offset = None;
    let mut printable_count = 0usize;

    for i in (limit..end).rev() {
        if is_printable(data[i]) {
            printable_count += 1;
        }
        let len = end - i;
        if len >= MIN_STRING_LEN && meets_printable_ratio(printable_count, len) {
            best_offset = Some(i);
        }
    }

    let best_offset = best_offset.or_else(|| {
        // Below the minimum, but a format specifier is not something
        // pointer bytes produce -- see `is_short_format_string`.
        is_short_format_string(&data[start..end]).then_some(start)
    });

    if let Some(offset) = best_offset {
        let va = base_addr.wrapping_add(offset as u64);
        let bytes = &data[offset..end];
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

/// Whether `printable` of `len` bytes reach [`MIN_PRINTABLE_SHARE`].
///
/// In whole numbers: this is asked once per byte of every section scanned,
/// where a floating-point division was most of the loop. A test holds it to
/// the ratio `0.80` for every count and every length a string can have.
fn meets_printable_ratio(printable: usize, len: usize) -> bool {
    let (of_them, in_every) = MIN_PRINTABLE_SHARE;
    printable * in_every >= len * of_them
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

struct BoundaryEvent {
    address: u64,
    starts: bool,
    // File offset minus virtual address. None is readable zero-fill.
    file_mapping: Option<i128>,
}

/// Resolve the requested boundary bytes in a sweep, with two events per
/// backing range. Relocatable sections can overlap at placeholder addresses,
/// so a single zero-filled view does not prove that a file-backed byte is zero.
fn proven_nul_boundaries(
    mut boundaries: Vec<u64>,
    sections: &[SectionInfo],
    data: &[u8],
) -> Vec<u64> {
    if boundaries.is_empty() {
        return boundaries;
    }
    boundaries.sort_unstable();
    boundaries.dedup();

    let mut events = Vec::new();
    let mut add_span = |start, end, file_mapping| {
        if start < end {
            events.extend([
                BoundaryEvent {
                    address: start,
                    starts: true,
                    file_mapping,
                },
                BoundaryEvent {
                    address: end,
                    starts: false,
                    file_mapping,
                },
            ]);
        }
    };
    // Mark disjoint ranges so only a plain NOBITS section that owns its
    // mapped range can supply zeros. File-backed sections may have zero tails.
    let mut spans: Vec<_> = sections
        .iter()
        .filter_map(|section| {
            let start = section.virtual_address;
            let end = start.saturating_add(mapped_len(section));
            (section.is_readable && start < end).then_some((start, end, section))
        })
        .collect();
    spans.sort_unstable_by_key(|&(start, end, _)| (start, end));
    let mut earlier_end = 0;
    for (index, &(start, end, section)) in spans.iter().enumerate() {
        let overlaps = start < earlier_end
            || spans
                .get(index + 1)
                .is_some_and(|&(next_start, _, _)| next_start < end);
        earlier_end = earlier_end.max(end);
        let file_end = start.saturating_add(section.file_size.min(end - start));
        add_span(
            start,
            file_end,
            Some(i128::from(section.file_offset) - i128::from(start)),
        );
        if section.file_size > 0 || (!overlaps && !is_tls_nobits(&section.name)) {
            add_span(file_end, end, None);
        }
    }
    events.sort_unstable_by_key(|event| event.address);
    let mut events = events.into_iter().peekable();
    let mut file_mappings = BTreeMap::<i128, usize>::new();
    let mut readable_zero_fills = 0usize;
    boundaries.retain(|&address| {
        while let Some(event) = events.next_if(|event| event.address <= address) {
            match (event.file_mapping, event.starts) {
                (Some(mapping), true) => *file_mappings.entry(mapping).or_default() += 1,
                (Some(mapping), false) => {
                    if let Entry::Occupied(mut count) = file_mappings.entry(mapping) {
                        *count.get_mut() -= 1;
                        if *count.get() == 0 {
                            count.remove();
                        }
                    }
                }
                (None, true) => readable_zero_fills += 1,
                (None, false) => readable_zero_fills -= 1,
            }
        }

        if file_mappings.is_empty() {
            return readable_zero_fills > 0;
        }
        // Views of the same physical byte corroborate each other, and views
        // of distinct bytes that are all NUL agree. A view with a non-NUL byte
        // contradicts the boundary, so every backing key must read as zero.
        file_mappings.keys().all(|&offset_delta| {
            usize::try_from(i128::from(address) + offset_delta)
                .ok()
                .and_then(|offset| data.get(offset))
                == Some(&0)
        })
    });
    boundaries
}

/// Scan all applicable data sections and merge results into a single map.
///
/// Sections whose names match `DATA_SECTION_NAMES` are scanned. Overlapping
/// result addresses are resolved by first-come wins. An unterminated slice
/// can only contribute its trailing run when the mapped boundary proves a NUL.
pub fn scan_ascii_strings_from_sections(
    data: &[u8],
    sections: &[SectionInfo],
) -> HashMap<u64, String> {
    let mut slices = Vec::new();
    let mut boundaries = Vec::new();
    for section in sections {
        if !is_data_section(&section.name) {
            continue;
        }
        let mapped_file_len = section.file_size.min(mapped_len(section));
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
        let boundary = if slice.last() == Some(&0) {
            None
        } else {
            section.virtual_address.checked_add(mapped_file_len)
        };
        boundaries.extend(boundary);
        slices.push((section.virtual_address, slice, boundary));
    }

    let proven = proven_nul_boundaries(boundaries, sections, data);
    let mut merged = HashMap::new();
    for (base_addr, slice, boundary) in slices {
        let trailing_nul = boundary.is_some_and(|address| proven.binary_search(&address).is_ok());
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

    /// The share of printable bytes as the scanner used to compare it.
    const MIN_PRINTABLE_RATIO: f64 = 0.80;

    /// The scanner as it was before it stopped listing every terminator and
    /// dividing per byte: what the one above has to agree with.
    fn reference_scan(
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

                let best_offset = best_offset
                    .or_else(|| is_short_format_string(&data[start..end]).then_some(start));

                if let Some(offset) = best_offset {
                    let len = end - offset;
                    let va = base_addr.wrapping_add(offset as u64);
                    let bytes = &data[offset..offset + len];
                    result.insert(va, String::from_utf8_lossy(bytes).into_owned());
                }
            }
            start = end + 1;
        }

        result
    }

    /// A small deterministic generator: the same inputs on every run.
    struct Sequence(u64);

    impl Sequence {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    #[test]
    fn the_whole_number_ratio_rule_is_the_ratio() {
        for len in 1..=MAX_STRING_LEN {
            for printable in 0..=len {
                assert_eq!(
                    meets_printable_ratio(printable, len),
                    printable as f64 / len as f64 >= MIN_PRINTABLE_RATIO,
                    "{printable} of {len}"
                );
            }
        }
    }

    #[test]
    fn the_scan_finds_what_the_reference_scan_finds() {
        // What a byte is drawn from decides what kind of section it looks
        // like: text, text among binary, mostly padding, anything at all.
        let alphabets: [&[u8]; 5] = [
            b"abcdefghijklmnopqrstuvwxyz %dsx\n\t\0",
            b"ab%d\0\0\0\0\0\0\0\0\0\0\x01\xff",
            b"Hello, world %s\0\x80\x90\xc3\xa9\x01\x02",
            b"\0",
            b"abcdefgh",
        ];
        let mut sequence = Sequence(0x9E37_79B9_7F4A_7C15);
        let mut scanned = 0usize;
        let mut found = 0usize;
        for round in 0..600 {
            let len = match round % 6 {
                0 => sequence.below(8) as usize,
                1..=3 => sequence.below(300) as usize,
                4 => MAX_STRING_LEN - 3 + sequence.below(8) as usize,
                _ => 2 * MAX_STRING_LEN + sequence.below(3000) as usize,
            };
            let data: Vec<u8> = if round % 7 == 6 {
                (0..len).map(|_| sequence.next() as u8).collect()
            } else {
                let alphabet = alphabets[round % alphabets.len()];
                (0..len)
                    .map(|_| alphabet[sequence.below(alphabet.len() as u64) as usize])
                    .collect()
            };
            let base = [0, 0x1000, u64::MAX - 5][round % 3];
            for trailing in [false, true] {
                let expected = reference_scan(&data, base, trailing);
                assert_eq!(
                    scan_ascii_strings_inner(&data, base, trailing),
                    expected,
                    "round {round}, trailing {trailing}, {data:?}"
                );
                found += expected.len();
            }
            scanned += len;
        }
        // The inputs exercised the scan: there was something to find.
        assert!(scanned > 500_000, "{scanned}");
        assert!(found > 5_000, "{found}");
    }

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

    #[test]
    fn overlapping_file_bytes_override_virtual_zero_fill() {
        let same_section_tail = [
            section_info(".rodata", 0x2000, 6, 0, 5),
            section_info(".data", 0x2005, 6, 5, 6),
        ];
        let adjacent_bss = [
            section_info(".rodata", 0x2000, 5, 0, 5),
            section_info(".bss", 0x2005, 6, 0, 0),
            section_info(".data", 0x2005, 6, 5, 6),
        ];
        for sections in [same_section_tail.as_slice(), adjacent_bss.as_slice()] {
            let nonzero = scan_ascii_strings_from_sections(b"HELLOWORLD\0", sections);
            assert!(!nonzero.contains_key(&0x2000), "{nonzero:?}");
            assert_eq!(nonzero.get(&0x2005).map(String::as_str), Some("WORLD"));

            let zero = scan_ascii_strings_from_sections(b"HELLO\0NEXT\0", sections);
            assert_eq!(zero.get(&0x2000).map(String::as_str), Some("HELLO"));
        }
    }

    #[test]
    fn overlapping_file_views_cannot_supply_conflicting_terminators() {
        // Two views of address 0x2005 with distinct backing bytes: one is NUL,
        // the other is 'W'. Neither may prove the boundary, whichever view
        // has the lower (file_offset - va) key.
        let rodata = section_info(".rodata", 0x2000, 5, 0, 5);
        // data[5] == 0, data[6] == 'W'.
        let data = b"HELLO\0WORLD\0";
        let zero_lower = [
            rodata.clone(),
            section_info(".data.rel.ro", 0x2005, 1, 5, 1), // byte 0, lower key
            section_info(".data", 0x2005, 6, 6, 6),        // byte 'W', higher key
        ];
        // data2[5] == 'W', data2[10] == 0.
        let data2 = b"HELLOWORLD\0";
        let zero_higher = [
            rodata.clone(),
            section_info(".data.rel.ro", 0x2005, 1, 10, 1), // byte 0, higher key
            section_info(".data", 0x2005, 6, 5, 6),         // byte 'W', lower key
        ];
        for (bytes, sections, world) in [
            (data.as_slice(), &zero_lower, 0x2005),
            (data2.as_slice(), &zero_higher, 0x2005),
        ] {
            let conflicting = scan_ascii_strings_from_sections(bytes, sections);
            assert!(!conflicting.contains_key(&0x2000), "{conflicting:?}");
            assert_eq!(conflicting.get(&world).map(String::as_str), Some("WORLD"));
        }

        // Aliases with the same backing byte supply the same evidence.
        let aliased = [
            rodata.clone(),
            section_info(".data.rel.ro", 0x2005, 1, 5, 1),
            section_info(".data", 0x2005, 6, 5, 6),
        ];
        let proven = scan_ascii_strings_from_sections(b"HELLO\0NEXT\0", &aliased);
        assert_eq!(proven.get(&0x2000).map(String::as_str), Some("HELLO"));
    }

    #[test]
    fn overlapping_file_views_that_all_read_nul_prove_the_boundary() {
        // data[5] and data[6] are both NUL and back distinct (offset - va) keys.
        let sections = [
            section_info(".rodata", 0x2000, 5, 0, 5),
            section_info(".data.rel.ro", 0x2005, 1, 5, 1),
            section_info(".data", 0x2005, 6, 6, 6),
        ];
        let map = scan_ascii_strings_from_sections(b"HELLO\0\0WORLD\0", &sections);
        assert_eq!(map.get(&0x2000).map(String::as_str), Some("HELLO"));
    }
}
