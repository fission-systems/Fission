//! Static VM-protection recognition: protector sections, x86 handler-dispatch
//! patterns, and the entry points/functions that fall inside virtualized
//! ranges. This only marks what looks virtualized; it never devirtualizes.
//!
//! The report is recorded on every loaded image as `vm_protection`.

use serde::Serialize;

use crate::loader::LoadedBinary;

/// Bump when a field changes meaning or a signal is added.
pub const VM_RECOGNITION_SCHEMA_VERSION: u32 = 1;

/// Cap on executable bytes scanned across all sections for handler patterns.
const MAX_VM_SCAN_BYTES: usize = 16 * 1024 * 1024;
/// Minimum indirect-jump sites (`FF /4`) before a handler cluster is plausible.
const MIN_HANDLER_SITES: usize = 6;
/// Dense handler stubs: at least this many indirect jumps per KiB of span.
const MIN_DISPATCH_DENSITY_PER_KIB: u64 = 8;
/// A handler cluster must fit in this span before density is considered.
const MAX_HANDLER_SPAN: u64 = 4096;
/// Mutated protector sections can spread handler stubs across megabytes.
/// Require a large indirect-jump population plus a table dispatch before
/// treating such a spread section as a handler cluster.
const MIN_SPREAD_HANDLER_SITES: usize = 256;
/// Mutated protector sections without a SIB*8 table (e.g. direct-threaded
/// dispatch) need a higher indirect-jump population before marking `suspected`.
const MIN_SPREAD_DIRECT_HANDLER_SITES: usize = 512;
/// Minimum section size for the large-spread handler-cluster heuristic.
const MIN_SPREAD_HANDLER_SECTION_BYTES: u64 = 64 * 1024;
/// Cap on reported handler sites so the fact stays bounded.
const MAX_REPORTED_HANDLER_SITES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VmFamily {
    VmProtect,
    Themida,
    WinLicense,
    CodeVirtualizer,
}

impl VmFamily {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::VmProtect => "VMProtect",
            Self::Themida => "Themida",
            Self::WinLicense => "WinLicense",
            Self::CodeVirtualizer => "CodeVirtualizer",
        }
    }

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::VmProtect => "vm_protect",
            Self::Themida => "themida",
            Self::WinLicense => "winlicense",
            Self::CodeVirtualizer => "code_virtualizer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VmRecognitionVerdict {
    /// No protector section and no strong handler-dispatch cluster.
    NotProtected,
    /// A strong handler-dispatch cluster without a recognized protector
    /// section name.
    Suspected,
    /// A recognized protector section name (VMP0/VMP1, Themida, WinLicense).
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VmSignalKind {
    /// A section name specific to a VM protector family.
    ProtectorSectionName,
    /// The image entry point lies inside a marked virtualized range.
    EntryInVirtualizedRange,
    /// A dense cluster of indirect jump (`FF /4`) handler stubs.
    HandlerDispatchPattern,
    /// An indexed indirect jump (`jmp [base + index*8 + disp]`) dispatcher.
    HandlerTableDispatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmSignal {
    pub kind: VmSignalKind,
    /// Section or address the signal rests on.
    pub location: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VirtualizedRange {
    pub section: String,
    pub family: VmFamily,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HandlerSiteKind {
    /// `jmp reg` / non-indexed memory indirect jump.
    DispatchJump,
    /// `jmp [base + index*8 + disp]` table dispatch.
    TableDispatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandlerPatternSite {
    pub section: String,
    pub address: u64,
    pub kind: HandlerSiteKind,
}

/// The loader's VM-protection recognition fact for one image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmRecognitionReport {
    pub schema_version: u32,
    pub verdict: VmRecognitionVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<VmFamily>,
    pub signals: Vec<VmSignal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtualized_ranges: Vec<VirtualizedRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtualized_entry_point: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtualized_functions: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handler_patterns: Vec<HandlerPatternSite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

impl VmRecognitionReport {
    #[must_use]
    pub fn verdict_is_protected(&self) -> bool {
        self.verdict != VmRecognitionVerdict::NotProtected
    }

    /// Whether `address` falls inside a marked protector section or is the
    /// marked virtualized entry point.
    #[must_use]
    pub fn is_virtualized(&self, address: u64) -> bool {
        self.virtualized_entry_point == Some(address)
            || self
                .virtualized_ranges
                .iter()
                .any(|range| address >= range.start && address < range.end)
    }
}

fn family_for_section(name: &str, has_cv_pair: bool) -> Option<VmFamily> {
    let bare = name.trim().trim_start_matches('.').to_ascii_lowercase();
    match bare.as_str() {
        "vmp0" | "vmp1" => Some(VmFamily::VmProtect),
        "themida" => Some(VmFamily::Themida),
        "winlicen" | "winlice" => Some(VmFamily::WinLicense),
        // Require the `.rtcod` + `.rtdat` pair together to avoid matching an
        // unrelated custom runtime section by name alone.
        "rtcod" if has_cv_pair => Some(VmFamily::CodeVirtualizer),
        _ => None,
    }
}

fn has_code_virtualizer_section_pair(binary: &LoadedBinary) -> bool {
    let mut has_rtcod = false;
    let mut has_rtdat = false;
    for section in &binary.sections {
        let bare = section
            .name
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if bare == "rtcod" && section.is_executable {
            has_rtcod = true;
        } else if bare == "rtdat" {
            has_rtdat = true;
        }
    }
    has_rtcod && has_rtdat
}

fn is_x86_family(binary: &LoadedBinary) -> bool {
    let processor = binary
        .architecture
        .as_ref()
        .map(|arch| arch.processor.as_str());
    let arch_spec = binary.arch_spec.as_str();
    matches!(processor, Some(p) if p.eq_ignore_ascii_case("x86"))
        || arch_spec.to_ascii_lowercase().starts_with("x86:")
}

fn is_pe_like(binary: &LoadedBinary) -> bool {
    let format = binary.format.to_ascii_lowercase();
    format == "pe" || format.starts_with("pe") || format == "portable executable"
}

/// Whether a section name is one compilers/linkers normally emit. Large-spread
/// handler-cluster detection is restricted to non-standard names so ordinary
/// `.text` switch tables with hundreds of indirect jumps stay undetected.
fn is_standard_section_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let core = lower.trim_start_matches('.');
    let stem = core
        .split(|ch| ch == '$' || ch == '.')
        .next()
        .unwrap_or(core);
    matches!(
        stem,
        "text"
            | "rdata"
            | "data"
            | "pdata"
            | "rsrc"
            | "reloc"
            | "bss"
            | "edata"
            | "idata"
            | "tls"
            | "xdata"
            | "crt"
            | "debug"
            | "zdebug"
            | "gfids"
            | "giats"
            | "00cfg"
            | "symtab"
            | "llvm_addrsig"
            | "note"
            | "init"
            | "fini"
            | "plt"
            | "got"
            | "rodata"
            | "sdata"
            | "sxdata"
            | "nep"
            | "loadcfg"
    )
}

struct SectionHandlerScan {
    sites: Vec<(u64, HandlerSiteKind)>,
    indirect_jumps: usize,
    table_dispatches: usize,
    dense_cluster: bool,
    table_signal: bool,
    first_address: u64,
    last_address: u64,
    span: u64,
    density_per_kib: u64,
}

fn is_x86_64_ud_opcode(byte: u8) -> bool {
    matches!(
        byte,
        0x06 | 0x07
            | 0x16
            | 0x17
            | 0x1E
            | 0x1F
            | 0x27
            | 0x2F
            | 0x37
            | 0x3F
            | 0x60
            | 0x61
            | 0x62
            | 0x82
            | 0x9A
            | 0xCE
            | 0xD4
            | 0xD5
            | 0xD6
            | 0xEA
    )
}

/// Minimal pure-Rust x86/x86-64 instruction length decoder used solely to check
/// whether an `FF /4` SIB*8 byte sequence is strictly absorbed inside the
/// displacement/immediate payload of a preceding instruction.
/// Returns `(opcode_pos, end_pos, is_strong_mem_disp32)`.
fn decode_x86_mem_insn(bytes: &[u8], pos: usize, is_64bit: bool) -> Option<(usize, usize, bool)> {
    let mut p = pos;
    let mut opsize16 = false;
    while p < bytes.len()
        && matches!(
            bytes[p],
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3
        )
    {
        if bytes[p] == 0x66 {
            opsize16 = true;
        }
        p += 1;
        if p - pos > 4 {
            return None;
        }
    }
    let mut rex_w = false;
    if is_64bit && p < bytes.len() && (0x40..=0x4F).contains(&bytes[p]) {
        rex_w = (bytes[p] & 8) != 0;
        p += 1;
    }
    if p >= bytes.len() {
        return None;
    }
    let op = bytes[p];
    if is_64bit && is_x86_64_ud_opcode(op) {
        return None;
    }
    let opcode_pos = p;
    p += 1;
    let mut imm_len = 0usize;
    match op {
        0x0F => {
            let op2 = *bytes.get(p)?;
            p += 1;
            if matches!(op2, 0xBA) {
                imm_len = 1;
            } else if matches!(op2, 0xC8..=0xCF) {
                return Some((opcode_pos, p, false));
            } else if !matches!(
                op2,
                0xB6 | 0xB7 | 0xBE | 0xBF | 0xAF | 0xA3 | 0xAB | 0xB3 | 0xBB | 0x40..=0x4F
            ) {
                if (0x80..=0x8F).contains(&op2) {
                    let end = p + 4;
                    return (end <= bytes.len()).then_some((opcode_pos, end, false));
                }
                return None;
            }
        }
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x63
        | 0x84..=0x8B
        | 0x8D..=0x8F
        | 0xD0..=0xD3
        | 0xF6
        | 0xF7
        | 0xFE
        | 0xFF => {}
        0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 | 0x6B => {
            imm_len = 1;
        }
        0x81 | 0xC7 | 0x69 => {
            imm_len = if opsize16 && !rex_w { 2 } else { 4 };
        }
        0xE8 | 0xE9 => {
            let end = p + 4;
            return (end <= bytes.len()).then_some((opcode_pos, end, false));
        }
        0xEB | 0x70..=0x7F => {
            let end = p + 1;
            return (end <= bytes.len()).then_some((opcode_pos, end, false));
        }
        0x50..=0x5F
        | 0x90
        | 0x98
        | 0x99
        | 0x9C
        | 0x9D
        | 0xC3
        | 0xC9
        | 0xCC
        | 0xF5
        | 0xF8
        | 0xF9
        | 0xFC
        | 0xFD => return Some((opcode_pos, p, false)),
        0x68 => {
            let end = p + if opsize16 && !rex_w { 2 } else { 4 };
            return (end <= bytes.len()).then_some((opcode_pos, end, true));
        }
        0x6A => {
            let end = p + 1;
            return (end <= bytes.len()).then_some((opcode_pos, end, false));
        }
        0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0xA8 => {
            let end = p + 1;
            return (end <= bytes.len()).then_some((opcode_pos, end, false));
        }
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0xA9 => {
            let end = p + if opsize16 && !rex_w { 2 } else { 4 };
            return (end <= bytes.len()).then_some((opcode_pos, end, false));
        }
        0xB0..=0xB7 => {
            let end = p + 1;
            return (end <= bytes.len()).then_some((opcode_pos, end, false));
        }
        0xB8..=0xBF => {
            let isz = if rex_w {
                8
            } else if opsize16 {
                2
            } else {
                4
            };
            let end = p + isz;
            return (end <= bytes.len()).then_some((opcode_pos, end, false));
        }
        _ => return None,
    }
    let modrm = *bytes.get(p)?;
    p += 1;
    let mod_bits = modrm >> 6;
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    if op == 0xFE && reg >= 2 || op == 0xFF && reg == 7 {
        return None;
    }
    if op == 0xF6 && reg <= 1 {
        imm_len = 1;
    } else if op == 0xF7 && reg <= 1 {
        imm_len = if opsize16 && !rex_w { 2 } else { 4 };
    }
    let mut is_strong_mem = false;
    if mod_bits != 3 {
        if rm == 4 {
            let sib = *bytes.get(p)?;
            p += 1;
            let base = sib & 7;
            if mod_bits == 0 && base == 5 {
                p += 4;
                is_strong_mem = true;
            } else if mod_bits == 1 {
                p += 1;
            } else if mod_bits == 2 {
                p += 4;
                is_strong_mem = true;
            }
        } else if mod_bits == 0 && rm == 5 {
            p += 4;
            is_strong_mem = true;
        } else if mod_bits == 1 {
            p += 1;
        } else if mod_bits == 2 {
            p += 4;
            is_strong_mem = true;
        }
    }
    let end = p + imm_len;
    (end <= bytes.len()).then_some((opcode_pos, end, is_strong_mem))
}

/// Returns `true` when `bytes[i]` falls strictly inside the displacement or
/// immediate payload of a preceding multi-byte instruction whose end chains
/// cleanly into two consecutive decodable instructions.
fn is_absorbed_by_preceding_insn(bytes: &[u8], i: usize, is_64bit: bool) -> bool {
    let max_back = i.min(14);
    for back in (1..=max_back).rev() {
        let start = i - back;
        let Some((op_pos, end, is_strong)) = decode_x86_mem_insn(bytes, start, is_64bit) else {
            continue;
        };
        if !(op_pos < i && i < end) {
            continue;
        }
        let Some((_, end1, _)) = decode_x86_mem_insn(bytes, end, is_64bit) else {
            continue;
        };
        if decode_x86_mem_insn(bytes, end1, is_64bit).is_none() {
            continue;
        }
        if is_strong || (end - start >= 4 && back >= 2) {
            return true;
        }
    }
    false
}

/// Reject `FF /4` SIB*8 candidates that are obviously embedded inside another
/// instruction's displacement/immediate bytes (via structural preceding-
/// instruction absorption and incomplete-prefix checks) or followed by
/// 64-bit `#UD` legacy opcodes.
fn is_plausible_table_dispatch(bytes: &[u8], i: usize, mod_bits: u8, is_64bit: bool) -> bool {
    if i >= 1
        && matches!(
            bytes[i - 1],
            0x80 | 0xFE | 0xFF | 0xE8 | 0xE9 | 0xEB | 0x81 | 0x83 | 0xC1
        )
    {
        return false;
    }
    if is_absorbed_by_preceding_insn(bytes, i, is_64bit) {
        return false;
    }
    if mod_bits == 0 {
        let base_is_5 = i + 6 < bytes.len() && (bytes[i + 2] & 7) == 5;
        if base_is_5 {
            // `jmp [index*8 + disp32]`: absolute table displacement must be non-negative.
            let disp = i32::from_le_bytes([bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6]]);
            if disp < 0 {
                return false;
            }
        }
        if is_64bit && i + 3 + usize::from(base_is_5) * 4 <= bytes.len() {
            let after = i + 3 + usize::from(base_is_5) * 4;
            let check_end = (after + 4).min(bytes.len());
            if bytes[after..check_end]
                .iter()
                .any(|&b| is_x86_64_ud_opcode(b))
            {
                return false;
            }
        }
        return true;
    }
    let disp_len = if mod_bits == 1 { 1 } else { 4 };
    if i + 3 + disp_len > bytes.len() {
        return false;
    }
    // In 64-bit mode, an indirect jump terminating a handler should not be
    // immediately followed by a `#UD` legacy opcode byte or invalid `FF FF`
    // padding when scanning data.
    if is_64bit {
        let after = i + 3 + disp_len;
        let check_end = (after + 4).min(bytes.len());
        let tail = &bytes[after..check_end];
        if tail.iter().any(|&next| is_x86_64_ud_opcode(next))
            || tail.windows(2).any(|w| w == [0xFF, 0xFF])
        {
            return false;
        }
    }
    true
}

fn scan_x86_handler_sites(bytes: &[u8], base_va: u64, is_64bit: bool) -> SectionHandlerScan {
    let mut sites = Vec::new();
    let mut table_dispatches = 0usize;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let modrm = bytes[i + 1];
        // `FF /4`: jmp r/m16/32/64.
        if modrm & 0x38 != 0x20 {
            i += 1;
            continue;
        }
        let mod_bits = modrm >> 6;
        let rm = modrm & 7;
        let mut kind = HandlerSiteKind::DispatchJump;
        if mod_bits != 3 && rm == 4 && i + 2 < bytes.len() {
            let sib = bytes[i + 2];
            let index = (sib >> 3) & 7;
            let scale = sib >> 6;
            // index == 4 (RSP) means no index; scale 3 == *8 is the jump-table
            // shape VM handlers dispatch through.
            if index != 4 && scale == 3 && is_plausible_table_dispatch(bytes, i, mod_bits, is_64bit)
            {
                kind = HandlerSiteKind::TableDispatch;
            }
        }
        if kind == HandlerSiteKind::TableDispatch {
            table_dispatches += 1;
        }
        sites.push((base_va.wrapping_add(i as u64), kind));
        i += 2;
    }

    let indirect_jumps = sites.len();
    let first_address = sites.first().map_or(0, |(address, _)| *address);
    let last_address = sites.last().map_or(0, |(address, _)| *address);
    let span = last_address.saturating_sub(first_address);
    let density_per_kib = if indirect_jumps == 0 {
        0
    } else {
        (indirect_jumps as u64).saturating_mul(1024) / (span.saturating_add(1))
    };
    let dense_cluster = indirect_jumps >= MIN_HANDLER_SITES
        && span <= MAX_HANDLER_SPAN
        && density_per_kib >= MIN_DISPATCH_DENSITY_PER_KIB;
    let table_signal = table_dispatches >= 1;
    SectionHandlerScan {
        sites,
        indirect_jumps,
        table_dispatches,
        dense_cluster,
        table_signal,
        first_address,
        last_address,
        span,
        density_per_kib,
    }
}

/// The addresses that lie in any of `ranges`, sorted and unique. `ranges` is
/// sorted by start. A crafted image can name every section, so this must not
/// compare every address with every range.
fn addresses_in_ranges(
    addresses: impl Iterator<Item = u64>,
    ranges: &[VirtualizedRange],
) -> Vec<u64> {
    // `reach[i]` is the furthest end among `ranges[..=i]`.
    let reach: Vec<u64> = ranges
        .iter()
        .scan(0, |furthest, range| {
            *furthest = range.end.max(*furthest);
            Some(*furthest)
        })
        .collect();
    let mut inside: Vec<u64> = addresses
        .filter(|&address| {
            let started = ranges.partition_point(|range| range.start <= address);
            started > 0 && address < reach[started - 1]
        })
        .collect();
    inside.sort_unstable();
    inside.dedup();
    inside
}

/// Recognize VM-protection families, handler-dispatch patterns and the
/// entry point/functions that fall inside marked protector sections.
#[must_use]
pub fn detect_vm_protection(binary: &LoadedBinary) -> VmRecognitionReport {
    let data = binary.data.as_slice();
    let x86 = is_x86_family(binary);
    let pe_like = is_pe_like(binary);
    let mut budget = MAX_VM_SCAN_BYTES;
    let mut sections: Vec<_> = binary.sections.iter().collect();
    sections.sort_by(|left, right| {
        left.virtual_address
            .cmp(&right.virtual_address)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.file_offset.cmp(&right.file_offset))
    });

    let mut signals = Vec::new();
    let mut ranges = Vec::new();
    let mut handler_patterns = Vec::new();
    let mut family: Option<VmFamily> = None;
    let mut generic_suspected = false;
    let mut truncated_patterns = false;
    let mut saw_handler_pattern = false;

    let has_cv_pair = has_code_virtualizer_section_pair(binary);
    for section in &sections {
        let section_family = family_for_section(&section.name, has_cv_pair);
        if let Some(hit) = section_family {
            family.get_or_insert(hit);
            let end = section
                .virtual_address
                .saturating_add(section.virtual_size.max(section.file_size));
            signals.push(VmSignal {
                kind: VmSignalKind::ProtectorSectionName,
                location: section.name.clone(),
                detail: format!(
                    "section name used by {} ({:#x}..{:#x})",
                    hit.label(),
                    section.virtual_address,
                    end
                ),
            });
            if end > section.virtual_address {
                ranges.push(VirtualizedRange {
                    section: section.name.clone(),
                    family: hit,
                    start: section.virtual_address,
                    end,
                });
            }
        }

        if !x86 || !section.is_executable || budget == 0 {
            continue;
        }
        // Unrecognized sections are only scanned for generic handler clusters
        // in PE images; recognized protector sections are scanned regardless
        // of container so the section evidence can be confirmed.
        if section_family.is_none() && !pe_like {
            continue;
        }
        let Ok(start) = usize::try_from(section.file_offset) else {
            continue;
        };
        if start >= data.len() {
            continue;
        }
        let len = usize::try_from(section.file_size)
            .unwrap_or(usize::MAX)
            .min(budget)
            .min(data.len() - start);
        if len == 0 {
            continue;
        }
        budget -= len;
        let scan = scan_x86_handler_sites(
            &data[start..start + len],
            section.virtual_address,
            binary.is_64bit,
        );
        let report_section = section_family.is_some();
        let section_large_enough =
            u64::try_from(len).unwrap_or(0) >= MIN_SPREAD_HANDLER_SECTION_BYTES;
        let large_spread_table = !report_section
            && !is_standard_section_name(&section.name)
            && scan.table_signal
            && scan.indirect_jumps >= MIN_SPREAD_HANDLER_SITES
            && section_large_enough;
        let large_spread_direct = !report_section
            && !is_standard_section_name(&section.name)
            && scan.indirect_jumps >= MIN_SPREAD_DIRECT_HANDLER_SITES
            && section_large_enough;
        let generic_strong = !report_section
            && ((scan.table_signal && scan.dense_cluster)
                || large_spread_table
                || large_spread_direct);
        if !report_section && !generic_strong {
            continue;
        }
        if report_section {
            if scan.dense_cluster {
                saw_handler_pattern = true;
                signals.push(VmSignal {
                    kind: VmSignalKind::HandlerDispatchPattern,
                    location: section.name.clone(),
                    detail: format!(
                        "{} indirect jmp (FF /4) sites across {:#x} bytes ({}/KiB) at {:#x}..{:#x}",
                        scan.indirect_jumps,
                        scan.span,
                        scan.density_per_kib,
                        scan.first_address,
                        scan.last_address
                    ),
                });
            }
            if scan.table_signal {
                saw_handler_pattern = true;
                signals.push(VmSignal {
                    kind: VmSignalKind::HandlerTableDispatch,
                    location: section.name.clone(),
                    detail: format!(
                        "{} indexed jump-table (FF /4, SIB *8) site(s) among {} indirect jmp sites",
                        scan.table_dispatches, scan.indirect_jumps
                    ),
                });
            }
        } else if generic_strong {
            generic_suspected = true;
            saw_handler_pattern = true;
            signals.push(VmSignal {
                kind: VmSignalKind::HandlerDispatchPattern,
                location: section.name.clone(),
                detail: format!(
                    "{} indirect jmp (FF /4) sites across {:#x} bytes ({}/KiB) in an unrecognized section",
                    scan.indirect_jumps, scan.span, scan.density_per_kib
                ),
            });
            if scan.table_signal {
                signals.push(VmSignal {
                    kind: VmSignalKind::HandlerTableDispatch,
                    location: section.name.clone(),
                    detail: format!(
                        "{} indexed jump-table (FF /4, SIB *8) site(s) among {} indirect jmp sites in an unrecognized section",
                        scan.table_dispatches, scan.indirect_jumps
                    ),
                });
            }
        }
        // Keep real table-dispatch sites when the site cap is reached:
        // handler-layout discovery needs them even if a mutated section has
        // thousands of dispatch-return jumps.
        let mut section_sites = scan.sites;
        section_sites.sort_by_key(|(_, kind)| *kind != HandlerSiteKind::TableDispatch);
        for (address, kind) in section_sites {
            if handler_patterns.len() >= MAX_REPORTED_HANDLER_SITES {
                truncated_patterns = true;
                break;
            }
            handler_patterns.push(HandlerPatternSite {
                section: section.name.clone(),
                address,
                kind,
            });
        }
    }

    ranges.sort_by(|left, right| {
        (left.start, left.end, &left.section).cmp(&(right.start, right.end, &right.section))
    });
    ranges.dedup_by(|left, right| {
        left.start == right.start && left.end == right.end && left.section == right.section
    });
    handler_patterns.sort_by(|left, right| {
        (left.address, left.kind, &left.section).cmp(&(right.address, right.kind, &right.section))
    });
    handler_patterns.dedup();

    let virtualized_entry_point = ranges
        .iter()
        .find(|range| binary.entry_point >= range.start && binary.entry_point < range.end)
        .map(|_| binary.entry_point);
    if let Some(entry) = virtualized_entry_point {
        signals.push(VmSignal {
            kind: VmSignalKind::EntryInVirtualizedRange,
            location: format!("{entry:#x}"),
            detail: format!(
                "entry point {entry:#x} lies inside a marked virtualized section range"
            ),
        });
    }
    let virtualized_functions = addresses_in_ranges(
        binary.functions.iter().map(|function| function.address),
        &ranges,
    );

    signals.sort_by(|left, right| {
        (left.kind, &left.location, &left.detail).cmp(&(right.kind, &right.location, &right.detail))
    });

    let verdict = if !ranges.is_empty()
        || signals
            .iter()
            .any(|signal| signal.kind == VmSignalKind::ProtectorSectionName)
    {
        VmRecognitionVerdict::Protected
    } else if generic_suspected {
        VmRecognitionVerdict::Suspected
    } else {
        VmRecognitionVerdict::NotProtected
    };

    let mut limitations = Vec::new();
    if verdict != VmRecognitionVerdict::NotProtected {
        limitations.push(
            "virtualized entry points and functions are marked only; no devirtualization was performed"
                .to_string(),
        );
    }
    if saw_handler_pattern {
        limitations.push(
            "handler dispatch recognition is a static x86 byte-pattern heuristic (FF /4 indirect jumps and SIB-indexed jump tables)"
                .to_string(),
        );
    }
    if truncated_patterns {
        limitations.push(format!(
            "handler pattern sites were capped at {MAX_REPORTED_HANDLER_SITES}"
        ));
    }

    VmRecognitionReport {
        schema_version: VM_RECOGNITION_SCHEMA_VERSION,
        verdict,
        family: if verdict == VmRecognitionVerdict::NotProtected {
            None
        } else {
            family
        },
        signals,
        virtualized_ranges: ranges,
        virtualized_entry_point,
        virtualized_functions,
        handler_patterns,
        limitations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};

    fn section(name: &str, va: u64, off: u64, size: u64, executable: bool) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: size,
            file_offset: off,
            file_size: size,
            is_executable: executable,
            is_readable: true,
            is_writable: false,
        }
    }

    fn function(address: u64) -> FunctionInfo {
        FunctionInfo {
            name: format!("sub_{address:x}"),
            address,
            size: 16,
            is_export: false,
            is_import: false,
            origin: Some("test".to_string()),
            kind: Some("code".to_string()),
            source_section: None,
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        }
    }

    /// Dense handler stubs plus one indexed jump-table dispatcher.
    fn handler_code() -> Vec<u8> {
        let mut code = Vec::new();
        // Eight short `jmp rax` (`FF E0`) stubs, five bytes apart.
        for _ in 0..8 {
            code.extend_from_slice(&[0x90, 0xFF, 0xE0, 0x90, 0x90]);
        }
        // `jmp qword ptr [rax*8 + 0x402000]`: FF 24 C5 00 20 40 00.
        code.extend_from_slice(&[0xFF, 0x24, 0xC5, 0x00, 0x20, 0x40, 0x00]);
        code.resize(0x200, 0x90);
        code
    }

    fn build(format: &str, entry: u64, sections: Vec<SectionInfo>, data: Vec<u8>) -> LoadedBinary {
        let mut builder = LoadedBinaryBuilder::new("vm-test".to_string(), DataBuffer::Heap(data))
            .format(format)
            .arch_spec("x86:LE:64:default")
            .entry_point(entry)
            .add_function(function(0x2010));
        for section in sections {
            builder = builder.add_section(section);
        }
        builder.build().expect("build")
    }

    #[test]
    fn plain_binary_has_no_vm_protection() {
        let report = detect_vm_protection(&build(
            "PE64",
            0x1010,
            vec![section(".text", 0x1000, 0, 0x2000, true)],
            vec![0x90; 0x2000],
        ));
        assert_eq!(report.verdict, VmRecognitionVerdict::NotProtected);
        assert!(report.signals.is_empty());
        assert!(report.virtualized_ranges.is_empty());
        assert!(!report.verdict_is_protected());
    }

    #[test]
    fn an_address_past_a_nested_range_is_still_inside_the_outer_one() {
        let range = |start, end| VirtualizedRange {
            section: ".vmp0".to_string(),
            family: VmFamily::VmProtect,
            start,
            end,
        };
        let ranges = [range(0x1000, 0x6000), range(0x2000, 0x2100)];
        let addresses = [0x6000, 0x5FFF, 0x3000, 0x1000, 0x0FFF, 0x3000];
        assert_eq!(
            addresses_in_ranges(addresses.into_iter(), &ranges),
            vec![0x1000, 0x3000, 0x5FFF]
        );
    }

    #[test]
    fn vmp_section_records_family_handlers_entry_and_functions() {
        let mut data = vec![0u8; 0x3000];
        data[0x1000..0x1200].copy_from_slice(&handler_code());
        let binary = build(
            "PE64",
            0x2010,
            vec![
                section(".text", 0x1000, 0, 0x1000, true),
                section(".vmp0", 0x2000, 0x1000, 0x2000, true),
            ],
            data,
        );
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::Protected);
        assert_eq!(report.family, Some(VmFamily::VmProtect));
        assert_eq!(report.virtualized_entry_point, Some(0x2010));
        assert_eq!(report.virtualized_functions, vec![0x2010]);
        assert!(report.is_virtualized(0x2010));
        assert!(!report.is_virtualized(0x1500));

        let kinds: Vec<_> = report.signals.iter().map(|s| s.kind).collect();
        assert!(
            kinds.contains(&VmSignalKind::ProtectorSectionName),
            "{kinds:?}"
        );
        assert!(kinds.contains(&VmSignalKind::EntryInVirtualizedRange));
        assert!(kinds.contains(&VmSignalKind::HandlerDispatchPattern));
        assert!(kinds.contains(&VmSignalKind::HandlerTableDispatch));
        assert_eq!(report.virtualized_ranges.len(), 1);
        let range = &report.virtualized_ranges[0];
        assert_eq!(range.section, ".vmp0");
        assert_eq!(range.family, VmFamily::VmProtect);
        assert_eq!((range.start, range.end), (0x2000, 0x4000));
        assert!(
            report
                .handler_patterns
                .iter()
                .any(|site| site.kind == HandlerSiteKind::TableDispatch)
        );
        assert_eq!(detect_vm_protection(&binary), report, "deterministic");
    }

    #[test]
    fn function_inside_virtualized_range_is_marked() {
        let mut data = vec![0u8; 0x2000];
        data[0..0x200].copy_from_slice(&handler_code());
        let binary = build(
            "PE64",
            0x2010,
            vec![section("Themida", 0x2000, 0, 0x1000, true)],
            data,
        );
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::Protected);
        assert_eq!(report.family, Some(VmFamily::Themida));
        assert_eq!(report.virtualized_functions, vec![0x2010]);
        assert!(report.is_virtualized(0x2010));
        assert!(report.is_virtualized(0x2500));
    }

    #[test]
    fn strong_handler_cluster_without_section_name_is_only_suspected() {
        let mut data = vec![0u8; 0x2000];
        data[..0x200].copy_from_slice(&handler_code());
        let binary = build(
            "PE64",
            0x1010,
            vec![section(".text", 0x1000, 0, 0x1000, true)],
            data,
        );
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::Suspected);
        assert!(report.family.is_none());
        assert!(report.virtualized_ranges.is_empty());
        assert!(
            report
                .signals
                .iter()
                .any(|signal| signal.kind == VmSignalKind::HandlerDispatchPattern)
        );
        assert!(
            report
                .signals
                .iter()
                .any(|signal| signal.kind == VmSignalKind::HandlerTableDispatch)
        );
    }

    #[test]
    fn winlicense_section_is_recognized() {
        let binary = build(
            "PE64",
            0x1010,
            vec![section(".winlicen", 0x1000, 0, 0x1000, true)],
            vec![0x90; 0x1000],
        );
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::Protected);
        assert_eq!(report.family, Some(VmFamily::WinLicense));
        assert_eq!(report.signals[0].kind, VmSignalKind::ProtectorSectionName);
    }

    #[test]
    fn non_x86_binaries_do_not_get_handler_pattern_signals() {
        let mut data = vec![0u8; 0x1000];
        data[..0x200].copy_from_slice(&handler_code());
        let binary = LoadedBinaryBuilder::new("arm".to_string(), DataBuffer::Heap(data))
            .format("PE64")
            .arch_spec("AARCH64:LE:64:v8A")
            .entry_point(0x1010)
            .add_section(section(".vmp0", 0x1000, 0, 0x1000, true))
            .build()
            .expect("build");
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::Protected);
        assert!(report.handler_patterns.is_empty());
        assert!(!report.signals.iter().any(|signal| matches!(
            signal.kind,
            VmSignalKind::HandlerDispatchPattern | VmSignalKind::HandlerTableDispatch
        )));
    }

    fn spread_handler_code(len: usize) -> Vec<u8> {
        let mut code = vec![0u8; len];
        // One indexed jump-table dispatcher plus 300 indirect jumps spread
        // across the section (density below the dense-cluster rule).
        code[0x40..0x47].copy_from_slice(&[0xFF, 0x24, 0xC5, 0x00, 0x00, 0x40, 0x00]);
        for index in 0..300usize {
            let at = 0x100 + index * 0x80;
            code[at] = 0xFF;
            code[at + 1] = 0xE0;
        }
        code
    }

    #[test]
    fn large_spread_cluster_in_randomized_section_is_suspected() {
        let data = spread_handler_code(0x10000);
        let binary = build(
            "PE64",
            0x1000,
            vec![section(".a6)", 0x140006000, 0, 0x10000, true)],
            data,
        );
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::Suspected);
        assert!(report.family.is_none());
        let kinds: Vec<_> = report.signals.iter().map(|signal| signal.kind).collect();
        assert!(
            kinds.contains(&VmSignalKind::HandlerDispatchPattern),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&VmSignalKind::HandlerTableDispatch),
            "{kinds:?}"
        );
        assert_eq!(report.handler_patterns.len(), MAX_REPORTED_HANDLER_SITES);
        assert!(
            report
                .handler_patterns
                .iter()
                .any(|site| site.kind == HandlerSiteKind::TableDispatch),
            "table-dispatch site must survive the report cap"
        );
    }

    #[test]
    fn large_spread_cluster_in_standard_text_section_is_not_suspected() {
        let data = spread_handler_code(0x10000);
        let binary = build(
            "PE64",
            0x1000,
            vec![section(".text", 0x140006000, 0, 0x10000, true)],
            data,
        );
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::NotProtected);
        assert!(report.signals.is_empty());
    }

    #[test]
    fn code_virtualizer_requires_rtcod_and_rtdat_pair() {
        let paired = build(
            "PE64",
            0x1000,
            vec![
                section(".rtdat", 0x2000, 0, 0x1000, false),
                section(".rtcod", 0x3000, 0x1000, 0x1000, true),
            ],
            vec![0x90; 0x2000],
        );
        let report = detect_vm_protection(&paired);
        assert_eq!(report.verdict, VmRecognitionVerdict::Protected);
        assert_eq!(report.family, Some(VmFamily::CodeVirtualizer));
        assert_eq!(report.virtualized_ranges.len(), 1);
        assert_eq!(report.virtualized_ranges[0].section, ".rtcod");

        let lone = build(
            "PE64",
            0x1000,
            vec![section(".rtcod", 0x3000, 0, 0x1000, true)],
            vec![0x90; 0x1000],
        );
        let lone_report = detect_vm_protection(&lone);
        assert_eq!(lone_report.verdict, VmRecognitionVerdict::NotProtected);
    }

    #[test]
    fn false_positive_mod1_mod2_table_dispatch_bytes_are_rejected() {
        let mut bytes = vec![0x90u8; 0x100];
        // `e9 ff 64 fb ff` -> rel32 jmp whose disp byte mimics `FF 64` (mod=1, rm=4)
        bytes[0x10..0x15].copy_from_slice(&[0xE9, 0xFF, 0x64, 0xFB, 0xFF]);
        // `41 80 ff a4 f5` -> `cmp r15b, ...` whose ModRM mimics `FF A4` (mod=2, rm=4)
        bytes[0x20..0x25].copy_from_slice(&[0x41, 0x80, 0xFF, 0xA4, 0xF5]);
        // `40 80 ff 24 f8` -> `cmp dil, 0x24` whose ModRM mimics `FF 24` (mod=0, rm=4)
        bytes[0x28..0x2D].copy_from_slice(&[0x40, 0x80, 0xFF, 0x24, 0xF8]);
        // `ff 64 dd a5 98 5f 37` -> followed by `#UD` opcode `0x37` within 4 bytes
        bytes[0x30..0x37].copy_from_slice(&[0xFF, 0x64, 0xDD, 0xA5, 0x98, 0x5F, 0x37]);
        // `66 81 a4 7c 1f ff ff ff 24 c1` -> negative disp32 tail `FF FF FF 24`
        bytes[0x40..0x4A]
            .copy_from_slice(&[0x66, 0x81, 0xA4, 0x7C, 0x1F, 0xFF, 0xFF, 0xFF, 0x24, 0xC1]);
        // `00 fe ff 24 fe` -> negative disp32 tail `FE FF 24`
        bytes[0x4C..0x51].copy_from_slice(&[0x00, 0xFE, 0xFF, 0x24, 0xFE]);
        // `ff 24 c5 ff ff ff ff` -> negative absolute disp32 in `jmp [rax*8 + disp32]`
        bytes[0x60..0x67].copy_from_slice(&[0xFF, 0x24, 0xC5, 0xFF, 0xFF, 0xFF, 0xFF]);
        // `movq $0x30acf3a4, -0xb931c(%rsp,%rsi,4); mov %rbp, -0x5c98e(%rbx,%rsi,2); ror %cl,%eax`
        // whose `disp32` high byte + `imm` low byte mimic `FF A4` (mod=2, rm=4)
        bytes[0x70..0x86].copy_from_slice(&[
            0x48, 0xC7, 0x84, 0xB4, 0xE4, 0x6C, 0xF4, 0xFF, 0xA4, 0xF3, 0xAC, 0x30, 0x48, 0x89,
            0xAC, 0x73, 0x72, 0x36, 0xFA, 0xFF, 0xD3, 0xC8,
        ]);
        // `adcw $0xf9a4, -0x73c(%rsp,%rax,8); bswap %edx; nop`
        bytes[0x90..0x9E].copy_from_slice(&[
            0x66, 0x81, 0x94, 0xC4, 0xC4, 0xF8, 0xFF, 0xFF, 0xA4, 0xF9, 0x0F, 0xCA, 0x90, 0x90,
        ]);
        // `push $0x1dcc64ff; mov %r12,(%rsp); mov $0x180,%r12` (CV mod=1 tail)
        bytes[0xA0..0xB0].copy_from_slice(&[
            0x68, 0xFF, 0x64, 0xCC, 0x1D, 0x4C, 0x89, 0x24, 0x24, 0x49, 0xC7, 0xC4, 0x80, 0x01,
            0x00, 0x00,
        ]);
        // `jmp *0x7f8ce935(%rdi,%rsi,8)` followed by `38 00 ff ff ff ff` data tail
        bytes[0xB2..0xBF].copy_from_slice(&[
            0xFF, 0xA4, 0xF7, 0x35, 0xE9, 0x8C, 0x7F, 0x38, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        ]);
        let scan = scan_x86_handler_sites(&bytes, 0x1000, true);
        assert_eq!(scan.table_dispatches, 0);

        // Real `mod=0`, `mod=1`, and `mod=2` SIB*8 dispatches must still pass.
        let mut pos_bytes = vec![0x90u8; 0x60];
        pos_bytes[0x10..0x14].copy_from_slice(&[0x41, 0xFF, 0x24, 0xC4]); // jmp [r12 + rax*8]
        pos_bytes[0x20..0x28].copy_from_slice(&[0x48, 0x8B, 0x19, 0xFF, 0x64, 0xFB, 0x10, 0xC3]); // mov rbx,[rcx]; jmp [rbx+rdi*8+0x10]; ret
        pos_bytes[0x30..0x3D].copy_from_slice(&[
            0x48, 0x83, 0xEC, 0x08, 0xFF, 0xA4, 0xF5, 0x00, 0x01, 0x00, 0x00, 0xC3, 0x90,
        ]); // sub rsp,8; jmp [rbp+rsi*8+0x100]; ret
        let scan2 = scan_x86_handler_sites(&pos_bytes, 0x1000, true);
        assert_eq!(scan2.table_dispatches, 3);
    }

    #[test]
    fn spread_direct_threaded_section_without_sib_table_is_suspected() {
        let mut data = vec![0x90u8; 0x12000];
        for idx in 0..520usize {
            let at = 0x100 + idx * 0x80;
            data[at] = 0xFF;
            data[at + 1] = 0xE2; // jmp rdx
        }
        let binary = build(
            "PE64",
            0x1000,
            vec![section(".PGM", 0x140005000, 0, 0x12000, true)],
            data,
        );
        let report = detect_vm_protection(&binary);
        assert_eq!(report.verdict, VmRecognitionVerdict::Suspected);
        assert!(
            report
                .signals
                .iter()
                .any(|s| s.kind == VmSignalKind::HandlerDispatchPattern)
        );
        assert!(
            !report
                .signals
                .iter()
                .any(|s| s.kind == VmSignalKind::HandlerTableDispatch)
        );
    }
}
