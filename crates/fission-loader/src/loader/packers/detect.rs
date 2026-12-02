//! Packed-binary detection: independent, typed signals over loader facts.
//!
//! Each signal is a fact the loader can prove from the file alone (a section
//! name, a permission pair, a byte distribution, where the entry point
//! lands, how many imports there are, a parsed stub header). None of them
//! executes anything. The verdict combines them conservatively: a parsed
//! packer header is proof on its own; anything else needs two independent
//! weak signals before the binary is even called *suspected*.

use serde::Serialize;

use super::upx;
use crate::loader::LoadedBinary;
use crate::loader::identity::entropy::shannon_entropy;

/// Bump when a field changes meaning or a signal is added.
pub const PACKING_SCHEMA_VERSION: u32 = 1;

/// Sections smaller than this are too short for byte entropy to mean much.
const MIN_ENTROPY_BYTES: usize = 512;
/// Shannon entropy (bits per byte) at or above which section contents look
/// compressed or encrypted rather than like machine code (~5.5-6.5) or data.
pub const HIGH_ENTROPY_THRESHOLD: f32 = 7.2;
/// A PE whose whole import table is this small, and that resolves APIs at
/// run time (`GetProcAddress`), carries a loader stub's import set, not a
/// program's.
const TINY_IMPORT_TABLE_MAX: usize = 8;
/// Cap on bytes hashed for entropy across all sections.
const MAX_ENTROPY_SCAN_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackingSignalKind {
    /// A section is named the way a known packer names its sections.
    PackerSectionName,
    /// A mapped section is both writable and executable.
    WritableExecutableSection,
    /// An executable section's bytes look compressed/encrypted.
    HighEntropySection,
    /// The entry point is not inside a conventional code section.
    EntryOutsideCodeSection,
    /// The import table is a loader stub's minimal set.
    TinyImportTable,
    /// A packer's own header was found and validated (checksum, fields).
    StubSignature,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackingSignal {
    pub kind: PackingSignalKind,
    /// Section, symbol or file offset the signal rests on.
    pub location: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackingVerdict {
    /// No signal, or a single weak one.
    NotPacked,
    /// Two or more independent weak signals, but no packer header.
    Suspected,
    /// A packer header was parsed and validated.
    Packed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnpackSupport {
    /// Fission can rebuild the original image statically (no execution).
    Static,
    /// Packed, but Fission has no static unpacker for this packer/format.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SectionEntropyFact {
    pub section: String,
    /// Bits per byte, rounded to two decimals.
    pub entropy: f64,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackerIdentity {
    /// Packer family, e.g. `UPX`.
    pub name: String,
    /// Packer version recorded in the stub, when the stub states one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Compression method the packer recorded, e.g. `nrv2e`, `lzma`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The packer's own target-format label, e.g. `linux/amd64`, `win64/pe`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub unpack_support: UnpackSupport,
}

/// The loader's packing fact for one image.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackingReport {
    pub schema_version: u32,
    pub verdict: PackingVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packer: Option<PackerIdentity>,
    pub signals: Vec<PackingSignal>,
    pub section_entropy: Vec<SectionEntropyFact>,
}

impl PackingReport {
    #[must_use]
    pub fn has_signal(&self, kind: PackingSignalKind) -> bool {
        self.signals.iter().any(|s| s.kind == kind)
    }
}

/// Section names packers give their own sections. Matching is exact on the
/// name with any leading `.` removed, case-insensitively.
const PACKER_SECTION_NAMES: &[(&str, &str)] = &[
    ("upx0", "UPX"),
    ("upx1", "UPX"),
    ("upx2", "UPX"),
    ("aspack", "ASPack"),
    ("adata", "ASPack"),
    ("mpress1", "MPRESS"),
    ("mpress2", "MPRESS"),
    ("petite", "Petite"),
    ("nsp0", "NsPack"),
    ("nsp1", "NsPack"),
    ("nsp2", "NsPack"),
    ("pec1", "PECompact"),
    ("pec2", "PECompact"),
    ("pecompact2", "PECompact"),
    ("kkrunchy", "kkrunchy"),
    ("themida", "Themida"),
    ("winlicen", "WinLicense"),
    ("vmp0", "VMProtect"),
    ("vmp1", "VMProtect"),
    ("enigma1", "Enigma"),
    ("enigma2", "Enigma"),
];

/// Names of sections that conventionally hold a program's own code.
const CODE_SECTION_NAMES: &[&str] = &[
    ".text", "__text", "CODE", ".code", "text", ".init", "__stubs", ".plt",
];

/// Collect every packing signal for `binary` and decide the verdict.
#[must_use]
pub fn detect_packing(binary: &LoadedBinary) -> PackingReport {
    let data = binary.data.as_slice();
    let mut signals = Vec::new();

    let upx_header = upx::locate_pack_header(data);
    if let Some(found) = &upx_header {
        signals.push(PackingSignal {
            kind: PackingSignalKind::StubSignature,
            location: format!("file+{:#x}", found.offset),
            detail: format!(
                "UPX pack header (version {}, format {}, method {}) with valid checksum",
                found.header.version,
                found.header.format_label(),
                found.header.method_label()
            ),
        });
    }

    for sec in &binary.sections {
        let bare = sec.name.trim_start_matches('.').to_ascii_lowercase();
        if let Some((_, family)) = PACKER_SECTION_NAMES.iter().find(|(n, _)| *n == bare) {
            signals.push(PackingSignal {
                kind: PackingSignalKind::PackerSectionName,
                location: sec.name.clone(),
                detail: format!("section name used by {family}"),
            });
        }
    }

    for sec in &binary.sections {
        if sec.is_writable && sec.is_executable {
            signals.push(PackingSignal {
                kind: PackingSignalKind::WritableExecutableSection,
                location: sec.name.clone(),
                detail: format!(
                    "{:#x}..{:#x} is writable and executable",
                    sec.virtual_address,
                    sec.virtual_address.saturating_add(sec.virtual_size)
                ),
            });
        }
    }

    let section_entropy = section_entropy(binary);
    for fact in &section_entropy {
        if fact.executable && fact.entropy >= f64::from(HIGH_ENTROPY_THRESHOLD) {
            signals.push(PackingSignal {
                kind: PackingSignalKind::HighEntropySection,
                location: fact.section.clone(),
                detail: format!(
                    "entropy {:.2} bits/byte >= {HIGH_ENTROPY_THRESHOLD}",
                    fact.entropy
                ),
            });
        }
    }

    if let Some(signal) = entry_outside_code(binary) {
        signals.push(signal);
    }
    if let Some(signal) = tiny_import_table(binary) {
        signals.push(signal);
    }

    signals.sort_by(|a, b| (a.kind, &a.location).cmp(&(b.kind, &b.location)));

    let weak_kinds = {
        let mut kinds: Vec<PackingSignalKind> = signals
            .iter()
            .map(|s| s.kind)
            .filter(|k| *k != PackingSignalKind::StubSignature)
            .collect();
        kinds.dedup();
        kinds.len()
    };

    let (verdict, packer) = if let Some(found) = &upx_header {
        (
            PackingVerdict::Packed,
            Some(PackerIdentity {
                name: "UPX".to_string(),
                version: Some(found.header.version_label()),
                method: Some(found.header.method_label().to_string()),
                target: Some(found.header.format_label().to_string()),
                unpack_support: if upx::can_unpack(&found.header) {
                    UnpackSupport::Static
                } else {
                    UnpackSupport::Unsupported
                },
            }),
        )
    } else if weak_kinds >= 2 {
        let family = signals
            .iter()
            .filter(|s| s.kind == PackingSignalKind::PackerSectionName)
            .find_map(|s| {
                let bare = s.location.trim_start_matches('.').to_ascii_lowercase();
                PACKER_SECTION_NAMES
                    .iter()
                    .find(|(n, _)| *n == bare)
                    .map(|(_, f)| *f)
            });
        (
            PackingVerdict::Suspected,
            family.map(|name| PackerIdentity {
                name: name.to_string(),
                version: None,
                method: None,
                target: None,
                unpack_support: UnpackSupport::Unsupported,
            }),
        )
    } else {
        (PackingVerdict::NotPacked, None)
    };

    PackingReport {
        schema_version: PACKING_SCHEMA_VERSION,
        verdict,
        packer,
        signals,
        section_entropy,
    }
}

fn section_entropy(binary: &LoadedBinary) -> Vec<SectionEntropyFact> {
    let data = binary.data.as_slice();
    let mut budget = MAX_ENTROPY_SCAN_BYTES;
    let mut out = Vec::new();
    for sec in &binary.sections {
        if !sec.is_addressable() || budget == 0 {
            continue;
        }
        let Ok(start) = usize::try_from(sec.file_offset) else {
            continue;
        };
        let len = usize::try_from(sec.file_size.min(sec.virtual_size.max(sec.file_size)))
            .unwrap_or(usize::MAX)
            .min(budget);
        let Some(bytes) = start
            .checked_add(len)
            .and_then(|end| data.get(start..end.min(data.len())))
        else {
            continue;
        };
        if bytes.len() < MIN_ENTROPY_BYTES {
            continue;
        }
        budget -= bytes.len();
        out.push(SectionEntropyFact {
            section: sec.name.clone(),
            entropy: (f64::from(shannon_entropy(bytes)) * 100.0).round() / 100.0,
            executable: sec.is_executable,
        });
    }
    out
}

fn entry_outside_code(binary: &LoadedBinary) -> Option<PackingSignal> {
    let entry = binary.entry_point;
    if entry == 0 {
        return None;
    }
    let containing = binary.sections.iter().find(|s| {
        s.is_addressable()
            && entry >= s.virtual_address
            && entry
                < s.virtual_address
                    .saturating_add(s.virtual_size.max(s.file_size))
    });
    match containing {
        None => Some(PackingSignal {
            kind: PackingSignalKind::EntryOutsideCodeSection,
            location: format!("{entry:#x}"),
            detail: "entry point lies in no mapped section".to_string(),
        }),
        Some(sec) if !CODE_SECTION_NAMES.contains(&sec.name.as_str()) => Some(PackingSignal {
            kind: PackingSignalKind::EntryOutsideCodeSection,
            location: sec.name.clone(),
            detail: format!(
                "entry point {entry:#x} is in `{}`, not a code section",
                sec.name
            ),
        }),
        Some(_) => None,
    }
}

fn tiny_import_table(binary: &LoadedBinary) -> Option<PackingSignal> {
    if !binary.format.starts_with("PE") {
        return None;
    }
    let mut names: Vec<&str> = binary
        .functions
        .iter()
        .filter(|f| f.is_import)
        .map(|f| f.name.as_str())
        .collect();
    names.extend(binary.iat_symbols.values().map(String::as_str));
    names.sort_unstable();
    names.dedup();
    let resolves_at_runtime = names.iter().any(|n| n.ends_with("GetProcAddress"));
    if names.is_empty() || names.len() > TINY_IMPORT_TABLE_MAX || !resolves_at_runtime {
        return None;
    }
    Some(PackingSignal {
        kind: PackingSignalKind::TinyImportTable,
        location: "imports".to_string(),
        detail: format!(
            "{} imported function(s) including GetProcAddress: {}",
            names.len(),
            names.join(", ")
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::packers::upx::header::{format, method, synth_header};
    use crate::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    fn section(name: &str, va: u64, off: u64, size: u64, x: bool, w: bool) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: size,
            file_offset: off,
            file_size: size,
            is_executable: x,
            is_readable: true,
            is_writable: w,
        }
    }

    /// Code-like low-entropy bytes: a short instruction pattern repeated.
    fn code_bytes(n: usize) -> Vec<u8> {
        [0x55u8, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    /// Uniform bytes (entropy 8.0) from a full-period LCG.
    fn random_bytes(n: usize) -> Vec<u8> {
        let mut x: u32 = 1;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (x >> 16) as u8
            })
            .collect()
    }

    struct Img {
        data: Vec<u8>,
        format: &'static str,
        entry: u64,
        sections: Vec<SectionInfo>,
        imports: Vec<(u64, &'static str)>,
    }

    impl Img {
        /// A plain image: one 4 KiB `.text` with code bytes, entry inside it.
        fn plain(format: &'static str) -> Self {
            Self {
                data: code_bytes(0x1000),
                format,
                entry: 0x1010,
                sections: vec![section(".text", 0x1000, 0, 0x1000, true, false)],
                imports: Vec::new(),
            }
        }
        fn report(self) -> PackingReport {
            let mut b = LoadedBinaryBuilder::new("t".to_string(), DataBuffer::Heap(self.data))
                .format(self.format)
                .entry_point(self.entry);
            for s in self.sections {
                b = b.add_section(s);
            }
            for (a, n) in self.imports {
                b = b.add_iat_symbol(a, n.to_string());
            }
            detect_packing(&b.build().expect("build"))
        }
    }

    fn kinds(r: &PackingReport) -> Vec<PackingSignalKind> {
        let mut k: Vec<_> = r.signals.iter().map(|s| s.kind).collect();
        k.dedup();
        k
    }

    #[test]
    fn plain_image_has_no_signals() {
        let r = Img::plain("ELF64").report();
        assert!(r.signals.is_empty(), "{r:?}");
        assert_eq!(r.verdict, PackingVerdict::NotPacked);
    }

    #[test]
    fn packer_section_name_signal() {
        let mut img = Img::plain("PE64");
        img.sections
            .push(section("UPX0", 0x2000, 0x1000, 0, false, false));
        let r = img.report();
        assert_eq!(kinds(&r), vec![PackingSignalKind::PackerSectionName]);
        assert_eq!(
            r.verdict,
            PackingVerdict::NotPacked,
            "one weak signal is not enough"
        );
        // A name that merely contains a packer name is not one.
        let mut img = Img::plain("PE64");
        img.sections
            .push(section(".upx0data", 0x2000, 0x1000, 0, false, false));
        assert!(img.report().signals.is_empty());
    }

    #[test]
    fn writable_executable_signal() {
        let mut img = Img::plain("ELF64");
        img.sections[0].is_writable = true;
        assert_eq!(
            kinds(&img.report()),
            vec![PackingSignalKind::WritableExecutableSection]
        );
    }

    #[test]
    fn high_entropy_signal_only_for_executable_sections() {
        let mut img = Img::plain("ELF64");
        img.data = random_bytes(0x1000);
        let r = img.report();
        assert_eq!(kinds(&r), vec![PackingSignalKind::HighEntropySection]);
        assert!(r.section_entropy[0].entropy >= f64::from(HIGH_ENTROPY_THRESHOLD));

        // The same bytes in a data section are recorded but not a signal.
        let mut img = Img::plain("ELF64");
        img.data = random_bytes(0x1000);
        img.sections[0].is_executable = false;
        img.entry = 0;
        let r = img.report();
        assert!(r.signals.is_empty(), "{r:?}");
        assert_eq!(r.section_entropy.len(), 1);
    }

    #[test]
    fn entry_outside_code_signal() {
        let mut img = Img::plain("ELF64");
        img.data = code_bytes(0x2000);
        img.sections
            .push(section(".stub", 0x2000, 0x1000, 0x1000, true, false));
        img.entry = 0x2004;
        assert_eq!(
            kinds(&img.report()),
            vec![PackingSignalKind::EntryOutsideCodeSection]
        );
        let mut img = Img::plain("ELF64");
        img.entry = 0x9000;
        assert_eq!(
            kinds(&img.report()),
            vec![PackingSignalKind::EntryOutsideCodeSection]
        );
    }

    #[test]
    fn tiny_import_table_signal_needs_runtime_resolution() {
        let mut img = Img::plain("PE32");
        img.imports = vec![
            (0x3000, "KERNEL32.DLL!LoadLibraryA"),
            (0x3004, "KERNEL32.DLL!GetProcAddress"),
            (0x3008, "KERNEL32.DLL!VirtualProtect"),
        ];
        assert_eq!(
            kinds(&img.report()),
            vec![PackingSignalKind::TinyImportTable]
        );

        // Few imports without GetProcAddress: an ordinary small program.
        let mut img = Img::plain("PE32");
        img.imports = vec![(0x3000, "KERNEL32.DLL!ExitProcess")];
        assert!(img.report().signals.is_empty());

        // ELF has no import-table signal.
        let mut img = Img::plain("ELF64");
        img.imports = vec![(0x3000, "GetProcAddress")];
        assert!(img.report().signals.is_empty());
    }

    #[test]
    fn stub_signature_signal_needs_a_valid_header() {
        let mut img = Img::plain("ELF64");
        let h = synth_header(
            [14, format::LINUX_ELF64_AMD64, method::NRV2E_LE32, 9],
            [1, 1, 0x4000, 0x1000, 0x4000],
            [0, 0, 0],
        );
        img.data[0x800..0x800 + h.len()].copy_from_slice(&h);
        let r = img.report();
        assert_eq!(kinds(&r), vec![PackingSignalKind::StubSignature]);
        assert_eq!(r.verdict, PackingVerdict::Packed);
        let p = r.packer.expect("packer");
        assert_eq!(p.name, "UPX");
        assert_eq!(p.method.as_deref(), Some("nrv2e"));
        assert_eq!(p.unpack_support, UnpackSupport::Static);

        // A Mach-O UPX header is recognised but has no static unpacker.
        let mut img = Img::plain("Mach-O");
        let h = synth_header(
            [13, format::MACH_AMD64, method::LZMA, 9],
            [1, 1, 0x4000, 0x1000, 0x4000],
            [0, 0, 0],
        );
        img.data[0x800..0x800 + h.len()].copy_from_slice(&h);
        let p = img.report().packer.expect("packer");
        assert_eq!(p.unpack_support, UnpackSupport::Unsupported);
    }

    #[test]
    fn two_weak_signals_make_a_suspected_verdict_with_family() {
        let mut img = Img::plain("PE32");
        img.data = random_bytes(0x2000);
        img.sections = vec![
            section(".text", 0x1000, 0, 0x1000, true, false),
            section(".aspack", 0x2000, 0x1000, 0x1000, true, true),
        ];
        img.entry = 0x2000;
        let r = img.report();
        assert_eq!(r.verdict, PackingVerdict::Suspected, "{r:?}");
        let p = r.packer.expect("family from section name");
        assert_eq!(p.name, "ASPack");
        assert_eq!(p.unpack_support, UnpackSupport::Unsupported);
    }
}
