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
    pub entropy: f32,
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
        if fact.executable && fact.entropy >= HIGH_ENTROPY_THRESHOLD {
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
            entropy: (shannon_entropy(bytes) * 100.0).round() / 100.0,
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
