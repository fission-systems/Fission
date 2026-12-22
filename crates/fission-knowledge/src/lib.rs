//! Fission Knowledge Base consumer boundary.
//!
//! Wraps the independent `fission-kb` resolver so Fission analysis code does not
//! parse FPK2/generation artifacts directly. `FISSION_FKB_GENERATION` points at
//! a generation directory containing `generation.json`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use fission_kb::error::Error as KbError;
use fission_kb::resolver::{FunctionFingerprint, FunctionMatch, KnowledgeResolver};
pub use fission_kb::resolver::{ResolvedLayout, TypeResolution};
pub use fission_kb::target::{ConsumerContext, TargetContext};
pub mod provenance;
pub use provenance::{
    FKB_SOURCE, KnowledgeApplicationSite, KnowledgeClaimProvenance, KnowledgeKind,
    KnowledgeProvenance, KnowledgeRecord, KnowledgeStatus, LEGACY_FUNCTIONDB_SOURCE,
    LEGACY_TYPEDB_SOURCE,
};
pub use provenance::{
    KNOWLEDGE_PROVENANCE_ENV, LEGACY_KNOWLEDGE_PROVENANCE_ENV, knowledge_provenance_enabled,
    legacy_knowledge_provenance_enabled,
};

/// Environment variable selecting the installed/workspace FKB generation.
pub const FKB_GENERATION_ENV: &str = "FISSION_FKB_GENERATION";

pub struct FissionKnowledge {
    resolver: KnowledgeResolver,
}

impl FissionKnowledge {
    pub fn open(directory: &Path) -> Result<Self, KbError> {
        Ok(Self {
            resolver: KnowledgeResolver::open(directory)?,
        })
    }

    /// Load from `FISSION_FKB_GENERATION`; absent/empty means the optional FKB
    /// resource is not installed.
    pub fn from_env() -> Option<Result<Self, KbError>> {
        let value = std::env::var_os(FKB_GENERATION_ENV)?;
        if value.is_empty() {
            return None;
        }
        Some(Self::open(&PathBuf::from(value)))
    }

    /// Load from `FISSION_FKB_GENERATION` once per generation directory.
    ///
    /// Decompilation queries prototypes and aggregates repeatedly; reopening
    /// and re-verifying the whole generation for every function would dominate
    /// the run. Absent, empty, or invalid configuration means no FKB resource.
    pub fn from_env_cached() -> Option<Arc<Self>> {
        let value = std::env::var_os(FKB_GENERATION_ENV)?;
        if value.is_empty() {
            return None;
        }
        let path = PathBuf::from(value);
        static CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<FissionKnowledge>>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(existing) = cache.lock().ok()?.get(&path) {
            return Some(Arc::clone(existing));
        }
        // Open and verify outside the global lock so other directories do not block.
        let opened = Arc::new(Self::open(&path).ok()?);
        let mut guard = cache.lock().ok()?;
        let chosen = guard.entry(path).or_insert_with(|| Arc::clone(&opened));
        Some(Arc::clone(chosen))
    }

    pub fn resolver(&self) -> &KnowledgeResolver {
        &self.resolver
    }

    /// Function matches split into analysis-usable and rejected groups.
    pub fn identify_function_bytes_detailed(
        &self,
        bytes: &[u8],
        context: &ConsumerContext,
    ) -> Result<(Vec<FunctionMatch>, Vec<FunctionMatch>), KbError> {
        let matches = self.resolver.identify_function_bytes(bytes, context)?;
        let (eligible, rejected) = matches
            .into_iter()
            .partition(FunctionMatch::is_analysis_usable);
        Ok((eligible, rejected))
    }

    /// Identify function implementation candidates from raw function bytes.
    ///
    /// The resolver checks the raw code hash first and, for linked bytes whose
    /// relocation fields were resolved, normalizes those byte ranges using
    /// each candidate's own relocation descriptors before comparing the
    /// normalized hash.
    pub fn identify_function_bytes(
        &self,
        bytes: &[u8],
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>, KbError> {
        Ok(self.identify_function_bytes_detailed(bytes, context)?.0)
    }

    /// Identify analysis-usable candidates from a consumer fingerprint.
    pub fn identify_function(
        &self,
        fingerprint: &FunctionFingerprint,
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>, KbError> {
        let mut matches = self.resolver.identify_function(fingerprint, context)?;
        matches.retain(FunctionMatch::is_analysis_usable);
        Ok(matches)
    }

    /// Resolve a named type without trust/policy filtering.
    pub fn resolve_type_unfiltered(
        &self,
        name: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>, KbError> {
        self.resolver.resolve_type(name, context)
    }

    /// Resolve an analysis-usable type layout for a named type.
    pub fn resolve_type(
        &self,
        name: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>, KbError> {
        let mut resolution = self.resolve_type_unfiltered(name, context)?;
        if let Some(value) = resolution.as_mut() {
            value.layouts.retain(ResolvedLayout::is_analysis_usable);
            if value.layouts.is_empty() {
                return Ok(None);
            }
        }
        Ok(resolution)
    }

    /// Resolve a prototype without trust/policy filtering.
    pub fn resolve_prototype_unfiltered(
        &self,
        symbol: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>, KbError> {
        self.resolver.resolve_prototype(symbol, context)
    }

    pub fn resolve_prototype(
        &self,
        symbol: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>, KbError> {
        let mut resolution = self.resolve_prototype_unfiltered(symbol, context)?;
        if let Some(value) = resolution.as_mut() {
            value.layouts.retain(ResolvedLayout::is_analysis_usable);
            if value.layouts.is_empty() {
                return Ok(None);
            }
        }
        Ok(resolution)
    }

    /// Resolve all struct/union aggregates without trust/policy filtering.
    pub fn resolve_aggregates_unfiltered(
        &self,
        context: &ConsumerContext,
    ) -> Result<Vec<TypeResolution>, KbError> {
        self.resolver.resolve_aggregates(context)
    }

    /// Resolve all analysis-usable struct/union aggregates for the target.
    pub fn resolve_aggregates(
        &self,
        context: &ConsumerContext,
    ) -> Result<Vec<TypeResolution>, KbError> {
        let mut resolutions = self.resolve_aggregates_unfiltered(context)?;
        resolutions.retain_mut(|value| {
            value.layouts.retain(ResolvedLayout::is_analysis_usable);
            !value.layouts.is_empty()
        });
        Ok(resolutions)
    }
}

/// Build an x86-64 Linux System V target context for the current FKB fixture.
pub fn x86_64_linux_target() -> TargetContext {
    TargetContext {
        architecture: "x86_64".to_owned(),
        os: "linux".to_owned(),
        binary_format: "elf".to_owned(),
        endianness: "little".to_owned(),
        pointer_width: 64,
        data_model: "LP64".to_owned(),
        abi_ref: "abi:sysv-amd64".to_owned(),
    }
}

/// Context helper for a C consumer on x86-64 Linux.
pub fn c_consumer_context() -> ConsumerContext {
    ConsumerContext::new("c", x86_64_linux_target())
}

/// Binary target facts extracted by Fission's loader for ConsumerContext.
#[derive(Debug, Clone, Copy, Default)]
pub struct BinaryTargetFacts<'a> {
    pub format: &'a str,
    pub arch_spec: &'a str,
    pub processor: Option<&'a str>,
    pub bitness: Option<u8>,
    pub endian: Option<&'a str>,
    /// Target ABI/compiler-spec evidence from the loader. `None` or an
    /// unrecognised value means the target cannot be classified safely.
    pub abi: Option<&'a str>,
    /// Target OS evidence. For ELF this must be derived from the ELF OSABI
    /// and/or the GNU ABI tag note, not assumed from the format alone.
    pub os: Option<&'a str>,
    /// Positive source-language detection; `None` means no language-specific
    /// marker was found. Any non-C marker defers FKB application.
    pub language: Option<&'a str>,
}

/// Determine whether an ELF image is positively identified as Linux.
///
/// `ELFOSABI_LINUX`/GNU is explicit. The SYSV (0) value is shared with
/// bare-metal and other ELF images, so it is accepted only when the
/// `.note.ABI-tag` section carries a GNU ABI tag whose OS is Linux (0).
/// FreeBSD, OpenBSD, standalone/embedded and unknown ABI tags fail closed.
pub fn elf_linux_os(data: &[u8], note_abi_tag: Option<&[u8]>) -> Option<&'static str> {
    if data.len() < 16 || &data[..4] != b"\x7fELF" {
        return None;
    }
    let little = match data[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    match data[7] {
        3 => Some("linux"),
        0 => note_abi_tag
            .filter(|note| note_contains_gnu_linux_abi(note, little))
            .map(|_| "linux"),
        _ => None,
    }
}

fn read_note_u32(note: &[u8], offset: usize, little: bool) -> Option<u32> {
    let bytes: [u8; 4] = note.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn note_contains_gnu_linux_abi(note: &[u8], little: bool) -> bool {
    let mut offset = 0usize;
    while offset.checked_add(12).is_some_and(|end| end <= note.len()) {
        let Some(namesz) = read_note_u32(note, offset, little) else {
            return false;
        };
        let Some(descsz) = read_note_u32(note, offset + 4, little) else {
            return false;
        };
        let Some(note_type) = read_note_u32(note, offset + 8, little) else {
            return false;
        };
        let (Ok(namesz), Ok(descsz)) = (usize::try_from(namesz), usize::try_from(descsz)) else {
            return false;
        };
        let name_start = offset + 12;
        let Some(name_end) = name_start.checked_add(namesz) else {
            return false;
        };
        let Some(name) = note.get(name_start..name_end) else {
            return false;
        };
        let aligned_name = (namesz + 3) & !3;
        let Some(desc_start) = name_start.checked_add(aligned_name) else {
            return false;
        };
        if note_type == 1 && (name == b"GNU\0" || name == b"GNU") && descsz >= 4 {
            if let Some(os) = read_note_u32(note, desc_start, little) {
                return os == 0;
            }
            return false;
        }
        let aligned_desc = (descsz + 3) & !3;
        let Some(next) = desc_start.checked_add(aligned_desc) else {
            return false;
        };
        if next <= offset {
            return false;
        }
        offset = next;
    }
    false
}

/// Build a fail-closed FKB ConsumerContext from loaded binary facts.
///
/// FKB currently ships verified C knowledge for Linux x86-64 ELF only.
/// Unknown OS/ABI/language evidence, non-ELF formats, and other architecture
/// combinations return `None` so callers defer knowledge application instead
/// of guessing a target.
pub fn consumer_context_from_binary_facts(
    facts: &BinaryTargetFacts<'_>,
) -> Option<ConsumerContext> {
    if !facts.format.trim().eq_ignore_ascii_case("ELF64") {
        return None;
    }
    let os = facts.os?.trim().to_ascii_lowercase();
    if os != "linux" {
        return None;
    }
    let arch_spec_parts: Vec<&str> = facts.arch_spec.split(':').collect();
    let spec_processor = arch_spec_parts.first().copied().unwrap_or("");
    let spec_bits = arch_spec_parts
        .get(2)
        .and_then(|part| part.parse::<u8>().ok());
    let processor = facts
        .processor
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(spec_processor)
        .trim()
        .to_ascii_lowercase();
    let bitness = facts.bitness.or(spec_bits)?;
    let endian_raw = facts
        .endian
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| arch_spec_parts.get(1).copied().unwrap_or(""));
    let endianness = match endian_raw.trim().to_ascii_uppercase().as_str() {
        "LE" | "LITTLE" => "little",
        "BE" | "BIG" => "big",
        _ => return None,
    };
    if bitness != 64
        || endianness != "little"
        || !(processor.starts_with("x86") || processor == "amd64")
    {
        return None;
    }
    let language = match facts
        .language
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => "c",
        Some(value) if value.eq_ignore_ascii_case("c") => "c",
        Some(_) => return None,
    };
    let abi = facts.abi?.trim().to_ascii_lowercase();
    let abi_ref = match abi.as_str() {
        "gcc" | "clang" | "sysv" | "sysv-amd64" => "abi:sysv-amd64",
        _ => return None,
    };
    let target = TargetContext {
        architecture: "x86_64".to_owned(),
        os: "linux".to_owned(),
        binary_format: "elf".to_owned(),
        endianness: "little".to_owned(),
        pointer_width: 64,
        data_model: "LP64".to_owned(),
        abi_ref: abi_ref.to_owned(),
    };
    Some(ConsumerContext::new(language, target))
}
