//! Ghidra-style language/compiler selection contracts.
//!
//! Binary format metadata is resolved through Ghidra opinion data before any
//! SLEIGH runtime is selected. This mirrors the loader-facing boundary:
//! `Loader.findSupportedLoadSpecs -> QueryOpinionService -> *.opinion ->
//! LanguageService/*.ldefs -> LoadSpec`.

use crate::constants::binary_format::{
    MACHO_CPU_TYPE_ARM, MACHO_CPU_TYPE_ARM64, MACHO_CPU_TYPE_HPPA, MACHO_CPU_TYPE_MC680X0,
    MACHO_CPU_TYPE_MC88000, MACHO_CPU_TYPE_POWERPC, MACHO_CPU_TYPE_POWERPC64, MACHO_CPU_TYPE_SPARC,
    MACHO_CPU_TYPE_X86, MACHO_CPU_TYPE_X86_64,
};
use crate::core::resource_fs as fs;
use crate::core::resources::{GhidraData, ResourceFile};
use crate::core_constants::{ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB};
use rkyv::{Archive, Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use thiserror::Error;

/// Whether a SLEIGH language belongs to a processor imported from Unlace and
/// promoted out of compile-only. Derived from the spec tree's
/// `MANIFEST.sha256.json`, `ghidra_language_manifest.json` and
/// `compile-only-processors.txt`; see [`fission_sleigh_specs`].
pub use fission_sleigh_specs::is_promoted_imported_language;

const PE_LOADER_NAME: &str = "Portable Executable (PE)";
const PE_EBC_LOADER_NAME: &str = "Portable Executable (PE) for EFI Byte Code";
const COFF_LOADER_NAME: &str = "Common Object File Format (COFF)";
const MS_COFF_LOADER_NAME: &str = "MS Common Object File Format (COFF)";
const ELF_LOADER_NAME: &str = "Executable and Linking Format (ELF)";
const MACHO_LOADER_NAME: &str = "Mac OS X Mach-O";

/// A Ghidra language identifier.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct GhidraLanguageId(pub String);

/// A compiler specification identifier.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct CompilerSpecId(pub String);

/// A language and compiler specification pair.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct LanguageCompilerSpecPair {
    /// The Ghidra language identifier.
    pub language_id: GhidraLanguageId,
    /// The compiler specification identifier.
    pub compiler_spec_id: CompilerSpecId,
}

/// A load specification for a binary.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct BinaryLoadSpec {
    /// The binary format name.
    pub format: String,
    /// The image base address.
    pub image_base: u64,
    /// The selected language and compiler specification pair.
    pub pair: LanguageCompilerSpecPair,
    /// Whether this load specification is preferred.
    pub preferred: bool,
    /// The source of this load specification.
    pub source: String,
}

/// A descriptor for a target architecture.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct ArchitectureDescriptor {
    /// The processor name.
    pub processor: String,
    /// The endianness.
    pub endian: String,
    /// The bitness.
    pub bitness: u8,
    /// Architecture variant name.
    pub variant: String,
    /// Optional ABI name.
    pub abi: Option<String>,
    /// Machine identifier as reported by the binary format.
    pub raw_machine: String,
}

/// Error returned when architecture selection cannot resolve a load spec.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ArchitectureSelectionError {
    /// No supported machine was found for the format and machine.
    #[error("unsupported machine for {format}: {machine}")]
    UnsupportedMachine { format: String, machine: String },
    /// More than one load spec matched the format and machine.
    #[error("ambiguous load spec for {format}: {machine}")]
    AmbiguousLoadSpec { format: String, machine: String },
    /// No language was found for the format and machine.
    #[error("missing language for {format}: {machine}")]
    MissingLanguage { format: String, machine: String },
}

impl GhidraLanguageId {
    /// Returns the language identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl CompilerSpecId {
    /// Returns the compiler spec identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl LanguageCompilerSpecPair {
    /// Creates a pair from a language identifier and a compiler spec identifier.
    pub fn new(language_id: impl Into<String>, compiler_spec_id: impl Into<String>) -> Self {
        Self {
            language_id: GhidraLanguageId(language_id.into()),
            compiler_spec_id: CompilerSpecId(compiler_spec_id.into()),
        }
    }
}

impl BinaryLoadSpec {
    /// Creates a preferred binary load specification with the supplied format and architecture pair.
    pub fn new(
        format: impl Into<String>,
        image_base: u64,
        language_id: impl Into<String>,
        compiler_spec_id: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        Self {
            format: format.into(),
            image_base,
            pair: LanguageCompilerSpecPair::new(language_id, compiler_spec_id),
            preferred: true,
            source: source.into(),
        }
    }

    /// Creates a compatibility load specification using the default compiler spec.
    pub fn compatibility_from_language_id(
        format: impl Into<String>,
        image_base: u64,
        language_id: impl Into<String>,
    ) -> Self {
        Self::new(
            format,
            image_base,
            language_id,
            "default",
            "compatibility-arch-spec",
        )
    }
}

impl ArchitectureDescriptor {
    /// Creates an architecture descriptor from the supplied processor and machine facts.
    pub fn new(
        processor: impl Into<String>,
        endian: impl Into<String>,
        bitness: u8,
        variant: impl Into<String>,
        abi: Option<String>,
        raw_machine: impl Into<String>,
    ) -> Self {
        Self {
            processor: processor.into(),
            endian: endian.into(),
            bitness,
            variant: variant.into(),
            abi,
            raw_machine: raw_machine.into(),
        }
    }
}

/// Result of selecting an architecture descriptor and binary load specification.
pub type ArchitectureSelectionResult =
    Result<(ArchitectureDescriptor, BinaryLoadSpec), ArchitectureSelectionError>;

#[derive(
    Debug, Clone, Default, serde::Serialize, serde::Deserialize, Archive, Deserialize, Serialize,
)]
struct OpinionQuery {
    loader: Option<String>,
    primary: Option<String>,
    secondary: Option<String>,
    processor: Option<String>,
    endian: Option<String>,
    size: Option<u8>,
    variant: Option<String>,
    compiler_spec_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Archive, Deserialize, Serialize)]
struct OpinionEntry {
    loader: String,
    primary: String,
    secondary: Option<String>,
    query: OpinionQuery,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Archive, Deserialize, Serialize)]
struct LanguageDescription {
    processor: String,
    endian: String,
    size: u8,
    variant: String,
    id: String,
    compiler_ids: Vec<String>,
}

/// A language and compiler spec match from the opinion database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryResult {
    /// The matched language identifier.
    pub language_id: String,
    /// The matched compiler spec identifier.
    pub compiler_spec_id: String,
    pub preferred: bool,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Archive, Deserialize, Serialize)]
struct OpinionDatabase {
    opinions: Vec<OpinionEntry>,
    languages: Vec<LanguageDescription>,
}

#[derive(Debug, Clone)]
struct SelectionCandidate {
    language: LanguageDescription,
    compiler_spec_id: String,
    preferred: bool,
}

#[derive(Debug, Clone, Copy)]
struct ExpectedLanguageFacts {
    bitness: Option<u8>,
    endian: Option<&'static str>,
}

struct OpinionSelectParams<'a> {
    loader: &'a str,
    primary_key: &'a str,
    secondary_key: Option<&'a str>,
    expected: ExpectedLanguageFacts,
    format: &'a str,
    image_base: u64,
    raw_machine: String,
}

static OPINION_DATABASE: OnceLock<Result<OpinionDatabase, String>> = OnceLock::new();

fn opinion_cache_path() -> Option<PathBuf> {
    // Unit tests of the public selection entry points run uncached so they
    // neither depend on nor write into the developer's user cache.
    if cfg!(test) {
        return None;
    }
    let cache_dir = crate::core::resource_roots::fission_cache_dir().or_else(|| {
        crate::core::utils::find_workspace_root("FISSION_ROOT")
            .map(|r| r.join("target").join("fission-core"))
    })?;
    Some(cache_dir.join("opinion_cache.v3.rkyv"))
}

/// The files an [`OpinionDatabase`] was parsed from, with each one's size and
/// modification time. A cache is reused only for exactly the same files: a
/// cache written from another tree, or from an incomplete one, would
/// otherwise outlive it and decide every later load.
#[derive(
    Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Archive, Deserialize, Serialize,
)]
struct OpinionSources(Vec<(String, u64, u128)>);

impl OpinionSources {
    /// A file on disk is identified by its size and modification time; an
    /// embedded or verified one by its size and a digest of its bytes, since
    /// another binary can embed a different file under the same name.
    fn of_parts(opinion_files: &[ResourceFile], ldefs_paths: &[PathBuf]) -> Self {
        fn by_content(file: &ResourceFile, bytes: &[u8]) -> (String, u64, u128) {
            let digest = fission_util::sha256::sha256(bytes);
            let mut head = [0u8; 16];
            head.copy_from_slice(&digest[..16]);
            (
                file.describe(),
                bytes.len() as u64,
                u128::from_be_bytes(head),
            )
        }
        fn from_disk(path: &Path) -> (String, u64, u128) {
            let (len, modified) = fs::len_and_modified(path)
                .map(|(len, modified)| {
                    let m = modified
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map_or(0, |d| d.as_nanos());
                    (len, m)
                })
                .unwrap_or((0, 0));
            (path.display().to_string(), len, modified)
        }
        let mut entries: Vec<(String, u64, u128)> =
            Vec::with_capacity(opinion_files.len() + ldefs_paths.len());
        for file in opinion_files {
            entries.push(match file {
                ResourceFile::File(path) => from_disk(path),
                ResourceFile::Embedded { bytes, .. } => by_content(file, bytes),
                ResourceFile::Verified { bytes, .. } => by_content(file, bytes),
            });
        }
        for path in ldefs_paths {
            entries.push(from_disk(path));
        }
        entries.sort();
        Self(entries)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Archive, Deserialize, Serialize)]
struct OpinionCache {
    sources: OpinionSources,
    db: OpinionDatabase,
}

impl OpinionDatabase {
    fn load() -> Result<Self, String> {
        let ghidra = GhidraData::resolve();
        let mut opinion_files = ghidra.files_with_extension("opinion");
        let specs_root = sleigh_specs_root();
        let languages_root = specs_root.join("languages");
        // Single recursive walk collecting both `.ldefs` and `.opinion` files.
        let (ldefs_paths, disk_opinions) = collect_ldefs_and_opinions(&languages_root);
        let extra_opinions = filter_extra_executable_opinion_files(
            &specs_root,
            &languages_root,
            &opinion_files,
            disk_opinions,
        );
        opinion_files.extend(extra_opinions.into_iter().map(ResourceFile::File));
        Self::load_from(
            &ghidra.describe(),
            opinion_files,
            ldefs_paths,
            opinion_cache_path(),
        )
    }

    fn load_from(
        ghidra_source: &str,
        opinion_files: Vec<ResourceFile>,
        ldefs_paths: Vec<PathBuf>,
        cache_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let sources = OpinionSources::of_parts(&opinion_files, &ldefs_paths);

        if let Some(bytes) = cache_path.as_ref().and_then(|p| fs::read(p).ok())
            && let Ok(archived) = rkyv::access::<ArchivedOpinionCache, rkyv::rancor::Error>(&bytes)
            && archived.sources.0.len() == sources.0.len()
            && archived
                .sources
                .0
                .iter()
                .zip(&sources.0)
                .all(|(a, (p, len, m))| {
                    a.0.as_str() == p.as_str() && a.1.to_native() == *len && a.2.to_native() == *m
                })
            && let Ok(db) = rkyv::deserialize::<OpinionDatabase, rkyv::rancor::Error>(&archived.db)
        {
            tracing::info!("Loaded OpinionDatabase from cache");
            return Ok(db);
        }

        let mut db = Self {
            opinions: Vec::new(),
            languages: Vec::new(),
        };

        for file in &opinion_files {
            db.parse_opinion_file(file)?;
        }
        for path in ldefs_paths {
            db.parse_ldefs_file(&path)?;
        }

        if db.languages.is_empty() {
            return Err("no Ghidra language definitions were loaded".to_string());
        }
        // Without opinions no loader format maps to a language, and every
        // binary would be reported as an unsupported machine.
        if db.opinions.is_empty() {
            return Err(format!(
                "no Ghidra opinion files were loaded from {ghidra_source}"
            ));
        }

        if let Some(ref cache_p) = cache_path {
            let cache = OpinionCache { sources, db };
            if let Ok(serialized) = rkyv::to_bytes::<rkyv::rancor::Error>(&cache) {
                let _ = crate::core::config_store::write_file_atomically(
                    cache_p,
                    serialized.as_slice(),
                );
            }
            return Ok(cache.db);
        }

        Ok(db)
    }

    pub fn query(
        &self,
        loader: &str,
        primary_key: &str,
        secondary_key: Option<&str>,
    ) -> Vec<QueryResult> {
        self.resolve_candidates(
            loader,
            primary_key,
            secondary_key,
            ExpectedLanguageFacts::any(),
        )
        .into_iter()
        .map(|candidate| QueryResult {
            language_id: candidate.language.id,
            compiler_spec_id: candidate.compiler_spec_id,
            preferred: candidate.preferred,
        })
        .collect()
    }

    fn select(&self, params: OpinionSelectParams<'_>) -> ArchitectureSelectionResult {
        let OpinionSelectParams {
            loader,
            primary_key,
            secondary_key,
            expected,
            format,
            image_base,
            raw_machine,
        } = params;
        let mut candidates = self.resolve_candidates(loader, primary_key, secondary_key, expected);
        if candidates.is_empty() {
            return Err(ArchitectureSelectionError::UnsupportedMachine {
                format: format.to_string(),
                machine: raw_machine,
            });
        }

        let preferred_count = candidates
            .iter()
            .filter(|candidate| candidate.preferred)
            .count();
        if preferred_count > 0 {
            candidates.retain(|candidate| candidate.preferred);
        }
        dedup_candidates(&mut candidates);
        prefer_unique_default_variant(&mut candidates);

        if candidates.len() != 1 {
            return Err(ArchitectureSelectionError::AmbiguousLoadSpec {
                format: format.to_string(),
                machine: format!("{raw_machine}, candidates={}", candidates.len()),
            });
        }

        let candidate = candidates.remove(0);
        Ok(selection_from_candidate(
            format,
            image_base,
            candidate,
            raw_machine,
            loader,
            primary_key,
            secondary_key,
        ))
    }

    fn resolve_candidates(
        &self,
        loader: &str,
        primary_key: &str,
        secondary_key: Option<&str>,
        expected: ExpectedLanguageFacts,
    ) -> Vec<SelectionCandidate> {
        let entries = self.matching_opinion_entries(loader, primary_key, secondary_key);
        let mut candidates = Vec::new();
        for entry in entries {
            for language in self.languages_for_query(&entry.query, expected) {
                for compiler_spec_id in &language.compiler_ids {
                    candidates.push(SelectionCandidate {
                        preferred: entry
                            .query
                            .compiler_spec_id
                            .as_deref()
                            .map(|preferred| preferred == compiler_spec_id)
                            .unwrap_or(false),
                        compiler_spec_id: compiler_spec_id.clone(),
                        language: language.clone(),
                    });
                }
            }
        }
        dedup_candidates(&mut candidates);
        candidates
    }

    fn matching_opinion_entries(
        &self,
        loader: &str,
        primary_key: &str,
        secondary_key: Option<&str>,
    ) -> Vec<&OpinionEntry> {
        let primary_matches: Vec<&OpinionEntry> = self
            .opinions
            .iter()
            .filter(|entry| entry.loader == loader && primary_matches(&entry.primary, primary_key))
            .collect();

        let secondary_exact: Vec<&OpinionEntry> = primary_matches
            .iter()
            .copied()
            .filter(|entry| entry.secondary.as_deref() == secondary_key)
            .collect();
        if !secondary_exact.is_empty() {
            return secondary_exact;
        }

        if let Some(secondary_key) = secondary_key {
            let secondary_masked: Vec<&OpinionEntry> = primary_matches
                .iter()
                .copied()
                .filter(|entry| {
                    entry
                        .secondary
                        .as_deref()
                        .map(|constraint| secondary_attribute_matches(secondary_key, constraint))
                        .unwrap_or(false)
                })
                .collect();
            if !secondary_masked.is_empty() {
                return secondary_masked;
            }
        }

        primary_matches
            .into_iter()
            .filter(|entry| entry.secondary.is_none())
            .collect()
    }

    fn languages_for_query(
        &self,
        query: &OpinionQuery,
        expected: ExpectedLanguageFacts,
    ) -> Vec<LanguageDescription> {
        self.languages
            .iter()
            .filter(|language| {
                query
                    .processor
                    .as_deref()
                    .map(|processor| processor == language.processor)
                    .unwrap_or(true)
                    && query
                        .endian
                        .as_deref()
                        .map(|endian| normalize_endian(endian) == language.endian)
                        .unwrap_or(true)
                    && query.size.map(|size| size == language.size).unwrap_or(true)
                    && query
                        .variant
                        .as_deref()
                        .map(|variant| variant == language.variant)
                        .unwrap_or(true)
                    && expected
                        .bitness
                        .map(|bitness| bitness == language.size)
                        .unwrap_or(true)
                    && expected
                        .endian
                        .map(|endian| endian == language.endian)
                        .unwrap_or(true)
                    && is_selectable_language(&language.id)
            })
            .cloned()
            .collect()
    }

    fn parse_opinion_file(&mut self, file: &ResourceFile) -> Result<(), String> {
        let contents = file
            .read_to_string()
            .map_err(|err| format!("read opinion {}: {err}", file.describe()))?;
        let mut stack = vec![OpinionQuery::default()];
        for tag in scan_xml_tags(&contents) {
            if tag.name != "constraint" {
                continue;
            }
            if tag.closing {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }

            let parent = stack.last().cloned().unwrap_or_default();
            let query = merge_query(parent, &tag.attrs)?;
            if let (Some(loader), Some(primary), Some(processor)) = (
                query.loader.as_ref(),
                query.primary.as_ref(),
                query.processor.as_ref(),
            ) && !loader.is_empty()
                && !primary.is_empty()
                && !processor.is_empty()
            {
                self.opinions.push(OpinionEntry {
                    loader: loader.clone(),
                    primary: primary.clone(),
                    secondary: query.secondary.clone(),
                    query: query.clone(),
                });
            }
            if !tag.self_closing {
                stack.push(query);
            }
        }
        Ok(())
    }

    fn parse_ldefs_file(&mut self, path: &Path) -> Result<(), String> {
        let contents = fs::read_to_string(path)
            .map_err(|err| format!("read ldefs {}: {err}", path.display()))?;
        let mut current: Option<LanguageDescription> = None;
        for tag in scan_xml_tags(&contents) {
            match tag.name.as_str() {
                "language" if !tag.closing => {
                    current = Some(LanguageDescription {
                        processor: required_attr(&tag.attrs, "processor", path)?,
                        endian: normalize_endian(&required_attr(&tag.attrs, "endian", path)?),
                        size: required_attr(&tag.attrs, "size", path)?
                            .parse::<u8>()
                            .map_err(|err| {
                                format!("invalid language size in {}: {err}", path.display())
                            })?,
                        variant: tag
                            .attrs
                            .get("variant")
                            .cloned()
                            .unwrap_or_else(|| "default".to_string()),
                        id: required_attr(&tag.attrs, "id", path)?,
                        compiler_ids: Vec::new(),
                    });
                }
                "language" if tag.closing => {
                    if let Some(language) = current.take() {
                        self.languages.push(language);
                    }
                }
                "compiler" if !tag.closing => {
                    if let Some(language) = current.as_mut()
                        && let Some(id) = tag.attrs.get("id")
                    {
                        language.compiler_ids.push(id.clone());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl ExpectedLanguageFacts {
    const fn any() -> Self {
        Self {
            bitness: None,
            endian: None,
        }
    }

    const fn new(bitness: u8, endian: &'static str) -> Self {
        Self {
            bitness: Some(bitness),
            endian: Some(endian),
        }
    }
}

#[derive(Debug)]
struct XmlTag {
    name: String,
    attrs: BTreeMap<String, String>,
    closing: bool,
    self_closing: bool,
}

fn opinion_database() -> Result<&'static OpinionDatabase, String> {
    OPINION_DATABASE
        .get_or_init(OpinionDatabase::load)
        .as_ref()
        .map_err(Clone::clone)
}

/// Queries the opinion database for the loader and its primary and optional secondary keys.
pub fn query_opinion_database(
    loader: &str,
    primary_key: &str,
    secondary_key: Option<&str>,
) -> Result<Vec<QueryResult>, ArchitectureSelectionError> {
    Ok(opinion_database()
        .map_err(|err| ArchitectureSelectionError::MissingLanguage {
            format: loader.to_string(),
            machine: err,
        })?
        .query(loader, primary_key, secondary_key))
}

/// Selects a PE load specification from the machine type, bitness and image base.
pub fn select_pe_load_spec(
    machine: u16,
    is_64bit: bool,
    image_base: u64,
) -> ArchitectureSelectionResult {
    let bitness = if is_64bit { 64 } else { 32 };
    let primary = u32::from(machine).to_string();
    let expected = ExpectedLanguageFacts::new(bitness, "little");
    let source_desc = format!("PE Machine=0x{machine:04x}, is_64bit={is_64bit}");
    let primary_result = select_from_opinion(
        PE_LOADER_NAME,
        &primary,
        None,
        expected,
        "PE",
        image_base,
        source_desc.clone(),
    )
    .or_else(|_| {
        select_from_opinion(
            PE_EBC_LOADER_NAME,
            &primary,
            None,
            expected,
            "PE",
            image_base,
            source_desc.clone(),
        )
    });
    // Windows NT for Alpha AXP uses 32-bit PE headers (IMAGE_FILE_MACHINE_ALPHA = 0x0184)
    // while the Alpha ISA specification defines 64-bit registers (`size="64"`).
    if matches!(
        primary_result,
        Err(ArchitectureSelectionError::UnsupportedMachine { .. })
    ) && !is_64bit
        && machine == 0x0184
    {
        return select_from_opinion(
            PE_LOADER_NAME,
            &primary,
            None,
            ExpectedLanguageFacts::new(64, "little"),
            "PE",
            image_base,
            source_desc,
        );
    }
    primary_result
}

/// Selects a COFF load specification from the machine type, bitness and image base.
pub fn select_coff_load_spec(
    machine: u16,
    is_64bit: bool,
    image_base: u64,
) -> ArchitectureSelectionResult {
    let bitness = if is_64bit { 64 } else { 32 };
    let primary = i16::from_ne_bytes(machine.to_ne_bytes()).to_string();
    select_from_opinion(
        MS_COFF_LOADER_NAME,
        &primary,
        None,
        ExpectedLanguageFacts::new(bitness, "little"),
        "COFF",
        image_base,
        format!("COFF Machine=0x{machine:04x}, is_64bit={is_64bit}"),
    )
    .or_else(|_| {
        select_from_opinion(
            COFF_LOADER_NAME,
            &primary,
            None,
            ExpectedLanguageFacts::new(bitness, "little"),
            "COFF",
            image_base,
            format!("COFF Machine=0x{machine:04x}, is_64bit={is_64bit}"),
        )
    })
}

/// Selects an ELF load specification from the header facts and image base.
pub fn select_elf_load_spec(
    machine: u16,
    class: u8,
    data_encoding: u8,
    flags: u32,
    image_base: u64,
) -> ArchitectureSelectionResult {
    select_elf_load_spec_with_compiler(machine, class, data_encoding, flags, None, image_base)
}

/// Selects an ELF load specification, preferring `compiler_hint` (such as
/// `"golang"`) when an opinion declares a matching secondary constraint.
/// Falls back to `e_flags`-based selection if no matching compiler spec exists,
/// so `e_flags`-sensitive targets keep their ABI variant.
pub fn select_elf_load_spec_with_compiler(
    machine: u16,
    class: u8,
    data_encoding: u8,
    flags: u32,
    compiler_hint: Option<&str>,
    image_base: u64,
) -> ArchitectureSelectionResult {
    let bitness = match class {
        ELFCLASS32 => 32,
        ELFCLASS64 => 64,
        _ => {
            return Err(ArchitectureSelectionError::UnsupportedMachine {
                format: "ELF".to_string(),
                machine: format!("class={class}, machine=0x{machine:04x}"),
            });
        }
    };
    let endian = match data_encoding {
        ELFDATA2LSB => "little",
        ELFDATA2MSB => "big",
        _ => {
            return Err(ArchitectureSelectionError::UnsupportedMachine {
                format: "ELF".to_string(),
                machine: format!("data_encoding={data_encoding}, machine=0x{machine:04x}"),
            });
        }
    };

    let mut primary_keys = vec![u32::from(machine).to_string()];
    let signed_machine = i16::from_ne_bytes(machine.to_ne_bytes());
    if signed_machine < 0 {
        // Ghidra's ELF loader reports e_machine as a signed 16-bit integer,
        // so opinions for high machine IDs (e.g. TC32 0x8800 = -30720) may
        // record a negative `primary` constraint.
        primary_keys.push(signed_machine.to_string());
    }
    let source_desc = format!(
        "ELF class={class}, data_encoding={data_encoding}, e_machine=0x{machine:04x}, e_flags=0x{flags:08x}"
    );
    let select = |key: &str, secondary: &str| {
        select_from_opinion(
            ELF_LOADER_NAME,
            key,
            Some(secondary),
            ExpectedLanguageFacts::new(bitness, endian),
            "ELF",
            image_base,
            source_desc.clone(),
        )
    };
    if let Some(hint) = compiler_hint
        && let Some(selection) = primary_keys
            .iter()
            .filter_map(|key| select(key, hint).ok())
            .find(|selection| selection.1.pair.compiler_spec_id.as_str() == hint)
    {
        return Ok(selection);
    }
    let secondary = flags.to_string();
    let mut primary_result = Err(ArchitectureSelectionError::UnsupportedMachine {
        format: "ELF".to_string(),
        machine: source_desc.clone(),
    });
    for key in &primary_keys {
        primary_result = select(key, &secondary);
        if !matches!(
            primary_result,
            Err(ArchitectureSelectionError::UnsupportedMachine { .. })
        ) {
            return primary_result;
        }
    }
    if class == ELFCLASS32 && ELF32_SIXTEEN_BIT_MACHINES.contains(&machine) {
        return select_from_opinion(
            ELF_LOADER_NAME,
            &primary_keys[0],
            Some(&secondary),
            ExpectedLanguageFacts::new(16, endian),
            "ELF",
            image_base,
            source_desc,
        );
    }
    primary_result
}

/// `e_machine` values whose ELFCLASS32 container may select a 16-bit
/// language. Ghidra's opinions also put AVR8, HC12/HCS12, HC05, MSP430/MSP430X,
/// M8C and CR16C in ELF32 with size 16, but those opinions pick a default
/// variant without reading what tells the variants apart: avr6/xmega and
/// link-relax AVR ELFs would run with a 16-bit PC, MSP430X as MSP430, HC05
/// (`EM_68HC05` = 72) as HCS08. Those ELFs stay unselected until each variant
/// rule has evidence.
///
/// - `EM_68HC08` = 71: HC08 code runs unchanged on the HCS08 it selects (HCS08
///   Family Reference Manual). SDCC writes it for both.
/// - `EM_STM8` = 186: selects the medium model, SDCC's default; large-model
///   images need `--language`.
/// - `EM_RL78` = 197: reads its CPU bits (`E_FLAG_RL78_CPU_MASK`).
///
/// Numbers from binutils `include/elf/common.h`.
const ELF32_SIXTEEN_BIT_MACHINES: &[u16] = &[71, 186, 197];

fn macho_default_is_big_endian(cputype: i32) -> bool {
    matches!(
        cputype,
        MACHO_CPU_TYPE_MC680X0
            | MACHO_CPU_TYPE_HPPA
            | MACHO_CPU_TYPE_MC88000
            | MACHO_CPU_TYPE_SPARC
            | MACHO_CPU_TYPE_POWERPC
            | MACHO_CPU_TYPE_POWERPC64
    )
}

/// Selects a Mach-O load specification with the CPU type’s default byte order.
pub fn select_macho_load_spec(
    cputype: i32,
    cpusubtype: i32,
    is_64bit: bool,
    image_base: u64,
) -> ArchitectureSelectionResult {
    select_macho_load_spec_with_endian(
        cputype,
        cpusubtype,
        is_64bit,
        macho_default_is_big_endian(cputype),
        image_base,
    )
}

/// Selects a Mach-O load specification with explicitly supplied byte order.
pub fn select_macho_load_spec_with_endian(
    cputype: i32,
    cpusubtype: i32,
    is_64bit: bool,
    is_big_endian: bool,
    image_base: u64,
) -> ArchitectureSelectionResult {
    let bitness = if is_64bit { 64 } else { 32 };
    let endian = if is_big_endian { "big" } else { "little" };
    let primary = macho_primary_key(cputype, cpusubtype);
    select_from_opinion(
        MACHO_LOADER_NAME,
        &primary,
        None,
        ExpectedLanguageFacts::new(bitness, endian),
        "Mach-O",
        image_base,
        format!(
            "Mach-O cputype=0x{cputype:x}, cpusubtype=0x{cpusubtype:x}, is_64bit={is_64bit}, is_big_endian={is_big_endian}"
        ),
    )
}

fn select_from_opinion(
    loader: &str,
    primary_key: &str,
    secondary_key: Option<&str>,
    expected: ExpectedLanguageFacts,
    format: &str,
    image_base: u64,
    raw_machine: String,
) -> ArchitectureSelectionResult {
    let db = opinion_database().map_err(|err| ArchitectureSelectionError::MissingLanguage {
        format: format.to_string(),
        machine: err,
    })?;
    db.select(OpinionSelectParams {
        loader,
        primary_key,
        secondary_key,
        expected,
        format,
        image_base,
        raw_machine,
    })
}

fn selection_from_candidate(
    format: &str,
    image_base: u64,
    candidate: SelectionCandidate,
    raw_machine: String,
    loader: &str,
    primary_key: &str,
    secondary_key: Option<&str>,
) -> (ArchitectureDescriptor, BinaryLoadSpec) {
    let language = candidate.language;
    let architecture = ArchitectureDescriptor::new(
        language.processor,
        language.endian,
        language.size,
        language.variant,
        Some(candidate.compiler_spec_id.clone()),
        raw_machine.clone(),
    );
    let mut load_spec = BinaryLoadSpec::new(
        format,
        image_base,
        language.id,
        candidate.compiler_spec_id,
        format!(
            "opinion: loader={loader}, primary={primary_key}, secondary={}",
            secondary_key.unwrap_or("<none>")
        ),
    );
    load_spec.preferred = candidate.preferred;
    (architecture, load_spec)
}

fn merge_query(
    mut parent: OpinionQuery,
    attrs: &BTreeMap<String, String>,
) -> Result<OpinionQuery, String> {
    assign_string(&mut parent.loader, attrs, "loader");
    assign_string(&mut parent.primary, attrs, "primary");
    assign_string(&mut parent.secondary, attrs, "secondary");
    assign_string(&mut parent.processor, attrs, "processor");
    assign_string(&mut parent.endian, attrs, "endian");
    assign_string(&mut parent.variant, attrs, "variant");
    assign_string(&mut parent.compiler_spec_id, attrs, "compilerSpecID");
    if let Some(size) = attrs.get("size") {
        parent.size = Some(
            size.parse::<u8>()
                .map_err(|err| format!("invalid opinion size {size}: {err}"))?,
        );
    }
    Ok(parent)
}

fn assign_string(target: &mut Option<String>, attrs: &BTreeMap<String, String>, key: &str) {
    if let Some(value) = attrs.get(key) {
        *target = Some(value.clone());
    }
}

fn scan_xml_tags(contents: &str) -> Vec<XmlTag> {
    let mut tags = Vec::new();
    let bytes = contents.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // A comment ends at `-->`, not at the first `>` inside it: the shipped
        // CR16.ldefs wraps a whole `<language>` block in one comment.
        if contents[i..].starts_with("<!--") {
            match contents[i + 4..].find("-->") {
                Some(offset) => {
                    i += 4 + offset + 3;
                    continue;
                }
                None => break,
            }
        }
        let Some(end) = contents[i + 1..].find('>').map(|offset| i + 1 + offset) else {
            break;
        };
        let raw = contents[i + 1..end].trim();
        i = end + 1;
        if raw.is_empty()
            || raw.starts_with('?')
            || raw.starts_with("!--")
            || raw.starts_with("!DOCTYPE")
        {
            continue;
        }
        let closing = raw.starts_with('/');
        let body = raw.trim_start_matches('/').trim();
        let self_closing = body.ends_with('/');
        let body = body.trim_end_matches('/').trim();
        let (name, attrs) = parse_tag_body(body);
        if !name.is_empty() {
            tags.push(XmlTag {
                name,
                attrs,
                closing,
                self_closing,
            });
        }
    }
    tags
}

fn parse_tag_body(body: &str) -> (String, BTreeMap<String, String>) {
    let mut chars = body.char_indices();
    let name_end = chars
        .find_map(|(idx, ch)| ch.is_whitespace().then_some(idx))
        .unwrap_or(body.len());
    let name = body[..name_end].to_string();
    let mut attrs = BTreeMap::new();
    let mut rest = body[name_end..].trim();
    while !rest.is_empty() {
        let Some(eq_idx) = rest.find('=') else {
            break;
        };
        let key = rest[..eq_idx].trim();
        let after_eq = rest[eq_idx + 1..].trim_start();
        if !after_eq.starts_with('"') {
            break;
        }
        let Some(value_end) = after_eq[1..].find('"') else {
            break;
        };
        let value = &after_eq[1..1 + value_end];
        if !key.is_empty() {
            attrs.insert(key.to_string(), unescape_xml_attr(value));
        }
        rest = after_eq[1 + value_end + 1..].trim_start();
    }
    (name, attrs)
}

fn unescape_xml_attr(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn required_attr(
    attrs: &BTreeMap<String, String>,
    key: &str,
    path: &Path,
) -> Result<String, String> {
    attrs
        .get(key)
        .cloned()
        .ok_or_else(|| format!("missing {key} in {}", path.display()))
}

fn primary_matches(constraint: &str, primary_key: &str) -> bool {
    constraint
        .replace(char::is_whitespace, "")
        .split(',')
        .any(|token| token == primary_key)
}

fn secondary_attribute_matches(secondary_key: &str, constraint: &str) -> bool {
    let Ok(secondary_key_int) = secondary_key.parse::<u32>() else {
        return false;
    };
    let cleaned = constraint
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '_')
        .collect::<String>()
        .to_lowercase();
    if let Some(hex) = cleaned.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16)
            .map(|value| value == secondary_key_int)
            .unwrap_or(false);
    }
    if let Some(binary) = cleaned.strip_prefix("0b") {
        let key_bits = format!("{secondary_key_int:032b}");
        let constraint_bits = format!("{binary:0>32}");
        return constraint_bits
            .chars()
            .zip(key_bits.chars())
            .all(|(constraint_bit, key_bit)| constraint_bit == '.' || constraint_bit == key_bit);
    }
    false
}

fn dedup_candidates(candidates: &mut Vec<SelectionCandidate>) {
    let mut seen = HashSet::new();
    candidates.retain(|candidate| {
        seen.insert((
            candidate.language.id.clone(),
            candidate.compiler_spec_id.clone(),
            candidate.preferred,
        ))
    });
}

fn prefer_unique_default_variant(candidates: &mut Vec<SelectionCandidate>) {
    if candidates.len() <= 1 {
        return;
    }

    let default_candidates = candidates
        .iter()
        .filter(|candidate| candidate.language.variant == "default")
        .collect::<Vec<_>>();
    if default_candidates.len() != 1 {
        return;
    }

    let selected_language_id = default_candidates[0].language.id.clone();
    let selected_compiler_spec_id = default_candidates[0].compiler_spec_id.clone();
    let selected_preferred = default_candidates[0].preferred;
    candidates.retain(|candidate| {
        candidate.language.id == selected_language_id
            && candidate.compiler_spec_id == selected_compiler_spec_id
            && candidate.preferred == selected_preferred
    });
}

fn normalize_endian(endian: &str) -> String {
    match endian {
        "LE" | "le" | "little" => "little".to_string(),
        "BE" | "be" | "big" => "big".to_string(),
        other => other.to_string(),
    }
}

fn macho_primary_key(cputype: i32, cpusubtype: i32) -> String {
    match cputype {
        MACHO_CPU_TYPE_ARM => format!("{cputype}.{cpusubtype}"),
        MACHO_CPU_TYPE_X86 | MACHO_CPU_TYPE_X86_64 | MACHO_CPU_TYPE_ARM64 => cputype.to_string(),
        _ => cputype.to_string(),
    }
}

fn sleigh_specs_root() -> PathBuf {
    crate::core::resource_roots::find_sleigh_specs_root()
}

#[derive(Debug, Clone, serde::Deserialize)]
struct LanguageManifestEntry {
    processor: String,
    entry_id: String,
    language_ids: Vec<String>,
    runtime_status: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct LanguageManifest {
    entries: Vec<LanguageManifestEntry>,
}

/// Every SLEIGH language ID (`processor:endian:size:variant`) confirmed
/// `executable_candidate` in the spec root's `ghidra_language_manifest.json`
/// -- i.e. lift-ready per `sla_runtime_ready_audit`, regardless of whether
/// any `.opinion` constraint can auto-select it from a real binary's format
/// header. Used to validate a manually-specified `--language` override
/// (see `fission_cli`'s language-override flag) before accepting it, since
/// most of these IDs describe niche/embedded targets (raw firmware for
/// 8-bit MCUs, legacy ISA variants) that -- same as in Ghidra itself --
/// are never auto-detected from a container format and must be picked
/// explicitly.
///
/// The manifest's own `runtime_status` isn't fully trustworthy on its own:
/// Ghidra's `Toy` architecture (its internal test/example ISA, never a real
/// decompilation target) is marked `executable_candidate` there too, despite
/// having no release build. So this also requires the entry to have a
/// compiled form: a digest pinned in the `compiled.sha256` compiled into the
/// binary ([`fission_sleigh_specs::pinned_digests`]), the languages
/// `fission-sleigh` compiles from source and checks against it.
pub fn known_language_ids() -> Result<HashSet<String>, String> {
    let path = sleigh_specs_root().join("ghidra_language_manifest.json");
    let content = fs::read_to_string(&path).map_err(|e| {
        format!(
            "failed to read language manifest at {}: {e}",
            path.display()
        )
    })?;
    let manifest: LanguageManifest = serde_json::from_str(&content).map_err(|e| {
        format!(
            "failed to parse language manifest at {}: {e}",
            path.display()
        )
    })?;
    let pinned = fission_sleigh_specs::pinned_digests();
    Ok(manifest
        .entries
        .into_iter()
        .filter(|e| e.runtime_status == "executable_candidate")
        .filter(|e| pinned.contains_key(&format!("{}/{}", e.processor, e.entry_id)))
        .flat_map(|e| e.language_ids)
        .collect())
}

/// Resolve the preferred `compiler_spec_id` declared for `language_id` in the
/// checked-in `.ldefs` definitions, preferring `"default"`, then `"gcc"`, then
/// the first declared compiler ID.
pub fn preferred_compiler_spec_id(language_id: &str) -> Option<String> {
    let db = opinion_database().ok()?;
    let lang = db.languages.iter().find(|lang| lang.id == language_id)?;
    for preferred in ["default", "gcc"] {
        if let Some(found) = lang.compiler_ids.iter().find(|id| id.as_str() == preferred) {
            return Some(found.clone());
        }
    }
    lang.compiler_ids.first().cloned()
}

fn filter_extra_executable_opinion_files(
    specs_root: &Path,
    languages_root: &Path,
    base_opinions: &[ResourceFile],
    candidate_opinions: Vec<PathBuf>,
) -> Vec<PathBuf> {
    let covered: HashSet<String> = base_opinions
        .iter()
        .filter_map(processor_dir_from_opinion_file)
        .collect();
    let Some(allowed) = executable_candidate_processors(specs_root) else {
        return Vec::new();
    };
    candidate_opinions
        .into_iter()
        .filter(|path| {
            let Some(proc_name) = path
                .strip_prefix(languages_root)
                .ok()
                .and_then(|rel| rel.components().next())
                .and_then(|c| c.as_os_str().to_str())
            else {
                return false;
            };
            // Only imported, promoted processors: their `.opinion` lives only
            // in the spec tree. `Hexagon.opinion` is in the spec tree too but
            // missing from the Ghidra data, and selecting Hexagon for its ELF
            // files changes their output, which nothing here has measured.
            allowed.contains(proc_name)
                && !covered.contains(proc_name)
                && fission_sleigh_specs::is_promoted_imported_processor(proc_name)
        })
        .collect()
}

/// Whether an opinion may select `language_id`. A language of an imported
/// processor is selected only when its entry is executable
/// ([`fission_sleigh_specs::is_promoted_imported_language`]): an opinion file
/// is per processor, and the entries beside a tested one (MicroBlaze's 64-bit
/// ones, say) have not run. Checked per query, not stored in the opinion
/// cache, so a cache written by another build cannot carry another policy.
fn is_selectable_language(language_id: &str) -> bool {
    !fission_sleigh_specs::is_imported_language(language_id)
        || fission_sleigh_specs::is_promoted_imported_language(language_id)
}

fn processor_dir_from_opinion_file(file: &ResourceFile) -> Option<String> {
    let desc = file.describe().replace('\\', "/");
    let rest = desc
        .split_once("Processors/")
        .map(|(_, rest)| rest)
        .or_else(|| desc.split_once("languages/").map(|(_, rest)| rest))?;
    let proc_name = rest.split('/').next()?.trim();
    if proc_name.is_empty() {
        None
    } else {
        Some(proc_name.to_string())
    }
}

fn executable_candidate_processors(specs_root: &Path) -> Option<HashSet<String>> {
    let path = specs_root.join("ghidra_language_manifest.json");
    let content = fs::read_to_string(&path).ok()?;
    let manifest: LanguageManifest = serde_json::from_str(&content).ok()?;
    let pinned = fission_sleigh_specs::pinned_digests();
    Some(
        manifest
            .entries
            .into_iter()
            .filter(|e| e.runtime_status == "executable_candidate")
            .filter(|e| pinned.contains_key(&format!("{}/{}", e.processor, e.entry_id)))
            .map(|e| e.processor)
            .collect(),
    )
}

fn collect_ldefs_and_opinions(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut ldefs = Vec::new();
    let mut opinions = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for path in entries {
            if is_hidden_or_appledouble_file(&path) {
                continue;
            }
            if fs::is_dir(&path) {
                stack.push(path);
            } else if let Some(ext) = path.extension().and_then(|ext| ext.to_str()) {
                match ext {
                    "ldefs" => ldefs.push(path),
                    "opinion" => opinions.push(path),
                    _ => {}
                }
            }
        }
    }
    ldefs.sort();
    opinions.sort();
    (ldefs, opinions)
}

fn is_hidden_or_appledouble_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.starts_with('.') || name.starts_with("._"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    #[test]
    fn xml_comment_ends_at_its_closing_marker_not_the_first_angle_bracket() {
        let xml = "<root>\n<!--\n  <language id=\"hidden\">\n    <compiler name=\"c\"/>\n  </language>\n-->\n<language id=\"live\"/>\n</root>";
        let names: Vec<_> = scan_xml_tags(xml)
            .into_iter()
            .map(|tag| (tag.name, tag.closing))
            .collect();
        assert_eq!(
            names,
            vec![
                ("root".to_string(), false),
                ("language".to_string(), false),
                ("root".to_string(), true),
            ]
        );
    }

    #[test]
    fn unterminated_xml_comment_yields_nothing_after_it() {
        let tags = scan_xml_tags("<a/><!-- <b/> <c/>");
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].name, "a");
    }

    #[test]
    fn shipped_cr16_ldefs_keeps_only_its_uncommented_language() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-sleigh/specs/languages/CR16/CR16.ldefs");
        let contents = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("committed {} unreadable: {e}", path.display()));
        let tags = scan_xml_tags(&contents);
        let languages: Vec<_> = tags
            .iter()
            .filter(|tag| tag.name == "language" && !tag.closing)
            .filter_map(|tag| tag.attrs.get("id").cloned())
            .collect();
        assert_eq!(languages, vec!["CR16C:LE:16:default".to_string()]);
        // The commented-out CR16A/B block must not leak its inner tags either.
        let count = |name: &str, closing: bool| {
            tags.iter()
                .filter(|tag| tag.name == name && tag.closing == closing)
                .count()
        };
        assert_eq!(count("compiler", false), 1);
        assert_eq!(count("language", true), 1);
    }

    use super::*;
    use crate::constants::binary_format::MACHO_CPU_TYPE_ARM64;
    use crate::core_constants::{
        ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, EM_AARCH64, EM_ARM, EM_LOONGARCH,
        EM_MIPS, EM_PPC, EM_PPC64, EM_RISCV, EM_X86_64, IMAGE_FILE_MACHINE_AMD64,
        IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    };

    fn init_test_resources() -> std::sync::MutexGuard<'static, ()> {
        let guard = crate::core::resource_roots::resource_env_lock();
        let _ = crate::core::resource_roots::scratch_sleigh_cache();
        guard
    }

    #[test]
    fn opinion_loading_in_tests_stays_out_of_user_cache() {
        let _guard = init_test_resources();
        let scratch = crate::core::resource_roots::scratch_sleigh_cache();
        let specs = sleigh_specs_root();
        assert!(
            specs.starts_with(&scratch),
            "architecture tests must unpack SLEIGH specs under scratch cache {scratch:?}, got {specs:?}"
        );
        assert_eq!(
            opinion_cache_path(),
            None,
            "unit tests must not read or write the user opinion cache"
        );
    }

    #[test]
    fn selects_pe_amd64_from_opinion_data() {
        let _guard = init_test_resources();
        let (_, spec) = select_pe_load_spec(IMAGE_FILE_MACHINE_AMD64, true, 0x140000000)
            .expect("select PE amd64");
        assert_eq!(spec.pair.language_id.as_str(), "x86:LE:64:default");
        assert_eq!(spec.pair.compiler_spec_id.as_str(), "windows");
        assert!(
            spec.source
                .starts_with("opinion: loader=Portable Executable (PE)")
        );
    }

    #[test]
    fn known_language_ids_covers_common_and_niche_architectures() {
        let _guard = init_test_resources();
        let known = known_language_ids().expect("load language manifest");
        // mainstream, auto-detectable via .opinion
        assert!(known.contains("x86:LE:64:default"));
        assert!(known.contains("AARCH64:LE:64:v8A"));
        // niche/embedded, never auto-detected from a container format --
        // exactly the case fission_cli's --language override exists for
        assert!(known.contains("PIC-24E:LE:24:default"));
        assert!(known.contains("6502:LE:16:default"));
        // Ghidra's own internal test architecture must not leak in (no
        // checked-in compiled .sla for it)
        assert!(!known.iter().any(|id| id.starts_with("Toy")));
    }

    /// The opinion cache belongs to the files it was parsed from. A copied
    /// binary that finds no Ghidra data must not be served a cache another
    /// tree wrote, and a run over an incomplete tree must not write one that
    /// every later run then trusts.
    #[test]
    fn the_opinion_cache_is_used_only_for_the_files_it_was_built_from() {
        // The spec source of this checkout, not `sleigh_specs_root()`: that
        // would unpack the embedded tree into the user's cache.
        let checkout = crate::core::utils::find_workspace_root("FISSION_ROOT").expect("checkout");
        let opinions = GhidraData::Embedded.files_with_extension("opinion");
        let (ldefs, _) =
            collect_ldefs_and_opinions(&checkout.join("crates/fission-sleigh/specs/languages"));
        assert!(!opinions.is_empty() && !ldefs.is_empty());
        let scratch = fission_util::tempdir::tempdir().expect("tempdir");
        let embedded = GhidraData::Embedded.describe();
        let empty = scratch.path().join("no-ghidra-data").display().to_string();

        // A cache from the complete tree is not reused when the opinion files
        // are gone.
        let shared = scratch.path().join("shared.json");
        let complete = OpinionDatabase::load_from(
            &embedded,
            opinions.clone(),
            ldefs.clone(),
            Some(shared.clone()),
        )
        .expect("complete tree");
        assert!(!complete.opinions.is_empty());
        assert!(shared.is_file(), "the complete tree is cached");
        let without = OpinionDatabase::load_from(&empty, Vec::new(), ldefs.clone(), Some(shared));
        let err = without.expect_err("no opinion files, so no database");
        assert!(err.contains("no Ghidra opinion files"), "{err}");

        // An incomplete tree writes no cache, so the complete one that follows
        // parses its own files.
        let fresh = scratch.path().join("fresh.json");
        assert!(
            OpinionDatabase::load_from(&empty, Vec::new(), ldefs.clone(), Some(fresh.clone()))
                .is_err()
        );
        assert!(!fresh.exists(), "an incomplete tree must not be cached");
        let after = OpinionDatabase::load_from(&embedded, opinions, ldefs, Some(fresh))
            .expect("complete tree");
        assert_eq!(after.opinions.len(), complete.opinions.len());
    }

    /// Embedded opinion files are keyed by their bytes, not only their name:
    /// a binary that embeds a changed file under the same path must not be
    /// served the cache an older binary wrote.
    #[test]
    fn an_embedded_opinion_file_is_keyed_by_its_contents() {
        let a = ResourceFile::Embedded {
            path: "ghidra-data/x.opinion",
            bytes: b"<opinions/>",
        };
        let b = ResourceFile::Embedded {
            path: "ghidra-data/x.opinion",
            bytes: b"<opinionz/>",
        };
        let same = ResourceFile::Embedded {
            path: "ghidra-data/x.opinion",
            bytes: b"<opinions/>",
        };
        assert_ne!(
            OpinionSources::of_parts(std::slice::from_ref(&a), &[]),
            OpinionSources::of_parts(&[b], &[])
        );
        assert_eq!(
            OpinionSources::of_parts(&[a], &[]),
            OpinionSources::of_parts(&[same], &[])
        );
    }

    #[test]
    fn collect_files_ignores_hidden_appledouble_files() {
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let visible = dir.path().join("valid.opinion");
        let hidden = dir.path().join(".hidden.opinion");
        let appledouble = dir.path().join("._valid.opinion");
        fs::write(&visible, "").expect("write visible");
        fs::write(&hidden, "").expect("write hidden");
        fs::write(&appledouble, "\u{fffd}").expect("write appledouble");

        let (ldefs, opinions) = collect_ldefs_and_opinions(dir.path());
        assert!(ldefs.is_empty());
        assert_eq!(opinions, vec![visible]);
    }

    #[test]
    fn selects_pe_i386_from_opinion_data() {
        let _guard = init_test_resources();
        let (_, spec) =
            select_pe_load_spec(IMAGE_FILE_MACHINE_I386, false, 0x400000).expect("select PE i386");
        assert_eq!(spec.pair.language_id.as_str(), "x86:LE:32:default");
        assert_eq!(spec.pair.compiler_spec_id.as_str(), "windows");
    }

    #[test]
    fn selects_pe_aarch64_from_opinion_data() {
        let _guard = init_test_resources();
        let (_, spec) =
            select_pe_load_spec(IMAGE_FILE_MACHINE_ARM64, true, 0).expect("select PE arm64");
        assert_eq!(spec.pair.language_id.as_str(), "AARCH64:LE:64:v8A");
        assert_eq!(spec.pair.compiler_spec_id.as_str(), "windows");
    }

    #[test]
    fn rejects_unknown_pe_machine() {
        let _guard = init_test_resources();
        assert!(matches!(
            select_pe_load_spec(0xffff, true, 0),
            Err(ArchitectureSelectionError::UnsupportedMachine { .. })
        ));
    }

    #[test]
    fn selects_elf_x86_64_from_opinion_data() {
        let _guard = init_test_resources();
        let (_, spec) =
            select_elf_load_spec(EM_X86_64, ELFCLASS64, ELFDATA2LSB, 0, 0).expect("select ELF");
        assert_eq!(spec.pair.language_id.as_str(), "x86:LE:64:default");
        assert_eq!(spec.pair.compiler_spec_id.as_str(), "gcc");
    }

    #[test]
    fn selects_elf_aarch64_little_endian_from_opinion_data() {
        let _guard = init_test_resources();
        let (_, spec) =
            select_elf_load_spec(EM_AARCH64, ELFCLASS64, ELFDATA2LSB, 0, 0).expect("select ELF");
        assert_eq!(spec.pair.language_id.as_str(), "AARCH64:LE:64:v8A");
    }

    #[test]
    fn selects_elf_arm_secondary_mask_from_opinion_data() {
        let _guard = init_test_resources();
        let (_, spec) =
            select_elf_load_spec(EM_ARM, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("select ELF");
        assert_eq!(spec.pair.language_id.as_str(), "ARM:LE:32:v8");

        let (_, be8_spec) = select_elf_load_spec(EM_ARM, ELFCLASS32, ELFDATA2MSB, 0x0080_0000, 0)
            .expect("select ARM BE8 ELF");
        assert_eq!(
            be8_spec.pair.language_id.as_str(),
            "ARM:LEBE:32:v8LEInstruction"
        );
    }

    #[test]
    fn selects_elf_riscv64_little_endian() {
        let _guard = init_test_resources();
        let (_, spec) =
            select_elf_load_spec(EM_RISCV, ELFCLASS64, ELFDATA2LSB, 0x5, 0).expect("select ELF");
        assert_eq!(spec.pair.language_id.as_str(), "RISCV:LE:64:default");
    }

    #[test]
    fn selects_elf_mips32_r6_little_endian() {
        let _guard = init_test_resources();
        let (_, spec) = select_elf_load_spec(EM_MIPS, ELFCLASS32, ELFDATA2LSB, 0x9000_1405, 0)
            .expect("select ELF");
        assert_eq!(spec.pair.language_id.as_str(), "MIPS:LE:32:R6");
    }

    #[test]
    fn selects_elf_powerpc_default_when_opinion_only_constrains_processor_size() {
        let _guard = init_test_resources();
        let (_, ppc32_be) = select_elf_load_spec(EM_PPC, ELFCLASS32, ELFDATA2MSB, 0, 0)
            .expect("select PPC32 BE ELF");
        assert_eq!(ppc32_be.pair.language_id.as_str(), "PowerPC:BE:32:default");

        let (_, ppc32_le) = select_elf_load_spec(EM_PPC, ELFCLASS32, ELFDATA2LSB, 0, 0)
            .expect("select PPC32 LE ELF");
        assert_eq!(ppc32_le.pair.language_id.as_str(), "PowerPC:LE:32:default");

        let (_, ppc64_be) = select_elf_load_spec(EM_PPC64, ELFCLASS64, ELFDATA2MSB, 0, 0)
            .expect("select PPC64 BE ELF");
        assert_eq!(ppc64_be.pair.language_id.as_str(), "PowerPC:BE:64:default");

        let (_, ppc64_le) = select_elf_load_spec(EM_PPC64, ELFCLASS64, ELFDATA2LSB, 0x2, 0)
            .expect("select PPC64 LE ELF");
        assert_eq!(ppc64_le.pair.language_id.as_str(), "PowerPC:LE:64:default");
    }

    #[test]
    fn selects_elf_loongarch64_lp64d() {
        let _guard = init_test_resources();
        let (_, spec) = select_elf_load_spec(EM_LOONGARCH, ELFCLASS64, ELFDATA2LSB, 0x43, 0)
            .expect("select ELF");
        assert_eq!(spec.pair.language_id.as_str(), "Loongarch:LE:64:lp64d");
    }

    #[test]
    fn rejects_endian_mismatch_for_x86_64_elf() {
        let _guard = init_test_resources();
        assert!(matches!(
            select_elf_load_spec(EM_X86_64, ELFCLASS64, ELFDATA2MSB, 0, 0),
            Err(ArchitectureSelectionError::UnsupportedMachine { .. })
        ));
    }

    #[test]
    fn selects_macho_apple_silicon_from_opinion_data() {
        let _guard = init_test_resources();
        let (_, spec) =
            select_macho_load_spec(MACHO_CPU_TYPE_ARM64, 0, true, 0).expect("select Mach-O");
        assert_eq!(spec.pair.language_id.as_str(), "AARCH64:LE:64:AppleSilicon");
    }

    #[test]
    fn selects_big_endian_macho_specs_and_rejects_endian_mismatch() {
        let _guard = init_test_resources();
        let (_, ppc32) =
            select_macho_load_spec(MACHO_CPU_TYPE_POWERPC, 0, false, 0).expect("PowerPC BE 32");
        assert_eq!(ppc32.pair.language_id.as_str(), "PowerPC:BE:32:default");

        let (_, ppc64) =
            select_macho_load_spec_with_endian(MACHO_CPU_TYPE_POWERPC64, 0, true, true, 0)
                .expect("PowerPC BE 64");
        assert_eq!(ppc64.pair.language_id.as_str(), "PowerPC:BE:64:default");

        let (_, sparc) =
            select_macho_load_spec(MACHO_CPU_TYPE_SPARC, 0, false, 0).expect("SPARC BE 32");
        assert_eq!(sparc.pair.language_id.as_str(), "sparc:BE:32:default");

        assert!(matches!(
            select_macho_load_spec_with_endian(MACHO_CPU_TYPE_POWERPC, 0, false, false, 0),
            Err(ArchitectureSelectionError::UnsupportedMachine { .. })
        ));
    }

    #[test]
    fn opinion_query_supports_secondary_binary_masks() {
        let _guard = init_test_resources();
        let results =
            query_opinion_database(ELF_LOADER_NAME, &u32::from(EM_ARM).to_string(), Some("0"))
                .expect("query opinion");
        assert!(
            results
                .iter()
                .any(|result| result.language_id == "ARM:LE:32:v8")
        );
    }

    #[test]
    fn checked_in_ghidra_manifest_keeps_expected_coverage() {
        let manifest: serde_json::Value = serde_json::from_str(include_str!(
            "../../fission-sleigh/specs/ghidra_language_manifest.json"
        ))
        .expect("parse Ghidra language manifest");
        assert_eq!(manifest["processor_count"], 177);
        assert_eq!(manifest["variant_count"], 394);

        let entries = manifest["entries"].as_array().expect("entries array");
        for language_id in [
            "x86:LE:64:default",
            "x86:LE:32:default",
            "AARCH64:LE:64:v8A",
            "AARCH64:LE:64:AppleSilicon",
            "ARM:LE:32:v7",
        ] {
            assert!(
                entries.iter().any(|entry| {
                    entry["language_id"].as_str() == Some(language_id)
                        || entry["language_ids"]
                            .as_array()
                            .map(|ids| ids.iter().any(|id| id.as_str() == Some(language_id)))
                            .unwrap_or(false)
                }),
                "missing selectable language {language_id}"
            );
        }
    }

    #[test]
    fn preferred_compiler_spec_id_falls_back_from_default_to_gcc() {
        assert_eq!(
            preferred_compiler_spec_id("RISCV:LE:64:default").as_deref(),
            Some("gcc")
        );
        assert_eq!(
            preferred_compiler_spec_id("avr8:LE:16:default").as_deref(),
            Some("gcc")
        );
        assert_eq!(
            preferred_compiler_spec_id("6502:LE:16:default").as_deref(),
            Some("default")
        );
    }

    /// The promoted imported set is data: `MANIFEST.sha256.json` says which
    /// processors came from Unlace, `compile-only-processors.txt` which of
    /// them stay out, and build.rs reads each language's processor from
    /// `ghidra_language_manifest.json` line by line. That reading must agree
    /// with a JSON parse of the same file. The result is the eight entries
    /// `executable-imported-entries.txt` lists, one per processor, each run by
    /// a committed oracle.
    #[test]
    fn promoted_imported_languages_come_from_the_spec_manifests() {
        let files = fission_sleigh_specs::files().expect("embedded spec archive");
        let (_, text) = files
            .iter()
            .find(|(path, _)| path == "ghidra_language_manifest.json")
            .expect("manifest in the archive");
        let manifest: LanguageManifest = serde_json::from_slice(text).expect("manifest parses");
        let mut parsed: Vec<(String, String, String)> = manifest
            .entries
            .iter()
            .filter(|e| fission_sleigh_specs::IMPORTED_PROCESSORS.contains(&e.processor.as_str()))
            .flat_map(|e| {
                e.language_ids
                    .iter()
                    .map(|id| (id.clone(), e.processor.clone(), e.entry_id.clone()))
            })
            .collect();
        let mut generated: Vec<(String, String, String)> =
            fission_sleigh_specs::imported_languages()
                .iter()
                .map(|&(id, p, e)| (id.to_string(), p.to_string(), e.to_string()))
                .collect();
        parsed.sort();
        generated.sort();
        assert_eq!(generated, parsed);
        assert_eq!(fission_sleigh_specs::IMPORTED_PROCESSORS.len(), 138);

        let promoted: Vec<&str> = fission_sleigh_specs::IMPORTED_PROCESSORS
            .iter()
            .copied()
            .filter(|p| fission_sleigh_specs::is_promoted_imported_processor(p))
            .collect();
        assert_eq!(
            promoted,
            [
                "2650",
                "4004",
                "65816",
                "78K0",
                "8008",
                "A29K",
                "ADSP218x",
                "AMDGPU",
                "ARC",
                "Allegrex",
                "Alpha",
                "Blackfin",
                "C7x",
                "CDP1802",
                "CHIP8",
                "CIL",
                "CPython",
                "CSKY",
                "CellSPU",
                "Clipper",
                "Cortus",
                "DSP56000",
                "DSP56300",
                "EBC",
                "ESRL",
                "EVM",
                "EmotionEngine",
                "Epiphany",
                "F2MC16",
                "F8",
                "FR",
                "FRV",
                "FT32",
                "H8500",
                "HuC6280",
                "IQ2000",
                "JavaCard",
                "JieLi",
                "KR1878",
                "KVX",
                "KonamiCPU",
                "LM32",
                "Lanai",
                "Lua",
                "M32R",
                "M6800",
                "M740",
                "M7700",
                "M7900",
                "M88000",
                "MC68HC16",
                "META",
                "MMIX",
                "MN102",
                "MN103",
                "MULTOS",
                "MeP",
                "MicroBlaze",
                "Moxie",
                "N64RSP",
                "ND100",
                "NFP",
                "NS32000",
                "NiosII",
                "Nova",
                "PDK",
                "PDP11",
                "PIC16F153xx",
                "PRU",
                "PXF",
                "PicoBlaze",
                "Propeller",
                "R32C",
                "RL78",
                "ROMP",
                "RX",
                "Rabbit",
                "RadeonF32",
                "S12Z",
                "S1C",
                "S1C6200",
                "S1C88",
                "SAM8",
                "SCMP",
                "SH",
                "SH4ALDSP",
                "SH5",
                "SHARC",
                "SM83",
                "SPC700",
                "ST20",
                "ST7",
                "ST9",
                "STM8",
                "Si4440",
                "StarCore",
                "SuperFX",
                "TC32",
                "TILEGX",
                "TILEPRO",
                "TLCS870",
                "TLCS90",
                "TLCS900H",
                "TMS320C1x",
                "TMS320C24x",
                "TMS320C2x",
                "TMS320C3x",
                "TMS320C54x",
                "TMS34010",
                "TMS9900",
                "TeakLite",
                "TopSM",
                "Uxn",
                "V60",
                "V810",
                "V8Ignition",
                "VAX",
                "VMU",
                "VideoCore4",
                "Visium",
                "WE32100",
                "Wasm",
                "WonderSwan",
                "XA",
                "XaviX",
                "Z380",
                "Z8",
                "Z8000",
                "eZ80",
                "i860",
                "nanoMIPS",
                "s390x",
                "sBPF",
                "uPD7725",
                "uPD7810",
                "uPD78xx",
                "unSP",
                "xCORE",
            ]
        );
        let mut languages: Vec<&str> = fission_sleigh_specs::imported_languages()
            .iter()
            .filter(|&&(id, _, _)| is_promoted_imported_language(id))
            .map(|&(id, _, _)| id)
            .collect();
        languages.sort_unstable();
        assert_eq!(
            languages,
            [
                "21064:LE:64:nt",
                "21064:LE:64:unix",
                "21064:LE:64:vms",
                "21164:LE:64:nt",
                "21164:LE:64:unix",
                "21164:LE:64:vms",
                "21264:LE:64:nt",
                "21264:LE:64:unix",
                "21264:LE:64:vms",
                "21364:LE:64:nt",
                "21364:LE:64:unix",
                "21364:LE:64:vms",
                "21464:LE:64:nt",
                "21464:LE:64:unix",
                "21464:LE:64:vms",
                "2650:BE:16:default",
                "4004:LE:16:default",
                "65816:LE:16:default",
                "68HC16:BE:24:JTEC",
                "68HC16:BE:24:cpu16",
                "68HC16:BE:24:default",
                "78K0:LE:16:default",
                "78K0S:LE:16:default",
                "8008:LE:16:default",
                "8051:BE:24:si4440",
                "88000:BE:32:default",
                "ADSP218x:BE:16:default",
                "AMDGPU:LE:64:GFX10",
                "AMDGPU:LE:64:GFX10-W64",
                "AMDGPU:LE:64:GFX11",
                "AMDGPU:LE:64:GFX11-W64",
                "AMDGPU:LE:64:GFX12",
                "AMDGPU:LE:64:GFX12-W64",
                "AMDGPU:LE:64:GFX9",
                "AMDGPU:LE:64:GFX90A",
                "AMDGPU:LE:64:GFX942",
                "ARC:BE:32:ARCompact",
                "ARC:BE:32:ARCv2",
                "ARC:LE:32:ARCompact",
                "ARC:LE:32:ARCv2",
                "Allegrex:LE:32:default",
                "Blackfin:LE:32:default",
                "C7x:LE:64:C7100",
                "C7x:LE:64:C7120",
                "C7x:LE:64:C7504",
                "C7x:LE:64:C7524",
                "CDP1802:BE:16:SCRT",
                "CDP1802:BE:16:default",
                "CHIP8:BE:16:SCHIP",
                "CHIP8:BE:16:VIP",
                "CIL:LE:64:default",
                "CPython:LE:32:3.12",
                "CSKY:BE:32:v1",
                "CSKY:BE:32:v2",
                "CSKY:LE:32:ck810v",
                "CSKY:LE:32:ck860",
                "CSKY:LE:32:v1",
                "CSKY:LE:32:v2",
                "Cortus:LE:32:APS3",
                "DSP56000:BE:16:DSP56156",
                "DSP56000:BE:16:default",
                "DSP56300:LE:24:default",
                "DSP56300:LE:24:modulo",
                "EBC:LE:32:default",
                "EBC:LE:64:default",
                "ESR-L:LE:20:default",
                "EVM:BE:32:Cancun",
                "F2MC:LE:24:default",
                "F32:BE:64:default",
                "F32:LE:64:default",
                "F8:BE:16:F3850",
                "F8:BE:16:F3870",
                "F8:BE:16:MK3870",
                "F8:BE:16:MK3873",
                "F8:BE:16:default",
                "FR:BE:32:default",
                "FRV:BE:32:default",
                "H8500:BE:16:minimum",
                "H8500:BE:24:maximum",
                "HD6301:BE:16:default",
                "HuC6280:LE:16:default",
                "JavaCard:BE:16:3.1",
                "KCPSM3:BE:24:default",
                "KCPSM6:BE:24:default",
                "KONAMI:BE:16:default",
                "KR1878:LE:16:default",
                "KVX:LE:64:kv3-1",
                "KVX:LE:64:kv3-2",
                "LC8670:LE:8:VMU",
                "LC8670:LE:8:VMU-dynamic",
                "Lua:LE:32:5.1",
                "Lua:LE:32:5.2",
                "Lua:LE:32:5.3",
                "Lua:LE:32:5.4",
                "M32R:BE:32:default",
                "M7700:LE:24:default",
                "M7900:LE:24:DPR4",
                "M7900:LE:24:default",
                "MC6800:BE:16:default",
                "MC6801:BE:16:default",
                "MC68HC11:BE:16:default",
                "MELPS740:LE:16:default",
                "MELPS740:LE:16:muldiv",
                "MELPS740:LE:16:wit",
                "META:LE:32:default",
                "MMIX:BE:64:default",
                "MN102:BE:24:default",
                "MULTOS:BE:16:MEL",
                "MeP:BE:32:default",
                "MeP:LE:32:default",
                "MicroBlaze:BE:32:default",
                "MicroBlaze:BE:64:default",
                "MicroBlaze:LE:32:default",
                "MicroBlaze:LE:64:default",
                "ND100:BE:16:default",
                "NFP:LE:32:ME28",
                "NS32016:LE:32:NS32532",
                "NS32016:LE:32:default",
                "Nova:BE:16:default",
                "PDP-11:LE:16:default",
                "PIC-16:LE:16:PIC-16F153xx",
                "PRU:LE:32:v0",
                "PRU:LE:32:v1",
                "PRU:LE:32:v2",
                "PRU:LE:32:v3",
                "PRU:LE:32:v4",
                "PXF:BE:16:NSE-100",
                "R32C:LE:32:default",
                "RL78:LE:16:S2",
                "RL78:LE:16:default",
                "ROMP:BE:32:default",
                "RSP:BE:32:default",
                "RX:LE:32:RXv1",
                "RX:LE:32:RXv2",
                "RX:LE:32:RXv3",
                "Rabbit2000:LE:16:default",
                "Rabbit3000:LE:16:default",
                "Rabbit4000:LE:16:default",
                "Rabbit6000:LE:16:default",
                "S12Z:BE:24:default",
                "S1C17:LE:24:default",
                "S1C33:LE:32:default",
                "S1C6200:BE:16:default",
                "S1C88:LE:16:default",
                "SAM88RCRI:BE:16:default",
                "SAM8:BE:16:default",
                "SCMP:LE:16:default",
                "SH4ALDSP:BE:32:default",
                "SH4ALDSP:LE:32:default",
                "SH5:BE:64:SHmedia",
                "SH5:LE:64:SHmedia",
                "SHARC:BE:32:214xx",
                "SM83:LE:16:default",
                "SPU:BE:32:default",
                "ST20:LE:32:default",
                "ST72:BE:16:default",
                "ST7:BE:16:default",
                "ST9:BE:16:default",
                "ST9:BE:24:ST9+",
                "STM8:BE:16:default",
                "STM8:BE:24:default",
                "StarCore:LE:32:SC140",
                "SuperFX:LE:24:default",
                "TC32:LE:32:default",
                "TILEGX:LE:64:default",
                "TILEPRO:LE:32:default",
                "TLCS870:LE:16:default",
                "TLCS870C:LE:16:default",
                "TLCS900H:LE:32:default",
                "TLCS90:LE:16:default",
                "TMS320C1x:BE:16:default",
                "TMS320C1x:LE:16:default",
                "TMS320C2x:BE:16:default",
                "TMS320C2x:LE:16:default",
                "TMS320C3x:LE:32:default",
                "TMS320C54x:BE:16:default",
                "TMS320C5x:BE:16:default",
                "TMS320C5x:LE:16:default",
                "TMS320c24x:BE:16:default",
                "TMS320c24x:LE:16:default",
                "TMS9900:BE:16:default",
                "Uxn:BE:16:default",
                "V30MZ:LE:16:default",
                "V60:LE:32:default",
                "V810:LE:32:default",
                "V8Ignition:LE:32:13.6",
                "VAX:LE:32:default",
                "WE32100:BE:32:default",
                "Wasm:LE:32:default",
                "XA:LE:24:default",
                "XA:LE:24:page0",
                "XaviX:LE:24:default",
                "Z380:LE:32:default",
                "Z8001:BE:32:segmented",
                "Z8002:BE:16:default",
                "Z8:BE:16:default",
                "Z8:BE:16:extstack",
                "a29k:BE:32:default",
                "a29k:LE:32:default",
                "clipper:LE:32:default",
                "eZ80:LE:24:ADL",
                "eZ80:LE:24:Z80",
                "epiphany:LE:32:default",
                "ft32:LE:32:default",
                "i860:LE:32:XP",
                "i860:LE:32:XR",
                "iq2000:BE:32:default",
                "lanai:BE:32:default",
                "lm32:BE:32:default",
                "lm32:LE:32:default",
                "mn10300:LE:32:am33",
                "mn10300:LE:32:default",
                "mn10300:LE:32:mn10300",
                "moxie:BE:32:default",
                "moxie:LE:32:default",
                "nanoMIPS:BE:32:default",
                "nanoMIPS:LE:32:default",
                "nios2:BE:32:R1",
                "nios2:LE:32:R1",
                "oakdsp:LE:16:default",
                "oakdsp:LE:16:modulo",
                "pdk13:LE:16:default",
                "pmc884:LE:16:default",
                "pms132:LE:16:default",
                "pms134:LE:16:default",
                "pms152:LE:16:default",
                "propeller2:LE:32:default",
                "propeller:LE:16:default",
                "q32s:LE:32:default",
                "r5900:LE:32:default",
                "s390x:BE:64:default",
                "sBPF:LE:64:v1",
                "sBPF:LE:64:v2",
                "sh2e:BE:32:default",
                "sh3:BE:32:default",
                "sh3:LE:32:default",
                "sh3e:BE:32:default",
                "sh3e:LE:32:default",
                "spc700:LE:16:65816",
                "spc700:LE:16:default",
                "teak:LE:16:default",
                "teak:LE:16:modulo",
                "tms34010:LE:32:default",
                "tms34020:LE:32:default",
                "topsm:LE:16:default",
                "uPD7725:LE:16:default",
                "uPD7810:LE:16:default",
                "uPD96050:LE:16:default",
                "unsp:LE:16:default",
                "upd78:LE:16:default",
                "vc4:LE:32:default",
                "visium:BE:32:default",
                "xCORE:LE:32:XS1",
                "xCORE:LE:32:XS2",
                "xCORE:LE:32:XS3",
            ]
        );
        assert!(is_promoted_imported_language("mn10300:LE:32:default"));
        assert!(is_promoted_imported_language("TC32:LE:32:default"));
        assert!(is_promoted_imported_language("ARC:LE:32:ARCv2"));
        assert!(is_promoted_imported_language("Rabbit2000:LE:16:default"));
        assert!(is_promoted_imported_language("pdk13:LE:16:default"));
        assert!(is_promoted_imported_language("nanoMIPS:LE:32:default"));
        assert!(is_promoted_imported_language("C7x:LE:64:C7120"));
        assert!(is_promoted_imported_language("propeller2:LE:32:default"));
        assert!(is_promoted_imported_language("S1C33:LE:32:default"));
        assert!(is_promoted_imported_language("tms34020:LE:32:default"));
        assert!(!is_promoted_imported_language("RISCV:LE:64:RV64GC"));
    }

    #[test]
    fn selects_promoted_imported_elf_architectures_and_keeps_compile_only_excluded() {
        let _guard = init_test_resources();

        const EM_S390: u16 = 22;
        const EM_SPU: u16 = 23;
        const EM_SH: u16 = 42;
        const EM_VAX: u16 = 75;
        const EM_MMIX: u16 = 80;
        const EM_M32R: u16 = 88;
        const EM_ARC_COMPACT: u16 = 93;
        const EM_BLACKFIN: u16 = 106;
        const EM_ALTERA_NIOS2: u16 = 113;
        const EM_LM32: u16 = 138;
        const EM_TI_PRU: u16 = 144;
        const EM_RX: u16 = 173;
        const EM_MICROBLAZE: u16 = 189;
        const EM_ARC_COMPACT2: u16 = 195;
        const EM_RL78: u16 = 197;
        const EM_XCORE: u16 = 203;
        const EM_AMDGPU: u16 = 224;
        const EM_LANAI: u16 = 244;
        const EM_CSKY: u16 = 252;
        const EM_SBPF: u16 = 263;
        const EM_ALPHA: u16 = 36902;

        let (_, s390x) =
            select_elf_load_spec(EM_S390, ELFCLASS64, ELFDATA2MSB, 0, 0).expect("s390x ELF");
        assert_eq!(s390x.pair.language_id.as_str(), "s390x:BE:64:default");

        let (_, alpha) =
            select_elf_load_spec(EM_ALPHA, ELFCLASS64, ELFDATA2LSB, 0, 0).expect("Alpha ELF");
        assert_eq!(alpha.pair.language_id.as_str(), "21264:LE:64:unix");

        let (_, mb_be) = select_elf_load_spec(EM_MICROBLAZE, ELFCLASS32, ELFDATA2MSB, 0, 0)
            .expect("MicroBlaze BE32 ELF");
        assert_eq!(mb_be.pair.language_id.as_str(), "MicroBlaze:BE:32:default");

        let (_, mb_le) = select_elf_load_spec(EM_MICROBLAZE, ELFCLASS32, ELFDATA2LSB, 0, 0)
            .expect("MicroBlaze LE32 ELF");
        assert_eq!(mb_le.pair.language_id.as_str(), "MicroBlaze:LE:32:default");

        let (_, mb_be64) = select_elf_load_spec(EM_MICROBLAZE, ELFCLASS64, ELFDATA2MSB, 0, 0)
            .expect("MicroBlaze BE64 ELF");
        assert_eq!(
            mb_be64.pair.language_id.as_str(),
            "MicroBlaze:BE:64:default"
        );

        let (_, mb_le64) = select_elf_load_spec(EM_MICROBLAZE, ELFCLASS64, ELFDATA2LSB, 0, 0)
            .expect("MicroBlaze LE64 ELF");
        assert_eq!(
            mb_le64.pair.language_id.as_str(),
            "MicroBlaze:LE:64:default"
        );

        let (_, nios2_le) = select_elf_load_spec(EM_ALTERA_NIOS2, ELFCLASS32, ELFDATA2LSB, 0, 0)
            .expect("NiosII LE ELF");
        assert_eq!(nios2_le.pair.language_id.as_str(), "nios2:LE:32:R1");

        let (_, nios2_be) = select_elf_load_spec(EM_ALTERA_NIOS2, ELFCLASS32, ELFDATA2MSB, 0, 0)
            .expect("NiosII BE ELF");
        assert_eq!(nios2_be.pair.language_id.as_str(), "nios2:BE:32:R1");

        let (_, rx) = select_elf_load_spec(EM_RX, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("RX ELF");
        assert_eq!(rx.pair.language_id.as_str(), "RX:LE:32:RXv3");
        let (_, rx2) =
            select_elf_load_spec(EM_RX, ELFCLASS32, ELFDATA2LSB, 0x100, 0).expect("RXv2 ELF");
        assert_eq!(rx2.pair.language_id.as_str(), "RX:LE:32:RXv2");

        let (_, mmix) =
            select_elf_load_spec(EM_MMIX, ELFCLASS64, ELFDATA2MSB, 0, 0).expect("MMIX ELF");
        assert_eq!(mmix.pair.language_id.as_str(), "MMIX:BE:64:default");

        let (_, sh4_default) =
            select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("SuperH4 default");
        assert_eq!(
            sh4_default.pair.language_id.as_str(),
            "SuperH4:LE:32:default"
        );

        let (_, sh3) =
            select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2LSB, 3, 0).expect("SH3 e_flags=3");
        assert_eq!(sh3.pair.language_id.as_str(), "sh3:LE:32:default");
        let (_, sh3_be) =
            select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2MSB, 3, 0).expect("SH3 BE e_flags=3");
        assert_eq!(sh3_be.pair.language_id.as_str(), "sh3:BE:32:default");
        let (_, sh3e_le) =
            select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2LSB, 8, 0).expect("SH3E LE e_flags=8");
        assert_eq!(sh3e_le.pair.language_id.as_str(), "sh3e:LE:32:default");
        let (_, sh3e_be) =
            select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2MSB, 8, 0).expect("SH3E BE e_flags=8");
        assert_eq!(sh3e_be.pair.language_id.as_str(), "sh3e:BE:32:default");
        let (_, sh2e_be) = select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2MSB, 0xb, 0)
            .expect("SH2E BE e_flags=0xb");
        assert_eq!(sh2e_be.pair.language_id.as_str(), "sh2e:BE:32:default");

        let (_, sh4aldsp_le) = select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2LSB, 6, 0)
            .expect("SH4ALDSP LE e_flags=6");
        assert_eq!(
            sh4aldsp_le.pair.language_id.as_str(),
            "SH4ALDSP:LE:32:default"
        );
        let (_, sh4aldsp_be) = select_elf_load_spec(EM_SH, ELFCLASS32, ELFDATA2MSB, 6, 0)
            .expect("SH4ALDSP BE e_flags=6");
        assert_eq!(
            sh4aldsp_be.pair.language_id.as_str(),
            "SH4ALDSP:BE:32:default"
        );

        let (_, mips_generic) =
            select_elf_load_spec(EM_MIPS, ELFCLASS32, ELFDATA2LSB, 0x2000_0000, 0)
                .expect("MIPS generic");
        assert_eq!(mips_generic.pair.language_id.as_str(), "MIPS:LE:32:default");

        let (_, r5900) = select_elf_load_spec(EM_MIPS, ELFCLASS32, ELFDATA2LSB, 0x2092_4001, 0)
            .expect("EmotionEngine R5900");
        assert_eq!(r5900.pair.language_id.as_str(), "r5900:LE:32:default");

        let (_, vax) =
            select_elf_load_spec(EM_VAX, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("VAX ELF");
        assert_eq!(vax.pair.language_id.as_str(), "VAX:LE:32:default");

        let (_, xcore) =
            select_elf_load_spec(EM_XCORE, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("xCORE ELF");
        assert_eq!(xcore.pair.language_id.as_str(), "xCORE:LE:32:XS3");

        let (_, lanai) =
            select_elf_load_spec(EM_LANAI, ELFCLASS32, ELFDATA2MSB, 0, 0).expect("Lanai ELF");
        assert_eq!(lanai.pair.language_id.as_str(), "lanai:BE:32:default");

        let (_, sbpf_v1) =
            select_elf_load_spec(EM_SBPF, ELFCLASS64, ELFDATA2LSB, 0, 0).expect("sBPF v1 ELF");
        assert_eq!(sbpf_v1.pair.language_id.as_str(), "sBPF:LE:64:v1");

        let (_, sbpf_v2) =
            select_elf_load_spec(EM_SBPF, ELFCLASS64, ELFDATA2LSB, 2, 0).expect("sBPF v2 ELF");
        assert_eq!(sbpf_v2.pair.language_id.as_str(), "sBPF:LE:64:v2");

        let (_, ebc64) = select_pe_load_spec(0x0EBC, true, 0).expect("EBC64 PE");
        assert_eq!(ebc64.pair.language_id.as_str(), "EBC:LE:64:default");
        let (_, ebc32) = select_pe_load_spec(0x0EBC, false, 0).expect("EBC32 PE");
        assert_eq!(ebc32.pair.language_id.as_str(), "EBC:LE:32:default");

        for (flags, expected) in [
            (0x2c, "AMDGPU:LE:64:GFX9"),
            (0x3f, "AMDGPU:LE:64:GFX90A"),
            (0x4c, "AMDGPU:LE:64:GFX942"),
            (0x33, "AMDGPU:LE:64:GFX10"),
            (0x41, "AMDGPU:LE:64:GFX11"),
            (0x48, "AMDGPU:LE:64:GFX12"),
        ] {
            let (_, amdgpu) =
                select_elf_load_spec(EM_AMDGPU, ELFCLASS64, ELFDATA2LSB, flags, 0).expect(expected);
            assert_eq!(amdgpu.pair.language_id.as_str(), expected);
        }
        // MACH 0 and unlisted MACH values select nothing rather than falling back.
        for flags in [0, 0x01, 0xff] {
            assert!(
                select_elf_load_spec(EM_AMDGPU, ELFCLASS64, ELFDATA2LSB, flags, 0).is_err(),
                "AMDGPU e_flags {flags:#x} selected a language"
            );
        }

        for (machine, data, expected) in [
            (EM_ARC_COMPACT, ELFDATA2MSB, "ARC:BE:32:ARCompact"),
            (EM_ARC_COMPACT, ELFDATA2LSB, "ARC:LE:32:ARCompact"),
            (EM_ARC_COMPACT2, ELFDATA2MSB, "ARC:BE:32:ARCv2"),
            (EM_ARC_COMPACT2, ELFDATA2LSB, "ARC:LE:32:ARCv2"),
        ] {
            let (_, arc) = select_elf_load_spec(machine, ELFCLASS32, data, 0, 0).expect(expected);
            assert_eq!(arc.pair.language_id.as_str(), expected);
        }

        for (be, flags, expected) in [
            (false, 0x2000_0000, "CSKY:LE:32:v2"),
            (true, 0x2000_0000, "CSKY:BE:32:v2"),
            (false, 0x1000_0000, "CSKY:LE:32:v1"),
            (true, 0x1000_0000, "CSKY:BE:32:v1"),
            (false, 0x2000_000b, "CSKY:LE:32:ck860"),
            (false, 0x2000_4008, "CSKY:LE:32:ck810v"),
        ] {
            let data = if be { ELFDATA2MSB } else { ELFDATA2LSB };
            let (_, csky) =
                select_elf_load_spec(EM_CSKY, ELFCLASS32, data, flags, 0).expect(expected);
            assert_eq!(csky.pair.language_id.as_str(), expected);
        }

        let (_, bfin) =
            select_elf_load_spec(EM_BLACKFIN, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("Blackfin ELF");
        assert_eq!(bfin.pair.language_id.as_str(), "Blackfin:LE:32:default");

        let (_, rl78) =
            select_elf_load_spec(EM_RL78, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("RL78 ELF");
        assert_eq!(rl78.pair.language_id.as_str(), "RL78:LE:16:default");
        let (_, rl78_s2) =
            select_elf_load_spec(EM_RL78, ELFCLASS32, ELFDATA2LSB, 4, 0).expect("RL78 S2 ELF");
        assert_eq!(rl78_s2.pair.language_id.as_str(), "RL78:LE:16:S2");

        let (_, pru) =
            select_elf_load_spec(EM_TI_PRU, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("PRU ELF");
        assert_eq!(pru.pair.language_id.as_str(), "PRU:LE:32:v4");

        let (_, m32r) =
            select_elf_load_spec(EM_M32R, ELFCLASS32, ELFDATA2MSB, 0, 0).expect("M32R ELF");
        assert_eq!(m32r.pair.language_id.as_str(), "M32R:BE:32:default");

        let (_, spu) =
            select_elf_load_spec(EM_SPU, ELFCLASS32, ELFDATA2MSB, 0, 0).expect("CellSPU ELF");
        assert_eq!(spu.pair.language_id.as_str(), "SPU:BE:32:default");

        const EM_STM8: u16 = 186;
        let (_, s08) = select_elf_load_spec(71, ELFCLASS32, ELFDATA2MSB, 0, 0).expect("HC08 ELF");
        assert_eq!(s08.pair.language_id.as_str(), "HCS08:BE:16:default");
        let (_, stm8) =
            select_elf_load_spec(EM_STM8, ELFCLASS32, ELFDATA2MSB, 0, 0).expect("STM8 ELF");
        assert_eq!(stm8.pair.language_id.as_str(), "STM8:BE:16:default");

        // RL78, HC08 and STM8 retry an ELF32 container with 16-bit language
        // facts. The other 16-bit processors Ghidra's opinions place in ELF32 stay
        // unselected, as on main: their opinions pick a default variant
        // without reading the e_flags that distinguish variants. AVR
        // e_flags (binutils include/elf/avr.h): EF_AVR_MACH 0x7f,
        // E_AVR_MACH_AVR5 5, E_AVR_MACH_AVR6 6, E_AVR_MACH_XMEGA6 106,
        // EF_AVR_LINKRELAX_PREPARED 0x80.
        const EM_68HC12: u16 = 53;
        const EM_68HC05: u16 = 72;
        const EM_AVR: u16 = 83;
        const EM_MSP430: u16 = 105;
        const EM_CYPRESS_M8C: u16 = 161;
        const EM_CR16: u16 = 177;
        for (machine, data, flags) in [
            (EM_AVR, ELFDATA2LSB, 0),
            (EM_AVR, ELFDATA2LSB, 5),
            (EM_AVR, ELFDATA2LSB, 0x85),
            (EM_AVR, ELFDATA2LSB, 6),
            (EM_AVR, ELFDATA2LSB, 0x86),
            (EM_AVR, ELFDATA2LSB, 106),
            (EM_MSP430, ELFDATA2LSB, 0),
            (EM_68HC12, ELFDATA2MSB, 0),
            (EM_68HC05, ELFDATA2MSB, 0),
            (EM_CYPRESS_M8C, ELFDATA2MSB, 0),
            (EM_CR16, ELFDATA2LSB, 0),
        ] {
            assert!(
                matches!(
                    select_elf_load_spec(machine, ELFCLASS32, data, flags, 0),
                    Err(ArchitectureSelectionError::UnsupportedMachine { .. })
                ),
                "ELF32 e_machine {machine} e_flags {flags:#x} selected a 16-bit language"
            );
        }

        let (_, lm32_be) =
            select_elf_load_spec(EM_LM32, ELFCLASS32, ELFDATA2MSB, 0, 0).expect("LM32 BE ELF");
        assert_eq!(lm32_be.pair.language_id.as_str(), "lm32:BE:32:default");
        let (_, lm32_le) =
            select_elf_load_spec(EM_LM32, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("LM32 LE ELF");
        assert_eq!(lm32_le.pair.language_id.as_str(), "lm32:LE:32:default");

        const EM_860: u16 = 7;
        const EM_MN10300: u16 = 89;
        const EM_VIDEOCORE3: u16 = 137;
        const EM_TC32: u16 = 0x8800;
        let (_, mn_def) =
            select_elf_load_spec(EM_MN10300, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("MN103 ELF");
        assert_eq!(mn_def.pair.language_id.as_str(), "mn10300:LE:32:default");
        let (_, mn_am33) =
            select_elf_load_spec(EM_MN10300, ELFCLASS32, ELFDATA2LSB, 0x0082_0000, 0)
                .expect("MN103 AM33 ELF");
        assert_eq!(mn_am33.pair.language_id.as_str(), "mn10300:LE:32:am33");
        let (_, tc32) =
            select_elf_load_spec(EM_TC32, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("TC32 ELF");
        assert_eq!(tc32.pair.language_id.as_str(), "TC32:LE:32:default");
        let (_, vc4) =
            select_elf_load_spec(EM_VIDEOCORE3, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("vc4 ELF");
        assert_eq!(vc4.pair.language_id.as_str(), "vc4:LE:32:default");
        let (_, i860_xp) =
            select_elf_load_spec(EM_860, ELFCLASS32, ELFDATA2LSB, 0, 0).expect("i860 ELF");
        assert_eq!(i860_xp.pair.language_id.as_str(), "i860:LE:32:XP");

        let (_, alpha_nt32) = select_pe_load_spec(0x0184, false, 0).expect("Alpha NT PE32");
        assert_eq!(alpha_nt32.pair.language_id.as_str(), "21264:LE:64:nt");
        let (_, alpha_nt64) = select_pe_load_spec(0x0284, true, 0).expect("Alpha NT PE32+");
        assert_eq!(alpha_nt64.pair.language_id.as_str(), "21264:LE:64:nt");

        // Hexagon's opinion is only in the spec tree, like the imported
        // ones, but Hexagon is not part of the import: its ELF stays
        // unselected, as before.
        const EM_QDSP6: u16 = 164;
        assert!(matches!(
            select_elf_load_spec(EM_QDSP6, ELFCLASS32, ELFDATA2LSB, 0, 0),
            Err(ArchitectureSelectionError::UnsupportedMachine { .. })
        ));
        let known = known_language_ids().expect("known_language_ids");
        assert!(known.contains("VAX:LE:32:default"));
        assert!(known.contains("lanai:BE:32:default"));
        assert!(known.contains("xCORE:LE:32:XS1"));
        assert!(known.contains("xCORE:LE:32:XS2"));
        assert!(known.contains("xCORE:LE:32:XS3"));
        assert!(known.contains("sBPF:LE:64:v1"));
        assert!(known.contains("sBPF:LE:64:v2"));
        assert!(known.contains("Wasm:LE:32:default"));
        assert!(known.contains("EBC:LE:32:default"));
        assert!(known.contains("EBC:LE:64:default"));
        assert!(known.contains("EVM:BE:32:Cancun"));
        assert!(known.contains("65816:LE:16:default"));
        assert!(known.contains("MC6800:BE:16:default"));
        assert!(known.contains("MC68HC11:BE:16:default"));
        assert!(known.contains("AMDGPU:LE:64:GFX9"));
        assert!(known.contains("AMDGPU:LE:64:GFX10"));
        assert!(known.contains("AMDGPU:LE:64:GFX11"));
        assert!(known.contains("AMDGPU:LE:64:GFX12"));
        assert!(known.contains("ARC:LE:32:ARCv2"));
        assert!(known.contains("ARC:BE:32:ARCv2"));
        assert!(known.contains("ARC:LE:32:ARCompact"));
        assert!(known.contains("ARC:BE:32:ARCompact"));
        assert!(known.contains("CSKY:LE:32:v1"));
        assert!(known.contains("CSKY:LE:32:v2"));
        assert!(known.contains("CSKY:BE:32:v2"));
        assert!(known.contains("CSKY:LE:32:ck860"));
        assert!(known.contains("CSKY:LE:32:ck810v"));
        assert!(known.contains("Blackfin:LE:32:default"));
        assert!(known.contains("RL78:LE:16:default"));
        assert!(known.contains("RL78:LE:16:S2"));
        assert!(known.contains("PRU:LE:32:v0"));
        assert!(known.contains("PRU:LE:32:v4"));
        assert!(known.contains("M32R:BE:32:default"));
        assert!(known.contains("MMIX:BE:64:default"));
        assert!(known.contains("MicroBlaze:LE:32:default"));
        assert!(known.contains("MicroBlaze:BE:64:default"));
        assert!(known.contains("MicroBlaze:LE:64:default"));
        assert!(known.contains("nios2:BE:32:R1"));
        assert!(known.contains("SPU:BE:32:default"));
        assert!(known.contains("lm32:BE:32:default"));
        assert!(known.contains("lm32:LE:32:default"));
        assert!(known.contains("21264:LE:64:nt"));
        assert!(known.contains("21264:LE:64:vms"));
        assert!(known.contains("TC32:LE:32:default"));
        assert!(known.contains("vc4:LE:32:default"));
        assert!(known.contains("i860:LE:32:XP"));
        assert!(known.contains("i860:LE:32:XR"));
        assert!(known.contains("mn10300:LE:32:default"));
        assert!(known.contains("Rabbit2000:LE:16:default"));
        assert!(known.contains("pdk13:LE:16:default"));
        assert!(known.contains("CPython:LE:32:3.12"));
        assert!(known.contains("Lua:LE:32:5.1"));
        assert!(known.contains("Lua:LE:32:5.4"));
        assert!(known.contains("nanoMIPS:LE:32:default"));
        assert!(known.contains("nanoMIPS:BE:32:default"));
        assert!(!known.contains("lua54:LE:32:default"));
        assert!(known.contains("s390x:BE:64:default"));
        assert!(known.contains("RX:LE:32:RXv1"));
        assert!(known.contains("RX:LE:32:RXv2"));
        assert!(known.contains("SH4ALDSP:BE:32:default"));
        assert!(known.contains("SH4ALDSP:LE:32:default"));
        assert!(known.contains("sh2e:BE:32:default"));
        assert!(known.contains("sh3:BE:32:default"));
        assert!(known.contains("sh3e:BE:32:default"));
        assert!(known.contains("sh3e:LE:32:default"));
        assert!(known.contains("SH5:LE:64:SHmedia"));
        assert!(known.contains("F32:LE:64:default"));
        assert!(known.contains("DSP56300:LE:24:modulo"));
        assert!(known.contains("TMS320C2x:LE:16:default"));
        assert!(known.contains("TMS320C5x:BE:16:default"));
        assert!(known.contains("TMS320C5x:LE:16:default"));
        assert!(known.contains("TMS320c24x:BE:16:default"));
        assert!(known.contains("teak:LE:16:default"));
        assert!(known.contains("teak:LE:16:modulo"));
        assert!(known.contains("C7x:LE:64:C7120"));
        assert!(known.contains("C7x:LE:64:C7504"));
        assert!(known.contains("C7x:LE:64:C7524"));
        assert!(known.contains("DSP56000:BE:16:DSP56156"));
        assert!(known.contains("KVX:LE:64:kv3-2"));
        assert!(known.contains("NS32016:LE:32:NS32532"));
        assert!(known.contains("propeller2:LE:32:default"));
        assert!(known.contains("S1C33:LE:32:default"));
        assert!(known.contains("tms34020:LE:32:default"));
    }

    #[test]
    fn select_elf_load_spec_with_golang_hint_selects_golang_cspec() {
        let x86_go = select_elf_load_spec_with_compiler(
            62, // EM_X86_64
            ELFCLASS64,
            ELFDATA2LSB,
            0,
            Some("golang"),
            0x400000,
        )
        .expect("x86_64 golang load spec");
        assert_eq!(x86_go.1.pair.compiler_spec_id.as_str(), "golang");

        let arm64_go = select_elf_load_spec_with_compiler(
            183, // EM_AARCH64
            ELFCLASS64,
            ELFDATA2LSB,
            0,
            Some("golang"),
            0x400000,
        )
        .expect("aarch64 golang load spec");
        assert_eq!(arm64_go.1.pair.compiler_spec_id.as_str(), "golang");

        // Negative control: without the hint, ELF keeps the C compiler spec.
        let x86_c = select_elf_load_spec(62, ELFCLASS64, ELFDATA2LSB, 0, 0x400000)
            .expect("x86_64 default load spec");
        assert_ne!(x86_c.1.pair.compiler_spec_id.as_str(), "golang");
        let arm64_c = select_elf_load_spec(183, ELFCLASS64, ELFDATA2LSB, 0, 0x400000)
            .expect("aarch64 default load spec");
        assert_ne!(arm64_c.1.pair.compiler_spec_id.as_str(), "golang");
    }
}
