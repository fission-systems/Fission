//! Fission Knowledge Base consumer boundary.
//!
//! Wraps the independent `fission-kb` resolver so Fission analysis code does not
//! parse knowledge-base files directly. `FISSION_FKB_GENERATION` names an FPK3
//! image file, or a generation directory containing `generation.json`.

// Feature unification only (ADR 0042).
use fission_workspace_hack as _;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use fission_kb::error::Error as KbError;
use fission_kb::fpk3::reader::OpenOptions;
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

/// Environment variable selecting the installed/workspace FKB: an FPK3 image
/// file or a generation directory.
pub const FKB_GENERATION_ENV: &str = "FISSION_FKB_GENERATION";

/// Environment variable with the root digest the FPK3 image must have, as 64
/// lowercase hex digits.
pub const FKB_IMAGE_ROOT_ENV: &str = "FISSION_FKB_IMAGE_ROOT";

/// Where the knowledge base is, and which one it has to be.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KnowledgeSource {
    /// An FPK3 image file or a generation directory.
    pub path: PathBuf,
    /// The root digest the image must have, in hex. Without one the whole image
    /// is validated when it is opened: that proves that it is well formed, not
    /// where it came from.
    pub image_root: Option<String>,
}

impl KnowledgeSource {
    /// The source that the environment names. An absent or empty
    /// `FISSION_FKB_GENERATION` means the optional FKB resource is not
    /// installed.
    pub fn from_env() -> Option<Self> {
        let path = std::env::var_os(FKB_GENERATION_ENV).filter(|value| !value.is_empty())?;
        Some(Self {
            path: PathBuf::from(path),
            // An empty root stays, and fails to open: a script that lost the
            // digest must not get an unchecked image.
            image_root: std::env::var_os(FKB_IMAGE_ROOT_ENV)
                .map(|root| root.to_string_lossy().into_owned()),
        })
    }

    pub fn open(&self) -> Result<FissionKnowledge, KbError> {
        let resolver = match (&self.image_root, self.path.is_dir()) {
            (None, true) => KnowledgeResolver::open(&self.path)?,
            (Some(_), true) => {
                return Err(KbError::Generation(format!(
                    "{FKB_IMAGE_ROOT_ENV} is set, but {} is a directory, not an FPK3 image",
                    self.path.display()
                )));
            }
            (None, false) => KnowledgeResolver::open_fpk3(&self.path, &OpenOptions::default())?,
            (Some(root), false) => KnowledgeResolver::open_fpk3(
                &self.path,
                &OpenOptions::with_expected_root_hex(root)?,
            )?,
        };
        Ok(FissionKnowledge { resolver })
    }
}

pub struct FissionKnowledge {
    resolver: KnowledgeResolver,
}

impl FissionKnowledge {
    /// Open an FPK3 image or a generation directory, without a known root
    /// digest.
    pub fn open(path: &Path) -> Result<Self, KbError> {
        KnowledgeSource {
            path: path.to_owned(),
            image_root: None,
        }
        .open()
    }

    /// Load the source that the environment names, once per source.
    ///
    /// Decompilation queries prototypes and aggregates repeatedly; opening the
    /// knowledge base for every function would dominate the run. A source that
    /// does not open is reported once and then counts as not installed.
    pub fn from_env_cached() -> Option<Arc<Self>> {
        type Cache = Mutex<HashMap<KnowledgeSource, Option<Arc<FissionKnowledge>>>>;
        static CACHE: OnceLock<Cache> = OnceLock::new();
        let source = KnowledgeSource::from_env()?;
        let mut cache = CACHE.get_or_init(Cache::default).lock().ok()?;
        if let Some(known) = cache.get(&source) {
            return known.clone();
        }
        let opened = match source.open() {
            Ok(knowledge) => Some(Arc::new(knowledge)),
            Err(error) => {
                tracing::warn!(
                    "Ignoring the knowledge base at {}: {error}",
                    source.path.display()
                );
                None
            }
        };
        cache.insert(source, opened.clone());
        opened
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
    /// marker was found and uses the C consumer language. Known markers map
    /// to the canonical FKB applicability names (`c`, `cpp`, `rust`, `go`);
    /// unknown markers defer FKB application.
    pub language: Option<&'a str>,
}

/// Determine whether an ELF image is positively identified as Linux.
///
/// `ELFOSABI_LINUX`/GNU is explicit. The SYSV (0) value is shared with
/// bare-metal and other ELF images, so it needs further evidence. A
/// `.note.ABI-tag` section decides when there is one: it must carry a GNU ABI
/// tag whose OS is Linux (0), so FreeBSD, OpenBSD, standalone/embedded and
/// unknown ABI tags fail closed. Shared libraries and musl images carry no
/// such note; without one, a glibc symbol version (`GLIBC_…`) or a musl
/// program interpreter (`PT_INTERP` naming `ld-musl-<arch>.so.1`) is accepted
/// instead.
///
/// A static musl image has no interpreter, ABI note or glibc versions. When
/// the loader finds positive musl-only symbol or data markers, call
/// [`elf_linux_os_with_evidence`]; the ELF header alone, including OSABI SYSV
/// and a static link, is never Linux evidence.
pub fn elf_linux_os<'a>(
    data: &[u8],
    note_abi_tag: Option<&[u8]>,
    symbol_versions: impl IntoIterator<Item = &'a str>,
) -> Option<&'static str> {
    elf_linux_os_with_evidence(data, note_abi_tag, symbol_versions, false)
}

/// Like [`elf_linux_os`], with an additional positive musl-only marker found
/// by the loader (a musl start symbol or allocated-data marker) for an image
/// whose ELF header has no other Linux evidence.
pub fn elf_linux_os_with_evidence<'a>(
    data: &[u8],
    note_abi_tag: Option<&[u8]>,
    symbol_versions: impl IntoIterator<Item = &'a str>,
    musl_marker: bool,
) -> Option<&'static str> {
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
        0 => match note_abi_tag {
            Some(note) => note_contains_gnu_linux_abi(note, little),
            None => {
                symbol_versions
                    .into_iter()
                    .any(|version| version.starts_with("GLIBC_"))
                    || elf_has_musl_interpreter(data)
                    || musl_marker
            }
        }
        .then_some("linux"),
        _ => None,
    }
}

/// Whether `path` is a musl dynamic loader path such as
/// `/lib/ld-musl-x86_64.so.1`. Trailing NUL bytes are ignored.
pub fn is_musl_loader_path(path: &[u8]) -> bool {
    let mut end = path.len();
    while end > 0 && path[end - 1] == 0 {
        end -= 1;
    }
    let path = &path[..end];
    if !path.starts_with(b"/") {
        return false;
    }
    let Some(name) = path.rsplit(|&byte| byte == b'/').next() else {
        return false;
    };
    let Some(token) = name.strip_prefix(b"ld-musl-") else {
        return false;
    };
    let Some(token) = token.strip_suffix(b".so.1") else {
        return false;
    };
    !token.is_empty()
        && token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Whether an ELF image is a program or shared library to read by Linux's
/// system-call numbers.
///
/// [`elf_linux_os_with_evidence`] asks for positive evidence, which comes from
/// a C library: a static program without one, the kind that makes its system
/// calls itself, has none. Its OSABI is SYSV like that of other systems'
/// programs, but those say whose they are, for their own kernel to accept
/// them. So this is `true` for OSABI SYSV or Linux unless a note
/// (`PT_NOTE`) names another system or the program interpreter
/// (`PT_INTERP`) is not a Linux one.
///
/// An object file is never one: nothing brands it until it is linked. Nor is
/// an image whose program headers or notes cannot be read.
pub fn elf_is_linux_program(data: &[u8]) -> bool {
    elf_program_is_linux(data).unwrap_or(false)
}

fn elf_program_is_linux(data: &[u8]) -> Option<bool> {
    let little = elf_is_little_endian(data)?;
    let is_program = matches!(read_elf_u16(data, 16, little)?, 2 | 3); // ET_EXEC, ET_DYN
    if !is_program || !matches!(data[7], 0 | 3) {
        return Some(false);
    }
    for segment in elf_segments(data)? {
        let segment = segment?;
        match segment.kind {
            SEGMENT_INTERP if !is_linux_loader_path(segment.bytes(data)?) => return Some(false),
            SEGMENT_NOTE => {
                let align = if segment.align == 8 { 8 } else { 4 };
                for note in elf_notes(segment.bytes(data)?, little, align) {
                    if note?.names_another_os(little) {
                        return Some(false);
                    }
                }
            }
            _ => {}
        }
    }
    Some(true)
}

/// Whether `path` is a dynamic loader only Linux has: glibc's, musl's,
/// uClibc's or Android's. A name other systems use too (`ld.so.1`) is not one.
fn is_linux_loader_path(path: &[u8]) -> bool {
    let end = path.iter().position(|&byte| byte == 0);
    let path = &path[..end.unwrap_or(path.len())];
    let name = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
    is_musl_loader_path(path)
        || matches!(name, b"linker" | b"linker64")
        || [&b"ld-linux"[..], b"ld-uClibc", b"ld64-uClibc"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

fn read_elf_u16(data: &[u8], offset: usize, little: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_elf_u32(data: &[u8], offset: usize, little: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_elf_u64(data: &[u8], offset: usize, little: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if little {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

/// `PT_INTERP`.
const SEGMENT_INTERP: u32 = 3;
/// `PT_NOTE`.
const SEGMENT_NOTE: u32 = 4;

/// The parts of a program header that locate a segment in the file.
struct ElfSegment {
    kind: u32,
    offset: u64,
    file_size: u64,
    align: u64,
}

impl ElfSegment {
    fn bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.offset).ok()?;
        data.get(start..start.checked_add(usize::try_from(self.file_size).ok()?)?)
    }
}

/// Whether an ELF image is little-endian; `None` when it is not an ELF image.
fn elf_is_little_endian(data: &[u8]) -> Option<bool> {
    if data.len() < 16 || &data[..4] != b"\x7fELF" {
        return None;
    }
    match data[5] {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// The program headers of an ELF image, each `None` when it cannot be read.
/// `None` when the image has no readable table.
fn elf_segments(data: &[u8]) -> Option<impl Iterator<Item = Option<ElfSegment>> + '_> {
    let little = elf_is_little_endian(data)?;
    let is_64bit = match data[4] {
        2 => true,
        1 => false,
        _ => return None,
    };
    let (phoff, phentsize, phnum, entry_size) = if is_64bit {
        (
            read_elf_u64(data, 32, little)?,
            read_elf_u16(data, 54, little)?,
            read_elf_u16(data, 56, little)?,
            56usize,
        )
    } else {
        (
            u64::from(read_elf_u32(data, 28, little)?),
            read_elf_u16(data, 42, little)?,
            read_elf_u16(data, 44, little)?,
            32usize,
        )
    };
    let phentsize = usize::from(phentsize);
    if phoff == 0 || phnum == 0 || phentsize < entry_size {
        return None;
    }
    let phoff = usize::try_from(phoff).ok()?;
    Some((0..usize::from(phnum)).map(move |index| {
        let offset = phoff.checked_add(index.checked_mul(phentsize)?)?;
        let entry = data.get(offset..offset.checked_add(entry_size)?)?;
        let word = |at| read_elf_u32(entry, at, little).map(u64::from);
        let wide = |at| read_elf_u64(entry, at, little);
        let (offset, file_size, align) = if is_64bit {
            (wide(8)?, wide(32)?, wide(48)?)
        } else {
            (word(4)?, word(16)?, word(28)?)
        };
        Some(ElfSegment {
            kind: read_elf_u32(entry, 0, little)?,
            offset,
            file_size,
            align,
        })
    }))
}

/// Recover the `PT_INTERP` program interpreter bytes from an ELF image, if
/// well formed and present.
fn elf_interpreter(data: &[u8]) -> Option<&[u8]> {
    for segment in elf_segments(data)? {
        let segment = segment?;
        if segment.kind == SEGMENT_INTERP {
            return (1..=4096)
                .contains(&segment.file_size)
                .then(|| segment.bytes(data))?;
        }
    }
    None
}

fn elf_has_musl_interpreter(data: &[u8]) -> bool {
    elf_interpreter(data).is_some_and(is_musl_loader_path)
}

struct ElfNote<'a> {
    /// The owner, without its terminating NUL.
    owner: &'a [u8],
    kind: u32,
    desc: &'a [u8],
}

/// The notes in a note section or segment whose entries are padded to `align`
/// bytes. A note that does not fit is `None` and ends the walk.
fn elf_notes(
    mut bytes: &[u8],
    little: bool,
    align: usize,
) -> impl Iterator<Item = Option<ElfNote<'_>>> {
    std::iter::from_fn(move || {
        if bytes.len() < 12 {
            return None;
        }
        let note = read_elf_note(bytes, little, align);
        bytes = note.as_ref().map_or(&[], |(_, rest)| *rest);
        Some(note.map(|(note, _)| note))
    })
}

fn read_elf_note(bytes: &[u8], little: bool, align: usize) -> Option<(ElfNote<'_>, &[u8])> {
    let word = |at| read_elf_u32(bytes, at, little).and_then(|word| usize::try_from(word).ok());
    let name = bytes.get(12..word(0)?.checked_add(12)?)?;
    let desc_start = (12 + name.len()).checked_next_multiple_of(align)?;
    let desc_end = desc_start.checked_add(word(4)?)?;
    let note = ElfNote {
        owner: name.strip_suffix(b"\0").unwrap_or(name),
        kind: read_elf_u32(bytes, 8, little)?,
        desc: bytes.get(desc_start..desc_end)?,
    };
    // The padding after the last note may be left out.
    let next = desc_end.checked_next_multiple_of(align)?;
    Some((note, bytes.get(next..).unwrap_or(&[])))
}

impl ElfNote<'_> {
    /// The operating system a GNU ABI tag names: 0 is Linux.
    fn gnu_abi_os(&self, little: bool) -> Option<u32> {
        (self.owner == b"GNU" && self.kind == 1).then(|| read_elf_u32(self.desc, 0, little))?
    }

    /// Whether this is the note by which an operating system other than Linux
    /// recognizes its own programs.
    fn names_another_os(&self, little: bool) -> bool {
        self.owner.ends_with(b"BSD")
            || matches!(self.owner, b"DragonFly" | b"Minix" | b"QNX")
            || self.gnu_abi_os(little).is_some_and(|os| os != 0)
    }
}

fn note_contains_gnu_linux_abi(note: &[u8], little: bool) -> bool {
    elf_notes(note, little, 4)
        .map_while(|note| note)
        .find_map(|note| note.gnu_abi_os(little))
        == Some(0)
}

/// Map a detected source-language marker to the canonical FKB applicability
/// language name. A missing marker means C; unrecognised markers fail closed.
fn canonical_language(language: Option<&str>) -> Option<&'static str> {
    let Some(language) = language.map(str::trim).filter(|value| !value.is_empty()) else {
        return Some("c");
    };
    match language.to_ascii_lowercase().as_str() {
        "c" => Some("c"),
        "c++" | "cpp" | "cpp_rtti" => Some("cpp"),
        "rust" | "rust_vtable" => Some("rust"),
        "go" | "golang" => Some("go"),
        _ => None,
    }
}

/// Build a fail-closed FKB ConsumerContext from loaded binary facts.
///
/// FKB serves Linux x86-64 and AArch64 ELF and Windows x86-64 PE targets.
/// Linux C knowledge is published by `fission-data`; images for the other
/// targets come from libraries that users build themselves (`fpk3 names`).
/// The detected language maps to a canonical applicability name (`c`, `cpp`,
/// `rust`, `go`), and the resolver applies only records whose applicability
/// covers it. Unknown OS, ABI or language evidence and other formats and
/// architectures return `None` so callers defer knowledge application instead
/// of guessing a target.
pub fn consumer_context_from_binary_facts(
    facts: &BinaryTargetFacts<'_>,
) -> Option<ConsumerContext> {
    let format = facts.format.trim().to_ascii_uppercase();
    let windows = match format.as_str() {
        "ELF64" => false,
        "PE" | "PE32+" => true,
        _ => return None,
    };
    let os = facts.os?.trim().to_ascii_lowercase();
    if os != if windows { "windows" } else { "linux" } {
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
    if bitness != 64 || endianness != "little" {
        return None;
    }
    let architecture = match processor.as_str() {
        processor if processor.starts_with("x86") || matches!(processor, "amd64" | "x64") => {
            "x86_64"
        }
        "aarch64" | "arm64" => "aarch64",
        _ => return None,
    };
    let language = canonical_language(facts.language)?;
    let abi = facts.abi?.trim().to_ascii_lowercase();
    let (os, binary_format, data_model, abi_ref) = match (windows, architecture, abi.as_str()) {
        (false, "x86_64", "gcc" | "clang" | "sysv" | "sysv-amd64") => {
            ("linux", "elf", "LP64", "abi:sysv-amd64")
        }
        (false, "aarch64", "default" | "gcc" | "clang" | "aapcs64") => {
            ("linux", "elf", "LP64", "abi:aapcs64")
        }
        (true, "x86_64", "windows" | "msvc") => ("windows", "pe", "LLP64", "abi:ms-x64"),
        _ => return None,
    };
    let target = TargetContext {
        architecture: architecture.to_owned(),
        os: os.to_owned(),
        binary_format: binary_format.to_owned(),
        endianness: "little".to_owned(),
        pointer_width: 64,
        data_model: data_model.to_owned(),
        abi_ref: abi_ref.to_owned(),
    };
    Some(ConsumerContext::new(language, target))
}
