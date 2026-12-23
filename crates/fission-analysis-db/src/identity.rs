//! Provenance, identity fields, content digests and the checked program view.

use super::*;
use fission_loader::LoadedBinary;
use std::fmt;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactConfidence {
    Proven,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactSource {
    Loader,
    SectionTable,
    ImportTable,
    ExportTable,
    SymbolTable,
    DebugInfo,
    RelocationTable,
    /// A constant-pool entry (Java class file, DEX) read from the file.
    ConstantPool,
    StaticDiscovery,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub source: FactSource,
    pub confidence: FactConfidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub enum IdentityField<T> {
    Available(T),
    Unavailable,
}

impl<T> IdentityField<T> {
    pub fn as_option(&self) -> Option<&T> {
        match self {
            Self::Available(value) => Some(value),
            Self::Unavailable => None,
        }
    }

    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available(_))
    }
}

fn non_empty_identity(value: &str) -> IdentityField<String> {
    if value.trim().is_empty() {
        IdentityField::Unavailable
    } else {
        IdentityField::Available(value.to_string())
    }
}

fn opt_non_empty_identity(value: Option<&str>) -> IdentityField<String> {
    value
        .and_then(|s| (!s.trim().is_empty()).then(|| s.to_string()))
        .map_or(IdentityField::Unavailable, IdentityField::Available)
}

pub(super) const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

pub(super) fn fnv_write_bytes(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

pub(super) fn fnv_write_u64(hash: &mut u64, value: u64) {
    fnv_write_bytes(hash, &value.to_le_bytes());
}

pub(super) fn fnv_write_str(hash: &mut u64, value: &str) {
    fnv_write_u64(hash, value.len() as u64);
    fnv_write_bytes(hash, value.as_bytes());
}

fn fnv_write_opt_str(hash: &mut u64, value: Option<&str>) {
    match value {
        Some(text) => {
            fnv_write_bytes(hash, &[1]);
            fnv_write_str(hash, text);
        }
        None => fnv_write_bytes(hash, &[0]),
    }
}

fn load_mapping_digest_for_blocks(blocks: &[MemoryBlock]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    fnv_write_u64(&mut hash, blocks.len() as u64);
    for block in blocks {
        fnv_write_u64(&mut hash, block.start);
        fnv_write_u64(&mut hash, block.size);
        fnv_write_u64(&mut hash, block.virtual_size);
        fnv_write_u64(&mut hash, block.file_offset);
        fnv_write_u64(&mut hash, block.file_size);
        let perm_bits = u8::from(block.permissions.read)
            | (u8::from(block.permissions.write) << 1)
            | (u8::from(block.permissions.execute) << 2);
        fnv_write_bytes(&mut hash, &[perm_bits]);
    }
    hash
}

pub(super) fn project_decision_state_from_binary(binary: &LoadedBinary) -> (u64, bool) {
    let mut hash = FNV_OFFSET_BASIS;
    let has_decisions = !binary.user_signatures.is_empty()
        || !binary.user_comments.is_empty()
        || !binary.user_breakpoints.is_empty()
        || !binary.user_watchpoints.is_empty();

    let mut sig_addrs: Vec<u64> = binary.user_signatures.keys().copied().collect();
    sig_addrs.sort_unstable();
    fnv_write_u64(&mut hash, sig_addrs.len() as u64);
    for addr in sig_addrs {
        let sig = &binary.user_signatures[&addr];
        fnv_write_u64(&mut hash, addr);
        fnv_write_opt_str(&mut hash, sig.return_type.as_deref());
        fnv_write_u64(&mut hash, sig.param_types.len() as u64);
        for ty in &sig.param_types {
            fnv_write_str(&mut hash, ty);
        }
        fnv_write_u64(&mut hash, sig.param_names.len() as u64);
        for name in &sig.param_names {
            fnv_write_str(&mut hash, name);
        }
    }

    let mut comment_addrs: Vec<u64> = binary.user_comments.keys().copied().collect();
    comment_addrs.sort_unstable();
    fnv_write_u64(&mut hash, comment_addrs.len() as u64);
    for addr in comment_addrs {
        fnv_write_u64(&mut hash, addr);
        fnv_write_str(&mut hash, &binary.user_comments[&addr]);
    }

    let mut breakpoints = binary.user_breakpoints.clone();
    breakpoints.sort_unstable();
    fnv_write_u64(&mut hash, breakpoints.len() as u64);
    for bp in breakpoints {
        fnv_write_u64(&mut hash, bp);
    }

    let mut watchpoints = binary.user_watchpoints.clone();
    watchpoints.sort_by_key(|wp| (wp.address, wp.size, wp.on_read, wp.on_write));
    fnv_write_u64(&mut hash, watchpoints.len() as u64);
    for wp in watchpoints {
        fnv_write_u64(&mut hash, wp.address);
        fnv_write_u64(&mut hash, wp.size);
        fnv_write_bytes(&mut hash, &[u8::from(wp.on_read), u8::from(wp.on_write)]);
    }

    (hash, has_decisions)
}

fn snapshot_analysis_revision(
    schema: &str,
    binary: &BinaryMetadata,
    memory_blocks: &[MemoryBlock],
    functions: &[FunctionRecord],
    symbols: &[SymbolRecord],
    relocations: &[RelocationRecord],
    constant_pool: &[ConstantPoolRecord],
) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    fnv_write_str(&mut hash, schema);
    fnv_write_str(&mut hash, &binary.content_hash);
    fnv_write_str(&mut hash, &binary.format);
    fnv_write_bytes(&mut hash, &[binary.bitness]);
    fnv_write_u64(&mut hash, binary.image_base);
    fnv_write_u64(&mut hash, binary.entry_point);
    fnv_write_opt_str(&mut hash, binary.processor.as_deref());
    fnv_write_opt_str(&mut hash, binary.endian.as_deref());
    fnv_write_opt_str(&mut hash, binary.abi.as_deref());
    fnv_write_opt_str(&mut hash, binary.language_id.as_deref());
    fnv_write_opt_str(&mut hash, binary.compiler_spec_id.as_deref());
    fnv_write_u64(&mut hash, load_mapping_digest_for_blocks(memory_blocks));
    fnv_write_u64(&mut hash, functions.len() as u64);
    for func in functions {
        fnv_write_u64(&mut hash, func.entry);
        fnv_write_u64(&mut hash, func.size);
        fnv_write_str(&mut hash, &func.name);
        fnv_write_u64(
            &mut hash,
            u64::from(func.is_import) | (u64::from(func.is_export) << 1),
        );
    }
    fnv_write_u64(&mut hash, symbols.len() as u64);
    for sym in symbols {
        fnv_write_u64(&mut hash, sym.address);
        fnv_write_str(&mut hash, &sym.name);
    }
    fnv_write_u64(&mut hash, relocations.len() as u64);
    for reloc in relocations {
        fnv_write_u64(&mut hash, reloc.address);
        fnv_write_opt_str(&mut hash, reloc.symbol_name.as_deref());
    }
    // Written only when present, so the revision of a binary without a pool
    // is the one it had before the table existed.
    if !constant_pool.is_empty() {
        fnv_write_u64(&mut hash, constant_pool.len() as u64);
        for entry in constant_pool {
            fnv_write_u64(&mut hash, entry.space as u64);
            fnv_write_u64(&mut hash, u64::from(entry.token));
            fnv_write_u64(&mut hash, entry.kind as u64);
            fnv_write_opt_str(&mut hash, entry.owner.as_deref());
            fnv_write_opt_str(&mut hash, entry.name.as_deref());
            fnv_write_opt_str(&mut hash, entry.descriptor.as_deref());
            fnv_write_opt_str(
                &mut hash,
                entry.value.as_ref().map(|v| format!("{v:?}")).as_deref(),
            );
        }
    }
    hash
}

/// Explicit identity contract binding binary content, effective load mapping
/// and spec, analysis revision, and project decision revision, distinguishing
/// available fields from unavailable ones without comparing host paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramViewIdentity {
    pub content_hash: IdentityField<String>,
    pub format: IdentityField<String>,
    pub bitness: IdentityField<u8>,
    pub image_base: u64,
    pub entry_point: u64,
    pub load_mapping_digest: IdentityField<u64>,
    pub processor: IdentityField<String>,
    pub endian: IdentityField<String>,
    pub abi: IdentityField<String>,
    pub language_id: IdentityField<String>,
    pub compiler_spec_id: IdentityField<String>,
    pub analysis_revision: IdentityField<u64>,
    pub project_decision_revision: IdentityField<u64>,
    pub has_project_decisions: bool,
}

impl ProgramViewIdentity {
    pub fn empty() -> Self {
        Self {
            content_hash: IdentityField::Unavailable,
            format: IdentityField::Unavailable,
            bitness: IdentityField::Unavailable,
            image_base: 0,
            entry_point: 0,
            load_mapping_digest: IdentityField::Unavailable,
            processor: IdentityField::Unavailable,
            endian: IdentityField::Unavailable,
            abi: IdentityField::Unavailable,
            language_id: IdentityField::Unavailable,
            compiler_spec_id: IdentityField::Unavailable,
            analysis_revision: IdentityField::Unavailable,
            project_decision_revision: IdentityField::Unavailable,
            has_project_decisions: false,
        }
    }

    pub fn from_loaded_binary(binary: &LoadedBinary) -> Self {
        let blocks = build_memory_blocks(binary);
        let load_mapping_digest = load_mapping_digest_for_blocks(&blocks);
        let (decision_rev, has_decisions) = project_decision_state_from_binary(binary);
        let architecture = binary.architecture.as_ref();
        let load_spec = binary.load_spec.as_ref();
        Self {
            content_hash: non_empty_identity(&binary.hash),
            format: non_empty_identity(&binary.format),
            bitness: IdentityField::Available(if binary.is_64bit { 64 } else { 32 }),
            image_base: binary.image_base,
            entry_point: binary.entry_point,
            load_mapping_digest: IdentityField::Available(load_mapping_digest),
            processor: opt_non_empty_identity(architecture.map(|a| a.processor.as_str())),
            endian: opt_non_empty_identity(architecture.map(|a| a.endian.as_str())),
            abi: opt_non_empty_identity(architecture.and_then(|a| a.abi.as_deref())),
            language_id: opt_non_empty_identity(load_spec.map(|ls| ls.pair.language_id.as_str())),
            compiler_spec_id: opt_non_empty_identity(
                load_spec.map(|ls| ls.pair.compiler_spec_id.as_str()),
            ),
            analysis_revision: IdentityField::Unavailable,
            project_decision_revision: IdentityField::Available(decision_rev),
            has_project_decisions: has_decisions,
        }
    }

    pub(super) fn from_snapshot_parts(
        schema: &str,
        binary: &BinaryMetadata,
        memory_blocks: &[MemoryBlock],
        functions: &[FunctionRecord],
        symbols: &[SymbolRecord],
        relocations: &[RelocationRecord],
        constant_pool: &[ConstantPoolRecord],
        project_decision_revision: IdentityField<u64>,
        has_project_decisions: bool,
    ) -> Self {
        Self {
            content_hash: non_empty_identity(&binary.content_hash),
            format: non_empty_identity(&binary.format),
            bitness: if binary.bitness == 0 {
                IdentityField::Unavailable
            } else {
                IdentityField::Available(binary.bitness)
            },
            image_base: binary.image_base,
            entry_point: binary.entry_point,
            load_mapping_digest: IdentityField::Available(load_mapping_digest_for_blocks(
                memory_blocks,
            )),
            processor: opt_non_empty_identity(binary.processor.as_deref()),
            endian: opt_non_empty_identity(binary.endian.as_deref()),
            abi: opt_non_empty_identity(binary.abi.as_deref()),
            language_id: opt_non_empty_identity(binary.language_id.as_deref()),
            compiler_spec_id: opt_non_empty_identity(binary.compiler_spec_id.as_deref()),
            analysis_revision: IdentityField::Available(snapshot_analysis_revision(
                schema,
                binary,
                memory_blocks,
                functions,
                symbols,
                relocations,
                constant_pool,
            )),
            project_decision_revision,
            has_project_decisions,
        }
    }
}

/// One typed mismatch between a [`LoadedBinary`] and a [`ProgramSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramJoinMismatch {
    MissingRequiredIdentity {
        side: &'static str,
        field: &'static str,
    },
    ContentHashMismatch {
        binary: String,
        snapshot: String,
    },
    FormatMismatch {
        binary: String,
        snapshot: String,
    },
    BitnessMismatch {
        binary: u8,
        snapshot: u8,
    },
    ImageBaseMismatch {
        binary: u64,
        snapshot: u64,
    },
    EntryPointMismatch {
        binary: u64,
        snapshot: u64,
    },
    LoadMappingMismatch {
        binary: IdentityField<u64>,
        snapshot: IdentityField<u64>,
    },
    LoadSpecMismatch {
        field: &'static str,
        binary: IdentityField<String>,
        snapshot: IdentityField<String>,
    },
    ProjectDecisionRevisionMismatch {
        binary: IdentityField<u64>,
        snapshot: IdentityField<u64>,
    },
}

/// Failure when validating or joining a [`LoadedBinary`] with a [`ProgramSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramJoinError {
    InvalidSnapshot(SnapshotIntegrityReport),
    IdentityMismatch(Vec<ProgramJoinMismatch>),
}

impl fmt::Display for ProgramJoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshot(report) => {
                write!(f, "program join rejected invalid snapshot: {report}")
            }
            Self::IdentityMismatch(mismatches) => write!(
                f,
                "program join rejected mismatched binary/snapshot identity ({} mismatch(es)): {:?}",
                mismatches.len(),
                mismatches
            ),
        }
    }
}

impl std::error::Error for ProgramJoinError {}

/// Checked pairing of an immutable [`LoadedBinary`] with a validated canonical
/// [`ProgramSnapshot`] whose program identity, load mapping, spec, and project
/// decisions match. Validation runs once at construction so downstream reuse
/// via shared `Arc`s stays cheap.
#[derive(Debug, Clone)]
pub struct CheckedProgramView<'bin> {
    binary: &'bin LoadedBinary,
    program: Arc<ProgramSnapshot>,
}

impl<'bin> CheckedProgramView<'bin> {
    pub fn new(
        binary: &'bin LoadedBinary,
        program: Arc<ProgramSnapshot>,
    ) -> Result<Self, ProgramJoinError> {
        program.validate_for_loaded_binary(binary)?;
        Ok(Self { binary, program })
    }

    pub fn from_publication(
        binary: &'bin LoadedBinary,
        publication: SnapshotPublication,
    ) -> Result<Self, ProgramJoinError> {
        match publication {
            SnapshotPublication::Valid(snapshot) => Self::new(binary, Arc::new(snapshot)),
            SnapshotPublication::Partial(partial) => Err(ProgramJoinError::InvalidSnapshot(
                partial.integrity_report().clone(),
            )),
        }
    }

    pub fn binary(&self) -> &'bin LoadedBinary {
        self.binary
    }

    pub fn program(&self) -> &ProgramSnapshot {
        &self.program
    }

    pub fn program_arc(&self) -> Arc<ProgramSnapshot> {
        Arc::clone(&self.program)
    }

    pub fn identity(&self) -> &ProgramViewIdentity {
        self.program.identity()
    }
}
