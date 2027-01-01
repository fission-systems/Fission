mod ast;
mod codegen;
pub mod discovery;
mod equivalence;
mod frontend_cache;
mod ir;
pub use ir::{default_context_from_layout_and_pspec, default_context_from_sla_and_pspec};
mod policy;
mod preprocessor;
pub mod sla;
mod token;

use fission_core::resource_fs as rfs;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{anyhow, bail, Context, Result};
use policy::{
    canonical_processor_in, canonical_processor_name, is_executable_candidate_entry,
    language_aliases_for,
};
use serde::{Deserialize, Serialize};

pub use ast::parse_expanded_spec;
pub use ast::{AstConstructor, AstItem, SpecAst, WithContextFrame};
pub use codegen::{GeneratedArtifact, GeneratedArtifactSet};
use discovery::generated_output_root_for_entry_spec;
pub use discovery::{
    compiled_language_entries, compiled_sla_from_source, entry_id_from_path, entry_spec_from_path,
    generated_root, generated_root_for_arch, generated_root_for_entry_spec,
    ghidra_language_manifest_path, infer_arch_from_entry_spec, packaged_sla_for_entry_spec,
    packaged_sla_image_for_entry_spec, packaged_sla_with_stream_for_entry_spec,
    require_packaged_sla_for_entry_spec, require_packaged_sla_image_for_entry_spec,
    sla_for_language, sla_image_for_language, sleigh_build_cache_root, sleigh_languages_root,
    sleigh_specs_root, spec_root_for_arch, VerifiedSla,
};
pub use equivalence::{
    build_runtime_fixture_report, EquivalenceMismatchKind, RuntimeParityFixture,
    RuntimeParityRecord, RuntimeParityReport, RuntimeParityVarnodeShape,
};
pub use ir::{
    CompiledAddressSpace, CompiledArithmeticOpcode, CompiledConstTpl, CompiledConstructTpl,
    CompiledConstructTplKind, CompiledConstructor, CompiledConstructorTemplate,
    CompiledContextCommit, CompiledContextCommitTarget, CompiledContextField, CompiledContextOp,
    CompiledDecisionBucket, CompiledDecisionEdge, CompiledDecisionLeafEntry, CompiledDecisionNode,
    CompiledDecisionProbe, CompiledDecisionTree, CompiledDisjointPattern, CompiledDisplayOperand,
    CompiledDisplayOperandKind, CompiledDisplayPiece, CompiledDisplayTemplate,
    CompiledExecutableConstructor, CompiledFrontend, CompiledHandleSelector,
    CompiledHandleTemplate, CompiledHandleTpl, CompiledLabelRef, CompiledLanguageLayout,
    CompiledMacro, CompiledOpTpl, CompiledOpTplOpcode, CompiledOperandDecodeStep,
    CompiledOperandSpec, CompiledPatternBlock, CompiledPatternExpression, CompiledPatternMatcher,
    CompiledPatternNode, CompiledPcodeOp, CompiledRegister, CompiledResolvedVarnode,
    CompiledSemanticTemplate, CompiledSlaConstructorIdentity, CompiledSlaDecodeStatus,
    CompiledSpaceRef, CompiledSpaceTpl, CompiledSpecDefinition, CompiledSubtable,
    CompiledSubtableDefinition, CompiledTemplateSource, CompiledTokenField, CompiledVarnodeTpl,
    ConstructorDecodeError, ControlFlowClass, ExecutableConstructors, LazyArtifactBytes,
    LazyConstructorEntry, PatternConstraint,
};
pub use preprocessor::{expand_entry_spec, ExpandedSpec, IncludeManifestEntry, PreprocessedLine};
pub use sla::{
    load_compiled_sla, load_construct_templates_from_sla, load_native_language_from_sla,
    CompiledSlaArtifact, CompiledSlaConstructorTemplate, CompiledSlaTemplateLibrary,
    SlaConstructTpl, SlaConstructor, SlaDecisionNode, SlaDecisionPair, SlaDecisionTree,
    SlaDisjointPattern, SlaLanguage, SlaOperandSymbol, SlaSubtable, GHIDRA_SLA_MAGIC,
};
pub use token::{Token, TokenKind, TokenizedLine};

const X86_ARCH_DIR: &str = "x86";
const X86_64_ENTRY_SPEC: &str = "x86-64.slaspec";
const GHIDRA_LANGUAGE_MANIFEST_FILE: &str = "ghidra_language_manifest.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySpec {
    pub arch: String,
    pub path: PathBuf,
    pub entry_spec: String,
    pub entry_id: String,
    pub language_ids: Vec<String>,
    pub language_aliases: Vec<String>,
    pub processor_spec: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GhidraLanguageManifestEntry {
    pub processor: String,
    pub entry_spec: String,
    pub entry_id: String,
    pub language_id: Option<String>,
    #[serde(default)]
    pub language_ids: Vec<String>,
    pub endian: Option<String>,
    pub processor_spec: Option<String>,
    pub variant_class: String,
    #[serde(default)]
    pub imported_aux_files: Vec<String>,
    pub runtime_status: String,
    #[serde(default)]
    pub language_aliases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhidraLanguageManifest {
    pub processor_count: usize,
    pub variant_count: usize,
    pub entries: Vec<GhidraLanguageManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontendCompileReportEntry {
    pub arch: String,
    pub processor: String,
    pub entry_spec: String,
    pub entry_id: String,
    pub generated_path: String,
    pub constructor_count: usize,
    pub pcodeop_count: usize,
    pub include_count: usize,
    pub runtime_ready: bool,
    pub decision_node_count: usize,
    pub constructor_template_count: usize,
    pub unsupported_template_count: usize,
    pub compile_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontendCompileManifest {
    pub variant_count: usize,
    pub entries: Vec<FrontendCompileReportEntry>,
}

fn read_processors_from_spec_tree() -> Result<Vec<String>> {
    let languages_root = sleigh_languages_root();
    let mut processors = Vec::new();
    for entry in fs::read_dir(&languages_root)
        .with_context(|| format!("read languages root {}", languages_root.display()))?
    {
        let entry = entry.with_context(|| {
            format!(
                "read language processor entry under {}",
                languages_root.display()
            )
        })?;
        if is_hidden_or_appledouble_path(&entry.path()) {
            continue;
        }
        if entry
            .file_type()
            .with_context(|| format!("read file type for {}", entry.path().display()))?
            .is_dir()
        {
            processors.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    processors.sort();
    Ok(processors)
}

fn parse_ldefs_language_attrs(contents: &str, key: &str) -> Vec<BTreeMap<String, String>> {
    let needle = format!("<{key} ");
    let mut out = Vec::new();
    let mut rest = contents;
    while let Some(start) = rest.find(&needle) {
        rest = &rest[start + needle.len()..];
        let Some(end) = rest.find('>') else {
            break;
        };
        let segment = &rest[..end];
        rest = &rest[end + 1..];
        let mut attrs = BTreeMap::new();
        let bytes = segment.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx >= bytes.len() {
                break;
            }
            let key_start = idx;
            while idx < bytes.len() && bytes[idx] != b'=' && !bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            let name = segment[key_start..idx].trim();
            while idx < bytes.len() && (bytes[idx].is_ascii_whitespace() || bytes[idx] == b'=') {
                idx += 1;
            }
            if idx >= bytes.len() || bytes[idx] != b'"' {
                while idx < bytes.len() && bytes[idx] != b' ' {
                    idx += 1;
                }
                continue;
            }
            idx += 1;
            let value_start = idx;
            while idx < bytes.len() && bytes[idx] != b'"' {
                idx += 1;
            }
            if idx > bytes.len() {
                break;
            }
            let value = segment[value_start..idx].to_string();
            if !name.is_empty() {
                attrs.insert(name.to_string(), value);
            }
            if idx < bytes.len() {
                idx += 1;
            }
        }
        out.push(attrs);
    }
    out
}

#[derive(Debug, Clone, Default)]
struct LdefsLanguageMetadata {
    language_ids: Vec<String>,
    endians: BTreeSet<String>,
    variants: BTreeSet<String>,
    processor_specs: BTreeSet<String>,
}

fn ldefs_metadata_for_processor(
    processor_root: &Path,
) -> Result<BTreeMap<String, LdefsLanguageMetadata>> {
    let mut metadata: BTreeMap<String, LdefsLanguageMetadata> = BTreeMap::new();
    for path in rfs::read_dir(processor_root)
        .with_context(|| format!("read processor root {}", processor_root.display()))?
    {
        if is_hidden_or_appledouble_path(&path) {
            continue;
        }
        let is_ldefs = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "ldefs");
        if !is_ldefs {
            continue;
        }
        let contents = rfs::read_to_string(&path)
            .with_context(|| format!("read ldefs file {}", path.display()))?;
        for attrs in parse_ldefs_language_attrs(&contents, "language") {
            let Some(slafile) = attrs.get("slafile") else {
                continue;
            };
            let stem = Path::new(slafile)
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or_default()
                .to_string();
            if stem.is_empty() {
                continue;
            }
            let entry = metadata.entry(stem).or_default();
            if let Some(language_id) = attrs.get("id") {
                if !entry.language_ids.contains(language_id) {
                    entry.language_ids.push(language_id.clone());
                }
            }
            if let Some(endian) = attrs.get("endian") {
                entry.endians.insert(endian.clone());
            }
            if let Some(variant) = attrs.get("variant") {
                entry.variants.insert(variant.clone());
            }
            if let Some(processor_spec) = attrs.get("processorspec") {
                entry.processor_specs.insert(processor_spec.clone());
            }
        }
    }
    Ok(metadata)
}

fn is_hidden_or_appledouble_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.starts_with('.') || name.starts_with("._"))
        .unwrap_or(false)
}

fn infer_endian_from_entry_id(entry_id: &str) -> Option<String> {
    let lower = entry_id.to_ascii_lowercase();
    if lower.contains("_be") || lower.ends_with("be") {
        Some("big".to_string())
    } else if lower.contains("_le") || lower.ends_with("le") {
        Some("little".to_string())
    } else {
        None
    }
}

fn variant_class_for_entry(entry_id: &str, variants: &BTreeSet<String>) -> String {
    if variants.len() == 1 {
        return variants.iter().next().cloned().unwrap_or_default();
    }
    let lower = entry_id.to_ascii_lowercase();
    if lower.contains("be") {
        "big_endian_variant".to_string()
    } else if lower.contains("le") {
        "little_endian_variant".to_string()
    } else {
        "default".to_string()
    }
}

pub fn build_ghidra_language_manifest() -> Result<GhidraLanguageManifest> {
    let mut entries = Vec::new();
    let processors = read_processors_from_spec_tree()?;
    for processor in &processors {
        let processor_root = spec_root_for_arch(processor);
        let metadata = ldefs_metadata_for_processor(&processor_root)?;
        let mut aux_files = Vec::new();
        for path in processor_root
            .read_dir()
            .with_context(|| format!("read processor root {}", processor_root.display()))?
            .flat_map(|entry| entry.map(|entry| entry.path()))
        {
            if path.is_dir() {
                for nested in walk_aux_files(&path)? {
                    aux_files.push(
                        nested
                            .strip_prefix(&processor_root)
                            .unwrap_or(&nested)
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) == Some("slaspec") {
                continue;
            }
            aux_files.push(
                path.strip_prefix(&processor_root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
        aux_files.sort();
        for spec in discover_entry_specs_for_arch(processor)? {
            let ldef = metadata.get(&spec.entry_id);
            let language_ids = ldef
                .map(|metadata| metadata.language_ids.clone())
                .unwrap_or_default();
            let language_id = if language_ids.len() == 1 {
                language_ids.first().cloned()
            } else {
                None
            };
            let endian = ldef
                .and_then(|metadata| {
                    if metadata.endians.len() == 1 {
                        metadata.endians.iter().next().cloned()
                    } else {
                        None
                    }
                })
                .or_else(|| infer_endian_from_entry_id(&spec.entry_id));
            let processor_spec = ldef.and_then(|metadata| {
                if metadata.processor_specs.len() == 1 {
                    metadata.processor_specs.iter().next().cloned()
                } else {
                    None
                }
            });
            let variant_class = variant_class_for_entry(
                &spec.entry_id,
                &ldef
                    .map(|metadata| metadata.variants.clone())
                    .unwrap_or_default(),
            );
            entries.push(GhidraLanguageManifestEntry {
                processor: spec.arch.clone(),
                entry_spec: spec.entry_spec.clone(),
                entry_id: spec.entry_id.clone(),
                language_id,
                language_ids: language_ids.clone(),
                endian,
                processor_spec,
                variant_class,
                imported_aux_files: aux_files.clone(),
                runtime_status: if is_executable_candidate_entry(&spec.arch, &spec.entry_id)? {
                    "executable_candidate".to_string()
                } else {
                    "registered_compile_only".to_string()
                },
                language_aliases: language_aliases_for(&spec.arch),
            });
        }
    }
    Ok(GhidraLanguageManifest {
        processor_count: processors.len(),
        variant_count: entries.len(),
        entries,
    })
}

fn walk_aux_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in
        fs::read_dir(root).with_context(|| format!("read nested root {}", root.display()))?
    {
        let entry = entry.with_context(|| format!("read nested entry under {}", root.display()))?;
        let path = entry.path();
        if path.is_dir() {
            files.extend(walk_aux_files(&path)?);
        } else if path.extension().and_then(|ext| ext.to_str()) != Some("slaspec") {
            files.push(path);
        }
    }
    Ok(files)
}

pub fn write_ghidra_language_manifest() -> Result<GhidraLanguageManifest> {
    let manifest = build_ghidra_language_manifest()?;
    fs::write(
        ghidra_language_manifest_path(),
        serde_json::to_string_pretty(&manifest)? + "\n",
    )
    .with_context(|| {
        format!(
            "write Ghidra language manifest {}",
            ghidra_language_manifest_path().display()
        )
    })?;
    Ok(manifest)
}

fn discover_all_entry_specs_from_manifest() -> Result<Option<Vec<EntrySpec>>> {
    let manifest_path = ghidra_language_manifest_path();
    if !rfs::exists(&manifest_path) {
        return Ok(None);
    }
    let manifest: GhidraLanguageManifest = serde_json::from_str(
        &rfs::read_to_string(&manifest_path)
            .with_context(|| format!("read manifest {}", manifest_path.display()))?,
    )
    .with_context(|| format!("parse manifest {}", manifest_path.display()))?;
    // `spec_root_for_arch` would re-read and re-parse the manifest once per
    // entry (394 times) just to canonicalise a processor name this loop already
    // holds; resolve each distinct processor once against the parsed manifest.
    let languages_root = sleigh_languages_root();
    let mut processor_roots: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in &manifest.entries {
        processor_roots
            .entry(entry.processor.clone())
            .or_insert_with(|| {
                let canonical = canonical_processor_in(&manifest.entries, &entry.processor)
                    .unwrap_or_else(|| entry.processor.clone());
                languages_root.join(canonical)
            });
    }
    let mut entries = manifest
        .entries
        .into_iter()
        .map(|entry| EntrySpec {
            arch: entry.processor.clone(),
            path: processor_roots[&entry.processor].join(&entry.entry_spec),
            entry_spec: entry.entry_spec,
            entry_id: entry.entry_id,
            language_ids: entry.language_ids,
            language_aliases: entry.language_aliases,
            processor_spec: entry.processor_spec,
        })
        .collect::<Vec<_>>();
    entries.sort_by(|lhs, rhs| {
        lhs.arch
            .cmp(&rhs.arch)
            .then_with(|| lhs.entry_spec.cmp(&rhs.entry_spec))
    });
    Ok(Some(entries))
}

pub fn discover_entry_specs_for_arch(arch: &str) -> Result<Vec<EntrySpec>> {
    let arch_root = spec_root_for_arch(arch);
    let metadata = ldefs_metadata_for_processor(&arch_root).unwrap_or_default();
    let mut entries = Vec::new();
    for path in rfs::read_dir(&arch_root)
        .with_context(|| format!("read spec arch root {}", arch_root.display()))?
    {
        let is_slaspec = path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension == "slaspec");
        if is_slaspec {
            let mut spec = entry_spec_from_path(path)?;
            spec.language_aliases = language_aliases_for(&spec.arch);
            if let Some(ldef) = metadata.get(&spec.entry_id) {
                spec.language_ids = ldef.language_ids.clone();
                if ldef.processor_specs.len() == 1 {
                    spec.processor_spec = ldef.processor_specs.iter().next().cloned();
                }
            }
            entries.push(spec);
        }
    }
    entries.sort_by(|lhs, rhs| lhs.entry_spec.cmp(&rhs.entry_spec));
    Ok(entries)
}

static ENTRY_SPECS_CACHE: OnceLock<Vec<EntrySpec>> = OnceLock::new();

/// Discovers every architecture's entry specs (manifest read + JSON parse,
/// or a full spec-tree directory walk as fallback). The manifest and spec
/// tree are static for the process's lifetime, but this is called on the
/// per-pcode-decode hot path (`RuntimeSleighFrontend::exact_entry_for_id`),
/// so cache the successful result once instead of re-reading and
/// re-parsing on every call. Errors are not cached -- exceptional and
/// expected to be rare, not hot-loop territory.
pub fn discover_all_entry_specs() -> Result<Vec<EntrySpec>> {
    Ok(runtime_entry_specs()?.to_vec())
}

/// Borrow the same process-lifetime catalog used by the owned discovery API.
pub(crate) fn runtime_entry_specs() -> Result<&'static [EntrySpec]> {
    if let Some(cached) = ENTRY_SPECS_CACHE.get() {
        return Ok(cached);
    }
    let entries = discover_all_entry_specs_uncached()?;
    Ok(ENTRY_SPECS_CACHE.get_or_init(|| entries))
}

fn discover_all_entry_specs_uncached() -> Result<Vec<EntrySpec>> {
    if let Some(entries) = discover_all_entry_specs_from_manifest()? {
        return Ok(entries);
    }
    let mut entries = Vec::new();
    for arch in read_processors_from_spec_tree()? {
        entries.extend(discover_entry_specs_for_arch(&arch)?);
    }
    Ok(entries)
}

/// Bump whenever the serialized layout of [`CompiledFrontend`] changes.
///
/// bincode has no self-description: a cache written with an older layout is
/// not rejected with an error but misread, and a misread length prefix aborts
/// the process on a multi-exabyte allocation. Folding the layout into the file
/// name means an old cache is never opened.
///
/// The runtime's frontend artifact (`runtime::frontend_artifact`) holds the
/// same bincode data and keys itself by this constant too.
pub const FRONTEND_CACHE_LAYOUT: u32 = 15;

pub fn compile_frontend_for_entry_spec(entry_spec: &Path) -> Result<CompiledFrontend> {
    let sla = discovery::require_packaged_sla_image_for_entry_spec(entry_spec)?;
    compile_frontend_with_image(
        entry_spec,
        &sla.path,
        &sla.image,
        &sleigh_build_cache_root().join("cache"),
    )
}

/// [`compile_frontend_for_entry_spec`] with the `.sla` at `sla_path` and its
/// on-disk cache in `cache_dir`.
///
/// The cache lives in one directory per user, shared by every checkout,
/// worktree and installed version that runs as that user, while the `.sla`
/// and spec files it is built from belong to one resource root each. A cache
/// file is therefore named after the content of the `.sla` it was built from
/// and records a fingerprint of every source file (see
/// [`frontend_source_key`]); it is used only when both still match.
/// Modification times decided this before and were wrong in both directions:
/// a cache written from one root's `.sla` was served for another root whose
/// `.sla` differed but was older (a checkout made earlier, an archive that
/// keeps its build time), so the lift of the other specification ran.
#[cfg(test)]
fn compile_frontend_for_entry_spec_in(
    entry_spec: &Path,
    sla_path: &Path,
    cache_dir: &Path,
) -> Result<CompiledFrontend> {
    let sla_bytes = rfs::read(sla_path)
        .with_context(|| format!("read compiled SLEIGH artifact {}", sla_path.display()))?;
    compile_frontend_with_image(entry_spec, sla_path, &sla_bytes, cache_dir)
}

/// The body of [`compile_frontend_for_entry_spec`]: the frontend for
/// `entry_spec` from the `.sla` image `sla_bytes` (already checked; cached at
/// `sla_path`, which only names it), cached in `cache_dir`.
fn compile_frontend_with_image(
    entry_spec: &Path,
    sla_path: &Path,
    sla_bytes: &[u8],
    cache_dir: &Path,
) -> Result<CompiledFrontend> {
    let entry_id = entry_id_from_path(entry_spec)?;
    let sla_key = content_fingerprint(&[sla_bytes]);
    let cache_path = cache_dir.join(format!(
        "{entry_id}.v{FRONTEND_CACHE_LAYOUT}.{sla_key:016x}.bin"
    ));

    if let Some((stored_key, compiled)) = frontend_cache::read(&cache_path) {
        if frontend_source_key(entry_spec, &compiled.include_manifest, sla_key) == Some(stored_key)
        {
            tracing::info!(
                "Loaded compiled Sleigh frontend for {} from cache",
                entry_id
            );
            return Ok(compiled);
        }
        tracing::debug!(
            "Cache invalid for {}: spec sources differ from the ones it was built from",
            entry_spec.display()
        );
    }

    // Cache miss: perform full compilation
    tracing::info!(
        "Cache miss/invalid for {}, performing full compilation",
        entry_id
    );
    let mut compiled = compile_frontend_uncached(entry_spec, |compiled| {
        apply_sla_overlay(compiled, sla_path, sla_bytes)
    })?;

    // Save to cache. Sources that changed while this compile ran give a key
    // the next reader does not reproduce, so it compiles again.
    let Some(source_key) = frontend_source_key(entry_spec, &compiled.include_manifest, sla_key)
    else {
        tracing::warn!(
            "Not caching the Sleigh frontend for {}: a spec source could not be read",
            entry_id
        );
        return Ok(compiled);
    };
    if let Err(e) = rfs::create_dir_all(cache_dir) {
        tracing::warn!("Failed to create Sleigh cache directory: {}", e);
    } else {
        match frontend_cache::write(&cache_path, source_key, &mut compiled) {
            Ok(()) => tracing::info!("Cached compiled Sleigh frontend for {}", entry_id),
            Err(e) => tracing::warn!("Failed to write Sleigh cache: {:#}", e),
        }
    }

    Ok(compiled)
}

/// What a frontend for an entry is built from, for a caller that keeps its
/// own artifact of it (the runtime's lazily decoded one): the entry id, a key
/// for its `.sla` image, and the image itself, read only when asked for.
///
/// The key needs no image: it is derived from the entry's pinned
/// element-stream digest (compiled into the binary). The image is compiled
/// from source and refused unless its stream has that digest, so the digest
/// fixes the tables exactly. A caller whose artifact is still valid never
/// compiles or reads the image.
#[derive(Clone)]
pub struct FrontendSources {
    pub entry_id: String,
    pub sla_key: u64,
    entry_spec: PathBuf,
    image: std::sync::Arc<OnceLock<std::result::Result<discovery::VerifiedSla, String>>>,
}

/// Shows the image by path and length: the bytes are megabytes.
impl std::fmt::Debug for FrontendSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let image = match self.image.get() {
            None => "unresolved".to_string(),
            Some(Ok(sla)) => format!("{} ({} bytes)", sla.path.display(), sla.image.len()),
            Some(Err(e)) => format!("error: {e}"),
        };
        f.debug_struct("FrontendSources")
            .field("entry_id", &self.entry_id)
            .field("sla_key", &format_args!("{:016x}", self.sla_key))
            .field("entry_spec", &self.entry_spec)
            .field("image", &image)
            .finish()
    }
}

impl FrontendSources {
    /// Whether [`Self::sla`] has been resolved.
    pub fn image_resolved(&self) -> bool {
        self.image.get().is_some()
    }

    /// The `.sla` image (path, bytes): read, or compiled from source, and
    /// checked against its pinned digest, on the first call. The bytes are
    /// the ones checked; the path only names them.
    pub fn sla(&self) -> Result<(&Path, &[u8])> {
        let image = self.image.get_or_init(|| {
            discovery::require_packaged_sla_image_for_entry_spec(&self.entry_spec)
                .map_err(|e| format!("{e:#}"))
        });
        match image {
            Ok(sla) => Ok((sla.path.as_path(), &sla.image[..])),
            Err(e) => Err(anyhow!("{e}")),
        }
    }
}

/// The sources [`compile_frontend_for_entry_spec`] builds `entry_spec` from,
/// with the image left unread when its key does not need it.
pub fn frontend_sources(entry_spec: &Path) -> Result<FrontendSources> {
    let entry_id = entry_id_from_path(entry_spec)?;
    let identity = discovery::sla_identity_for_entry_spec(entry_spec)?
        .ok_or_else(|| discovery::missing_compiled_sla(entry_spec))?;
    Ok(FrontendSources {
        entry_id,
        sla_key: sla_key_for_identity(&identity),
        entry_spec: entry_spec.to_path_buf(),
        image: std::sync::Arc::new(OnceLock::new()),
    })
}

/// The artifact key for an image identity: a fingerprint of its pinned
/// digest. Reads nothing.
fn sla_key_for_identity(identity: &discovery::SlaIdentity) -> u64 {
    content_fingerprint(&[b"pinned-stream", identity.digest.as_bytes()])
}

/// The frontend [`compile_frontend_for_entry_spec`] returns for `entry_spec`,
/// compiled from `sources` without reading or writing the compiler's cache.
pub fn compile_frontend_from_sources(
    entry_spec: &Path,
    sources: &FrontendSources,
) -> Result<CompiledFrontend> {
    let (sla_path, sla_bytes) = sources.sla()?;
    compile_frontend_uncached(entry_spec, |compiled| {
        apply_sla_overlay(compiled, sla_path, sla_bytes)
    })
}

/// The fingerprint of every source a frontend of `entry_spec` was built from
/// (see [`frontend_source_key`]); `None` if a source cannot be read.
pub fn frontend_source_fingerprint(
    entry_spec: &Path,
    include_manifest: &[String],
    sla_key: u64,
) -> Option<u64> {
    // An embedded spec tree verified in this process by `materialize` is fixed
    // by `fission_sleigh_specs::ID`, so warm artifact hits do not need to
    // re-read every included spec file, the language manifest, and `.ldefs`.
    let root = sleigh_specs_root();
    if fission_sleigh_specs::is_embedded_tree(&root) && entry_spec.starts_with(&root) {
        return Some(content_fingerprint(&[
            b"embedded-tree",
            fission_sleigh_specs::ID.as_bytes(),
            &sla_key.to_le_bytes(),
        ]));
    }
    frontend_source_key(entry_spec, include_manifest, sla_key)
}

/// A fingerprint of everything a cached frontend was compiled from: the
/// `.sla` (by its content key), the entry spec and each file it includes,
/// in the order the compile recorded them, and the processor spec (`.pspec`)
/// the compile reads its default context from, chosen through the processor's
/// `.ldefs`. Those are all the files lowering reads (`.cspec` is not one); the
/// `.ldefs` contributes only that choice, which the `.pspec`'s path records.
/// `None` if one cannot be read.
fn frontend_source_key(
    entry_spec: &Path,
    include_manifest: &[String],
    sla_key: u64,
) -> Option<u64> {
    // The same lookup the compile uses (`processor_spec_for_entry_spec`, by
    // way of the processor's `.ldefs`), so the key covers the file it read.
    let processor_spec = processor_spec_for_entry_spec(entry_spec).ok()?;
    frontend_source_key_with(
        entry_spec,
        include_manifest,
        sla_key,
        processor_spec.as_deref(),
    )
}

/// [`frontend_source_key`] with the processor spec given.
fn frontend_source_key_with(
    entry_spec: &Path,
    include_manifest: &[String],
    sla_key: u64,
    processor_spec: Option<&Path>,
) -> Option<u64> {
    let spec_dir = entry_spec.parent()?;
    let mut hasher = ContentHasher::new();
    hasher.update(&sla_key.to_le_bytes());
    hasher.update(&rfs::read(entry_spec).ok()?);
    for include_file in include_manifest {
        let path_part = match include_file.rsplit_once('@') {
            Some((path, _depth)) => path,
            None => include_file.as_str(),
        };
        hasher.update(include_file.as_bytes());
        hasher.update(&rfs::read(spec_dir.join(path_part)).ok()?);
    }
    match processor_spec {
        Some(pspec) => {
            // Relative to the entry's directory, as the includes are, so the
            // same sources in another checkout share the key.
            let path = pspec.strip_prefix(spec_dir).unwrap_or(pspec);
            hasher.update(b"pspec");
            hasher.update(path.as_os_str().as_encoded_bytes());
            hasher.update(&rfs::read(pspec).ok()?);
        }
        None => hasher.update(b"no pspec"),
    }
    Some(hasher.finish())
}

struct ContentHasher {
    state: u64,
}

impl ContentHasher {
    const K: u64 = 0x9e37_79b9_7f4a_7c15;

    fn new() -> Self {
        Self {
            state: 0x5149_5f53_4c45_4947, // "QI_SLEIG"
        }
    }

    fn mix(&mut self, word: u64) {
        self.state = (self.state.rotate_left(23) ^ word).wrapping_mul(Self::K);
    }

    fn update(&mut self, part: &[u8]) {
        self.mix(part.len() as u64);
        let mut words = part.chunks_exact(8);
        for word in &mut words {
            self.mix(u64::from_le_bytes(word.try_into().expect("8-byte chunk")));
        }
        let mut tail = [0u8; 8];
        let rest = words.remainder();
        tail[..rest.len()].copy_from_slice(rest);
        self.mix(u64::from_le_bytes(tail));
    }

    fn finish(self) -> u64 {
        // Final avalanche (murmur3 fmix64).
        let mut h = self.state;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        h ^ (h >> 33)
    }
}

/// A 64-bit content fingerprint (not cryptographic): every byte and every
/// part boundary changes it.
pub fn content_fingerprint(parts: &[&[u8]]) -> u64 {
    let mut hasher = ContentHasher::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finish()
}

/// The `.pspec` an entry spec uses, resolved through the `.ldefs` metadata.
///
/// Public because the `.sla`-only default-context path needs the same
/// resolution: an entry id like `ARM8m_le` has no `ARM8m_le.pspec` beside it --
/// its processor spec is `ARMCortex.pspec` -- so the naive
/// `entry_spec.with_extension("pspec")` fallback silently finds nothing and
/// yields an all-zero default context.
pub fn processor_spec_for_entry_spec(entry_spec: &Path) -> Result<Option<PathBuf>> {
    let arch = infer_arch_from_entry_spec(entry_spec)?;
    let entry_id = entry_id_from_path(entry_spec)?;
    let arch_root = spec_root_for_arch(&arch);
    let metadata = ldefs_metadata_for_processor(&arch_root)?;
    let processor_spec = metadata
        .get(&entry_id)
        .and_then(|metadata| {
            if metadata.processor_specs.len() == 1 {
                metadata.processor_specs.iter().next().cloned()
            } else {
                None
            }
        })
        .map(|name| arch_root.join(name));
    Ok(processor_spec.or_else(|| {
        let sibling = entry_spec.with_extension("pspec");
        rfs::exists(&sibling).then_some(sibling)
    }))
}

/// The `.pspec` that `.ldefs` gives the language `language_id` of `entry_spec`,
/// where `entry_spec` is the entry that language is compiled from.
///
/// Distinct from [`processor_spec_for_entry_spec`]: languages that share one
/// `.slaspec` (x86 32-bit, 16-bit protected, Real Mode) have several
/// processor specs and an entry has none of its own to name, so the entry's
/// lookup falls back to the file beside the `.slaspec`.
pub fn processor_spec_for_language_id(
    entry_spec: &Path,
    language_id: &str,
) -> Result<Option<PathBuf>> {
    let arch = infer_arch_from_entry_spec(entry_spec)?;
    let entry_id = entry_id_from_path(entry_spec)?;
    let arch_root = spec_root_for_arch(&arch);
    for path in rfs::read_dir(&arch_root)
        .with_context(|| format!("read processor root {}", arch_root.display()))?
    {
        let is_ldefs = !is_hidden_or_appledouble_path(&path)
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "ldefs");
        if !is_ldefs {
            continue;
        }
        let contents = rfs::read_to_string(&path)
            .with_context(|| format!("read ldefs file {}", path.display()))?;
        for attrs in parse_ldefs_language_attrs(&contents, "language") {
            let compiled_from_entry = attrs
                .get("slafile")
                .and_then(|slafile| Path::new(slafile).file_stem())
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| stem == entry_id);
            let is_language = attrs
                .get("id")
                .is_some_and(|id| id.eq_ignore_ascii_case(language_id));
            if compiled_from_entry && is_language {
                return Ok(attrs.get("processorspec").map(|name| arch_root.join(name)));
            }
        }
    }
    Ok(None)
}

/// Build `entry_spec`'s frontend from its `.slaspec` alone, for tests: Fission's
/// SLEIGH compiler (`fission-slacomp`) compiles the spec to its packed element
/// stream in memory, and that stream is lowered as a `.sla` image would be. No
/// `.sla` is read or checked against `compiled.sha256`, and the per-user cache
/// is neither read nor written.
///
/// The independent side of the frontend-equality tests: production goes
/// through [`compile_frontend_for_entry_spec`], whose image is compiled from
/// the same source and checked against the pinned digest (ADR 0022).
#[cfg(test)]
pub(crate) fn compile_frontend_for_entry_spec_from_source(
    entry_spec: &Path,
) -> Result<CompiledFrontend> {
    compile_frontend_uncached(entry_spec, |compiled| {
        let stream = fission_slacomp::compile_slaspec_stream_with_reader(
            entry_spec,
            Some(|path| rfs::read(path)),
        )
        .map_err(|e| anyhow::anyhow!("compile SLEIGH spec: {e}"))?;
        let library = sla::load_construct_templates_from_sla_stream(entry_spec, stream)
            .with_context(|| {
                format!("decode compiled SLEIGH stream of {}", entry_spec.display())
            })?;
        ir::build_frontend_from_sla_native_model(compiled, &library)
            .with_context(|| format!("lower compiled SLEIGH stream of {}", entry_spec.display()))?;
        Ok(())
    })
}

/// Lower `entry_spec`'s metadata, then let `overlay` fill the executable
/// tables from a compiled SLEIGH model. No cache is involved.
fn compile_frontend_uncached(
    entry_spec: &Path,
    overlay: impl FnOnce(&mut CompiledFrontend) -> Result<()>,
) -> Result<CompiledFrontend> {
    let arch = infer_arch_from_entry_spec(entry_spec)?;
    let expanded = preprocessor::expand_entry_spec(entry_spec)
        .with_context(|| format!("expand entry spec {}", entry_spec.display()))?;
    let ast_result = ast::parse_expanded_spec(&expanded);
    let processor_spec = processor_spec_for_entry_spec(entry_spec)?;
    let mut compiled = ir::compile_frontend(
        &arch,
        &expanded,
        ast_result,
        entry_spec,
        processor_spec.as_deref(),
    )
    .with_context(|| format!("compile frontend {}", entry_spec.display()))?;
    overlay(&mut compiled)?;
    // The overlay moved the context fields to the `.sla`'s packed positions,
    // which differ from the source's where a language leaves a gap (MIPS), so
    // the `.pspec` values placed by the source's positions are stale.
    let pspec = processor_spec.unwrap_or_else(|| entry_spec.with_extension("pspec"));
    let context = ir::default_context_from_layout_and_pspec(
        entry_spec,
        &pspec,
        &compiled.language_layout.context_fields,
    )?;
    compiled.default_context = context.context();
    compiled.default_context_known_mask = context.mask();
    Ok(compiled)
}

/// Lower the checked-in `.sla` onto `compiled`, from the bytes the cache key
/// was computed from, so the key always describes the file that was used.
fn apply_sla_overlay(
    compiled: &mut CompiledFrontend,
    sla_path: &Path,
    sla_bytes: &[u8],
) -> Result<()> {
    let library = sla::load_construct_templates_from_sla_bytes(sla_path, sla_bytes)
        .with_context(|| format!("decode compiled SLEIGH artifact {}", sla_path.display()))?;
    ir::build_frontend_from_sla_native_model(compiled, &library)
        .with_context(|| format!("lower compiled SLEIGH artifact {}", sla_path.display()))?;
    Ok(())
}

pub fn compile_frontends_for_arch(arch: &str) -> Result<Vec<CompiledFrontend>> {
    discover_entry_specs_for_arch(arch)?
        .into_iter()
        .map(|entry| compile_frontend_for_entry_spec(&entry.path))
        .collect()
}

pub fn render_generated_artifacts_for_entry_spec(
    compiled: &CompiledFrontend,
) -> Result<GeneratedArtifactSet> {
    codegen::render_generated_artifacts(compiled)
}

pub fn write_generated_artifacts_for_entry_spec(
    entry_spec: &Path,
    output_root: &Path,
) -> Result<GeneratedArtifactSet> {
    let compiled = compile_frontend_for_entry_spec(entry_spec)?;
    let artifacts = render_generated_artifacts_for_entry_spec(&compiled)?;
    let entry_output_root = generated_output_root_for_entry_spec(entry_spec, output_root)?;
    codegen::write_generated_artifacts(&entry_output_root, &artifacts)?;
    Ok(artifacts)
}

pub fn write_all_generated_artifacts(output_root: &Path) -> Result<FrontendCompileManifest> {
    if output_root.exists() {
        fs::remove_dir_all(output_root)
            .with_context(|| format!("clear generated root {}", output_root.display()))?;
    }
    fs::create_dir_all(output_root)
        .with_context(|| format!("create generated root {}", output_root.display()))?;

    let mut report_entries = Vec::new();
    let mut failure_messages = Vec::new();
    for entry in discover_all_entry_specs()? {
        let arch_output_root = output_root.join(&entry.arch);
        write_arch_generated_readme(&entry.arch, &arch_output_root)?;
        let entry_output_root = generated_output_root_for_entry_spec(&entry.path, output_root)?;
        match compile_frontend_for_entry_spec(&entry.path) {
            Ok(compiled) => {
                let artifacts = render_generated_artifacts_for_entry_spec(&compiled)?;
                codegen::write_generated_artifacts(&entry_output_root, &artifacts)?;
                report_entries.push(FrontendCompileReportEntry {
                    processor: entry.arch.clone(),
                    arch: entry.arch,
                    entry_spec: entry.entry_spec,
                    entry_id: entry.entry_id,
                    generated_path: entry_output_root
                        .strip_prefix(output_root)
                        .unwrap_or(&entry_output_root)
                        .to_string_lossy()
                        .replace('\\', "/"),
                    constructor_count: compiled.constructors.len(),
                    pcodeop_count: compiled.pcode_ops.len(),
                    include_count: compiled.include_manifest.len(),
                    runtime_ready: compiled.subtables.values().any(|subtable| {
                        subtable
                            .constructors
                            .expect_built()
                            .iter()
                            .any(|c| c.runtime_ready)
                    }),
                    decision_node_count: compiled
                        .subtables
                        .values()
                        .map(|s| s.decision_tree.decision_node_count)
                        .sum(),
                    constructor_template_count: compiled
                        .subtables
                        .values()
                        .map(|s| s.constructors.len())
                        .sum(),
                    unsupported_template_count: compiled
                        .subtables
                        .values()
                        .flat_map(|s| s.constructors.expect_built())
                        .filter(|constructor| !constructor.runtime_ready)
                        .count(),
                    compile_status: "ok".to_string(),
                });
            }
            Err(error) => {
                failure_messages.push(format!("{} {}: {error:#}", entry.arch, entry.entry_spec));
                report_entries.push(FrontendCompileReportEntry {
                    processor: entry.arch.clone(),
                    arch: entry.arch,
                    entry_spec: entry.entry_spec,
                    entry_id: entry.entry_id,
                    generated_path: entry_output_root
                        .strip_prefix(output_root)
                        .unwrap_or(&entry_output_root)
                        .to_string_lossy()
                        .replace('\\', "/"),
                    constructor_count: 0,
                    pcodeop_count: 0,
                    include_count: 0,
                    runtime_ready: false,
                    decision_node_count: 0,
                    constructor_template_count: 0,
                    unsupported_template_count: 0,
                    compile_status: format!("unsupported_syntax_family: {error:#}"),
                });
            }
        }
    }
    let manifest = FrontendCompileManifest {
        variant_count: report_entries.len(),
        entries: report_entries,
    };
    fs::write(
        output_root.join("compiler_manifest.json"),
        render_compiler_manifest(&manifest),
    )
    .with_context(|| {
        format!(
            "write generated compiler manifest {}",
            output_root.join("compiler_manifest.json").display()
        )
    })?;
    if !failure_messages.is_empty() {
        return Err(anyhow!(
            "failed to compile {} variants; see compiler_manifest.json for typed status\n{}",
            failure_messages.len(),
            failure_messages.join("\n")
        ));
    }
    Ok(manifest)
}

fn write_arch_generated_readme(arch: &str, arch_output_root: &Path) -> Result<()> {
    fs::create_dir_all(arch_output_root)
        .with_context(|| format!("create generated arch root {}", arch_output_root.display()))?;
    fs::write(
        arch_output_root.join("README.md"),
        format!(
            "# generated {arch} Sleigh front-ends\n\n\
             This directory is generated by `cargo run -p fission-sleigh --example generate_sleigh_frontends`.\n\n\
             Each child directory corresponds to one checked-in `.slaspec` entry variant for `{arch}`.\n\
             Generated artifacts are compiler-only products and are not the canonical runtime decoder path yet.\n"
        ),
    )
    .with_context(|| {
        format!(
            "write generated arch README {}",
            arch_output_root.join("README.md").display()
        )
    })
}

pub fn render_compiler_manifest(manifest: &FrontendCompileManifest) -> String {
    serde_json::to_string_pretty(manifest).expect("serialize compiler manifest") + "\n"
}

pub fn x86_64_entry_spec_path() -> PathBuf {
    spec_root_for_arch(X86_ARCH_DIR).join(X86_64_ENTRY_SPEC)
}

pub fn compile_x86_64_frontend() -> Result<CompiledFrontend> {
    compile_frontend_for_entry_spec(&x86_64_entry_spec_path())
}

pub fn render_x86_64_generated_artifacts(
    compiled: &CompiledFrontend,
) -> Result<GeneratedArtifactSet> {
    render_generated_artifacts_for_entry_spec(compiled)
}

pub fn write_x86_64_generated_artifacts(output_root: &Path) -> Result<GeneratedArtifactSet> {
    let entry_spec = x86_64_entry_spec_path();
    let root = if output_root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "x86-64")
    {
        output_root.to_path_buf()
    } else {
        output_root.join("x86-64")
    };
    write_generated_artifacts_for_entry_spec(&entry_spec, &root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Editing only an entry's `.pspec` in a copied spec tree invalidates
    /// its cached frontend: the next compile from the warm cache has the new
    /// default context, the same one an empty cache gives. Without the
    /// `.pspec` in the key the warm cache returned the old one.
    ///
    /// Points the process's spec root at the copy (`FISSION_SLEIGH_SPEC_DIR`):
    /// nextest runs each test in its own process.
    #[test]
    fn editing_only_the_pspec_invalidates_a_cached_frontend() {
        fn copy_tree(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for entry in fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let target = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_tree(&entry.path(), &target);
                } else {
                    fs::copy(entry.path(), &target).unwrap();
                }
            }
        }
        let scratch =
            std::env::temp_dir().join(format!("fission-pspec-edit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&scratch);
        let original = sleigh_specs_root();
        let copy = scratch.join("specs");
        // The source and the top-level manifests (`compiled.sha256` pins the
        // `.sla` that is compiled from the copy); not the unpack marker, so
        // the copy is keyed as a tree of its own.
        copy_tree(
            &original.join("languages/AARCH64"),
            &copy.join("languages/AARCH64"),
        );
        for file in fs::read_dir(&original).unwrap() {
            let file = file.unwrap();
            let hidden = file.file_name().to_string_lossy().starts_with('.');
            if file.file_type().unwrap().is_file() && !hidden {
                fs::copy(file.path(), copy.join(file.file_name())).unwrap();
            }
        }
        std::env::set_var("FISSION_SLEIGH_SPEC_DIR", &copy);
        // The `.sla` compiled from the copy goes to scratch, not the user's cache.
        std::env::set_var("FISSION_SLEIGH_CACHE_DIR", scratch.join("sla-cache"));

        let spec = spec_root_for_arch("AARCH64").join("AARCH64.slaspec");
        assert!(spec.starts_with(&copy), "{}", spec.display());
        let sla = discovery::require_packaged_sla_for_entry_spec(&spec).unwrap();
        let cache = scratch.join("cache");
        let compile = |cache: &Path| {
            compile_frontend_for_entry_spec_in(&spec, &sla, cache)
                .unwrap()
                .default_context
        };
        let before = compile(&cache);

        let pspec = processor_spec_for_entry_spec(&spec).unwrap().unwrap();
        assert!(pspec.starts_with(&copy), "{}", pspec.display());
        let text = fs::read_to_string(&pspec).unwrap();
        let edited = text.replacen(
            r#"<set name="ShowPAC" val="0""#,
            r#"<set name="ShowPAC" val="1""#,
            1,
        );
        assert_ne!(edited, text, "the fixture still sets ShowPAC to 0");
        fs::write(&pspec, edited).unwrap();

        let warm = compile(&cache);
        let fresh = compile(&scratch.join("empty-cache"));
        std::env::remove_var("FISSION_SLEIGH_SPEC_DIR");
        std::env::remove_var("FISSION_SLEIGH_CACHE_DIR");
        let _ = fs::remove_dir_all(&scratch);
        assert_ne!(fresh, before, "the edit changes the default context");
        assert_eq!(
            warm, fresh,
            "a warm cache must not keep the old default context"
        );
    }

    /// The processor spec is part of a cached frontend's source key: the
    /// compile reads its default context from it, so an edit to it alone
    /// must not leave a cache valid.
    #[test]
    fn the_frontend_source_key_covers_the_processor_spec() {
        let dir = std::env::temp_dir().join(format!("fission-pspec-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let entry = dir.join("toy.slaspec");
        let include = dir.join("toy.sinc");
        let pspec = dir.join("toy.pspec");
        fs::write(&entry, "@include \"toy.sinc\"\n").unwrap();
        fs::write(&include, "define endian=little;\n").unwrap();
        fs::write(&pspec, r#"<set name="ShowPAC" val="0"/>"#).unwrap();
        let includes = vec!["toy.sinc".to_string()];

        let key = |pspec: Option<&Path>| frontend_source_key_with(&entry, &includes, 7, pspec);
        let before = key(Some(&pspec)).unwrap();
        assert_eq!(key(Some(&pspec)), Some(before), "the key is deterministic");
        assert_ne!(key(None), Some(before), "with and without a pspec differ");

        fs::write(&pspec, r#"<set name="ShowPAC" val="1"/>"#).unwrap();
        assert_ne!(
            key(Some(&pspec)),
            Some(before),
            "a pspec edit changes the key"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Shards of [`frontend_parity_shard`]: the whole check is about 230
    /// CPU-seconds over 381 entries, past nextest's 120 s limit for one test on
    /// a loaded runner, so it runs as this many tests of about 30 CPU-seconds.
    const FRONTEND_PARITY_SHARDS: usize = 8;

    /// Every compiled entry, in the `shard`-th of [`FRONTEND_PARITY_SHARDS`]
    /// interleaved slices: the frontend built from its `.sla` image (as
    /// production resolves it, compiled from source and checked against
    /// `compiled.sha256`) is discovered under its own arch and entry name, has
    /// an executable constructor inventory, and equals the one built from
    /// Fission's in-memory compile of the `.slaspec`. Both sides skip the
    /// per-user frontend cache.
    fn frontend_parity_shard(shard: usize) {
        let entries = compiled_language_entries().expect("compiled entries");
        assert!(
            entries.len() > 100,
            "only {} compiled entries",
            entries.len()
        );
        let discovered: BTreeMap<(String, String), EntrySpec> = discover_all_entry_specs()
            .expect("discover entry specs")
            .into_iter()
            .filter_map(|spec| {
                let stem = spec.path.file_stem()?.to_str()?.to_owned();
                Some(((spec.arch.clone(), stem), spec))
            })
            .collect();
        let entries: Vec<_> = entries
            .into_iter()
            .enumerate()
            .filter(|(i, _)| i % FRONTEND_PARITY_SHARDS == shard)
            .map(|(_, entry)| entry)
            .collect();

        // One thread: nextest already runs as many tests as the runner has
        // cores, and a shard that spawned more starved the others.
        let mut failures = Vec::new();
        for (arch, id) in &entries {
            let entry = format!("{arch}/{id}");
            let outcome = (|| -> Result<Option<String>> {
                let spec = discovered
                    .get(&(arch.clone(), id.clone()))
                    .ok_or_else(|| anyhow!("compiled but not discovered"))?;
                let slaspec = &spec.path;
                let sla = sla_image_for_language(arch, id)?;
                let from_sla = compile_frontend_uncached(slaspec, |compiled| {
                    apply_sla_overlay(compiled, &sla.path, &sla.image)
                })?;
                if from_sla.arch != spec.arch || from_sla.entry_spec != spec.entry_spec {
                    return Ok(Some(format!(
                        "compiled as {}/{}, discovered as {}/{}",
                        from_sla.arch, from_sla.entry_spec, spec.arch, spec.entry_spec
                    )));
                }
                if !from_sla
                    .subtables
                    .values()
                    .any(|subtable| !subtable.constructors.is_empty())
                {
                    return Ok(Some("no executable constructor inventory".to_owned()));
                }
                let from_source = compile_frontend_for_entry_spec_from_source(slaspec)?;
                Ok((from_sla != from_source).then(|| {
                    format!(
                        "frontends differ ({} vs {} subtables)",
                        from_sla.subtables.len(),
                        from_source.subtables.len()
                    )
                }))
            })();
            let failure = match outcome {
                Ok(None) => None,
                Ok(Some(diff)) => Some(format!("{entry}: {diff}")),
                Err(e) => Some(format!("{entry}: {e:#}")),
            };
            if let Some(failure) = failure {
                failures.push(failure);
            }
        }
        failures.sort();
        assert!(
            failures.is_empty(),
            "{} of {} entries in shard {shard} differ:\n{}",
            failures.len(),
            entries.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn frontend_parity_shard_0() {
        frontend_parity_shard(0);
    }
    #[test]
    fn frontend_parity_shard_1() {
        frontend_parity_shard(1);
    }
    #[test]
    fn frontend_parity_shard_2() {
        frontend_parity_shard(2);
    }
    #[test]
    fn frontend_parity_shard_3() {
        frontend_parity_shard(3);
    }
    #[test]
    fn frontend_parity_shard_4() {
        frontend_parity_shard(4);
    }
    #[test]
    fn frontend_parity_shard_5() {
        frontend_parity_shard(5);
    }
    #[test]
    fn frontend_parity_shard_6() {
        frontend_parity_shard(6);
    }
    #[test]
    fn frontend_parity_shard_7() {
        frontend_parity_shard(7);
    }

    #[test]
    fn x86_64_entry_spec_exists_under_arch_tree() {
        let path = x86_64_entry_spec_path();
        assert!(path.ends_with("languages/x86/x86-64.slaspec"));
        assert!(
            path.exists(),
            "expected x86-64 entry spec at {}",
            path.display()
        );
    }

    #[test]
    fn infer_arch_from_entry_spec_uses_arch_subdirectory() {
        let path = x86_64_entry_spec_path();
        let arch = infer_arch_from_entry_spec(&path).expect("infer arch");
        assert_eq!(arch, "x86");
    }

    #[test]
    fn hidden_or_appledouble_paths_are_skipped() {
        assert!(is_hidden_or_appledouble_path(Path::new(".hidden")));
        assert!(is_hidden_or_appledouble_path(Path::new("._x86.ldefs")));
        assert!(!is_hidden_or_appledouble_path(Path::new("x86.ldefs")));
    }

    /// The frontend cache is shared by every checkout and installed version
    /// of one user, so a cache built from one `.sla` must not be served for a
    /// different one -- even when the other file is older than the cache,
    /// which is what a checkout made earlier or an unpacked release archive
    /// looks like. 6502 and 65C02 share the 6502 entry spec and differ in
    /// their `.sla`.
    #[test]
    fn frontend_cache_is_not_served_for_a_different_sla() {
        let entries = runtime_entry_specs().expect("runtime catalog");
        let entry = |id: &str| {
            entries
                .iter()
                .find(|entry| entry.entry_id == id)
                .unwrap_or_else(|| panic!("no {id} entry"))
                .path
                .clone()
        };
        let spec_6502 = entry("6502");
        let sla_6502 = discovery::require_packaged_sla_for_entry_spec(&spec_6502).unwrap();
        let sla_65c02 = discovery::require_packaged_sla_for_entry_spec(&entry("65c02")).unwrap();
        assert_ne!(fs::read(&sla_6502).unwrap(), fs::read(&sla_65c02).unwrap());

        let dir = fission_util::tempdir::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let root_a = dir.path().join("a");
        let root_b = dir.path().join("b");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();
        // Two resource roots for the same entry, with different `.sla`.
        let a = root_a.join("6502.sla");
        let b = root_b.join("6502.sla");
        fs::copy(&sla_6502, &a).unwrap();
        fs::copy(&sla_65c02, &b).unwrap();
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for path in [&a, &b] {
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(hour_ago)
                .unwrap();
        }

        let uncached_b = compile_frontend_for_entry_spec_in(&spec_6502, &b, &dir.path().join("x"))
            .expect("compile from b");
        let from_a = compile_frontend_for_entry_spec_in(&spec_6502, &a, &cache).expect("a");
        assert!(
            from_a != uncached_b,
            "the two .sla must give different frontends"
        );

        // `b` is older than the cache `a` just wrote; it is still `b` that runs.
        let from_b = compile_frontend_for_entry_spec_in(&spec_6502, &b, &cache).expect("b");
        assert!(
            from_b == uncached_b,
            "a frontend cached from another .sla was served"
        );
        // And each root keeps hitting its own cache afterwards.
        assert!(compile_frontend_for_entry_spec_in(&spec_6502, &a, &cache).unwrap() == from_a);
        assert!(compile_frontend_for_entry_spec_in(&spec_6502, &b, &cache).unwrap() == from_b);
    }

    #[test]
    fn content_fingerprint_sees_every_byte_and_part_boundary() {
        let base = content_fingerprint(&[b"abcdefghij", b"k"]);
        assert_eq!(base, content_fingerprint(&[b"abcdefghij", b"k"]));
        assert_ne!(base, content_fingerprint(&[b"abcdefghij", b"l"]));
        assert_ne!(base, content_fingerprint(&[b"abcdefghi", b"jk"]));
        assert_ne!(base, content_fingerprint(&[b"abcdefghijk"]));
        assert_ne!(
            content_fingerprint(&[b"abc"]),
            content_fingerprint(&[b"abc\0"])
        );
        let mut bytes = vec![0u8; 4096];
        let original = content_fingerprint(&[&bytes]);
        for index in [0, 7, 8, 4095] {
            bytes[index] ^= 1;
            assert_ne!(original, content_fingerprint(&[&bytes]), "byte {index}");
            bytes[index] ^= 1;
        }
    }

    #[test]
    fn compile_frontend_for_entry_spec_collects_inventory() {
        let compiled =
            compile_frontend_for_entry_spec(&x86_64_entry_spec_path()).expect("compile frontend");
        assert_eq!(compiled.arch, "x86");
        assert_eq!(compiled.entry_spec, "x86-64.slaspec");
        assert!(compiled.include_manifest.len() >= 3);
        assert!(compiled
            .subtables
            .values()
            .any(|subtable| !subtable.constructors.is_empty()));
        assert!(!compiled.construct_templates.is_empty());
        assert!(!compiled.definitions.is_empty());
        assert!(!compiled.pattern_nodes.is_empty());
    }

    /// The catalog resolves each processor root once from the parsed manifest;
    /// `spec_root_for_arch` re-reads the manifest per call. Both must agree.
    #[test]
    fn catalog_paths_match_per_entry_spec_root_resolution() {
        let entries = runtime_entry_specs().expect("runtime catalog");
        assert!(!entries.is_empty());
        for entry in entries {
            assert_eq!(
                entry.path,
                spec_root_for_arch(&entry.arch).join(&entry.entry_spec),
                "entry {}",
                entry.entry_id
            );
        }
    }

    #[test]
    fn discovers_all_checked_in_entry_specs_in_stable_order() {
        let entries = discover_all_entry_specs().expect("discover all entry specs");
        assert_eq!(entries.len(), 394);
        assert_eq!(
            entries.first().map(|entry| entry.entry_spec.as_str()),
            Some("2650.slaspec")
        );
        assert_eq!(
            entries.get(1).map(|entry| entry.entry_spec.as_str()),
            Some("4004.slaspec")
        );
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.arch == "PowerPC")
                .count(),
            18
        );
    }

    #[test]
    fn runtime_entry_catalog_is_shared_and_owned_discovery_is_independent() {
        let first = runtime_entry_specs().expect("runtime catalog");
        let second = runtime_entry_specs().expect("repeat runtime catalog");
        assert!(std::ptr::eq(first.as_ptr(), second.as_ptr()));
        let mut owned = discover_all_entry_specs().expect("owned catalog");
        assert_eq!(owned.as_slice(), first);
        owned[0].entry_id.push_str("_modified");
        owned.clear();
        assert_eq!(runtime_entry_specs().expect("unchanged catalog"), first);
        assert_eq!(
            discover_all_entry_specs()
                .expect("new owned catalog")
                .as_slice(),
            first
        );
    }

    #[test]
    fn ghidra_language_manifest_covers_all_checked_in_variants() {
        let manifest = build_ghidra_language_manifest().expect("build ghidra language manifest");
        assert_eq!(manifest.processor_count, 177);
        assert_eq!(manifest.variant_count, 394);
        let x86_64 = manifest
            .entries
            .iter()
            .find(|entry| entry.processor == "x86" && entry.entry_id == "x86-64")
            .expect("x86-64 manifest entry");
        assert_eq!(x86_64.runtime_status, "executable_candidate");
        assert!(x86_64
            .language_ids
            .iter()
            .any(|id| id == "x86:LE:64:default"));
        let aarch64 = manifest
            .entries
            .iter()
            .find(|entry| entry.entry_id == "AARCH64")
            .expect("AARCH64 manifest entry");
        assert_eq!(aarch64.runtime_status, "executable_candidate");
        let arm7_le = manifest
            .entries
            .iter()
            .find(|entry| entry.entry_id == "ARM7_le")
            .expect("ARM7_le manifest entry");
        assert_eq!(arm7_le.runtime_status, "executable_candidate");
        let riscv = manifest
            .entries
            .iter()
            .find(|entry| entry.entry_id == "riscv.lp64d")
            .expect("riscv.lp64d manifest entry");
        assert_eq!(riscv.runtime_status, "executable_candidate");
        let imported = manifest
            .entries
            .iter()
            .find(|entry| entry.processor == "C7x" && entry.entry_id == "c7120")
            .expect("imported C7x c7120 manifest entry");
        assert_eq!(imported.runtime_status, "executable_candidate");
    }

    #[test]
    fn runtime_status_checked_in_manifest_matches_policy_allowlist() {
        let manifest: GhidraLanguageManifest =
            serde_json::from_str(&fs::read_to_string(ghidra_language_manifest_path()).unwrap())
                .expect("parse checked-in manifest");
        for entry in manifest.entries {
            assert_eq!(
                policy::runtime_status_for_entry(&entry.processor, &entry.entry_id)
                    .expect("runtime status"),
                entry.runtime_status,
                "{} runtime_status must match policy allowlist",
                entry.entry_id
            );
        }
    }

    #[test]
    fn language_manifest_rejects_legacy_compatibility_aliases_field() {
        let payload = r#"{
            "processor_count": 1,
            "variant_count": 1,
            "entries": [{
                "processor": "x86",
                "entry_spec": "x86-64.slaspec",
                "entry_id": "x86-64",
                "language_id": "x86:LE:64:default",
                "language_ids": [],
                "endian": "little",
                "processor_spec": "x86-64.pspec",
                "variant_class": "default",
                "imported_aux_files": [],
                "runtime_status": "executable_candidate",
                "compatibility_aliases": ["x86:LE:64:default"]
            }]
        }"#;

        serde_json::from_str::<GhidraLanguageManifest>(payload)
            .expect_err("legacy compatibility_aliases must not be accepted");
    }

    #[test]
    fn compile_frontend_requires_a_compiled_form() {
        let entry_spec = spec_root_for_arch("Toy").join("toy_le.slaspec");
        let err = compile_frontend_for_entry_spec(&entry_spec)
            .expect_err("Toy slaspecs have no pinned compiled form");
        assert!(
            err.to_string().contains("missing compiled .sla"),
            "unexpected error: {err:#}"
        );
    }

    /// The runtime artifact's key for a pinned entry comes from the digest
    /// alone: building `FrontendSources` neither reads nor compiles the
    /// image, and the key is the domain-tagged fingerprint of the digest.
    #[test]
    fn frontend_sources_key_a_pinned_entry_by_its_digest_without_the_image() {
        let spec = sleigh_languages_root().join("x86").join("x86-64.slaspec");
        let digests = fission_sleigh_specs::parse_digest_manifest(
            &fs::read_to_string(sleigh_specs_root().join("compiled.sha256")).unwrap(),
        )
        .unwrap();
        let digest = &digests["x86/x86-64"];
        let sources = frontend_sources(&spec).expect("sources");
        assert!(!sources.image_resolved(), "the image was resolved eagerly");
        assert!(format!("{sources:?}").contains("unresolved"));
        assert_eq!(
            sources.sla_key,
            content_fingerprint(&[b"pinned-stream", digest.as_bytes()])
        );
        // Asking for the image compiles (or reuses) the verified one.
        let (path, bytes) = sources.sla().expect("image");
        assert!(path.is_file());
        let shown = format!("{sources:?}");
        assert!(
            shown.contains(&format!("({} bytes)", bytes.len())) && shown.len() < 1024,
            "Debug must name the image, not print it: {} chars",
            shown.len()
        );
        let stream = sla::inflate_sla_image(bytes).unwrap();
        assert_eq!(
            fission_util::hex::to_hex(&fission_util::sha256::sha256(&stream)),
            *digest
        );
    }

    /// An entry is keyed by its pinned digest alone: the key reads no image,
    /// and another digest is another key.
    #[test]
    fn a_pin_is_keyed_by_its_digest() {
        let digest = "ab".repeat(32);
        let key = sla_key_for_identity(&discovery::SlaIdentity {
            digest: digest.clone(),
        });
        assert_eq!(
            key,
            content_fingerprint(&[b"pinned-stream", digest.as_bytes()])
        );
        assert_ne!(
            key,
            sla_key_for_identity(&discovery::SlaIdentity {
                digest: "cd".repeat(32)
            })
        );
    }

    /// Production resolves x86-64's `.sla` by compiling the embedded source,
    /// and the image it gets is the one `compiled.sha256` pins.
    #[test]
    fn x86_64_sla_is_compiled_from_source_and_matches_its_pinned_digest() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let source = fs::read_to_string(manifest_dir.join("src/compiler/discovery.rs"))
            .expect("read discovery module");
        let processor_specific_path = ["Ghidra", "/", "Processors", "/", "x86"].concat();
        assert!(
            !source.contains(&processor_specific_path),
            "discovery module must not construct processor-specific Ghidra install paths"
        );
        let sla = sla_for_language("x86", "x86-64").expect("x86-64 .sla");
        let stream = sla::inflate_sla_image(&fs::read(&sla).unwrap()).unwrap();
        let digests = fission_sleigh_specs::parse_digest_manifest(
            &fs::read_to_string(sleigh_specs_root().join("compiled.sha256")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            fission_util::hex::to_hex(&fission_util::sha256::sha256(&stream)),
            digests["x86/x86-64"]
        );
    }

    #[test]
    #[ignore = "manual developer smoke: regenerates aarch64 generated artifacts"]
    fn force_regenerate_aarch64() {
        let aarch64_spec = spec_root_for_arch("AARCH64").join("AARCH64.slaspec");
        println!("Compiling spec: {}", aarch64_spec.display());
        let compiled = compile_frontend_for_entry_spec(&aarch64_spec).expect("compile aarch64");
        println!("Compiled AARCH64: {} subtables", compiled.subtables.len());
        let artifacts = codegen::render_generated_artifacts(&compiled).expect("render artifacts");
        let entry_output_root =
            generated_root_for_entry_spec(&aarch64_spec).expect("get generated root");
        println!("Writing artifacts to: {}", entry_output_root.display());
        codegen::write_generated_artifacts(&entry_output_root, &artifacts)
            .expect("write artifacts");
    }
}
