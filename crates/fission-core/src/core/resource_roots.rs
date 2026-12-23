//! Runtime resource bundle roots (`fission-data/`, installs, user data) ahead of workspace-relative signatures.
//!
//! CLI [`set_cli_resource_bundle_root`] must run before the first [`crate::PATHS`] access when using `--resource-root`.

use crate::core::path_config::PathConfig;
use crate::core::resource_manifest::{BuildIdentity, ResourceManifestStatus, manifest_status};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

static CLI_RESOURCE_BUNDLE_ROOT: RwLock<Option<PathBuf>> = RwLock::new(None);
static CLI_SIGNATURE_PATHS: RwLock<Vec<PathBuf>> = RwLock::new(Vec::new());

/// Process-global `--signature-path` directories, replacing any earlier set.
pub fn set_cli_signature_paths(paths: Vec<PathBuf>) {
    *CLI_SIGNATURE_PATHS
        .write()
        .expect("signature path lock poisoned") = paths;
}

/// Extra directories of signature databases the user supplied, searched after the
/// bundle: `--signature-path` (in the order given), then `FISSION_SIGNATURE_PATH`
/// (a platform path list). Duplicates are dropped; nothing is checked for existence
/// here -- see [`validate_user_signature_dirs`].
#[must_use]
pub fn user_signature_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = CLI_SIGNATURE_PATHS
        .read()
        .expect("signature path lock poisoned")
        .clone();
    if let Some(raw) = std::env::var_os("FISSION_SIGNATURE_PATH") {
        dirs.extend(std::env::split_paths(&raw).filter(|path| !path.as_os_str().is_empty()));
    }
    let mut seen = std::collections::HashSet::new();
    dirs.retain(|dir| seen.insert(dir.clone()));
    dirs
}

/// A directory the user named for signatures must exist and be a directory.
///
/// The bundle is allowed to be absent (capabilities degrade); a path the user
/// typed is a request, and ignoring it would look exactly like "no match".
pub fn validate_user_signature_dirs() -> Result<(), String> {
    for dir in user_signature_dirs() {
        if !dir.exists() {
            return Err(format!("signature path does not exist: {}", dir.display()));
        }
        if !dir.is_dir() {
            return Err(format!(
                "signature path is not a directory: {}",
                dir.display()
            ));
        }
    }
    Ok(())
}

/// Process-global override from `--resource-root`. Must be set before the first [`crate::PATHS`] dereference if used.
pub fn set_cli_resource_bundle_root(path: Option<PathBuf>) {
    let mut guard = CLI_RESOURCE_BUNDLE_ROOT
        .write()
        .expect("resource root lock poisoned");
    *guard = path;
}

#[must_use]
pub fn cli_resource_bundle_root() -> Option<PathBuf> {
    CLI_RESOURCE_BUNDLE_ROOT
        .read()
        .expect("resource root lock poisoned")
        .clone()
}

#[must_use]
pub fn env_fission_resource_root() -> Option<PathBuf> {
    std::env::var_os("FISSION_RESOURCE_ROOT").map(PathBuf::from)
}

/// Ordered bundle roots tried before workspace-relative signatures (CLI → env → exe → user).
#[must_use]
pub fn prioritized_bundle_roots() -> Vec<PathBuf> {
    explicit_bundle_roots()
        .into_iter()
        .chain(ambient_bundle_roots())
        .collect()
}

/// Operator-provided bundle roots. These are allowed to override workspace resources.
#[must_use]
pub fn explicit_bundle_roots() -> Vec<PathBuf> {
    let mut seen = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if seen.iter().any(|x: &PathBuf| x == &p) {
            return;
        }
        seen.push(p);
    };

    if let Some(p) = cli_resource_bundle_root() {
        push_unique(p);
    }
    if let Some(p) = env_fission_resource_root() {
        push_unique(p);
    }
    seen
}

/// Auto-discovered install/user bundle roots. Use after workspace resources to
/// keep repo-local development deterministic and avoid slow user/system probes
/// when a checkout has its own signatures tree.
#[must_use]
pub fn ambient_bundle_roots() -> Vec<PathBuf> {
    let mut seen = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if seen.iter().any(|x: &PathBuf| x == &p) {
            return;
        }
        seen.push(p);
    };

    for p in exe_adjacent_bundle_roots() {
        push_unique(p);
    }
    for p in user_data_bundle_roots() {
        push_unique(p);
    }
    seen
}

#[must_use]
pub fn signatures_base_from_bundle_root(bundle_root: &Path) -> Option<PathBuf> {
    let nested = bundle_root.join("signatures");
    if nested.is_dir() {
        return Some(nested);
    }
    // Tolerate layouts where the bundle root already points at the signatures tree.
    if bundle_root.join("fid").is_dir()
        || bundle_root.join("typeinfo").is_dir()
        || bundle_root.join("die").is_dir()
    {
        return Some(bundle_root.to_path_buf());
    }
    None
}

/// Whether `root` is a release resource bundle, the kind a manifest
/// describes: it has the manifest, or the SLEIGH specs or Ghidra data a
/// bundle shipped (every release bundle before [ADR 0022] carried both). A
/// root that holds only a signatures tree is not one: that is where
/// `install-resources.sh` puts the FID packs, which `resources.lock` pins
/// and which never came with a manifest. Comparing it would report the
/// normal single-binary install with FID as a bundle missing its manifest.
///
/// [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md
fn is_release_bundle_root(root: &Path) -> bool {
    root.join(crate::core::resource_manifest::RESOURCE_MANIFEST_FILE)
        .is_file()
        || root.join("sleigh-specs").is_dir()
        || root.join("ghidra-data").is_dir()
}

/// The release bundle the resources resolve from (explicit, then installed
/// layouts): the root whose manifest describes them. `None` when no root is
/// a release bundle, the normal state since ADR 0022.
#[must_use]
pub fn resolved_bundle_root() -> Option<PathBuf> {
    prioritized_bundle_roots()
        .into_iter()
        .find(|root| root.exists() && is_release_bundle_root(root))
}

#[must_use]
pub fn resolve_signatures_base_from_bundles() -> Option<PathBuf> {
    resolve_signatures_base_from_roots(prioritized_bundle_roots())
}

/// Standard platform user cache directory for Fission:
/// `$XDG_CACHE_HOME/fission/cache` or `fission_util::dirs::cache_dir().join("fission").join("cache")`.
#[must_use]
pub fn fission_cache_dir() -> Option<PathBuf> {
    fission_util::dirs::cache_dir().map(|d| d.join("fission").join("cache"))
}

/// The Ghidra data directory on disk, when one is configured or installed.
/// `None` means the copy compiled into the binary is used
/// ([`crate::core::resources::GhidraData`]).
///
/// Order of evaluation ([ADR 0022] §6):
/// 1. `FISSION_GHIDRA_DATA_DIR`, taken as given: a directory the user named
///    that turns out incomplete is reported, not silently replaced.
/// 2. A bundle root the operator named (`--resource-root`,
///    `FISSION_RESOURCE_ROOT`: `explicit_bundle_roots()`), checking for
///    `ghidra-data/`, `utils/ghidra-data/`, or a direct `Ghidra/` tree, as
///    [`find_sleigh_specs_root`] checks for `sleigh-specs/`. A named root
///    that has the directory supplies it even when it is incomplete, and the
///    digest check then reports it missing: an operator who named a bundle
///    is told it is broken instead of silently getting the embedded copy.
///
/// An installed or per-user bundle found on its own (`ambient_bundle_roots()`)
/// is not used: it may be left over from an older release, and the binary's
/// own copy is the one it was built and tested with. The SLEIGH specs resolve
/// the same way. The working directory and the checkout are never searched
/// (#1676).
///
/// [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md
#[must_use]
pub fn find_ghidra_data_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("FISSION_GHIDRA_DATA_DIR") {
        return Some(PathBuf::from(path));
    }
    explicit_bundle_roots().into_iter().find_map(|root| {
        [
            root.join("ghidra-data"),
            root.join("utils").join("ghidra-data"),
        ]
        .into_iter()
        .find(|candidate| candidate.is_dir())
        .or_else(|| root.join("Ghidra").is_dir().then_some(root))
    })
}

/// Resolve the SLEIGH specs directory containing `languages/` and manifests.
///
/// Order of evaluation:
/// 1. `FISSION_SLEIGH_SPEC_DIR` environment variable (normalizing any trailing `languages/`).
/// 2. Explicit bundle roots only (`--resource-root`, `FISSION_RESOURCE_ROOT`;
///    [`explicit_bundle_roots`]), checking for `sleigh-specs/`,
///    `utils/sleigh-specs/`, or direct `languages/`. A bundle found next to
///    the binary or in the user data directory is not used: an install from
///    before ADR 0022 left one there, and after an upgrade it would silently
///    replace the specs this binary was built with.
/// 3. The spec source compiled into the binary ([`embedded_sleigh_specs_root`]).
///
/// Whichever root is used, a compiled `.sla` is checked against the digests
/// compiled into the binary, so an explicit root whose source differs from
/// this binary's fails to lift rather than lifting differently.
#[must_use]
pub fn find_sleigh_specs_root() -> PathBuf {
    if let Some(path) = std::env::var_os("FISSION_SLEIGH_SPEC_DIR") {
        let path = PathBuf::from(path);
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "languages")
        {
            return path.parent().unwrap_or(&path).to_path_buf();
        }
        return path;
    }
    for root in explicit_bundle_roots() {
        let candidate = root.join("sleigh-specs");
        if candidate.is_dir() {
            return candidate;
        }
        let candidate_utils = root.join("utils").join("sleigh-specs");
        if candidate_utils.is_dir() {
            return candidate_utils;
        }
        if root.join("languages").is_dir() {
            return root;
        }
    }
    embedded_sleigh_specs_root()
}

/// The embedded spec source ([`fission_sleigh_specs`]) as a directory,
/// `<base>/<id>`, checked against the archive and unpacked when it does not
/// match ([`fission_sleigh_specs::materialize`]), once per cache base per
/// process.
///
/// `<base>` is `$FISSION_SLEIGH_CACHE_DIR/specs` when that is set, else
/// `<cache>/sleigh-specs`, else (no cache directory) a directory private to
/// the user under the system temp directory
/// ([`fission_util::tempdir::private_temp_dir`]), never a shared one. When
/// that fails, the error is logged and the returned directory does not exist,
/// so every reader fails as it would on a missing spec tree.
#[must_use]
pub fn embedded_sleigh_specs_root() -> PathBuf {
    static ROOTS: std::sync::Mutex<std::collections::BTreeMap<Option<PathBuf>, PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeMap::new());
    let primary = embedded_sleigh_specs_primary_base();
    let mut cache = ROOTS.lock().unwrap_or_else(|e| e.into_inner());
    cache
        .entry(primary.clone())
        .or_insert_with(|| materialize_embedded_sleigh_specs(primary.as_deref()))
        .clone()
}

fn embedded_sleigh_specs_primary_base() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("FISSION_SLEIGH_CACHE_DIR") {
        Some(PathBuf::from(dir).join("specs"))
    } else {
        fission_cache_dir().map(|cache| cache.join("sleigh-specs"))
    }
}

fn materialize_embedded_sleigh_specs(primary: Option<&Path>) -> PathBuf {
    if let Some(base) = primary {
        match fission_sleigh_specs::materialize(base) {
            Ok(root) => return root,
            Err(e) => tracing::warn!(
                "could not unpack the embedded SLEIGH specs under {} ({e}); using a \
                 private temporary directory instead",
                base.display()
            ),
        }
    }
    // The cache is missing or unwritable: a per-user directory only this
    // user can write, checked to be theirs, and failing that a fresh one
    // this process created exclusively (left behind, unpacked again by the
    // next process). Never a shared, predictable path another user could
    // have planted.
    match fission_util::tempdir::private_temp_dir("fission") {
        Ok(dir) => match fission_sleigh_specs::materialize(&dir.join("sleigh-specs")) {
            Ok(root) => return root,
            Err(e) => tracing::warn!(
                "could not unpack the embedded SLEIGH specs under {} ({e})",
                dir.display()
            ),
        },
        Err(e) => tracing::warn!("no private temporary directory: {e}"),
    }
    let fresh = match fission_util::tempdir::tempdir() {
        Ok(dir) => dir.keep(),
        Err(e) => {
            tracing::error!("no directory for the embedded SLEIGH specs: {e}");
            return PathBuf::from("/nonexistent-fission-sleigh-specs");
        }
    };
    tracing::warn!(
        "the embedded SLEIGH specs are unpacked for this process only, under {}",
        fresh.display()
    );
    fission_sleigh_specs::materialize(&fresh).unwrap_or_else(|e| {
        tracing::error!(
            "could not unpack the embedded SLEIGH specs under {}: {e}",
            fresh.display()
        );
        fresh.join(fission_sleigh_specs::ID)
    })
}

/// One resource that analysis cannot run without, as it resolved.
///
/// The SLEIGH specs are compiled in ([ADR 0022] step 2), but an override
/// (`FISSION_SLEIGH_SPEC_DIR`, a resource root) can name an incomplete tree,
/// and then every lift fails, so function discovery keeps only entry points
/// and exports. The Ghidra data is compiled in too; it can be missing only
/// when `FISSION_GHIDRA_DATA_DIR` names an incomplete directory, and then the
/// loader cannot map a machine type to a language. Neither failure names what
/// is missing, so it is checked here, before analysis starts.
///
/// [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequiredResourceStatus {
    /// `sleigh_specs` or `ghidra_data`.
    pub name: &'static str,
    /// The directory it resolved to, or `embedded:<dir>` for the copy
    /// compiled into the binary. When no candidate matched, this is the last
    /// fallback that was tried.
    pub path: String,
    pub present: bool,
}

/// The SLEIGH specs and Ghidra data, each with the directory it resolved to.
#[must_use]
pub fn required_resource_statuses() -> Vec<RequiredResourceStatus> {
    let specs = find_sleigh_specs_root();
    let ghidra = crate::core::resources::GhidraData::resolve();
    vec![
        RequiredResourceStatus {
            name: "sleigh_specs",
            present: sleigh_specs_complete(&specs),
            path: path_display(&specs),
        },
        ghidra_data_status(&ghidra, ghidra.verify()),
    ]
}

/// The `ghidra_data` entry for `data`, given how its digest check went: a
/// copy that fails it is missing, and the report says why.
fn ghidra_data_status(
    data: &crate::core::resources::GhidraData,
    verified: Result<usize, String>,
) -> RequiredResourceStatus {
    RequiredResourceStatus {
        name: "ghidra_data",
        present: verified.is_ok(),
        path: match verified {
            Ok(_) => data.describe(),
            Err(e) => format!("{} (digest check failed: {e})", data.describe()),
        },
    }
}

/// Spec source (`languages/`) and the compiled form the lifter executes must
/// both be there: the digests the `.sla` compiled from the source is checked
/// against (`compiled.sha256`, ADR 0022), or, in a bundle built before that,
/// the checked-in `.sla` (`compiled/`). Checked through
/// [`crate::core::resource_fs`], so a tree a WebAssembly host mounts in
/// memory counts the same as one on disk.
fn sleigh_specs_complete(root: &Path) -> bool {
    use crate::core::resource_fs::{is_dir, is_file};
    is_dir(root.join("languages"))
        && (is_file(root.join(fission_sleigh_specs::DIGEST_MANIFEST))
            || is_dir(root.join("compiled")))
}

/// Analysis was asked for, but a [`RequiredResourceStatus`] is not present.
#[derive(Debug, Clone)]
pub struct RequiredResourcesMissing {
    pub missing: Vec<RequiredResourceStatus>,
    /// Every bundle root that was probed, in order.
    pub searched: Vec<ResourceRootProbe>,
}

impl std::fmt::Display for RequiredResourcesMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<String> = self
            .missing
            .iter()
            .map(|r| format!("{} (resolved to {})", r.name, r.path))
            .collect();
        write!(
            f,
            "required resources are missing: {}. Without them functions cannot be lifted, \
             so the results would be incomplete. fission_cli carries these resources \
             itself (ADR 0022): what is missing was named by an override (--resource-root, \
             FISSION_RESOURCE_ROOT, FISSION_SLEIGH_SPEC_DIR, FISSION_GHIDRA_DATA_DIR) and is \
             incomplete, or the binary's own copy failed its digest check. Remove the \
             override or point it at a complete tree; reinstall a binary whose copy is \
             damaged. Bundle roots searched:",
            names.join(", ")
        )?;
        for probe in &self.searched {
            let state = if probe.exists { "exists" } else { "missing" };
            write!(f, " [{}] {} ({state});", probe.kind, probe.path)?;
        }
        Ok(())
    }
}

impl std::error::Error for RequiredResourcesMissing {}

/// Fail before analysis when a required resource is missing, naming it and
/// every place that was searched, instead of returning partial results.
///
/// When both are present it also loads the Ghidra no-return index
/// ([`crate::core::ghidra_no_return::ghidra_no_return_index_checked`]) the
/// analysis passes read, so a list that cannot be loaded stops the command
/// here rather than leaving those functions unmarked.
pub fn require_runtime_resources() -> Result<(), RequiredResourcesMissing> {
    require_resources_and_no_return_index(required_resource_statuses(), || {
        crate::core::ghidra_no_return::ghidra_no_return_index_checked().map(|_| ())
    })
}

/// [`require_runtime_resources`] over given statuses and no-return loader.
fn require_resources_and_no_return_index(
    statuses: Vec<RequiredResourceStatus>,
    load_no_return_index: impl FnOnce() -> Result<(), String>,
) -> Result<(), RequiredResourcesMissing> {
    let mut missing: Vec<_> = statuses.into_iter().filter(|r| !r.present).collect();
    if missing.is_empty() {
        if let Err(e) = load_no_return_index() {
            missing.push(RequiredResourceStatus {
                name: "ghidra_data",
                path: format!(
                    "{} (no-return data failed to load: {e})",
                    crate::core::resources::GhidraData::resolve().describe()
                ),
                present: false,
            });
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    Err(RequiredResourcesMissing {
        missing,
        searched: probe_resource_root_candidates(),
    })
}

#[must_use]
pub fn resolve_signatures_base_from_roots(
    roots: impl IntoIterator<Item = PathBuf>,
) -> Option<PathBuf> {
    roots
        .into_iter()
        .filter(|root| root.exists())
        .find_map(|root| signatures_base_from_bundle_root(&root))
}

#[must_use]
pub fn functions_dir_from_bundle_root(bundle_root: &Path) -> Option<PathBuf> {
    let dir = bundle_root.join("databases").join("functions");
    dir.is_dir().then_some(dir)
}

#[must_use]
pub fn resolve_functions_dir_from_roots(
    roots: impl IntoIterator<Item = PathBuf>,
) -> Option<PathBuf> {
    roots
        .into_iter()
        .filter(|root| root.exists())
        .find_map(|root| functions_dir_from_bundle_root(&root))
}

#[must_use]
pub fn types_dir_from_bundle_root(bundle_root: &Path) -> Option<PathBuf> {
    let dir = bundle_root.join("databases").join("types");
    dir.is_dir().then_some(dir)
}

#[must_use]
pub fn resolve_types_dir_from_roots(roots: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    roots
        .into_iter()
        .filter(|root| root.exists())
        .find_map(|root| types_dir_from_bundle_root(&root))
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceRootProbe {
    pub kind: String,
    pub path: String,
    pub exists: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceAvailability {
    pub signatures_base: Option<String>,
    pub workspace_root: Option<String>,
    #[serde(rename = "win32_typeinfo")]
    pub win32_typeinfo_dir: Option<String>,
    pub win32_typeinfo_present: bool,
    pub fid_dir: Option<String>,
    pub fid_present: bool,
    pub functions_dir: Option<String>,
    pub functions_present: bool,
    pub types_dir: Option<String>,
    pub types_present: bool,
    pub fidb_java_dir: Option<String>,
    pub fidb_java_present: bool,
    pub die_dir: Option<String>,
    pub die_corpus_present: bool,
    pub patterns_dir: Option<String>,
    pub patterns_present: bool,
    pub die_pe_signatures_json: Option<String>,
    pub die_pe_json_present: bool,
    pub win_api_pipe_text: Option<String>,
    pub win_api_pipe_text_present: bool,
    pub generic_clib_pipe_text: Option<String>,
    pub generic_clib_pipe_text_present: bool,
    pub generic_clib_64_pipe_text: Option<String>,
    pub generic_clib_64_pipe_text_present: bool,
    pub mac_osx_pipe_text: Option<String>,
    pub mac_osx_pipe_text_present: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceStatusSnapshot {
    /// The release the running binary was built from.
    pub build: BuildIdentity,
    /// The resolved bundle's manifest, compared with [`Self::build`].
    pub resource_manifest: ResourceManifestStatus,
    /// Resources analysis cannot run without; `decomp`, `list` and every
    /// other command that loads a binary refuse to start when one is absent.
    pub required_resources: Vec<RequiredResourceStatus>,
    pub resource_roots: Vec<ResourceRootProbe>,
    pub resources: ResourceAvailability,
    /// Directories named by `--signature-path` / `FISSION_SIGNATURE_PATH`.
    pub signature_paths: Vec<SignaturePathStatus>,
    /// Active `fission.toml` path (`FISSION_CONFIG` or standard search), if any.
    pub config_file: Option<String>,
    /// User cache directory used by Fission (`XDG_CACHE_HOME` / platform cache).
    pub cache_dir: Option<String>,
}

/// One user-supplied signature directory and what was found in it.
#[derive(Debug, Clone, Serialize)]
pub struct SignaturePathStatus {
    pub path: String,
    pub exists: bool,
    /// FID databases the loaders would open from it.
    pub fid_databases: usize,
    /// IDA FLIRT `.sig` files in it. Counted by extension; whether each one
    /// parses and applies to a program is decided when a program is analysed.
    pub flirt_signatures: usize,
}

#[must_use]
pub fn probe_resource_root_candidates() -> Vec<ResourceRootProbe> {
    let mut out = Vec::new();

    if let Some(p) = cli_resource_bundle_root() {
        push_probe(&mut out, "cli_resource_root", p);
    }

    if let Some(raw) = std::env::var_os("FISSION_RESOURCE_ROOT") {
        let p = PathBuf::from(raw);
        push_probe(&mut out, "FISSION_RESOURCE_ROOT", p);
    }

    for (label, p) in exe_adjacent_bundle_roots_labeled() {
        push_probe(&mut out, label, p);
    }

    for (label, p) in user_data_bundle_roots_labeled() {
        push_probe(&mut out, label, p);
    }

    out
}

fn push_probe(out: &mut Vec<ResourceRootProbe>, kind: &str, path: PathBuf) {
    let exists = path.exists();
    out.push(ResourceRootProbe {
        kind: kind.to_string(),
        path: path.display().to_string(),
        exists,
    });
}

/// Resolved resources for `resources status`, with `build` (the caller's own
/// compile-time identity) compared against the resolved bundle's manifest.
#[must_use]
pub fn resource_status_snapshot(build: BuildIdentity) -> ResourceStatusSnapshot {
    let cfg = PathConfig::detect();
    let roots = probe_resource_root_candidates();
    let provider = crate::resources::ResourceProvider::from_paths(cfg.clone());
    // A file the configuration resolves, else the copy compiled into the binary.
    let either = |found: Option<PathBuf>, rel: &str| -> Option<String> {
        found
            .map(|p| path_display(&p))
            .or_else(|| provider.signature_file(rel).map(|f| f.describe()))
    };
    let die_pe = either(cfg.get_die_signatures_path(), "die/pe_signatures.json");
    let die_corpus_present = cfg.die_dir.as_ref().is_some_and(|p| p.exists())
        || die_pe.is_some()
        || provider
            .signature_file("die/detect-it-easy/die_signatures.fpk")
            .is_some();
    let win_api = either(
        cfg.get_win_api_signatures_path(),
        "typeinfo/win32/win_api_signatures.fpk",
    );
    let clib = either(
        cfg.get_generic_clib_signatures_path(),
        "typeinfo/generic/generic_clib_signatures.fpk",
    );
    let clib64 = either(
        cfg.get_generic_clib_64_signatures_path(),
        "typeinfo/generic/generic_clib_64_signatures.fpk",
    );
    let mac = either(
        cfg.get_mac_osx_signatures_path(),
        "typeinfo/mac_10.9/mac_osx_signatures.fpk",
    );
    let win32_typeinfo_dir = cfg.gdt_dir.as_ref().map(path_display).or_else(|| {
        win_api
            .as_ref()
            .map(|_| "embedded:signatures/typeinfo/win32".to_owned())
    });
    let patterns_dir = provider.patterns_source();
    let resources = ResourceAvailability {
        signatures_base: cfg.signatures_base.as_ref().map(path_display),
        workspace_root: cfg.workspace_root.as_ref().map(path_display),
        win32_typeinfo_present: cfg.gdt_dir.as_ref().is_some_and(|p| p.exists())
            || win32_typeinfo_dir.is_some(),
        win32_typeinfo_dir,
        fid_dir: cfg.fid_dir.as_ref().map(path_display),
        fid_present: cfg.fid_dir.as_ref().is_some_and(|p| p.exists()),
        functions_dir: cfg.functions_dir.as_ref().map(path_display),
        functions_present: cfg.functions_dir.as_ref().is_some_and(|p| p.exists()),
        types_dir: cfg.types_dir.as_ref().map(path_display),
        types_present: cfg.types_dir.as_ref().is_some_and(|p| p.exists()),
        fidb_java_dir: cfg.fidb_java_dir.as_ref().map(path_display),
        fidb_java_present: cfg.fidb_java_dir.as_ref().is_some_and(|p| p.exists()),
        die_dir: cfg.die_dir.as_ref().map(path_display),
        die_corpus_present,
        patterns_present: patterns_dir.is_some(),
        patterns_dir,
        die_pe_json_present: die_pe.is_some(),
        die_pe_signatures_json: die_pe,
        win_api_pipe_text_present: win_api.is_some(),
        win_api_pipe_text: win_api,
        generic_clib_pipe_text_present: clib.is_some(),
        generic_clib_pipe_text: clib,
        generic_clib_64_pipe_text_present: clib64.is_some(),
        generic_clib_64_pipe_text: clib64,
        mac_osx_pipe_text_present: mac.is_some(),
        mac_osx_pipe_text: mac,
    };
    let signature_paths = user_signature_dirs()
        .into_iter()
        .map(|dir| SignaturePathStatus {
            path: path_display(&dir),
            exists: dir.is_dir(),
            fid_databases: PathConfig::fid_databases_in_dir(&dir).len(),
            flirt_signatures: PathConfig::flirt_signatures_in_dir(&dir).len(),
        })
        .collect();
    let resource_manifest = manifest_status(resolved_bundle_root().as_deref(), &build);
    let config_file = crate::core::toml_config::TomlConfig::config_file_path().map(path_display);
    let cache_dir = fission_cache_dir().map(path_display);
    ResourceStatusSnapshot {
        build,
        resource_manifest,
        required_resources: required_resource_statuses(),
        resource_roots: roots,
        resources,
        signature_paths,
        config_file,
        cache_dir,
    }
}

fn path_display(p: impl AsRef<Path>) -> String {
    p.as_ref().display().to_string()
}

fn push_exe_adjacent_roots_for_path(
    out: &mut Vec<(&'static str, PathBuf)>,
    seen: &mut std::collections::HashSet<PathBuf>,
    exe: &Path,
) {
    let Some(parent) = exe.parent() else {
        return;
    };
    let mut push = |label: &'static str, path: PathBuf| {
        if seen.insert(path.clone()) {
            out.push((label, path));
        }
    };

    push("exe_dir/fission-data", parent.join("fission-data"));
    push(
        "exe_dir/share/fission",
        parent.join("share").join("fission"),
    );
    #[cfg(unix)]
    if let Some(gp) = parent.parent() {
        push(
            "exe_parent/../share/fission",
            gp.join("share").join("fission"),
        );
    }
    #[cfg(windows)]
    if let Some(gp) = parent.parent() {
        push("exe_parent/share/fission", gp.join("share").join("fission"));
    }
}

fn exe_adjacent_bundle_roots_for_exe(exe: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    // Resolve the canonical executable target first so a binary invoked through a
    // transactional `current` symlink (or running alongside a newer upgrade) binds
    // to its own immutable generation's sibling `../share/fission` directory.
    if let Ok(canonical) = std::fs::canonicalize(exe)
        && canonical != exe
    {
        push_exe_adjacent_roots_for_path(&mut out, &mut seen, &canonical);
    }
    push_exe_adjacent_roots_for_path(&mut out, &mut seen, exe);

    #[cfg(unix)]
    {
        for (label, sys_path) in [
            ("system_/usr/share/fission", "/usr/share/fission"),
            (
                "system_/usr/local/share/fission",
                "/usr/local/share/fission",
            ),
        ] {
            let path = PathBuf::from(sys_path);
            if seen.insert(path.clone()) {
                out.push((label, path));
            }
        }
    }
    out
}

fn exe_adjacent_bundle_roots_labeled() -> Vec<(&'static str, PathBuf)> {
    let Ok(exe) = std::env::current_exe() else {
        return Vec::new();
    };
    exe_adjacent_bundle_roots_for_exe(&exe)
}

fn exe_adjacent_bundle_roots() -> Vec<PathBuf> {
    exe_adjacent_bundle_roots_labeled()
        .into_iter()
        .map(|(_, p)| p)
        .collect()
}

fn user_data_bundle_roots_labeled() -> Vec<(&'static str, PathBuf)> {
    let mut v = Vec::new();

    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let root = PathBuf::from(xdg).join("fission").join("resources");
        v.push(("XDG_DATA_HOME/fission/resources", root));
    }

    if let Some(d) = fission_util::dirs::data_local_dir() {
        let root = d.join("fission").join("resources");
        v.push(("dirs_data_local/fission/resources", root));
    }

    #[cfg(windows)]
    if let Some(d) = fission_util::dirs::data_dir() {
        let root = d.join("Fission").join("resources");
        v.push(("dirs_data_dir/Fission/resources", root));
    }

    #[cfg(not(windows))]
    if let Some(d) = fission_util::dirs::data_dir() {
        let root = d.join("fission").join("resources");
        v.push(("dirs_data_dir/fission/resources", root));
    }

    v
}

fn user_data_bundle_roots() -> Vec<PathBuf> {
    user_data_bundle_roots_labeled()
        .into_iter()
        .map(|(_, p)| p)
        .collect()
}

/// Serialize tests across `fission-core` that read or mutate resource-resolution
/// environment variables or CLI overrides (`PathConfig::detect`,
/// `FISSION_SLEIGH_*`, `FISSION_GHIDRA_DATA_DIR`, `FISSION_RESOURCE_ROOT`,
/// `CLI_RESOURCE_BUNDLE_ROOT`).
#[cfg(test)]
pub(crate) fn resource_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Points this test process's SLEIGH caches (the embedded spec tree among
/// them) at a scratch directory, so tests never unpack into or read from the
/// user's real cache. Process-wide, set once.
#[cfg(test)]
pub(crate) fn scratch_sleigh_cache() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        std::mem::forget(dir);
        // SAFETY: initialized once per test process under `resource_env_lock()`
        // (or before any resource-resolution test reads `FISSION_SLEIGH_CACHE_DIR`).
        unsafe { std::env::set_var("FISSION_SLEIGH_CACHE_DIR", &path) };
        path
    })
    .clone()
}

#[cfg(test)]
mod resource_bundle_tests {
    use super::*;
    use crate::core::path_config::{PathConfig, legacy_workspace_signatures_dir};
    use std::fs;

    fn touch(dir: &Path, names: &[&str]) {
        for name in names {
            fs::write(dir.join(name), b"x").unwrap();
        }
    }

    #[test]
    fn a_directory_lists_flirt_signature_files_by_extension_in_order() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        touch(
            dir.path(),
            &["z.sig", "a.sig", "M.SIG", "notes.sig.txt", "sig", "b.fidbf"],
        );
        fs::create_dir(dir.path().join("dir.sig")).unwrap();
        let names: Vec<String> = PathConfig::flirt_signatures_in_dir(dir.path())
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        // Case-insensitive extension; a directory or a longer suffix is not a `.sig`.
        assert_eq!(names, ["M.SIG", "a.sig", "z.sig"]);
    }

    #[test]
    fn a_directory_lists_packed_and_bare_fid_databases_in_order() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        touch(
            dir.path(),
            &["d.fn.fpk", "d.lib.fpk", "a.fn.fpk", "b.fidbf", "notes.txt"],
        );
        let names: Vec<String> = PathConfig::fid_databases_in_dir(dir.path())
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        // `<stem>.fn.fpk` is named by its `.fidbf`; the sibling tables and other
        // files are not databases of their own.
        assert_eq!(names, ["a.fidbf", "b.fidbf", "d.fidbf"]);
    }

    #[test]
    fn user_signature_directories_follow_the_bundle_and_are_listed_once() {
        let _guard = resource_env_lock();
        let dir = fission_util::tempdir::tempdir().unwrap();
        touch(dir.path(), &["mine.fn.fpk"]);
        set_cli_signature_paths(vec![dir.path().to_path_buf(), dir.path().to_path_buf()]);

        let paths = PathConfig::detect().all_fid_database_paths();
        let mine = dir.path().join("mine.fidbf");
        assert_eq!(paths.iter().filter(|p| **p == mine).count(), 1, "{paths:?}");
        // After everything the bundle names: the user's databases never reorder it.
        assert_eq!(paths.last(), Some(&mine), "{paths:?}");

        set_cli_signature_paths(Vec::new());
        assert!(
            !PathConfig::detect()
                .all_fid_database_paths()
                .contains(&mine),
            "clearing the paths removes them"
        );
    }

    #[test]
    fn a_signature_path_that_is_missing_or_a_file_is_an_error() {
        let _guard = resource_env_lock();
        let dir = fission_util::tempdir::tempdir().unwrap();

        set_cli_signature_paths(vec![dir.path().join("nope")]);
        let err = validate_user_signature_dirs().unwrap_err();
        assert!(err.contains("does not exist"), "{err}");

        let file = dir.path().join("a_file");
        fs::write(&file, b"x").unwrap();
        set_cli_signature_paths(vec![file]);
        let err = validate_user_signature_dirs().unwrap_err();
        assert!(err.contains("not a directory"), "{err}");

        set_cli_signature_paths(vec![dir.path().to_path_buf()]);
        assert!(validate_user_signature_dirs().is_ok());
        set_cli_signature_paths(Vec::new());
    }

    #[test]
    fn bundle_root_nested_signatures_resolves() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let sig = dir.path().join("signatures");
        fs::create_dir_all(sig.join("fid")).unwrap();
        let got = signatures_base_from_bundle_root(dir.path()).expect("signatures base");
        assert_eq!(got, sig);
    }

    #[test]
    fn cli_override_selects_signatures_base() {
        let _guard = resource_env_lock();

        let dir = fission_util::tempdir::tempdir().unwrap();
        let sig = dir.path().join("signatures");
        fs::create_dir_all(&sig).unwrap();

        set_cli_resource_bundle_root(Some(dir.path().to_path_buf()));
        let cfg = PathConfig::detect();
        assert_eq!(cfg.signatures_base.as_ref(), Some(&sig));

        set_cli_resource_bundle_root(None);
    }

    #[test]
    fn a_kind_the_bundle_lacks_does_not_come_from_the_working_directory() {
        let _guard = resource_env_lock();
        // Select a bundle with only typeinfo and plant resources in both
        // legacy checkout layouts in the working directory beside a sample.
        let bundle = fission_util::tempdir::tempdir().unwrap();
        fs::create_dir_all(bundle.path().join("signatures/typeinfo/win32")).unwrap();
        let cwd = fission_util::tempdir::tempdir().unwrap();
        let legacy = legacy_workspace_signatures_dir(cwd.path());
        let direct = cwd.path().join("signatures");
        for kind in ["fid", "die", "patterns", "typeinfo/win32"] {
            fs::create_dir_all(legacy.join(kind)).unwrap();
        }
        fs::create_dir_all(direct.join("fid")).unwrap();
        // Pattern files planted where the old search lists looked.
        for root in [&legacy, &direct] {
            let dir = root.join("patterns").join("ghidra");
            fs::create_dir_all(&dir).unwrap();
            touch(&dir, &["ARM_LE_patterns.xml"]);
        }
        touch(
            &legacy.join("fid"),
            &[
                "planted.fn.fpk",
                "fid_vs2019_x64.fidbf",
                "fid_vs2019_x86.fidbf",
            ],
        );
        touch(&legacy.join("die"), &["pe_signatures.json"]);
        touch(&legacy.join("typeinfo/win32"), &["windows_vs12_64.gdt"]);

        let previous = std::env::current_dir().unwrap();
        set_cli_resource_bundle_root(Some(bundle.path().to_path_buf()));
        std::env::set_current_dir(cwd.path()).unwrap();
        let cfg = PathConfig::detect();
        // Resolved while the planted directory is still the working directory.
        let pattern = crate::resources::ResourceProvider::from_paths(cfg.clone())
            .pattern_file("ghidra/ARM_LE_patterns.xml");
        std::env::set_current_dir(previous).unwrap();
        set_cli_resource_bundle_root(None);

        assert_eq!(
            cfg.signatures_base,
            Some(bundle.path().join("signatures")),
            "the explicit bundle resolves"
        );
        assert!(
            matches!(
                pattern,
                Some(crate::resources::ResourceFile::Embedded { .. })
            ),
            "a bundle without patterns falls back to the binary, not the cwd: {pattern:?}"
        );
        // FID may legitimately come from an installed per-user bundle on the
        // machine running this test (scripts/install-resources.sh); what must
        // never happen is a path taken from the working directory.
        let from_cwd = |p: &Path| !p.is_absolute() || p.starts_with(cwd.path());
        assert!(
            !cfg.fid_dir.as_deref().is_some_and(from_cwd),
            "{:?}",
            cfg.fid_dir
        );
        assert_eq!(cfg.die_dir, None);
        assert_eq!(cfg.patterns_dir, None);
        assert!(
            !cfg.get_fid_path(true, Some("windows"))
                .as_deref()
                .is_some_and(from_cwd)
        );
        assert_eq!(cfg.find_fid_file("fid_vs2019_x64.fidbf"), None);
        assert_eq!(cfg.get_die_signatures_path(), None);
        assert!(
            !cfg.all_fid_database_paths().iter().any(|p| from_cwd(p)),
            "{:?}",
            cfg.all_fid_database_paths()
        );
    }

    #[test]
    fn a_release_bundle_is_found_by_its_manifest_or_its_own_trees() {
        let _guard = resource_env_lock();
        let resolved_with = |make: &dyn Fn(&Path)| {
            let bundle = fission_util::tempdir::tempdir().unwrap();
            make(bundle.path());
            set_cli_resource_bundle_root(Some(bundle.path().to_path_buf()));
            let resolved = resolved_bundle_root();
            set_cli_resource_bundle_root(None);
            resolved.as_deref() == Some(bundle.path())
        };
        // Where install-resources.sh puts the FID packs: signatures only, no
        // manifest. It is not a release bundle, so `resources status` has no
        // manifest to compare and reports `embedded`, not `missing`.
        assert!(!resolved_with(&|root: &Path| {
            fs::create_dir_all(root.join("signatures").join("fid")).unwrap();
        }));
        // The ADR 0022 archive layout before step 3: no signatures/, found
        // by its manifest.
        assert!(resolved_with(&|root: &Path| {
            fs::write(
                root.join(crate::core::resource_manifest::RESOURCE_MANIFEST_FILE),
                b"{}",
            )
            .unwrap();
        }));
        // A bundle with the SLEIGH specs or the Ghidra data and no manifest
        // (custom resources): resolved, and reported as missing its manifest.
        for tree in ["sleigh-specs", "ghidra-data"] {
            assert!(
                resolved_with(&|root: &Path| {
                    fs::create_dir_all(root.join("signatures").join("fid")).unwrap();
                    fs::create_dir_all(root.join(tree)).unwrap();
                }),
                "{tree}"
            );
        }
    }

    #[test]
    fn missing_sleigh_specs_or_ghidra_data_is_an_error_naming_each() {
        let _guard = resource_env_lock();
        // A copied binary sees spec and Ghidra-data directories that are
        // absent or incomplete. The env overrides win over every bundle root
        // and the checkout, so this stands for that case on any machine.
        let dir = fission_util::tempdir::tempdir().unwrap();
        let specs = dir.path().join("sleigh-specs");
        let ghidra = dir.path().join("ghidra-data");
        fs::create_dir_all(specs.join("languages")).unwrap();
        fs::create_dir_all(&ghidra).unwrap();
        // SAFETY: serialized by `resource_env_lock()`; no concurrent readers of these env vars in tests.
        unsafe {
            std::env::set_var("FISSION_SLEIGH_SPEC_DIR", &specs);
            std::env::set_var("FISSION_GHIDRA_DATA_DIR", &ghidra);
        }
        let incomplete = require_runtime_resources();
        let reported =
            resource_status_snapshot(BuildIdentity::new("0.0.0", None, None)).required_resources;
        fs::create_dir_all(specs.join("compiled")).unwrap();
        crate::core::resources::write_embedded_ghidra_data(&ghidra);
        let complete = require_runtime_resources();
        // SAFETY: same test, still holding `resource_env_lock()`; no other test changes these
        // variables meanwhile.
        unsafe {
            std::env::remove_var("FISSION_SLEIGH_SPEC_DIR");
            std::env::remove_var("FISSION_GHIDRA_DATA_DIR");
        }

        let err = incomplete.expect_err("specs without compiled/ and empty ghidra-data");
        let names: Vec<_> = err.missing.iter().map(|r| r.name).collect();
        assert_eq!(names, ["sleigh_specs", "ghidra_data"]);
        let message = err.to_string();
        for needle in [
            "sleigh_specs",
            "ghidra_data",
            &path_display(&specs),
            "--resource-root",
            "FISSION_GHIDRA_DATA_DIR",
        ] {
            assert!(message.contains(needle), "{needle:?} not in {message}");
        }
        assert!(
            reported.iter().all(|r| !r.present),
            "resources status reports both absent: {reported:?}"
        );
        // Negative control: the same directories, completed, pass.
        assert!(complete.is_ok(), "{complete:?}");
    }

    /// The no-return index is loaded at the resource check: when it fails,
    /// the check refuses with the reason; when a resource is already missing
    /// it is not attempted; when it loads, the check passes.
    #[test]
    fn a_no_return_index_that_fails_to_load_stops_the_resource_check() {
        let present = || {
            vec![
                RequiredResourceStatus {
                    name: "sleigh_specs",
                    path: "specs".into(),
                    present: true,
                },
                RequiredResourceStatus {
                    name: "ghidra_data",
                    path: "data".into(),
                    present: true,
                },
            ]
        };
        let err = require_resources_and_no_return_index(present(), || {
            Err("Ghidra/Features/Base/data/ElfFunctionsThatDoNotReturn is missing".into())
        })
        .expect_err("a failed no-return load refuses");
        assert_eq!(err.missing.len(), 1);
        assert_eq!(err.missing[0].name, "ghidra_data");
        assert!(
            err.to_string()
                .contains("no-return data failed to load: Ghidra/Features/Base/data/ElfFunctionsThatDoNotReturn is missing"),
            "{err}"
        );

        let mut statuses = present();
        statuses[0].present = false;
        let err = require_resources_and_no_return_index(statuses, || {
            panic!("not attempted while a resource is missing")
        })
        .expect_err("specs missing");
        assert_eq!(err.missing[0].name, "sleigh_specs");

        assert!(require_resources_and_no_return_index(present(), || Ok(())).is_ok());
    }

    /// A copy that fails its digest check is reported missing, with the
    /// reason; one that passes is present.
    #[test]
    fn a_ghidra_data_copy_that_fails_its_digest_check_is_missing() {
        use crate::core::resources::GhidraData;
        let bad = ghidra_data_status(&GhidraData::Embedded, Err("x.opinion: sha256 0".into()));
        assert!(!bad.present);
        assert_eq!(
            bad.path,
            "embedded:ghidra-data (digest check failed: x.opinion: sha256 0)"
        );
        let good = ghidra_data_status(&GhidraData::Embedded, Ok(43));
        assert!(good.present);
        assert_eq!(good.path, "embedded:ghidra-data");
        let err = RequiredResourcesMissing {
            missing: vec![bad],
            searched: Vec::new(),
        }
        .to_string();
        assert!(err.contains("digest check failed"), "{err}");
    }

    #[test]
    fn an_ambient_bundle_does_not_override_the_embedded_ghidra_data() {
        let _guard = resource_env_lock();
        set_cli_resource_bundle_root(None);

        // A per-user bundle with a complete Ghidra tree, as a release before
        // ADR 0022 could leave behind.
        let dir = fission_util::tempdir::tempdir().unwrap();
        let stale = dir.path().join("fission").join("resources");
        fs::create_dir_all(stale.join("ghidra-data").join("Ghidra").join("Features")).unwrap();
        let previous = std::env::var_os("XDG_DATA_HOME");
        // SAFETY: serialized by `resource_env_lock()`; no concurrent readers of this env var in tests.
        unsafe {
            std::env::set_var("XDG_DATA_HOME", dir.path());
            std::env::remove_var("FISSION_GHIDRA_DATA_DIR");
            std::env::remove_var("FISSION_RESOURCE_ROOT");
        }
        let ambient_is_a_candidate = ambient_bundle_roots().contains(&stale);
        let resolved = crate::core::resources::GhidraData::resolve();
        // Named explicitly, the same tree is used.
        set_cli_resource_bundle_root(Some(stale.clone()));
        let explicit = find_ghidra_data_dir();
        set_cli_resource_bundle_root(None);
        // SAFETY: same test, still holding `resource_env_lock()`, which every test that changes
        // these variables takes.
        unsafe {
            match previous {
                Some(v) => std::env::set_var("XDG_DATA_HOME", v),
                None => std::env::remove_var("XDG_DATA_HOME"),
            }
        }

        assert!(
            ambient_is_a_candidate,
            "the test bundle must be one the probe finds"
        );
        assert_eq!(resolved, crate::core::resources::GhidraData::Embedded);
        assert_eq!(explicit, Some(stale.join("ghidra-data")));
    }

    #[test]
    fn env_fission_resource_root_selects_bundle() {
        let _guard = resource_env_lock();

        set_cli_resource_bundle_root(None);

        let dir = fission_util::tempdir::tempdir().unwrap();
        let sig = dir.path().join("signatures");
        fs::create_dir_all(&sig).unwrap();

        // SAFETY: serialized by `resource_env_lock()`; no concurrent readers of this env var in tests.
        unsafe {
            std::env::set_var("FISSION_RESOURCE_ROOT", dir.path());
        }
        let cfg = PathConfig::detect();
        assert_eq!(cfg.signatures_base.as_ref(), Some(&sig));

        // SAFETY: same test, still holding `resource_env_lock()`.
        unsafe {
            std::env::remove_var("FISSION_RESOURCE_ROOT");
        }
    }

    #[test]
    fn find_ghidra_data_and_sleigh_specs_roots_resolve() {
        // Other tests point FISSION_GHIDRA_DATA_DIR / FISSION_SLEIGH_CACHE_DIR at scratch trees.
        let _guard = resource_env_lock();
        scratch_sleigh_cache();
        let ghidra = crate::core::resources::GhidraData::resolve();
        assert!(
            ghidra.is_complete(),
            "ghidra data should resolve: {ghidra:?}"
        );

        let specs = find_sleigh_specs_root();
        assert!(specs.exists(), "sleigh specs root should exist: {specs:?}");

        let cache = fission_cache_dir();
        assert!(cache.is_some(), "platform cache dir should resolve");
    }

    #[test]
    fn the_embedded_sleigh_specs_unpack_into_a_spec_root() {
        let _guard = resource_env_lock();
        let scratch = scratch_sleigh_cache();
        let root = embedded_sleigh_specs_root();
        assert!(root.ends_with(fission_sleigh_specs::ID), "{root:?}");
        assert!(
            root.starts_with(&scratch),
            "{root:?} is not under {scratch:?}"
        );
        assert!(fission_sleigh_specs::is_embedded_tree(&root));
        for file in [
            "ghidra_language_manifest.json",
            "compiled.sha256",
            "languages/x86/x86-64.slaspec",
            "languages/AARCH64/AARCH64.ldefs",
        ] {
            assert!(root.join(file).is_file(), "{file} missing under {root:?}");
        }
        assert_eq!(embedded_sleigh_specs_root(), root, "unpacked once");
        assert!(
            sleigh_specs_complete(&root),
            "the embedded tree is complete"
        );
    }

    #[test]
    fn embedded_sleigh_specs_root_tracks_changes_to_sleigh_cache_dir() {
        let _guard = resource_env_lock();
        let first = fission_util::tempdir::tempdir().unwrap();
        let second = fission_util::tempdir::tempdir().unwrap();
        let previous = std::env::var_os("FISSION_SLEIGH_CACHE_DIR");
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: serialized by `resource_env_lock()`.
                unsafe {
                    match &self.0 {
                        Some(v) => std::env::set_var("FISSION_SLEIGH_CACHE_DIR", v),
                        None => std::env::remove_var("FISSION_SLEIGH_CACHE_DIR"),
                    }
                }
            }
        }
        let _restore = Restore(previous);

        // SAFETY: serialized by `resource_env_lock()`.
        unsafe { std::env::set_var("FISSION_SLEIGH_CACHE_DIR", first.path()) };
        let first_root = embedded_sleigh_specs_root();
        assert!(
            first_root.starts_with(first.path()),
            "{first_root:?} is not under {:?}",
            first.path()
        );

        // SAFETY: serialized by `resource_env_lock()`.
        unsafe { std::env::set_var("FISSION_SLEIGH_CACHE_DIR", second.path()) };
        let second_root = embedded_sleigh_specs_root();
        assert!(
            second_root.starts_with(second.path()),
            "{second_root:?} is not under {:?}",
            second.path()
        );
        assert_ne!(first_root, second_root);
        assert_eq!(embedded_sleigh_specs_root(), second_root, "cached per base");
    }

    /// A spec root is complete with source and either compiled form: the
    /// digest manifest (no `.sla` at all, as embedded) or a pre-ADR 0022
    /// `compiled/` directory. Source alone, or a compiled form alone, is not.
    #[test]
    fn a_spec_root_is_complete_with_source_and_either_compiled_form() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let root = dir.path();
        let pinned = root.join(fission_sleigh_specs::DIGEST_MANIFEST);
        fs::write(&pinned, "").unwrap();
        assert!(!sleigh_specs_complete(root), "digests without source");
        fs::create_dir_all(root.join("languages")).unwrap();
        assert!(sleigh_specs_complete(root), "source + digest manifest");
        fs::remove_file(&pinned).unwrap();
        assert!(!sleigh_specs_complete(root), "source alone");
        fs::create_dir_all(root.join("compiled")).unwrap();
        assert!(sleigh_specs_complete(root), "source + checked-in .sla");
    }

    /// The same rule holds for a tree mounted in memory, as the WebAssembly
    /// module mounts the embedded specs: nothing of it exists on disk.
    #[test]
    fn a_spec_root_mounted_in_memory_is_checked_like_one_on_disk() {
        use std::sync::Arc;
        let root = Path::new("/fission-test-mount/sleigh-specs");
        assert!(!root.exists(), "the mount point must not exist on disk");
        assert!(!sleigh_specs_complete(root), "nothing mounted");
        let file = |name: &str| (name.to_string(), Arc::<[u8]>::from(&b"x"[..]));
        crate::core::resource_fs::mount_files(root, [file("languages/x86/x86.ldefs")]);
        assert!(!sleigh_specs_complete(root), "source alone");
        crate::core::resource_fs::unmount(root);
        crate::core::resource_fs::mount_files(
            root,
            [
                file("languages/x86/x86.ldefs"),
                file(fission_sleigh_specs::DIGEST_MANIFEST),
            ],
        );
        let complete = sleigh_specs_complete(root);
        crate::core::resource_fs::unmount(root);
        assert!(complete, "source + digest manifest, in memory");
    }

    /// A `sleigh-specs/` in an auto-discovered bundle (here the user data
    /// directory, as an install from before ADR 0022 left it) does not
    /// replace the embedded specs; only an explicit root does (next test).
    #[test]
    fn an_ambient_bundle_does_not_override_the_embedded_specs() {
        let _guard = resource_env_lock();
        scratch_sleigh_cache();
        let data = fission_util::tempdir::tempdir().unwrap();
        let stale = data.path().join("fission/resources/sleigh-specs");
        fs::create_dir_all(stale.join("languages")).unwrap();
        fs::create_dir_all(stale.join("compiled")).unwrap();
        set_cli_resource_bundle_root(None);
        // SAFETY: serialized by `resource_env_lock()`.
        unsafe {
            std::env::remove_var("FISSION_RESOURCE_ROOT");
            std::env::remove_var("FISSION_SLEIGH_SPEC_DIR");
            std::env::set_var("XDG_DATA_HOME", data.path());
        }
        assert!(
            user_data_bundle_roots().contains(&data.path().join("fission/resources")),
            "the stale bundle is an ambient root"
        );
        let resolved = find_sleigh_specs_root();
        // SAFETY: same test, still holding `resource_env_lock()`.
        unsafe { std::env::remove_var("XDG_DATA_HOME") };
        assert_ne!(
            resolved, stale,
            "an ambient bundle replaced the embedded specs"
        );
        assert_eq!(resolved, embedded_sleigh_specs_root());
    }

    #[test]
    fn bundle_root_can_provide_sleigh_specs_and_ghidra_data() {
        let _guard = resource_env_lock();

        let dir = fission_util::tempdir::tempdir().unwrap();
        let ghidra_dir = dir.path().join("ghidra-data");
        let specs_dir = dir.path().join("sleigh-specs");
        fs::create_dir_all(&ghidra_dir).unwrap();
        fs::create_dir_all(&specs_dir).unwrap();

        set_cli_resource_bundle_root(Some(dir.path().to_path_buf()));
        // A named root's `ghidra-data/` is used even when it is empty, as its
        // `sleigh-specs/` is, and is then reported missing rather than
        // replaced by the embedded copy.
        assert_eq!(find_ghidra_data_dir(), Some(ghidra_dir.clone()));
        let incomplete = required_resource_statuses();
        crate::core::resources::write_embedded_ghidra_data(&ghidra_dir);
        let complete = required_resource_statuses();
        assert_eq!(find_ghidra_data_dir(), Some(ghidra_dir.clone()));
        assert_eq!(
            crate::core::resources::GhidraData::resolve(),
            crate::core::resources::GhidraData::Dir(ghidra_dir.clone())
        );
        assert_eq!(find_sleigh_specs_root(), specs_dir);

        // A root with neither directory leaves the embedded copy in place.
        let bare = fission_util::tempdir::tempdir().unwrap();
        set_cli_resource_bundle_root(Some(bare.path().to_path_buf()));
        let bare_resolved = find_ghidra_data_dir();
        set_cli_resource_bundle_root(None);

        let status = |statuses: &[RequiredResourceStatus]| {
            statuses
                .iter()
                .find(|r| r.name == "ghidra_data")
                .cloned()
                .expect("ghidra_data is reported")
        };
        let incomplete = status(&incomplete);
        assert!(!incomplete.present, "{incomplete:?}");
        assert!(
            incomplete
                .path
                .starts_with(&ghidra_dir.display().to_string())
                && incomplete.path.contains("no Ghidra/ tree"),
            "{incomplete:?}"
        );
        let complete = status(&complete);
        assert!(complete.present, "{complete:?}");
        assert_eq!(complete.path, ghidra_dir.display().to_string());
        assert_eq!(bare_resolved, None);
    }

    #[cfg(unix)]
    #[test]
    fn canonical_exe_resolves_pinned_generation_across_atomic_current_flip() {
        use std::os::unix::fs::symlink;

        let dir = fission_util::tempdir::tempdir().unwrap();
        let prefix = fs::canonicalize(dir.path()).unwrap();
        let bin_dir = prefix.join("bin");
        let store = prefix.join("lib").join("fission");
        let v1_root = store.join("releases").join("v0.3.0");
        let v2_root = store.join("releases").join("v0.4.0");
        fs::create_dir_all(&bin_dir).unwrap();
        for gen_root in [&v1_root, &v2_root] {
            fs::create_dir_all(gen_root.join("bin")).unwrap();
            fs::create_dir_all(gen_root.join("share/fission/sleigh-specs")).unwrap();
            fs::write(gen_root.join("bin/fission_cli"), b"#!/bin/sh\n").unwrap();
        }

        let current_link = store.join("current");
        symlink("releases/v0.3.0", &current_link).unwrap();
        let launcher = bin_dir.join("fission_cli");
        symlink("../lib/fission/current/bin/fission_cli", &launcher).unwrap();

        let v1_share = v1_root.join("share/fission");
        let v2_share = v2_root.join("share/fission");
        let prefix_share = prefix.join("share/fission");

        let roots_before: Vec<PathBuf> = exe_adjacent_bundle_roots_for_exe(&launcher)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        let idx_v1 = roots_before
            .iter()
            .position(|p| p == &v1_share)
            .expect("v1 share root");
        let idx_prefix = roots_before
            .iter()
            .position(|p| p == &prefix_share)
            .expect("prefix share fallback");
        assert!(
            idx_v1 < idx_prefix,
            "canonical generation share must resolve before prefix fallback: {roots_before:?}"
        );

        // Simulate atomic upgrade of `current` while a v0.3.0 process is still running.
        let current_tmp = store.join(".current.tmp");
        symlink("releases/v0.4.0", &current_tmp).unwrap();
        fs::rename(&current_tmp, &current_link).unwrap();

        let roots_after: Vec<PathBuf> = exe_adjacent_bundle_roots_for_exe(&launcher)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        let idx_v2 = roots_after
            .iter()
            .position(|p| p == &v2_share)
            .expect("v2 share root");
        let idx_prefix_after = roots_after
            .iter()
            .position(|p| p == &prefix_share)
            .expect("prefix share fallback");
        assert!(idx_v2 < idx_prefix_after, "{roots_after:?}");
        assert!(
            !roots_after.contains(&v1_share),
            "new launcher invocations must not resolve v1 after flip: {roots_after:?}"
        );

        // An already-running process from v0.3.0 holds its canonical executable path
        // and continues resolving v0.3.0 resources exclusively over v0.4.0.
        let pinned_v1_exe = v1_root.join("bin/fission_cli");
        let pinned_roots: Vec<PathBuf> = exe_adjacent_bundle_roots_for_exe(&pinned_v1_exe)
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert!(pinned_roots.contains(&v1_share), "{pinned_roots:?}");
        assert!(
            !pinned_roots.contains(&v2_share) && !pinned_roots.contains(&prefix_share),
            "pinned generation must remain isolated from v2 and prefix symlink: {pinned_roots:?}"
        );
    }
}
