use super::*;
use fission_core::resource_fs as rfs;

pub fn spec_root_for_arch(arch: &str) -> PathBuf {
    let arch = canonical_processor_name(arch).unwrap_or_else(|| arch.to_string());
    sleigh_languages_root().join(arch)
}

pub fn ghidra_language_manifest_path() -> PathBuf {
    sleigh_specs_root().join(GHIDRA_LANGUAGE_MANIFEST_FILE)
}

fn repo_root() -> PathBuf {
    fission_core::utils::find_workspace_root("FISSION_ROOT").unwrap_or_else(|| PathBuf::from("."))
}

pub fn sleigh_specs_root() -> PathBuf {
    fission_core::resource_roots::find_sleigh_specs_root()
}

pub fn sleigh_languages_root() -> PathBuf {
    sleigh_specs_root().join("languages")
}

fn normalize_sleigh_specs_root(path: PathBuf) -> PathBuf {
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "languages")
    {
        return path.parent().unwrap_or(&path).to_path_buf();
    }
    path
}

pub fn sleigh_build_cache_root() -> PathBuf {
    if let Some(path) = env::var_os("FISSION_SLEIGH_CACHE_DIR") {
        return PathBuf::from(path);
    }

    if let Some(path) = env::var_os("CARGO_TARGET_DIR") {
        let target = PathBuf::from(path);
        return if target.is_absolute() {
            target.join("fission-sleigh")
        } else {
            repo_root().join(target).join("fission-sleigh")
        };
    }

    fission_core::resource_roots::fission_cache_dir()
        .map(|d| d.join("fission-sleigh"))
        .unwrap_or_else(|| repo_root().join("target").join("fission-sleigh"))
}

pub fn generated_root() -> PathBuf {
    sleigh_build_cache_root().join("generated")
}

pub fn generated_root_for_arch(arch: &str) -> PathBuf {
    generated_root().join(canonical_processor_name(arch).unwrap_or_else(|| arch.to_string()))
}

/// The `.sla` image for an entry spec, or `None` when the entry has no
/// compiled form.
///
/// An entry whose element-stream digest is pinned in the `compiled.sha256`
/// compiled into the binary ([`fission_sleigh_specs::pinned_digests`]) is
/// compiled from its `.slaspec` under the resolved spec root by
/// `fission-slacomp` on first use, checked against that digest and cached
/// ([`compiled_sla_from_source`]). The digests come from the binary, never
/// from the spec root, so neither an unpacked tree nor a root given at run
/// time can change what counts as the right image; a root whose source
/// differs fails to compile to it. A `compiled/` directory in a root built
/// before ADR 0022 is ignored. An entry without a digest (Ghidra's `Toy`)
/// has no compiled form.
///
/// Production code parses [`VerifiedSla::image`], the bytes that were
/// checked: the file at [`VerifiedSla::path`] stays in a cache that can
/// change after the check, so it must not be read again.
pub fn packaged_sla_image_for_entry_spec(entry_spec: &Path) -> Result<Option<VerifiedSla>> {
    Ok(packaged_sla_with_stream_for_entry_spec(entry_spec)?.map(|(sla, _)| sla))
}

/// Like [`packaged_sla_image_for_entry_spec`], also returning the inflated
/// element stream when this call performed the initial cache/compile verification
/// so callers that immediately decode the stream avoid inflating the `.sla` twice.
pub fn packaged_sla_with_stream_for_entry_spec(
    entry_spec: &Path,
) -> Result<Option<(VerifiedSla, Option<Vec<u8>>)>> {
    match sla_identity_for_entry_spec(entry_spec)? {
        None => Ok(None),
        Some(SlaIdentity { digest }) => {
            let stem = entry_id_from_path(entry_spec)?;
            let arch = infer_arch_from_entry_spec(entry_spec)?;
            compiled_sla_with_stream_from_source(
                &sleigh_specs_root(),
                entry_spec,
                &arch,
                &stem,
                &digest,
            )
            .map(Some)
        }
    }
}

/// The cached file of [`packaged_sla_image_for_entry_spec`], for tools that
/// want a path (examples, the `.sla` decoder's own tests). It was checked when
/// resolved, but the file can change afterwards: lift from
/// [`packaged_sla_image_for_entry_spec`]'s bytes instead.
pub fn packaged_sla_for_entry_spec(entry_spec: &Path) -> Result<Option<PathBuf>> {
    Ok(packaged_sla_image_for_entry_spec(entry_spec)?.map(|sla| sla.path))
}

/// A `.sla` image whose element stream was checked against its pinned
/// digest, kept in memory so that what is parsed is what was checked.
/// `path` is where the image is cached; it names the image in messages and
/// keys, and is not to be read again.
#[derive(Clone)]
pub struct VerifiedSla {
    pub path: PathBuf,
    pub image: std::sync::Arc<[u8]>,
}

/// Shows the path and length: the image is megabytes.
impl std::fmt::Debug for VerifiedSla {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VerifiedSla({}, {} bytes)",
            self.path.display(),
            self.image.len()
        )
    }
}

/// What determines an entry's `.sla` image, found without compiling or
/// reading it: the SHA-256 (lowercase hex) its element stream must have. The
/// image is accepted only with that digest, so the digest alone fixes what
/// it decodes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaIdentity {
    pub digest: String,
}

/// The [`SlaIdentity`] of `entry_spec`, or `None` when the entry has no
/// compiled form. Reads no image and compiles nothing.
pub fn sla_identity_for_entry_spec(entry_spec: &Path) -> Result<Option<SlaIdentity>> {
    let stem = entry_id_from_path(entry_spec)?;
    let arch = infer_arch_from_entry_spec(entry_spec)?;
    Ok(pinned_stream_digest(&arch, &stem).map(|digest| SlaIdentity { digest }))
}

/// Same as [`packaged_sla_image_for_entry_spec`], but required for production lift frontends.
pub fn require_packaged_sla_image_for_entry_spec(entry_spec: &Path) -> Result<VerifiedSla> {
    packaged_sla_image_for_entry_spec(entry_spec)?.ok_or_else(|| missing_compiled_sla(entry_spec))
}

/// Same as [`packaged_sla_for_entry_spec`], but required. A path for tools;
/// see there.
pub fn require_packaged_sla_for_entry_spec(entry_spec: &Path) -> Result<PathBuf> {
    require_packaged_sla_image_for_entry_spec(entry_spec).map(|sla| sla.path)
}

/// The error for an entry that has no compiled form.
pub(crate) fn missing_compiled_sla(entry_spec: &Path) -> anyhow::Error {
    anyhow!(
        "missing compiled .sla for {}: no digest is pinned for it in the compiled-in {}",
        entry_spec.display(),
        fission_sleigh_specs::DIGEST_MANIFEST
    )
}

/// [`require_packaged_sla_image_for_entry_spec`] for
/// `languages/<arch>/<entry_id>.slaspec` under the resolved spec root.
pub fn sla_image_for_language(arch: &str, entry_id: &str) -> Result<VerifiedSla> {
    require_packaged_sla_image_for_entry_spec(
        &sleigh_languages_root()
            .join(arch)
            .join(format!("{entry_id}.slaspec")),
    )
}

/// The cached file of [`sla_image_for_language`], for tools; see
/// [`packaged_sla_for_entry_spec`].
pub fn sla_for_language(arch: &str, entry_id: &str) -> Result<PathBuf> {
    sla_image_for_language(arch, entry_id).map(|sla| sla.path)
}

/// Every entry that has a compiled form, as `(arch, entry id)` in path
/// order: the entries of the compiled-in `compiled.sha256`. Pass each to
/// [`sla_for_language`] for its image.
pub fn compiled_language_entries() -> Result<Vec<(String, String)>> {
    fission_sleigh_specs::pinned_digests()
        .keys()
        .map(|entry| {
            entry
                .split_once('/')
                .map(|(arch, id)| (arch.to_string(), id.to_string()))
                .ok_or_else(|| anyhow!("compiled-in digest entry {entry} is not <arch>/<id>"))
        })
        .collect()
}

/// The digest pinned for `<arch>/<stem>` in the compiled-in `compiled.sha256`.
fn pinned_stream_digest(arch: &str, stem: &str) -> Option<String> {
    fission_sleigh_specs::pinned_digests()
        .get(&format!("{arch}/{stem}"))
        .cloned()
}

/// Compiled images resolved in this process, by entry spec path. Each entry
/// has its own lock, so resolving one language never waits on another's
/// compile; the map's own lock is held only to find or add an entry.
type SourceSlaSlot = std::sync::Arc<std::sync::Mutex<Option<VerifiedSla>>>;
static SOURCE_SLA: std::sync::Mutex<BTreeMap<PathBuf, SourceSlaSlot>> =
    std::sync::Mutex::new(BTreeMap::new());

/// The lock and memo [`compiled_sla_from_source`] holds while it resolves
/// `entry_spec`.
fn source_sla_slot(entry_spec: &Path) -> SourceSlaSlot {
    SOURCE_SLA
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(entry_spec.to_path_buf())
        .or_default()
        .clone()
}

/// Compile `entry_spec` to a `.sla` image, or reuse the one an earlier
/// process compiled from the same sources.
///
/// The image lives at `<cache>/sla/<source key>/<arch>/<stem>.sla`, where the
/// key names every input ([`sla_source_key`]). Whether compiled now or found
/// in the cache, its element stream is checked against `digest` before it is
/// returned, once per process and entry, and the checked bytes are what is
/// returned and memoized ([`VerifiedSla`]): the cache is the only source of
/// the `.sla`, so a cached file damaged or replaced before or after the check
/// must not be lifted, and nothing reads it again. A cached file that does not match is logged, compiled again and
/// replaced. A compile whose output differs from the pinned digest is an
/// error: the source is not the one the digest was recorded for, and nothing
/// is lifted from it (`README.md`, "Changing a spec"). Files are written under
/// a temporary name and renamed into place, so concurrent processes never
/// read a partial image. When the cache cannot be written (read-only, or not
/// a directory), the image goes to a per-process temporary directory instead,
/// with one warning per process.
pub fn compiled_sla_from_source(
    root: &Path,
    entry_spec: &Path,
    arch: &str,
    stem: &str,
    digest: &str,
) -> Result<VerifiedSla> {
    compiled_sla_with_stream_from_source(root, entry_spec, arch, stem, digest).map(|(sla, _)| sla)
}

fn compiled_sla_with_stream_from_source(
    root: &Path,
    entry_spec: &Path,
    arch: &str,
    stem: &str,
    digest: &str,
) -> Result<(VerifiedSla, Option<Vec<u8>>)> {
    let slot = source_sla_slot(entry_spec);
    let mut resolved = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(sla) = resolved.as_ref() {
        return Ok((sla.clone(), None));
    }
    let key = sla_source_key(root, arch, digest)?;
    let (sla, stream) = resolve_source_sla(
        &sleigh_build_cache_root(),
        &key,
        root,
        entry_spec,
        arch,
        stem,
        digest,
    )?;
    *resolved = Some(sla.clone());
    Ok((sla, Some(stream)))
}

/// [`compiled_sla_from_source`] without the per-process memo, with the cache
/// root given: `<cache_root>/sla/<key>/<arch>/<stem>.sla`.
fn resolve_source_sla(
    cache_root: &Path,
    key: &str,
    root: &Path,
    entry_spec: &Path,
    arch: &str,
    stem: &str,
    digest: &str,
) -> Result<(VerifiedSla, Vec<u8>)> {
    let relative = Path::new("sla")
        .join(key)
        .join(arch)
        .join(format!("{stem}.sla"));
    let path = cache_root.join(&relative);
    match rfs::read(&path) {
        Ok(image) => match check_sla_stream(&image, digest) {
            Ok(stream) => {
                return Ok((
                    VerifiedSla {
                        path,
                        image: image.into(),
                    },
                    stream,
                ))
            }
            Err(why) => tracing::warn!(
                "cached {} is not the image pinned for {arch}/{stem} ({why:#}); compiling it again",
                path.display()
            ),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(
            "could not read cached {} ({e}); compiling it again",
            path.display()
        ),
    }

    let start = std::time::Instant::now();
    #[cfg(test)]
    SOURCE_COMPILES.with(|n| n.set(n.get() + 1));
    // Through the resource reader: a WebAssembly build serves the spec tree
    // from memory.
    let (image, diagnostics) =
        fission_slacomp::compile_slaspec_with_reader(entry_spec, |path| rfs::read(path))
            .map_err(|e| anyhow!("compile SLEIGH spec {}: {e}", entry_spec.display()))?;
    // The compiler's own notes on a spec that compiled (NOP constructors,
    // unreferenced tables, ...) are for spec authors, not for every user's
    // first run: debug level only.
    for line in &diagnostics {
        tracing::debug!(target: "fission_slacomp", "{arch}/{stem}: {line}");
    }
    let stream = check_sla_stream(&image, digest).map_err(|why| {
        anyhow!(
            "{} (spec root {}) compiles to an image other than the one the compiled-in {} \
             pins {arch}/{stem} to ({why:#}): the spec source is not the one this binary was \
             built with",
            entry_spec.display(),
            root.display(),
            fission_sleigh_specs::DIGEST_MANIFEST
        )
    })?;
    tracing::info!(
        "compiled SLEIGH {arch}/{stem} from source in {:.2}s",
        start.elapsed().as_secs_f64()
    );

    let verified = |path: PathBuf| VerifiedSla {
        path,
        image: image.as_slice().into(),
    };
    match install_sla(&path, &image, digest) {
        Ok(()) => Ok((verified(path), stream)),
        Err(e) => {
            let fallback = unwritable_cache_fallback_root().join(&relative);
            static WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    "cannot write the SLEIGH cache under {} ({e:#}); compiled .sla go to {} for \
                     this process and are compiled again by the next one",
                    cache_root.display(),
                    unwritable_cache_fallback_root().display()
                );
            }
            install_sla(&fallback, &image, digest).with_context(|| {
                format!(
                    "cannot write {} ({e:#}) nor its per-process fallback",
                    path.display()
                )
            })?;
            Ok((verified(fallback), stream))
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Compiles [`resolve_source_sla`] ran on this thread, for its tests.
    static SOURCE_COMPILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Where compiled `.sla` go when the cache cannot be written: this process's
/// own directory inside one private to the user
/// ([`fission_util::tempdir::private_temp_dir`]), or, when even that cannot be
/// had, a fresh directory this process created exclusively. Never a path in
/// the shared temp directory that another user could have planted.
fn unwritable_cache_fallback_root() -> PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        fission_util::tempdir::private_temp_dir("fission-sleigh")
            .map(|dir| dir.join(rfs::process_tag().to_string()))
            .or_else(|_| fission_util::tempdir::tempdir().map(fission_util::tempdir::TempDir::keep))
            .unwrap_or_else(|e| {
                tracing::error!("no fallback directory for compiled SLEIGH images: {e}");
                PathBuf::from("/nonexistent-fission-sleigh-fallback")
            })
    })
    .clone()
}

/// `Ok(stream)` when `image`'s element stream hashes to `digest`.
fn check_sla_stream(image: &[u8], digest: &str) -> Result<Vec<u8>> {
    let stream = sla::inflate_sla_image(image)?;
    let produced = fission_util::hex::to_hex(&fission_util::sha256::sha256(&stream));
    if produced != digest {
        bail!("element stream {produced}, pinned {digest}");
    }
    Ok(stream)
}

/// Write `image` to `path` through a temporary file and a rename, which also
/// replaces a damaged file there. When the rename fails but `path` now holds
/// an image matching `digest` (another process installed it), that is
/// success.
fn install_sla(path: &Path, image: &[u8], digest: &str) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent", path.display()))?;
    rfs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    // Staging files a crashed writer left behind (an hour is far longer than
    // any live write). An in-memory cache has no crashed writers, and its
    // paths are not the host's to list.
    if !rfs::is_in_memory(dir) {
        fission_util::tempdir::sweep_stale(
            dir,
            |name| name.starts_with('.') && name.ends_with(".tmp"),
            std::time::Duration::from_secs(3600),
        );
    }
    let staging = dir.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        rfs::process_tag(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    rfs::write(&staging, image).with_context(|| format!("write {}", staging.display()))?;
    if let Err(e) = rfs::rename(&staging, path) {
        let _ = rfs::remove_file(&staging);
        let installed = rfs::read(path).is_ok_and(|other| check_sla_stream(&other, digest).is_ok());
        if !installed {
            return Err(e).with_context(|| format!("install {}", path.display()));
        }
    }
    Ok(())
}

/// A name for everything a compiled image of `<root>/languages/<arch>/` is
/// built from. A tree unpacked from this binary is named by its embedded id,
/// which already covers every file in it. Any other root is hashed: each file
/// under `languages/<arch>/` (specs include files only from their own
/// directory tree) by relative path and contents, and the pinned digest.
fn sla_source_key(root: &Path, arch: &str, digest: &str) -> Result<String> {
    if fission_sleigh_specs::is_embedded_tree(root) {
        return Ok(format!("embedded-{}", fission_sleigh_specs::ID));
    }
    fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
        for path in rfs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
            if rfs::is_dir(&path) {
                walk(&path, base, out)?;
            } else {
                let rel = path.strip_prefix(base).unwrap_or(&path);
                out.push((rel.to_string_lossy().replace('\\', "/"), path));
            }
        }
        Ok(())
    }
    let arch_dir = root.join("languages").join(arch);
    let mut files = Vec::new();
    walk(&arch_dir, &arch_dir, &mut files)?;
    files.sort();
    let mut hasher = fission_util::blake3::Hasher::new();
    hasher.update(b"fission-sla-source-v1\0");
    hasher.update(digest.as_bytes());
    for (rel, path) in &files {
        let contents = rfs::read(path).with_context(|| format!("read {}", path.display()))?;
        hasher.update(&(rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(&(contents.len() as u64).to_le_bytes());
        hasher.update(&contents);
    }
    Ok(format!("root-{}", &hasher.finalize().to_hex()[..32]))
}

pub fn entry_id_from_path(entry_spec: &Path) -> Result<String> {
    let stem = entry_spec
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| anyhow!("entry spec {} has no UTF-8 file stem", entry_spec.display()))?;
    Ok(stem.to_string())
}

pub fn generated_root_for_entry_spec(entry_spec: &Path) -> Result<PathBuf> {
    let arch = infer_arch_from_entry_spec(entry_spec)?;
    let entry_id = entry_id_from_path(entry_spec)?;
    Ok(generated_root_for_arch(&arch).join(entry_id))
}

pub(super) fn generated_output_root_for_entry_spec(
    entry_spec: &Path,
    output_root: &Path,
) -> Result<PathBuf> {
    let arch = infer_arch_from_entry_spec(entry_spec)?;
    let entry_id = entry_id_from_path(entry_spec)?;
    if output_root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == entry_id)
    {
        return Ok(output_root.to_path_buf());
    }
    if output_root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == arch)
    {
        return Ok(output_root.join(entry_id));
    }
    Ok(output_root.join(arch).join(entry_id))
}

pub fn infer_arch_from_entry_spec(entry_spec: &Path) -> Result<String> {
    let parent = entry_spec.parent().ok_or_else(|| {
        anyhow!(
            "entry spec {} has no parent directory",
            entry_spec.display()
        )
    })?;
    let languages_roots = [sleigh_languages_root()];
    let mut last_error_root = None;
    for languages_root in languages_roots {
        last_error_root = Some(languages_root.clone());
        if let Ok(relative) = parent.strip_prefix(&languages_root) {
            let arch_dir = relative.components().next().ok_or_else(|| {
                anyhow!(
                    "missing arch directory for entry spec {}",
                    entry_spec.display()
                )
            })?;
            return Ok(arch_dir.as_os_str().to_string_lossy().into_owned());
        }
    }
    let languages_root = last_error_root.unwrap_or_else(sleigh_languages_root);
    bail!(
        "entry spec {} is outside compiler spec root {}",
        entry_spec.display(),
        languages_root.display()
    )
}

pub fn entry_spec_from_path(entry_spec: PathBuf) -> Result<EntrySpec> {
    let arch = infer_arch_from_entry_spec(&entry_spec)?;
    let entry_id = entry_id_from_path(&entry_spec)?;
    let entry_spec_name = entry_spec
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("entry spec {} has no UTF-8 file name", entry_spec.display()))?
        .to_string();
    Ok(EntrySpec {
        arch,
        path: entry_spec,
        entry_spec: entry_spec_name,
        entry_id,
        language_ids: Vec::new(),
        language_aliases: Vec::new(),
        processor_spec: None,
    })
}

/// Sets an environment variable for a test and puts the old value back on
/// drop, so a test that points the spec root or cache somewhere leaves the
/// process as it found it. Tests that set one still need a process of their
/// own (nextest gives each test one) to keep others from seeing the value
/// while it is set.
#[cfg(test)]
pub(crate) struct EnvVarGuard {
    key: &'static str,
    old: Option<std::ffi::OsString>,
}

#[cfg(test)]
impl EnvVarGuard {
    pub(crate) fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let old = env::var_os(key);
        env::set_var(key, value);
        Self { key, old }
    }
}

#[cfg(test)]
impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        match self.old.take() {
            Some(old) => env::set_var(self.key, old),
            None => env::remove_var(self.key),
        }
    }
}

#[cfg(test)]
mod source_sla_tests {
    use super::*;

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let path = entry.unwrap().path();
            let dest = to.join(path.file_name().unwrap());
            if path.is_dir() {
                copy_tree(&path, &dest);
            } else {
                fs::copy(&path, &dest).unwrap();
            }
        }
    }

    /// Points this test process's SLEIGH caches (compiled images, the
    /// embedded spec tree) at a scratch directory, so tests never write to or
    /// read from the user's real cache. Process-wide, set once.
    fn scratch_cache() -> PathBuf {
        static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        DIR.get_or_init(|| {
            let dir = fission_util::tempdir::tempdir().unwrap();
            let path = dir.path().to_path_buf();
            std::mem::forget(dir);
            std::env::set_var("FISSION_SLEIGH_CACHE_DIR", &path);
            path
        })
        .clone()
    }

    /// A spec root holding only the 6502 sources (small and quick to compile),
    /// copied from the checkout rather than an unpacked cache, and the digest
    /// compiled in for `6502/6502`.
    fn root_with_6502() -> (fission_util::tempdir::TempDir, PathBuf, String) {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let root = dir.path().join("sleigh-specs");
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("specs/languages/6502"),
            &root.join("languages").join("6502"),
        );
        let digest = pinned_stream_digest("6502", "6502").expect("6502/6502 pinned");
        (dir, root, digest)
    }

    #[test]
    fn a_compile_matching_its_pinned_digest_is_cached() {
        let scratch = scratch_cache();
        let (_dir, root, digest) = root_with_6502();
        let spec = root.join("languages/6502/6502.slaspec");
        let verified = compiled_sla_from_source(&root, &spec, "6502", "6502", &digest).unwrap();
        let sla = verified.path.clone();
        assert_eq!(*verified.image, *fs::read(&sla).unwrap());
        let stream = sla::inflate_sla_image(&verified.image).unwrap();
        assert_eq!(
            fission_util::hex::to_hex(&fission_util::sha256::sha256(&stream)),
            digest
        );
        let key = sla_source_key(&root, "6502", &digest).unwrap();
        assert!(
            sla.starts_with(scratch.join("sla").join(key)),
            "{}",
            sla.display()
        );
        // A second resolution reuses it.
        assert_eq!(
            compiled_sla_from_source(&root, &spec, "6502", "6502", &digest)
                .unwrap()
                .path,
            sla
        );
    }

    /// Negative control: when the pinned digest is not what the source
    /// compiles to, the image is refused and nothing is cached for it.
    #[test]
    fn a_compile_that_differs_from_its_pinned_digest_is_refused() {
        let (dir, root, _) = root_with_6502();
        let cache = dir.path().join("cache");
        let wrong = "0".repeat(64);
        let err = resolve(&cache, &root, &wrong).expect_err("a mismatching digest must be refused");
        assert!(
            err.to_string().contains("pins 6502/6502"),
            "unexpected error: {err:#}"
        );
        let key = sla_source_key(&root, "6502", &wrong).unwrap();
        assert!(!cache.join("sla").join(key).join("6502/6502.sla").exists());
    }

    /// The digest an entry must compile to comes from the binary, not from
    /// the spec root: a root whose source was edited and whose own
    /// `compiled.sha256` pins what the edited source compiles to is still
    /// refused. Negative control: the unedited root resolves (above).
    #[test]
    fn a_spec_roots_own_manifest_cannot_vouch_for_edited_source() {
        let (dir, root, pinned) = root_with_6502();
        let cache = dir.path().join("cache");
        let spec = root.join("languages/6502/6502.slaspec");
        let mut source = fs::read_to_string(&spec).unwrap();
        source.push_str("\ndefine pcodeop fission_test_only_edit;\n");
        fs::write(&spec, source).unwrap();
        let err = resolve(&cache, &root, &pinned).expect_err("edited source must be refused");
        let produced = format!("{err:#}")
            .split("element stream ")
            .nth(1)
            .and_then(|rest| rest.get(..64))
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("no produced digest in: {err:#}"));
        assert_ne!(produced, pinned);
        fs::write(
            root.join(fission_sleigh_specs::DIGEST_MANIFEST),
            format!("{produced}  6502/6502\n"),
        )
        .unwrap();
        // As production sees it: this root is the spec root.
        scratch_cache();
        let _spec_dir = EnvVarGuard::set("FISSION_SLEIGH_SPEC_DIR", &root);
        let identity = sla_identity_for_entry_spec(&spec).unwrap().expect("pinned");
        assert_eq!(
            identity.digest, pinned,
            "the root's manifest chose the digest"
        );
        assert!(resolve(&cache, &root, &identity.digest).is_err());
    }

    /// Each entry has its own lock: resolving one does not wait while another
    /// entry's lock is held (as it is for the length of that entry's compile).
    #[test]
    fn resolving_one_entry_does_not_wait_on_another() {
        scratch_cache();
        let (_dir, root, digest) = root_with_6502();
        let busy = source_sla_slot(&root.join("languages/6502/65c02.slaspec"));
        let _held = busy.lock().unwrap();
        let spec = root.join("languages/6502/6502.slaspec");
        let (tx, rx) = std::sync::mpsc::channel();
        let thread_root = root.clone();
        std::thread::spawn(move || {
            let resolved = compiled_sla_from_source(&thread_root, &spec, "6502", "6502", &digest);
            let _ = tx.send(resolved.is_ok());
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(60)),
            Ok(true),
            "6502 waited on 65c02's lock"
        );
    }

    fn compiles() -> usize {
        SOURCE_COMPILES.with(std::cell::Cell::get)
    }

    /// Resolves 6502/6502 in `root` through `cache_root`, as production does
    /// minus the per-process memo.
    fn resolve(cache_root: &Path, root: &Path, digest: &str) -> Result<PathBuf> {
        let key = sla_source_key(root, "6502", digest).unwrap();
        let spec = root.join("languages/6502/6502.slaspec");
        resolve_source_sla(cache_root, &key, root, &spec, "6502", "6502", digest)
            .map(|(s, _)| s.path)
    }

    /// Negative control for the next test: an intact cached image is used as
    /// it is, not compiled again.
    #[test]
    fn an_intact_cached_image_is_not_compiled_again() {
        let (dir, root, digest) = root_with_6502();
        let cache = dir.path().join("cache");
        let first = resolve(&cache, &root, &digest).unwrap();
        let image = fs::read(&first).unwrap();
        let before = compiles();
        assert_eq!(resolve(&cache, &root, &digest).unwrap(), first);
        assert_eq!(compiles(), before, "an intact image was compiled again");
        assert_eq!(fs::read(&first).unwrap(), image);
    }

    /// A cached image that is not the pinned one -- damaged, or a valid image
    /// of another language put in its place -- is detected on reuse, compiled
    /// again and replaced, so what is returned always matches the digest.
    #[test]
    fn a_cached_image_that_is_not_the_pinned_one_is_compiled_again_and_replaced() {
        let (dir, root, digest) = root_with_6502();
        let cache = dir.path().join("cache");
        let path = resolve(&cache, &root, &digest).unwrap();
        let good = fs::read(&path).unwrap();
        let other = fission_slacomp::compile_slaspec(&root.join("languages/6502/65c02.slaspec"))
            .expect("65c02 compiles");
        assert_ne!(other, good);
        let mut truncated = good.clone();
        truncated.truncate(good.len() / 2);
        for (what, bad) in [
            ("another language's image", other),
            ("a truncated image", truncated),
        ] {
            fs::write(&path, &bad).unwrap();
            let before = compiles();
            assert_eq!(resolve(&cache, &root, &digest).unwrap(), path, "{what}");
            assert_eq!(compiles(), before + 1, "{what} was not compiled again");
            assert_eq!(fs::read(&path).unwrap(), good, "{what} was not replaced");
            assert!(check_sla_stream(&fs::read(&path).unwrap(), &digest).is_ok());
        }
    }

    /// A cache directory that cannot be written still yields the pinned
    /// image, from the per-process fallback, with the same register map as
    /// one from a writable cache.
    #[test]
    fn an_unwritable_cache_still_yields_the_pinned_image_and_its_register_map() {
        let (dir, root, digest) = root_with_6502();
        // A regular file where the cache directory should be: no directory
        // can be created under it, whatever the user's permissions.
        let blocker = dir.path().join("not-a-directory");
        fs::write(&blocker, b"").unwrap();
        let unwritable = blocker.join("cache");
        let from_fallback = resolve(&unwritable, &root, &digest).expect("lifts without a cache");
        assert!(
            from_fallback.starts_with(unwritable_cache_fallback_root()),
            "{}",
            from_fallback.display()
        );
        let from_cache = resolve(&dir.path().join("cache"), &root, &digest).unwrap();
        let (a, b) = (
            fs::read(&from_fallback).unwrap(),
            fs::read(&from_cache).unwrap(),
        );
        assert_eq!(a, b);
        let registers = |path: &Path, bytes: &[u8]| {
            sla::load_construct_templates_from_sla_bytes(path, bytes)
                .unwrap()
                .register_map
                .into_iter()
                .map(|(name, v)| (name, (v.space.index, v.offset, v.size)))
                .collect::<BTreeMap<_, _>>()
        };
        let map = registers(&from_fallback, &a);
        assert!(!map.is_empty());
        assert_eq!(map, registers(&from_cache, &b));
        let _ = fs::remove_dir_all(unwritable_cache_fallback_root());
    }

    #[test]
    fn the_source_key_covers_every_file_of_the_arch_and_the_digest() {
        let (_dir, root, digest) = root_with_6502();
        let before = sla_source_key(&root, "6502", &digest).unwrap();
        assert_eq!(sla_source_key(&root, "6502", &digest).unwrap(), before);
        assert_ne!(
            sla_source_key(&root, "6502", &"1".repeat(64)).unwrap(),
            before
        );
        let sinc = root.join("languages/6502/6502.slaspec");
        let mut text = fs::read(&sinc).unwrap();
        text.extend_from_slice(b"\n# edited\n");
        fs::write(&sinc, text).unwrap();
        assert_ne!(sla_source_key(&root, "6502", &digest).unwrap(), before);
        fs::write(root.join("languages/6502/extra.sinc"), b"").unwrap();
        let with_extra = sla_source_key(&root, "6502", &digest).unwrap();
        assert_ne!(with_extra, before);
    }

    #[test]
    fn the_embedded_root_is_keyed_by_its_id_alone() {
        let scratch = scratch_cache();
        let root = fission_core::resource_roots::embedded_sleigh_specs_root();
        assert!(root.starts_with(&scratch), "{}", root.display());
        assert_eq!(
            sla_source_key(&root, "x86", "irrelevant").unwrap(),
            format!("embedded-{}", fission_sleigh_specs::ID)
        );
    }
}
