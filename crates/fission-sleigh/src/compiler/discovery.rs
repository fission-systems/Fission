use super::*;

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

/// Where a spec root built before ADR 0022 keeps its compiled `.sla` images
/// (`compiled/<arch>/<entry>.sla`). A current root has none: its images are
/// compiled from source ([`packaged_sla_for_entry_spec`]).
pub fn sleigh_compiled_root() -> PathBuf {
    sleigh_specs_root().join("compiled")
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
/// A spec root built before ADR 0022 ships `compiled/<arch>/<entry>.sla`, and
/// that file is used as it is. Otherwise an entry whose element-stream digest
/// is pinned in the root's `compiled.sha256` is compiled from its `.slaspec`
/// by `fission-slacomp` on first use, checked against that digest and cached
/// ([`compiled_sla_from_source`]). An entry without a digest (Ghidra's `Toy`)
/// has no compiled form.
pub fn packaged_sla_for_entry_spec(entry_spec: &Path) -> Result<Option<PathBuf>> {
    match sla_identity_for_entry_spec(entry_spec)? {
        None => Ok(None),
        Some(SlaIdentity::CheckedIn(path)) => Ok(Some(path)),
        Some(SlaIdentity::Pinned { digest }) => {
            let stem = entry_id_from_path(entry_spec)?;
            let arch = infer_arch_from_entry_spec(entry_spec)?;
            compiled_sla_from_source(&sleigh_specs_root(), entry_spec, &arch, &stem, &digest)
                .map(Some)
        }
    }
}

/// What determines an entry's `.sla` image, found without compiling or
/// reading it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlaIdentity {
    /// A spec root built before ADR 0022: the image is this file.
    CheckedIn(PathBuf),
    /// The image is compiled from source and accepted only if its element
    /// stream has this SHA-256 (lowercase hex, from `compiled.sha256`), so the
    /// digest alone fixes what the image decodes to.
    Pinned { digest: String },
}

/// The [`SlaIdentity`] of `entry_spec` under the resolved spec root, or `None`
/// when the entry has no compiled form. Reads no image and compiles nothing.
pub fn sla_identity_for_entry_spec(entry_spec: &Path) -> Result<Option<SlaIdentity>> {
    let stem = entry_id_from_path(entry_spec)?;
    let arch = infer_arch_from_entry_spec(entry_spec)?;
    let root = sleigh_specs_root();
    let checked_in = root
        .join("compiled")
        .join(&arch)
        .join(format!("{stem}.sla"));
    if checked_in.is_file() {
        return Ok(Some(SlaIdentity::CheckedIn(checked_in)));
    }
    Ok(pinned_stream_digest(&root, &arch, &stem)?.map(|digest| SlaIdentity::Pinned { digest }))
}

/// Same as [`packaged_sla_for_entry_spec`], but required for production lift frontends.
pub fn require_packaged_sla_for_entry_spec(entry_spec: &Path) -> Result<PathBuf> {
    packaged_sla_for_entry_spec(entry_spec)?.ok_or_else(|| missing_compiled_sla(entry_spec))
}

/// The error for an entry that has no compiled form.
pub(crate) fn missing_compiled_sla(entry_spec: &Path) -> anyhow::Error {
    let root = sleigh_specs_root();
    anyhow!(
        "missing compiled .sla for {}: no digest for it in {} and no {}",
        entry_spec.display(),
        root.join(fission_sleigh_specs::DIGEST_MANIFEST).display(),
        sleigh_compiled_root().display()
    )
}

/// [`require_packaged_sla_for_entry_spec`] for `languages/<arch>/<entry_id>.slaspec`
/// under the resolved spec root.
pub fn sla_for_language(arch: &str, entry_id: &str) -> Result<PathBuf> {
    require_packaged_sla_for_entry_spec(
        &sleigh_languages_root()
            .join(arch)
            .join(format!("{entry_id}.slaspec")),
    )
}

/// Every entry of the resolved spec root that has a compiled form, as
/// `(arch, entry id)` in path order: the entries of its `compiled.sha256`, or,
/// in a root built before ADR 0022 that has none, the `.sla` files under
/// `compiled/`. Pass each to [`sla_for_language`] for its image.
pub fn compiled_language_entries() -> Result<Vec<(String, String)>> {
    let root = sleigh_specs_root();
    let path = root.join(fission_sleigh_specs::DIGEST_MANIFEST);
    if let Ok(text) = fs::read_to_string(&path) {
        let digests = fission_sleigh_specs::parse_digest_manifest(&text)
            .map_err(|e| anyhow!("{}: {e}", path.display()))?;
        return digests
            .into_keys()
            .map(|entry| {
                entry
                    .split_once('/')
                    .map(|(arch, id)| (arch.to_string(), id.to_string()))
                    .ok_or_else(|| anyhow!("{}: entry {entry} is not <arch>/<id>", path.display()))
            })
            .collect();
    }
    let compiled = sleigh_compiled_root();
    let mut out = Vec::new();
    for arch in fs::read_dir(&compiled).with_context(|| format!("read {}", compiled.display()))? {
        let arch = arch?.path();
        for sla in fs::read_dir(&arch)? {
            let sla = sla?.path();
            if sla.extension().is_some_and(|e| e == "sla") {
                let name = |p: &Path| {
                    p.file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                };
                out.push((
                    arch.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    name(&sla),
                ));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The digest pinned for `<arch>/<stem>` in `root`'s `compiled.sha256`;
/// `None` when the root has no manifest or the entry is not in it.
fn pinned_stream_digest(root: &Path, arch: &str, stem: &str) -> Result<Option<String>> {
    type Digests = std::sync::Arc<BTreeMap<String, String>>;
    // Parsed once per root and process, a missing file included: every
    // frontend and register-map lookup asks. A process that creates or edits
    // `compiled.sha256` under a root it already asked about keeps seeing the
    // first version. The CLI never does, and nextest runs each test in its
    // own process, but an in-process test must not rewrite a manifest it has
    // already resolved; give it a fresh root instead.
    static PARSED: std::sync::Mutex<BTreeMap<PathBuf, Option<Digests>>> =
        std::sync::Mutex::new(BTreeMap::new());
    if let Some(parsed) = PARSED.lock().unwrap_or_else(|e| e.into_inner()).get(root) {
        return Ok(parsed
            .as_ref()
            .and_then(|digests| digests.get(&format!("{arch}/{stem}")).cloned()));
    }
    let path = root.join(fission_sleigh_specs::DIGEST_MANIFEST);
    let parsed = match fs::read_to_string(&path) {
        Ok(text) => Some(std::sync::Arc::new(
            fission_sleigh_specs::parse_digest_manifest(&text)
                .map_err(|e| anyhow!("{}: {e}", path.display()))?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let digest = parsed
        .as_ref()
        .and_then(|digests| digests.get(&format!("{arch}/{stem}")).cloned());
    PARSED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(root.to_path_buf(), parsed);
    Ok(digest)
}

/// Compiled images resolved in this process, by entry spec path.
static SOURCE_SLA: std::sync::Mutex<BTreeMap<PathBuf, PathBuf>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Compile `entry_spec` to a `.sla` image, or reuse the one an earlier
/// process compiled from the same sources.
///
/// The image lives at `<cache>/sla/<source key>/<arch>/<stem>.sla`, where the
/// key names every input ([`sla_source_key`]). Whether compiled now or found
/// in the cache, its element stream is checked against `digest` before it is
/// returned, once per process and entry: the cache is the only source of the
/// `.sla`, so a cached file that was damaged or replaced since must not be
/// lifted. A cached file that does not match is logged, compiled again and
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
) -> Result<PathBuf> {
    let mut resolved = SOURCE_SLA.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(path) = resolved.get(entry_spec) {
        return Ok(path.clone());
    }
    let key = sla_source_key(root, arch, digest)?;
    let path = resolve_source_sla(
        &sleigh_build_cache_root(),
        &key,
        root,
        entry_spec,
        arch,
        stem,
        digest,
    )?;
    resolved.insert(entry_spec.to_path_buf(), path.clone());
    Ok(path)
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
) -> Result<PathBuf> {
    let relative = Path::new("sla")
        .join(key)
        .join(arch)
        .join(format!("{stem}.sla"));
    let path = cache_root.join(&relative);
    match fs::read(&path) {
        Ok(image) => match check_sla_stream(&image, digest) {
            Ok(()) => return Ok(path),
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
    let image = fission_slacomp::compile_slaspec(entry_spec)
        .map_err(|e| anyhow!("compile SLEIGH spec {}: {e}", entry_spec.display()))?;
    check_sla_stream(&image, digest).map_err(|why| {
        anyhow!(
            "{} compiles to an image other than the one {} pins {arch}/{stem} to ({why:#}): \
             the spec source is not the one the digest was recorded for",
            entry_spec.display(),
            root.join(fission_sleigh_specs::DIGEST_MANIFEST).display()
        )
    })?;
    tracing::info!(
        "compiled SLEIGH {arch}/{stem} from source in {:.2}s",
        start.elapsed().as_secs_f64()
    );

    match install_sla(&path, &image, digest) {
        Ok(()) => Ok(path),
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
            Ok(fallback)
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Compiles [`resolve_source_sla`] ran on this thread, for its tests.
    static SOURCE_COMPILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Where compiled `.sla` go when the cache cannot be written: a directory of
/// this process's own under the system temp directory.
fn unwritable_cache_fallback_root() -> PathBuf {
    std::env::temp_dir().join(format!("fission-sleigh-{}", std::process::id()))
}

/// `Ok` when `image`'s element stream hashes to `digest`.
fn check_sla_stream(image: &[u8], digest: &str) -> Result<()> {
    let stream = sla::inflate_sla_image(image)?;
    let produced = fission_util::hex::to_hex(&fission_util::sha256::sha256(&stream));
    if produced != digest {
        bail!("element stream {produced}, pinned {digest}");
    }
    Ok(())
}

/// Write `image` to `path` through a temporary file and a rename, which also
/// replaces a damaged file there. When the rename fails but `path` now holds
/// an image matching `digest` (another process installed it), that is
/// success.
fn install_sla(path: &Path, image: &[u8], digest: &str) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent", path.display()))?;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let staging = dir.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    fs::write(&staging, image).with_context(|| format!("write {}", staging.display()))?;
    if let Err(e) = fs::rename(&staging, path) {
        let _ = fs::remove_file(&staging);
        let installed = fs::read(path).is_ok_and(|other| check_sla_stream(&other, digest).is_ok());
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
        for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
            let path = entry?.path();
            if path.is_dir() {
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
        let contents = fs::read(path).with_context(|| format!("read {}", path.display()))?;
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

    /// A spec root holding only the 6502 sources (small and quick to compile),
    /// and the digest the resolved root pins for `6502/6502`.
    fn root_with_6502() -> (fission_util::tempdir::TempDir, PathBuf, String) {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let root = dir.path().join("sleigh-specs");
        copy_tree(
            &sleigh_languages_root().join("6502"),
            &root.join("languages").join("6502"),
        );
        let digest = pinned_stream_digest(&sleigh_specs_root(), "6502", "6502")
            .unwrap()
            .expect("6502/6502 pinned");
        (dir, root, digest)
    }

    #[test]
    fn a_compile_matching_its_pinned_digest_is_cached() {
        let (_dir, root, digest) = root_with_6502();
        let spec = root.join("languages/6502/6502.slaspec");
        let sla = compiled_sla_from_source(&root, &spec, "6502", "6502", &digest).unwrap();
        let stream = sla::inflate_sla_image(&fs::read(&sla).unwrap()).unwrap();
        assert_eq!(
            fission_util::hex::to_hex(&fission_util::sha256::sha256(&stream)),
            digest
        );
        let key = sla_source_key(&root, "6502", &digest).unwrap();
        assert!(sla.starts_with(sleigh_build_cache_root().join("sla").join(key)));
        // A second resolution reuses it.
        assert_eq!(
            compiled_sla_from_source(&root, &spec, "6502", "6502", &digest).unwrap(),
            sla
        );
    }

    /// Negative control: when the pinned digest is not what the source
    /// compiles to, the image is refused and nothing is cached for it.
    #[test]
    fn a_compile_that_differs_from_its_pinned_digest_is_refused() {
        let (_dir, root, _) = root_with_6502();
        let spec = root.join("languages/6502/6502.slaspec");
        let wrong = "0".repeat(64);
        let err = compiled_sla_from_source(&root, &spec, "6502", "6502", &wrong)
            .expect_err("a mismatching digest must be refused");
        assert!(
            err.to_string().contains("pins 6502/6502"),
            "unexpected error: {err:#}"
        );
        let key = sla_source_key(&root, "6502", &wrong).unwrap();
        assert!(!sleigh_build_cache_root()
            .join("sla")
            .join(key)
            .join("6502/6502.sla")
            .exists());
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
        let root = fission_core::resource_roots::embedded_sleigh_specs_root();
        assert_eq!(
            sla_source_key(&root, "x86", "irrelevant").unwrap(),
            format!("embedded-{}", fission_sleigh_specs::ID)
        );
    }
}
