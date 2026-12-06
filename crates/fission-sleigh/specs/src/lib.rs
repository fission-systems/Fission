//! The SLEIGH specification source, compiled into the binary ([ADR 0022]).
//!
//! This crate's directory is the spec tree (`languages/`,
//! `ghidra_language_manifest.json`, `compiled.sha256`; see `README.md`).
//! `build.rs` packs it into one zstd-compressed archive. Everything that reads
//! specs reads files from a directory, so [`materialize`] unpacks the archive
//! into a per-version directory under a cache, checks it against the archive
//! on every call, and returns that directory. The `.sla` images are not in
//! it: `fission-sleigh` compiles each language from this source on first use
//! and checks it against the digests compiled into the binary
//! ([`pinned_digests`]), not against any file on disk.
//!
//! A spec root given explicitly (`FISSION_SLEIGH_SPEC_DIR`, `--resource-root`,
//! `FISSION_RESOURCE_ROOT`) is resolved before this; see
//! `fission_core::resource_roots::find_sleigh_specs_root`.
//!
//! [ADR 0022]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0022-one-binary-embedded-resources.md

use std::io;
use std::path::{Path, PathBuf};

mod archive;

static COMPRESSED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/specs.zst"));

/// The first 32 hex digits of the BLAKE3 digest of the uncompressed archive.
/// Two builds embed the same spec tree exactly when their ids are equal.
pub const ID: &str = env!("FISSION_SLEIGH_SPECS_ID");

/// Length of the uncompressed archive, which bounds decompression.
const UNCOMPRESSED_LEN: &str = env!("FISSION_SLEIGH_SPECS_LEN");

/// Written last into a materialized tree; a directory without it is
/// incomplete and never used.
const COMPLETE_MARKER: &str = ".fission-sleigh-specs-complete";

/// Size of the compressed archive compiled into the binary, in bytes.
#[must_use]
pub fn compressed_len() -> usize {
    COMPRESSED.len()
}

/// Every embedded file as `(path relative to the spec root, contents)`, in
/// path order. Decompresses the archive and checks that it reads back whole
/// and that it is the archive [`ID`] names.
pub fn files() -> io::Result<Vec<(String, Vec<u8>)>> {
    let capacity: usize = UNCOMPRESSED_LEN
        .parse()
        .map_err(|_| invalid("embedded length is not a number".into()))?;
    let packed = zstd::bulk::decompress(COMPRESSED, capacity)?;
    if packed.len() != capacity {
        return Err(invalid(format!(
            "archive is {} bytes, expected {capacity}",
            packed.len()
        )));
    }
    if !fission_util::blake3::hash(&packed).to_hex().starts_with(ID) {
        return Err(invalid("archive digest does not match its id".into()));
    }
    let records = archive::records(&packed).map_err(invalid)?;
    Ok(records
        .into_iter()
        .map(|(path, contents)| (path.to_string(), contents.to_vec()))
        .collect())
}

/// The embedded spec tree as a directory: `<cache_base>/<ID>`.
///
/// The directory is not trusted because it exists: every call checks that
/// its files are exactly the embedded archive (their archive digest is
/// [`ID`]; [`tree_matches_archive`]) and unpacks the archive again when they
/// are not, whether files were edited, added or removed. Unpacking goes to a
/// temporary directory that is renamed into place once complete, so
/// concurrent processes never read a half-written tree; a tree that fails the
/// check is moved aside first. Only a directory this check passed in this
/// process is an [`is_embedded_tree`].
pub fn materialize(cache_base: &Path) -> io::Result<PathBuf> {
    let target = cache_base.join(ID);
    if tree_matches_archive(&target)? {
        return Ok(mark_verified(target));
    }
    if target.exists() {
        tracing::warn!(
            "{} is not the embedded SLEIGH spec tree {ID}; unpacking it again",
            target.display()
        );
    }
    std::fs::create_dir_all(cache_base)?;
    // Staging trees a crashed process left behind.
    fission_util::tempdir::sweep_stale(
        cache_base,
        |name| name.starts_with(fission_util::tempdir::TEMPDIR_PREFIX),
        STALE_STAGING,
    );
    let staging = unpack_staging(cache_base)?;

    for _ in 0..8 {
        // Another process may have installed a good tree meanwhile.
        if tree_matches_archive(&target)? {
            return Ok(mark_verified(target));
        }
        if target.exists() {
            let aside = fission_util::tempdir::tempdir_in(cache_base)?;
            match std::fs::rename(&target, aside.path().join("stale")) {
                Ok(()) => drop(aside), // removes the stale tree
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        if std::fs::rename(staging.path(), &target).is_ok() {
            // The tree now lives at `target`; nothing left to clean up.
            // (`keep`, not `mem::forget`: forgetting leaks the path buffer.)
            let _ = staging.keep();
            return Ok(mark_verified(target));
        }
    }
    Err(io::Error::other(format!(
        "could not install the embedded SLEIGH specs at {}",
        target.display()
    )))
}

/// Unpack the archive into a fresh staging directory under `cache_base` and
/// check what landed there against the archive before it is stamped or
/// installed. A staging tree can lose files while it is written: one that
/// stalls past [`STALE_STAGING`] (a suspended laptop, a stopped process) is
/// swept by another writer, and the files written after that land in a
/// directory recreated without the earlier ones. Such a tree fails the hash,
/// and the unpack is done again.
fn unpack_staging(cache_base: &Path) -> io::Result<fission_util::tempdir::TempDir> {
    let files = files()?;
    for _ in 0..3 {
        let staging = fission_util::tempdir::tempdir_in(cache_base)?;
        #[cfg(test)]
        UNPACKS.with(|n| n.set(n.get() + 1));
        for (path, contents) in &files {
            let dest = staging.path().join(path);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&dest, contents)?;
        }
        std::fs::write(staging.path().join(COMPLETE_MARKER), ID)?;
        #[cfg(test)]
        BEFORE_CHECK.with(|hook| {
            if let Some(hook) = hook.take() {
                hook(staging.path());
            }
        });
        // Hashes the staged files and, when they are the archive, stamps
        // them so the next process need not hash them (renaming the
        // directory keeps each file's change time and inode).
        if tree_matches_archive(staging.path())? {
            return Ok(staging);
        }
        tracing::warn!(
            "unpacked SLEIGH specs at {} do not match the archive; unpacking again",
            staging.path().display()
        );
    }
    Err(io::Error::other(format!(
        "unpacked SLEIGH specs under {} never matched the archive",
        cache_base.display()
    )))
}

#[cfg(test)]
thread_local! {
    /// Runs once on a staged tree before it is checked, for tests that
    /// damage it there.
    static BEFORE_CHECK: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Archive unpacks [`materialize`] ran on this thread, for its tests.
    static UNPACKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Trees [`materialize`] checked against the archive in this process.
static VERIFIED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn mark_verified(root: PathBuf) -> PathBuf {
    let mut verified = VERIFIED.lock().unwrap_or_else(|e| e.into_inner());
    if !verified.contains(&root) {
        verified.push(root.clone());
    }
    root
}

/// Whether `root` is a tree [`materialize`] returned in this process, so its
/// files were checked against this binary's archive. Its content is then
/// fixed by [`ID`], and anything derived from it can be keyed by the id
/// alone. A directory that only looks like one (named [`ID`], with the
/// marker) is not.
#[must_use]
pub fn is_embedded_tree(root: &Path) -> bool {
    VERIFIED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|verified| verified == root)
}

/// Whether the files under `root` are exactly the embedded archive: packed
/// the way `build.rs` packs them (paths in order, the completion marker
/// left out), their BLAKE3 digest is the one [`ID`] abbreviates. A missing
/// `root`, or one without the completion marker, does not match. Anything
/// but a plain file or directory inside (a symlink, say) is a mismatch.
///
/// Hashing the 16 MB tree costs about 0.57G instructions, more than a
/// cached lift itself, so it is done once: a tree that hashes to [`ID`] gets
/// a stat stamp ([`STAT_STAMP`]: every file's path, size, change time and
/// inode), and a later check whose walk finds exactly those stats skips the
/// hash. Writing a file changes its change time (which, unlike the
/// modification time, cannot be set back), so any edit, truncation, added
/// or removed file makes the next check hash the tree again. The stamp does
/// not stand against someone who can write this user's cache and forge both
/// a file and the stamp; such a user can already change the binary's
/// environment.
pub fn tree_matches_archive(root: &Path) -> io::Result<bool> {
    if std::fs::read(root.join(COMPLETE_MARKER)).map_or(true, |id| id != ID.as_bytes()) {
        return Ok(false);
    }
    let Some(files) = walk_tree(root)? else {
        return Ok(false);
    };
    let stamp = tree_stamp(&files);
    if std::fs::read(root.join(STAT_STAMP)).is_ok_and(|recorded| recorded == stamp.as_bytes()) {
        return Ok(true);
    }
    #[cfg(test)]
    FULL_HASHES.with(|n| n.set(n.get() + 1));
    let mut hasher = fission_util::blake3::Hasher::new();
    hasher.update(archive::MAGIC);
    for (rel, path, _) in &files {
        let contents = std::fs::read(path)?;
        hasher.update(&(rel.len() as u32).to_le_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(&(contents.len() as u64).to_le_bytes());
        hasher.update(&contents);
    }
    if !hasher.finalize().to_hex().starts_with(ID) {
        return Ok(false);
    }
    // Best effort: without a stamp the next process hashes again.
    let _ = write_stamp(root, &stamp);
    Ok(true)
}

/// Age after which a staging file or directory is taken as a crashed
/// writer's and removed by the next writer; a live one is far younger.
const STALE_STAGING: std::time::Duration = std::time::Duration::from_secs(3600);

/// Stat stamp of a tree that hashed to [`ID`]; see [`tree_matches_archive`].
const STAT_STAMP: &str = ".fission-sleigh-specs-stat";

#[cfg(test)]
thread_local! {
    /// Full-tree hashes [`tree_matches_archive`] ran on this thread.
    static FULL_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Every regular file under `root` except Fission's own root-level dot files
/// (marker, stamp), as `(path with '/', path, metadata)` sorted by path;
/// `None` when the tree holds anything else (a symlink, a non-UTF-8 name).
#[allow(clippy::type_complexity)]
fn walk_tree(root: &Path) -> io::Result<Option<Vec<(String, PathBuf, std::fs::Metadata)>>> {
    fn walk(
        root: &Path,
        dir: &Path,
        out: &mut Vec<(String, PathBuf, std::fs::Metadata)>,
    ) -> io::Result<bool> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = entry.metadata()?; // not following symlinks
            let rel = path
                .strip_prefix(root)
                .map_err(|_| invalid(format!("{} outside the tree", path.display())))?;
            let Some(rel) = rel
                .components()
                .map(|c| c.as_os_str().to_str())
                .collect::<Option<Vec<_>>>()
                .map(|parts| parts.join("/"))
            else {
                return Ok(false);
            };
            if meta.is_dir() {
                if !walk(root, &path, out)? {
                    return Ok(false);
                }
            } else if meta.file_type().is_file() {
                let ours = rel == COMPLETE_MARKER || rel.starts_with(STAT_STAMP);
                if !ours {
                    out.push((rel, path, meta));
                }
            } else {
                return Ok(false);
            }
        }
        Ok(true)
    }
    let mut files = Vec::new();
    if !walk(root, root, &mut files)? {
        return Ok(None);
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Some(files))
}

fn tree_stamp(files: &[(String, PathBuf, std::fs::Metadata)]) -> String {
    use std::fmt::Write as _;
    let mut stamp = format!("{ID}\n");
    for (rel, _, meta) in files {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = writeln!(
                stamp,
                "{rel}\t{}\t{}.{}\t{}:{}",
                meta.len(),
                meta.ctime(),
                meta.ctime_nsec(),
                meta.dev(),
                meta.ino()
            );
        }
        #[cfg(not(unix))]
        {
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            let _ = writeln!(stamp, "{rel}\t{}\t{modified}", meta.len());
        }
    }
    stamp
}

/// Write the stamp through a temporary file and a rename, so a reader sees
/// the old stamp or the new one, never half of one.
fn write_stamp(root: &Path, stamp: &str) -> io::Result<()> {
    let prefix = format!("{STAT_STAMP}.");
    fission_util::tempdir::sweep_stale(root, |name| name.starts_with(&prefix), STALE_STAGING);
    let staging = root.join(format!(
        "{STAT_STAMP}.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    std::fs::write(&staging, stamp)?;
    std::fs::rename(&staging, root.join(STAT_STAMP)).inspect_err(|_| {
        let _ = std::fs::remove_file(&staging);
    })
}

/// The digests the spec tree's `compiled.sha256` pins, as compiled into this
/// binary: `<arch>/<entry>` → SHA-256 of the entry's `.sla` element stream.
/// This copy, not any file on disk, is what a compiled `.sla` is checked
/// against, so an unpacked tree or a spec root given at run time cannot
/// change what counts as the right image.
#[must_use]
pub fn pinned_digests() -> &'static std::collections::BTreeMap<String, String> {
    static PINNED: std::sync::OnceLock<std::collections::BTreeMap<String, String>> =
        std::sync::OnceLock::new();
    PINNED.get_or_init(|| {
        parse_digest_manifest(include_str!("../compiled.sha256"))
            .expect("the compiled-in compiled.sha256 parses (checked by this crate's tests)")
    })
}

/// Name of the digest manifest at the spec root: one `<sha256>  <arch>/<entry>`
/// line per language that has a compiled form, `#` comments allowed.
pub const DIGEST_MANIFEST: &str = "compiled.sha256";

/// The entries of a digest manifest ([`DIGEST_MANIFEST`]) as
/// `<arch>/<entry>` → lowercase hex SHA-256 of the entry's packed element
/// stream (a `.sla` image after its `sla\x04` header, inflated). A malformed
/// or repeated line is an error naming its line number.
pub fn parse_digest_manifest(
    text: &str,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = number + 1;
        let (digest, entry) = line
            .split_once("  ")
            .ok_or_else(|| format!("line {number}: expected `<digest>  <entry>`"))?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!("line {number}: not a lowercase SHA-256: {digest}"));
        }
        if out.insert(entry.to_string(), digest.to_string()).is_some() {
            return Err(format!("line {number}: {entry} listed twice"));
        }
    }
    Ok(out)
}

fn invalid(reason: String) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("embedded SLEIGH specs: {reason}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_archive_holds_the_spec_source_and_no_sla() {
        let files = files().expect("embedded archive reads back");
        let paths: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
        assert!(paths.windows(2).all(|w| w[0] < w[1]), "not in path order");
        let slaspecs = paths.iter().filter(|p| p.ends_with(".slaspec")).count();
        assert!(slaspecs > 100, "only {slaspecs} .slaspec embedded");
        for required in [
            "ghidra_language_manifest.json",
            "compiled.sha256",
            "languages/x86/x86-64.slaspec",
            "languages/x86/x86-64-gcc.cspec",
            "languages/x86/x86.ldefs",
            "languages/AARCH64/AARCH64.slaspec",
            "languages/ARM/ARM8_le.slaspec",
        ] {
            assert!(paths.contains(&required), "{required} not embedded");
        }
        assert!(
            !paths.iter().any(|p| p.ends_with(".sla")),
            "a .sla embedded"
        );
        assert!(
            !paths
                .iter()
                .any(|p| p.split('/').any(|c| c.starts_with('.'))),
            "a dot file embedded"
        );
    }

    #[test]
    fn the_embedded_files_are_the_checked_in_ones() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for (path, contents) in files().expect("embedded archive reads back") {
            let on_disk = std::fs::read(root.join(&path))
                .unwrap_or_else(|e| panic!("{path}: embedded but not checked in: {e}"));
            assert!(on_disk == contents, "{path}: embedded copy differs");
        }
    }

    #[test]
    fn materialize_unpacks_once_and_reuses_the_tree() {
        let base = fission_util::tempdir::tempdir().unwrap();
        // A staging tree a crashed unpack left two hours ago is swept (the
        // leftovers check below). Unix only: a read handle sets a
        // directory's time there.
        #[cfg(unix)]
        {
            let crashed = fission_util::tempdir::tempdir_in(base.path()).unwrap();
            std::fs::write(crashed.path().join("half.sinc"), b"x").unwrap();
            let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
            std::fs::File::open(crashed.path())
                .unwrap()
                .set_modified(two_hours_ago)
                .unwrap();
            std::mem::forget(crashed);
        }
        let first = materialize(base.path()).expect("unpack");
        assert_eq!(first, base.path().join(ID));
        assert!(first.join("languages/x86/x86-64.slaspec").is_file());
        assert!(first.join(COMPLETE_MARKER).is_file());
        assert!(is_embedded_tree(&first));
        assert!(!is_embedded_tree(base.path()));

        // A second call checks the tree, finds it intact and does not unpack;
        // the stamp written at unpack spares it hashing the files again.
        let unpacks = UNPACKS.with(std::cell::Cell::get);
        let hashes = FULL_HASHES.with(std::cell::Cell::get);
        assert_eq!(materialize(base.path()).unwrap(), first);
        assert_eq!(UNPACKS.with(std::cell::Cell::get), unpacks);
        assert_eq!(FULL_HASHES.with(std::cell::Cell::get), hashes);

        // Without the stamp the tree is hashed once, which stamps it again.
        std::fs::remove_file(first.join(STAT_STAMP)).unwrap();
        assert!(tree_matches_archive(&first).unwrap());
        assert_eq!(FULL_HASHES.with(std::cell::Cell::get), hashes + 1);
        assert!(tree_matches_archive(&first).unwrap());
        assert_eq!(FULL_HASHES.with(std::cell::Cell::get), hashes + 1);

        // No staging directories are left behind.
        let leftovers: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from(ID)]);
    }

    /// The unpacked tree is checked against the archive, not trusted for its
    /// marker or its stat stamp: an edited (even same-size, with its
    /// modification time restored), added or removed file is detected and
    /// the tree is unpacked again. Negative control: the intact tree in the test above
    /// is not.
    #[test]
    fn a_tree_that_differs_from_the_archive_is_unpacked_again() {
        let base = fission_util::tempdir::tempdir().unwrap();
        let tree = materialize(base.path()).expect("unpack");
        let slaspec = tree.join("languages/x86/x86-64.slaspec");
        let pspec = tree.join("languages/AARCH64/AARCH64.pspec");
        let original = std::fs::read(&slaspec).unwrap();
        #[allow(unused_mut)]
        let mut tamper: Vec<(&str, Box<dyn Fn()>)> = vec![(
            "an edited .slaspec",
            Box::new(|| std::fs::write(&slaspec, b"# edited\n").unwrap()),
        )];
        // Unix only: the stamp holds the change time there. std has no stable
        // change time on Windows, whose stamp uses the modification time.
        #[cfg(unix)]
        tamper.push((
            // Same size, same modification time: only the content and the
            // change time differ, so the stamp cannot vouch for it.
            "a same-size edit with its modification time put back",
            Box::new(|| {
                let modified = std::fs::metadata(&slaspec).unwrap().modified().unwrap();
                let mut bytes = original.clone();
                bytes[0] ^= 0x20;
                std::fs::write(&slaspec, bytes).unwrap();
                std::fs::File::options()
                    .write(true)
                    .open(&slaspec)
                    .unwrap()
                    .set_modified(modified)
                    .unwrap();
            }),
        ));
        tamper.extend::<[(&str, Box<dyn Fn()>); 3]>([
            (
                "an edited .pspec",
                Box::new(|| std::fs::write(&pspec, b"<processor_spec/>").unwrap()),
            ),
            (
                "an added file",
                Box::new(|| std::fs::write(tree.join("languages/x86/extra.sinc"), b"").unwrap()),
            ),
            (
                "a removed file",
                Box::new(|| std::fs::remove_file(&slaspec).unwrap()),
            ),
        ]);
        for (what, change) in tamper {
            change();
            assert!(!tree_matches_archive(&tree).unwrap(), "{what} not detected");
            let unpacks = UNPACKS.with(std::cell::Cell::get);
            assert_eq!(materialize(base.path()).unwrap(), tree, "{what}");
            assert_eq!(UNPACKS.with(std::cell::Cell::get), unpacks + 1, "{what}");
            assert!(tree_matches_archive(&tree).unwrap(), "{what}: not restored");
            assert_eq!(std::fs::read(&slaspec).unwrap(), original, "{what}");
            assert!(!tree.join("languages/x86/extra.sinc").exists(), "{what}");
        }
        // Nothing but the tree is left in the base directory.
        let leftovers: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from(ID)]);
    }

    /// A directory that looks like an unpacked tree -- named by the id, with
    /// the marker -- is not an embedded tree unless this process checked it.
    #[test]
    fn a_lookalike_tree_is_not_an_embedded_tree() {
        let base = fission_util::tempdir::tempdir().unwrap();
        let fake = base.path().join(ID);
        std::fs::create_dir_all(fake.join("languages")).unwrap();
        std::fs::write(fake.join(COMPLETE_MARKER), ID).unwrap();
        assert!(!tree_matches_archive(&fake).unwrap());
        assert!(!is_embedded_tree(&fake));
    }

    #[test]
    fn the_compiled_in_digests_are_the_checked_in_manifest() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(DIGEST_MANIFEST))
                .unwrap();
        assert_eq!(*pinned_digests(), parse_digest_manifest(&text).unwrap());
    }

    /// A staged tree that lost a file before it was stamped (another writer
    /// swept it while this one was suspended) is not installed: it fails the
    /// hash, and the unpack is done again.
    #[test]
    fn a_staged_tree_missing_a_file_is_unpacked_again_not_installed() {
        let base = fission_util::tempdir::tempdir().unwrap();
        BEFORE_CHECK.with(|hook| {
            hook.set(Some(|staging: &Path| {
                std::fs::remove_file(staging.join("languages/x86/x86-64.pspec")).unwrap();
            }))
        });
        let unpacks = UNPACKS.with(std::cell::Cell::get);
        let tree = materialize(base.path()).expect("unpack");
        assert!(
            tree.join("languages/x86/x86-64.pspec").is_file(),
            "a staged tree missing a file was installed"
        );
        assert_eq!(UNPACKS.with(std::cell::Cell::get), unpacks + 2);
        std::fs::remove_file(tree.join(STAT_STAMP)).unwrap();
        assert!(tree_matches_archive(&tree).unwrap());
    }

    #[test]
    fn a_tree_without_its_marker_is_replaced() {
        let base = fission_util::tempdir::tempdir().unwrap();
        let partial = base.path().join(ID);
        std::fs::create_dir_all(partial.join("languages")).unwrap();
        std::fs::write(partial.join("languages/half.sinc"), b"x").unwrap();
        let tree = materialize(base.path()).expect("unpack over a partial tree");
        assert!(tree.join(COMPLETE_MARKER).is_file());
        assert!(!tree.join("languages/half.sinc").exists());
        assert!(tree.join("languages/x86/x86-64.slaspec").is_file());
    }

    #[test]
    fn concurrent_materializations_agree() {
        let base = fission_util::tempdir::tempdir().unwrap();
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| materialize(base.path())))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for result in results {
            assert_eq!(result.expect("unpack"), base.path().join(ID));
        }
        assert!(base.path().join(ID).join(COMPLETE_MARKER).is_file());
    }

    #[test]
    fn the_digest_manifest_parses_and_rejects_malformed_lines() {
        let text =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(DIGEST_MANIFEST))
                .unwrap();
        let digests = parse_digest_manifest(&text).expect("checked-in manifest parses");
        assert!(digests.len() > 100, "only {} entries", digests.len());
        assert!(digests.contains_key("x86/x86-64"));
        assert!(!digests.keys().any(|k| k.starts_with("Toy/")));

        let good = format!("# c\n{}  a/b\n", "0".repeat(64));
        assert_eq!(parse_digest_manifest(&good).unwrap().len(), 1);
        for bad in [
            format!("{}  a/b", "0".repeat(63)),
            format!("{}  a/b", "A".repeat(64)),
            format!("{} a/b", "0".repeat(64)),
            format!("{0}  a/b\n{0}  a/b", "0".repeat(64)),
        ] {
            assert!(parse_digest_manifest(&bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn records_refuse_paths_outside_the_root() {
        for bad in ["../x", "/etc/x", "a//b", "a/./b", "a\\b", ""] {
            let mut packed = archive::MAGIC.to_vec();
            archive::push_file(&mut packed, bad, b"x");
            assert!(archive::records(&packed).is_err(), "{bad:?} accepted");
        }
        let mut packed = archive::MAGIC.to_vec();
        archive::push_file(&mut packed, "languages/x/y.sinc", b"abc");
        assert!(archive::records(&packed[..packed.len() - 1]).is_err());
        assert_eq!(
            archive::records(&packed).unwrap(),
            vec![("languages/x/y.sinc", b"abc".as_slice())]
        );
    }
}
