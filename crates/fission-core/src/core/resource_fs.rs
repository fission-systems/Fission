//! Reading resource files from disk or from memory, through one seam.
//!
//! ADR 0022 says embedded data is read in place. The readers of SLEIGH specs,
//! Ghidra data and the SLEIGH caches still take paths, so this module keeps
//! paths as the interface and decides per path where the bytes live:
//!
//! - **Nothing mounted** (every native build today): each function is the
//!   `std::fs` call of the same name. Behaviour does not change.
//! - **Under a mounted root**: the path is served from memory and never
//!   reaches the operating system. A read-only mount holds embedded files
//!   (`mount_files`); a writable mount (`mount_writable`) is an in-memory
//!   cache directory that lives as long as the process.
//!
//! A WebAssembly host has no filesystem, so it mounts the embedded spec and
//! Ghidra trees and a writable cache, and points the resource roots at them.
//! Paths are compared after lexical normalization (`.` and `..` folded), so a
//! reader joining `languages/x86/../x86/x86.ldefs` finds the same file.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

struct Mount {
    root: PathBuf,
    writable: bool,
    files: BTreeMap<PathBuf, Arc<[u8]>>,
    /// Every directory at or below `root` that holds something, `root`
    /// included, so a listing and `is_dir` need no scan.
    dirs: BTreeSet<PathBuf>,
}

impl Mount {
    fn new(root: PathBuf, writable: bool) -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(root.clone());
        Self {
            root,
            writable,
            files: BTreeMap::new(),
            dirs,
        }
    }

    fn add_parents(&mut self, path: &Path) {
        let mut dir = path.parent();
        while let Some(d) = dir {
            if !d.starts_with(&self.root) || !self.dirs.insert(d.to_path_buf()) {
                break;
            }
            dir = d.parent();
        }
    }

    fn insert(&mut self, path: PathBuf, bytes: Arc<[u8]>) {
        self.add_parents(&path);
        self.files.insert(path, bytes);
    }

    /// The direct children of `dir`, files and directories, in path order.
    fn children(&self, dir: &Path) -> Vec<PathBuf> {
        let direct = |p: &&PathBuf| p.parent() == Some(dir);
        let mut out: Vec<PathBuf> = self
            .files
            .keys()
            .filter(direct)
            .chain(self.dirs.iter().filter(direct))
            .cloned()
            .collect();
        out.sort();
        out
    }
}

static MOUNTS: RwLock<Vec<Mount>> = RwLock::new(Vec::new());

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn mounts() -> std::sync::RwLockReadGuard<'static, Vec<Mount>> {
    MOUNTS
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn mounts_mut() -> std::sync::RwLockWriteGuard<'static, Vec<Mount>> {
    MOUNTS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Index of the mount `path` falls under, longest root first.
fn mount_for(mounts: &[Mount], path: &Path) -> Option<usize> {
    mounts
        .iter()
        .enumerate()
        .filter(|(_, m)| path.starts_with(&m.root))
        .max_by_key(|(_, m)| m.root.components().count())
        .map(|(i, _)| i)
}

fn not_found(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("{} is not in the in-memory resource tree", path.display()),
    )
}

fn read_only(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is in a read-only in-memory resource tree",
            path.display()
        ),
    )
}

/// Serve every path under `root` from `files`, read-only. Each file's name is
/// relative to `root` and uses `/`. Mounting the same root again replaces it.
pub fn mount_files<I, N>(root: impl AsRef<Path>, files: I)
where
    I: IntoIterator<Item = (N, Arc<[u8]>)>,
    N: AsRef<str>,
{
    let root = normalize(root.as_ref());
    let mut mount = Mount::new(root.clone(), false);
    for (name, bytes) in files {
        mount.insert(normalize(&root.join(name.as_ref())), bytes);
    }
    let mut mounts = mounts_mut();
    mounts.retain(|m| m.root != root);
    mounts.push(mount);
}

/// Serve every path under `root` from an empty, writable in-memory directory.
/// Nothing written there reaches the operating system.
pub fn mount_writable(root: impl AsRef<Path>) {
    let root = normalize(root.as_ref());
    let mut mounts = mounts_mut();
    mounts.retain(|m| m.root != root);
    mounts.push(Mount::new(root, true));
}

/// Remove the mount at `root`, if there is one.
pub fn unmount(root: impl AsRef<Path>) {
    let root = normalize(root.as_ref());
    mounts_mut().retain(|m| m.root != root);
}

/// Whether `path` is served from memory rather than the operating system.
#[must_use]
pub fn is_in_memory(path: impl AsRef<Path>) -> bool {
    mount_for(&mounts(), &normalize(path.as_ref())).is_some()
}

/// The bytes of a file, shared rather than copied when the file is in memory.
///
/// A file on disk is read straight into the allocation that is returned.
/// Reading it into a `Vec` first and converting that would hold the file
/// twice and copy every byte a second time, and the largest files read this
/// way (the runtime frontend artifacts) are tens of megabytes each.
pub fn read_shared(path: impl AsRef<Path>) -> io::Result<Arc<[u8]>> {
    let path = path.as_ref();
    if !is_in_memory(path) {
        return read_file_shared(path).map(|(bytes, _in_place)| bytes);
    }
    let path = normalize(path);
    let mounts = mounts();
    mount_for(&mounts, &path)
        .and_then(|i| mounts[i].files.get(&path).cloned())
        .ok_or_else(|| not_found(&path))
}

/// The bytes of a file on disk, and whether they were read in place (see
/// [`read_to_end_shared`]).
fn read_file_shared(path: &Path) -> io::Result<(Arc<[u8]>, bool)> {
    let mut file = std::fs::File::open(path)?;
    // A hint, as it is for `std::fs::read`: the file is read to its end
    // whatever its size said.
    let size_hint = file
        .metadata()
        .ok()
        .and_then(|meta| usize::try_from(meta.len()).ok())
        .unwrap_or(0);
    read_to_end_shared(&mut file, size_hint)
}

/// Above this size a read goes through a `Vec`, whose allocation can fail
/// with an error where the shared one would abort.
const IN_PLACE_READ_LIMIT: usize = 1 << 30;

/// Everything `reader` still holds, and whether it was read in place: into
/// the allocation returned, with no copy afterwards.
///
/// That is the case when `size_hint` is the number of bytes left. A reader
/// that ends before the hint or goes on past it is read to its end all the
/// same, and its bytes are then copied once into an allocation of their
/// length.
fn read_to_end_shared(reader: &mut impl Read, size_hint: usize) -> io::Result<(Arc<[u8]>, bool)> {
    if size_hint == 0 || size_hint > IN_PLACE_READ_LIMIT {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        return Ok((Arc::from(bytes), false));
    }
    // Zeroed by the allocator, so the pages are first written by the read.
    let mut shared: Arc<[u8]> = std::iter::repeat_n(0u8, size_hint).collect();
    let buffer = Arc::get_mut(&mut shared).expect("a new allocation has one owner");
    let mut filled = 0;
    while filled < size_hint {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled < size_hint {
        return Ok((Arc::from(&shared[..filled]), false));
    }
    // The hint is used up; only another read tells whether the reader is.
    let mut more = [0u8; 64];
    let extra = loop {
        match reader.read(&mut more) {
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    };
    if extra == 0 {
        return Ok((shared, true));
    }
    let mut bytes = Vec::with_capacity(size_hint + extra);
    bytes.extend_from_slice(&shared);
    bytes.extend_from_slice(&more[..extra]);
    reader.read_to_end(&mut bytes)?;
    Ok((Arc::from(bytes), false))
}

/// [`std::fs::read`].
pub fn read(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let path = path.as_ref();
    if !is_in_memory(path) {
        return std::fs::read(path);
    }
    read_shared(path).map(|bytes| bytes.to_vec())
}

/// [`std::fs::read_to_string`].
pub fn read_to_string(path: impl AsRef<Path>) -> io::Result<String> {
    let path = path.as_ref();
    if !is_in_memory(path) {
        return std::fs::read_to_string(path);
    }
    String::from_utf8(read(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// [`Path::is_file`].
#[must_use]
pub fn is_file(path: impl AsRef<Path>) -> bool {
    if !is_in_memory(path.as_ref()) {
        return path.as_ref().is_file();
    }
    let path = normalize(path.as_ref());
    let mounts = mounts();
    match mount_for(&mounts, &path) {
        Some(i) => mounts[i].files.contains_key(&path),
        None => path.is_file(),
    }
}

/// [`Path::is_dir`].
#[must_use]
pub fn is_dir(path: impl AsRef<Path>) -> bool {
    if !is_in_memory(path.as_ref()) {
        return path.as_ref().is_dir();
    }
    let path = normalize(path.as_ref());
    let mounts = mounts();
    match mount_for(&mounts, &path) {
        Some(i) => mounts[i].dirs.contains(&path),
        None => path.is_dir(),
    }
}

/// [`Path::exists`].
#[must_use]
pub fn exists(path: impl AsRef<Path>) -> bool {
    is_file(&path) || is_dir(&path)
}

/// The entries of a directory as full paths, in path order. (`std::fs`
/// returns them in an order the platform chooses; every caller here sorts or
/// does not care.)
pub fn read_dir(path: impl AsRef<Path>) -> io::Result<Vec<PathBuf>> {
    if !is_in_memory(path.as_ref()) {
        let mut out = std::fs::read_dir(path)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?;
        out.sort();
        return Ok(out);
    }
    let path = normalize(path.as_ref());
    let mounts = mounts();
    match mount_for(&mounts, &path) {
        Some(i) if mounts[i].dirs.contains(&path) => Ok(mounts[i].children(&path)),
        Some(_) => Err(not_found(&path)),
        None => {
            let mut out = std::fs::read_dir(&path)?
                .map(|entry| entry.map(|e| e.path()))
                .collect::<io::Result<Vec<_>>>()?;
            out.sort();
            Ok(out)
        }
    }
}

/// The entries of a directory as `(full path, whether it is a directory)`,
/// in path order: what [`read_dir`] lists and what [`is_dir`] says of each
/// entry, in one pass.
///
/// On disk the kind of an entry comes with the listing, so a walk over a
/// tree makes one call per directory where [`is_dir`] makes one per entry.
/// A symbolic link is followed, as [`is_dir`] follows it.
pub fn read_dir_kinds(path: impl AsRef<Path>) -> io::Result<Vec<(PathBuf, bool)>> {
    fn on_disk(path: &Path) -> io::Result<Vec<(PathBuf, bool)>> {
        let mut out = std::fs::read_dir(path)?
            .map(|entry| {
                let entry = entry?;
                let path = entry.path();
                let is_dir = match entry.file_type() {
                    Ok(kind) if !kind.is_symlink() => kind.is_dir(),
                    // A link, or a kind the listing could not tell.
                    _ => path.is_dir(),
                };
                Ok((path, is_dir))
            })
            .collect::<io::Result<Vec<_>>>()?;
        out.sort();
        Ok(out)
    }
    if !is_in_memory(path.as_ref()) {
        return on_disk(path.as_ref());
    }
    let path = normalize(path.as_ref());
    let mounts = mounts();
    match mount_for(&mounts, &path) {
        Some(i) if mounts[i].dirs.contains(&path) => Ok(mounts[i]
            .children(&path)
            .into_iter()
            .map(|child| {
                let is_dir = mounts[i].dirs.contains(&child);
                (child, is_dir)
            })
            .collect()),
        Some(_) => Err(not_found(&path)),
        None => on_disk(&path),
    }
}

/// [`std::fs::canonicalize`]. A path in memory is its own canonical form
/// (after lexical normalization), as long as it exists.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let path = path.as_ref();
    if !is_in_memory(path) {
        return std::fs::canonicalize(path);
    }
    let path = normalize(path);
    if exists(&path) {
        Ok(path)
    } else {
        Err(not_found(&path))
    }
}

/// The modification time of a file. In memory every file was written "now"
/// as far as staleness checks go: they are only ever compared with each
/// other, and an embedded tree never changes under a running process.
pub fn modified(path: impl AsRef<Path>) -> io::Result<SystemTime> {
    let path = path.as_ref();
    if !is_in_memory(path) {
        return std::fs::metadata(path)?.modified();
    }
    if exists(path) {
        Ok(SystemTime::UNIX_EPOCH)
    } else {
        Err(not_found(path))
    }
}

/// The length in bytes of a file ([`std::fs::Metadata::len`]).
pub fn file_len(path: impl AsRef<Path>) -> io::Result<u64> {
    let path = path.as_ref();
    if !is_in_memory(path) {
        return Ok(std::fs::metadata(path)?.len());
    }
    Ok(read_shared(path)?.len() as u64)
}

/// [`std::fs::create_dir_all`].
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    if !is_in_memory(path.as_ref()) {
        return std::fs::create_dir_all(path);
    }
    let path = normalize(path.as_ref());
    let mut mounts = mounts_mut();
    match mount_for(&mounts, &path) {
        Some(i) if mounts[i].writable => {
            let mount = &mut mounts[i];
            mount.dirs.insert(path.clone());
            mount.add_parents(&path);
            Ok(())
        }
        Some(i) if mounts[i].dirs.contains(&path) => Ok(()),
        Some(_) => Err(read_only(&path)),
        None => std::fs::create_dir_all(&path),
    }
}

/// [`std::fs::write`]. In memory, the parent directory must exist, as it must
/// on disk.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    if !is_in_memory(path.as_ref()) {
        return std::fs::write(path, contents);
    }
    let path = normalize(path.as_ref());
    let mut mounts = mounts_mut();
    match mount_for(&mounts, &path) {
        Some(i) if mounts[i].writable => {
            let parent_exists = path.parent().is_some_and(|p| mounts[i].dirs.contains(p));
            if !parent_exists {
                return Err(not_found(path.parent().unwrap_or(&path)));
            }
            mounts[i]
                .files
                .insert(path, Arc::from(contents.as_ref().to_vec()));
            Ok(())
        }
        Some(_) => Err(read_only(&path)),
        None => std::fs::write(&path, contents),
    }
}

/// [`std::fs::rename`] of a file. Both paths must be in the same place:
/// both on disk, or both under one writable mount.
pub fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    if !is_in_memory(from.as_ref()) && !is_in_memory(to.as_ref()) {
        return std::fs::rename(from, to);
    }
    let from = normalize(from.as_ref());
    let to = normalize(to.as_ref());
    let mut mounts = mounts_mut();
    match (mount_for(&mounts, &from), mount_for(&mounts, &to)) {
        (None, None) => std::fs::rename(&from, &to),
        (Some(i), Some(j)) if i == j && mounts[i].writable => {
            let bytes = mounts[i]
                .files
                .remove(&from)
                .ok_or_else(|| not_found(&from))?;
            mounts[i].insert(to, bytes);
            Ok(())
        }
        (Some(i), _) if !mounts[i].writable => Err(read_only(&from)),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "cannot rename {} to {} across the in-memory boundary",
                from.display(),
                to.display()
            ),
        )),
    }
}

/// [`std::fs::remove_file`].
pub fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    if !is_in_memory(path.as_ref()) {
        return std::fs::remove_file(path);
    }
    let path = normalize(path.as_ref());
    let mut mounts = mounts_mut();
    match mount_for(&mounts, &path) {
        Some(i) if mounts[i].writable => mounts[i]
            .files
            .remove(&path)
            .map(|_| ())
            .ok_or_else(|| not_found(&path)),
        Some(_) => Err(read_only(&path)),
        None => std::fs::remove_file(&path),
    }
}

/// A number that makes a temporary file name unique to this process: the
/// process id where there is one. WebAssembly has no processes (and
/// `std::process::id` panics there); one module instance is the only writer
/// of its own memory, so any constant is unique.
#[must_use]
pub fn process_tag() -> u32 {
    #[cfg(target_family = "wasm")]
    {
        0
    }
    #[cfg(not(target_family = "wasm"))]
    {
        std::process::id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each test mounts under its own root so tests running in parallel do
    /// not see each other's trees.
    fn root(tag: &str) -> PathBuf {
        PathBuf::from(format!("/fission-resource-fs-test/{tag}"))
    }

    #[test]
    fn a_mounted_tree_is_read_listed_and_walked_without_the_disk() {
        let r = root("tree");
        mount_files(
            &r,
            [
                ("languages/x86/x86.ldefs", Arc::from(&b"<ldefs/>"[..])),
                ("languages/x86/x86-64.slaspec", Arc::from(&b"define"[..])),
                ("languages/ARM/ARM.ldefs", Arc::from(&b"<arm/>"[..])),
            ],
        );
        assert_eq!(
            read_to_string(r.join("languages/x86/x86.ldefs")).unwrap(),
            "<ldefs/>"
        );
        assert_eq!(
            read(r.join("languages/x86/./../x86/x86-64.slaspec")).unwrap(),
            b"define"
        );
        assert!(is_dir(r.join("languages")));
        assert!(is_dir(&r));
        assert!(is_file(r.join("languages/ARM/ARM.ldefs")));
        assert!(!is_file(r.join("languages/ARM")));
        assert!(!exists(r.join("languages/MIPS")));
        assert_eq!(
            read_dir(r.join("languages")).unwrap(),
            vec![r.join("languages/ARM"), r.join("languages/x86")]
        );
        assert_eq!(
            read_dir(r.join("languages/x86")).unwrap(),
            vec![
                r.join("languages/x86/x86-64.slaspec"),
                r.join("languages/x86/x86.ldefs")
            ]
        );
        let err = read(r.join("languages/x86/missing.sinc")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            write(r.join("languages/x86/new"), b"x").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        unmount(&r);
        assert!(!is_in_memory(r.join("languages")));
    }

    /// The atomic-write pattern every cache uses (create the directory, write
    /// a temporary name, rename into place) works in a writable mount, and a
    /// second reader sees the same bytes without copying them.
    #[test]
    fn a_writable_mount_holds_a_cache_written_by_temp_and_rename() {
        let r = root("cache");
        mount_writable(&r);
        let dir = r.join("fission-sleigh/runtime");
        let target = dir.join("x86-64.bin");
        assert_eq!(
            write(&target, b"early").unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "a write into a missing directory fails, as on disk"
        );
        create_dir_all(&dir).unwrap();
        let tmp = dir.join(format!("x86-64.tmp{}", process_tag()));
        write(&tmp, b"artifact").unwrap();
        rename(&tmp, &target).unwrap();
        assert!(!exists(&tmp));
        let first = read_shared(&target).unwrap();
        let second = read_shared(&target).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(&*first, b"artifact");
        assert!(is_dir(r.join("fission-sleigh")));
        assert_eq!(read_dir(&dir).unwrap(), vec![target.clone()]);
        remove_file(&target).unwrap();
        assert!(!exists(&target));
        unmount(&r);
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    /// A reader that hands out at most `step` bytes a call and reports an
    /// interruption before each of them.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
        calls: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls % 2 == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// Whatever the size hint says, a reader is read to its end, in one call
    /// or in many; the bytes are read in place exactly when the hint is their
    /// number.
    #[test]
    fn a_shared_read_returns_every_byte_whatever_the_size_hint_says() {
        for len in [0usize, 1, 63, 64, 65, 4096, 70_000] {
            let data = pattern(len);
            let hints = [
                0,
                1,
                len.saturating_sub(1),
                len,
                len + 1,
                len + 64,
                len + 65,
                2 * len + 7,
                IN_PLACE_READ_LIMIT + 1,
                usize::MAX,
            ];
            for hint in hints {
                let expect_in_place = len > 0 && hint == len;

                let (bytes, in_place) = read_to_end_shared(&mut &data[..], hint).unwrap();
                assert_eq!(&*bytes, &data[..], "len {len}, hint {hint}");
                assert_eq!(in_place, expect_in_place, "len {len}, hint {hint}");

                let mut slow = Trickle {
                    data: &data,
                    step: 7,
                    calls: 0,
                };
                let (bytes, in_place) = read_to_end_shared(&mut slow, hint).unwrap();
                assert_eq!(&*bytes, &data[..], "in steps: len {len}, hint {hint}");
                assert_eq!(
                    in_place, expect_in_place,
                    "in steps: len {len}, hint {hint}"
                );
            }
        }
    }

    /// An error from the reader is the result, wherever in the read it
    /// comes: with no hint, while the hint is being filled, at the look past
    /// a filled hint, and in what follows a hint that was too small.
    #[test]
    fn a_shared_read_reports_the_error_of_its_reader() {
        struct FailsAfter(usize);

        impl Read for FailsAfter {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("device gone"));
                }
                let n = self.0.min(buf.len());
                buf[..n].fill(7);
                self.0 -= n;
                Ok(n)
            }
        }

        for hint in [0, 100, 10, 4] {
            let error = read_to_end_shared(&mut FailsAfter(10), hint).unwrap_err();
            assert_eq!(error.to_string(), "device gone", "hint {hint}");
        }
    }

    /// A file on disk comes back as `std::fs::read` gives it, read in place
    /// unless it is empty.
    #[test]
    fn a_shared_read_of_a_file_on_disk_is_in_place_and_gives_its_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "fission-resource-fs-shared-read-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for len in [0usize, 1, 100_000] {
            let path = dir.join(format!("{len}.bin"));
            std::fs::write(&path, pattern(len)).unwrap();
            let on_disk = std::fs::read(&path).unwrap();
            assert_eq!(on_disk, pattern(len));
            assert_eq!(&*read_shared(&path).unwrap(), &on_disk[..], "{len} bytes");
            assert_eq!(read(&path).unwrap(), on_disk, "{len} bytes");
            let (bytes, in_place) = read_file_shared(&path).unwrap();
            assert_eq!(&*bytes, &on_disk[..], "{len} bytes");
            assert_eq!(in_place, len > 0, "{len} bytes");
        }
        assert_eq!(
            read_shared(dir.join("missing.bin")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(read_shared(&dir).is_err(), "a directory is not a file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A listing with kinds says of each entry what `is_dir` says of it, in
    /// the order `read_dir` lists them: in memory and on disk, where a link
    /// to a directory is a directory, as it is for `is_dir`.
    #[test]
    fn a_listing_with_kinds_agrees_with_read_dir_and_is_dir() {
        fn listed_one_by_one(dir: &Path) -> Vec<(PathBuf, bool)> {
            read_dir(dir)
                .unwrap()
                .into_iter()
                .map(|path| {
                    let is_dir = is_dir(&path);
                    (path, is_dir)
                })
                .collect()
        }

        let r = root("kinds");
        mount_files(
            &r,
            [
                ("languages/x86/x86.ldefs", Arc::from(&b"<ldefs/>"[..])),
                ("languages/top.opinion", Arc::from(&b"<o/>"[..])),
            ],
        );
        let mounted = read_dir_kinds(r.join("languages")).unwrap();
        assert_eq!(
            mounted,
            vec![
                (r.join("languages/top.opinion"), false),
                (r.join("languages/x86"), true),
            ]
        );
        assert_eq!(mounted, listed_one_by_one(&r.join("languages")));
        assert_eq!(
            read_dir_kinds(r.join("languages/missing"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        unmount(&r);

        let disk = fission_util::tempdir::tempdir().unwrap();
        let at = |name: &str| disk.path().join(name);
        std::fs::create_dir(at("b-dir")).unwrap();
        std::fs::write(at("a-file"), b"x").unwrap();
        std::fs::write(at("b-dir/inner"), b"x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(at("b-dir"), at("c-link-to-dir")).unwrap();
            std::os::unix::fs::symlink(at("a-file"), at("d-link-to-file")).unwrap();
            std::os::unix::fs::symlink(at("nowhere"), at("e-dangling")).unwrap();
        }
        let on_disk = read_dir_kinds(disk.path()).unwrap();
        assert_eq!(on_disk, listed_one_by_one(disk.path()));
        assert_eq!(on_disk[..2], [(at("a-file"), false), (at("b-dir"), true)]);
        #[cfg(unix)]
        assert_eq!(
            on_disk[2..],
            [
                (at("c-link-to-dir"), true),
                (at("d-link-to-file"), false),
                (at("e-dangling"), false),
            ]
        );
        assert_eq!(
            read_dir_kinds(at("missing")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    /// A path outside every mount still goes to the operating system.
    #[test]
    fn a_path_outside_the_mounts_reads_the_disk() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(!is_in_memory(&manifest));
        assert!(is_file(&manifest));
        assert!(read_to_string(&manifest).unwrap().contains("fission-core"));
        assert!(
            read_dir(Path::new(env!("CARGO_MANIFEST_DIR")))
                .unwrap()
                .contains(&manifest)
        );
    }
}
