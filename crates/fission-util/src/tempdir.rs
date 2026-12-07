//! Self-deleting temporary directories (for tests), and a per-user private
//! one ([`private_temp_dir`]).
//!
//! [`tempdir`] creates a fresh directory under [`std::env::temp_dir`] whose
//! name no other live call can produce (process id, a per-process counter
//! and the clock, with creation retried if the name is taken). The
//! returned [`TempDir`] removes the directory and everything in it when
//! dropped; removal errors are ignored, as a test's cleanup must not mask
//! the test's own result.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A directory deleted, with its contents, on drop.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stop deleting the directory and return its path. The directory is the
    /// caller's from here on.
    ///
    /// Use this, never `std::mem::forget`, to keep a directory: forgetting
    /// the value also leaks its path buffer, which LeakSanitizer reports as
    /// a leak in every fuzz target that unpacks the embedded SLEIGH specs.
    pub fn keep(mut self) -> PathBuf {
        // `Drop` runs on the emptied value and finds nothing to remove.
        std::mem::take(&mut self.path)
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.path.as_os_str().is_empty() {
            return; // kept
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Create a new empty directory under the system temp directory.
pub fn tempdir() -> io::Result<TempDir> {
    tempdir_in(&std::env::temp_dir())
}

/// Create a new empty directory under `parent`.
pub fn tempdir_in(parent: &Path) -> io::Result<TempDir> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    for _ in 0..64 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            "{TEMPDIR_PREFIX}{}-{n}-{nanos:09}",
            std::process::id()
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(TempDir { path }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not find an unused temporary directory name",
    ))
}

/// Name prefix of every directory [`tempdir_in`] creates.
pub const TEMPDIR_PREFIX: &str = ".tmp-fission-";

/// Remove the entries of `dir` that `is_staging` claims by name and that were
/// last modified more than `older_than` ago: what a process that crashed
/// between creating a staging file or directory and renaming it into place
/// left behind. Younger ones may belong to a writer still running, so they
/// stay. Best effort: errors are ignored, and the number removed is returned.
pub fn sweep_stale(
    dir: &Path,
    is_staging: impl Fn(&str) -> bool,
    older_than: std::time::Duration,
) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(&is_staging) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let stale = meta
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > older_than);
        if !stale {
            continue;
        }
        let path = entry.path();
        let gone = if meta.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if gone.is_ok() {
            removed += 1;
        }
    }
    removed
}

/// A directory of the current user's own under the system temp directory,
/// `<temp>/<name>-<uid>`, for data that would otherwise go to a cache
/// directory the process does not have. Unlike a plain path under the shared
/// temp directory, another local user cannot have planted it: it is created
/// with mode `0700`, and an existing one is used only if it is a real
/// directory (not a symlink) owned by this user and closed to everyone else.
/// On Windows the temp directory is already per user.
pub fn private_temp_dir(name: &str) -> io::Result<PathBuf> {
    private_dir_in(&std::env::temp_dir(), name)
}

#[cfg(unix)]
fn private_dir_in(parent: &Path, name: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let path = parent.join(format!("{name}-{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = std::fs::symlink_metadata(&path)?;
    if !meta.file_type().is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a directory private to this user (uid {uid}): owner {}, mode {:o}",
                path.display(),
                meta.uid(),
                meta.mode() & 0o7777
            ),
        ));
    }
    Ok(path)
}

#[cfg(not(unix))]
fn private_dir_in(parent: &Path, name: &str) -> io::Result<PathBuf> {
    let path = parent.join(name);
    std::fs::create_dir_all(&path)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_leaves_the_directory_in_place_and_drop_still_removes_the_rest() {
        let parent = tempdir().unwrap();
        let kept = tempdir_in(parent.path()).unwrap();
        let removed = tempdir_in(parent.path()).unwrap();
        let removed_path = removed.path().to_path_buf();
        std::fs::write(kept.path().join("inside"), b"x").unwrap();

        let kept_path = kept.keep();

        assert!(kept_path.join("inside").is_file(), "a kept directory stays");
        drop(removed);
        assert!(!removed_path.exists(), "an unkept one is still removed");
        drop(parent);
        assert!(!kept_path.exists(), "the parent's drop removes its tree");
    }

    #[cfg(unix)]
    #[test]
    fn a_private_dir_is_created_closed_and_one_open_to_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempdir().unwrap();
        let dir = private_dir_in(parent.path(), "fission-test").expect("created");
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert_eq!(private_dir_in(parent.path(), "fission-test").unwrap(), dir);

        // Opened to others (as a planted or loosened directory would be): refused.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = private_dir_in(parent.path(), "fission-test").expect_err("open dir accepted");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // A symlink in its place: refused, even to a private directory.
        let target = private_dir_in(parent.path(), "elsewhere").unwrap();
        std::fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&target, &dir).unwrap();
        assert!(private_dir_in(parent.path(), "fission-test").is_err());
    }

    /// Only claimed entries older than the limit go: a young staging entry
    /// may be a live writer's, and other names are not ours to remove.
    #[cfg(unix)]
    #[test]
    fn sweep_removes_only_old_claimed_entries() {
        let dir = tempdir().unwrap();
        let old_dir = tempdir_in(dir.path()).unwrap();
        std::fs::write(old_dir.path().join("inside"), b"x").unwrap();
        let old_file = dir.path().join(".x.sla.1.2.tmp");
        std::fs::write(&old_file, b"x").unwrap();
        let unclaimed = dir.path().join("keep.sla");
        std::fs::write(&unclaimed, b"x").unwrap();
        let an_hour_ago = SystemTime::now() - std::time::Duration::from_secs(3600);
        for path in [old_dir.path(), old_file.as_path(), unclaimed.as_path()] {
            // A read handle sets the time on Unix, directories included.
            std::fs::File::open(path)
                .unwrap()
                .set_modified(an_hour_ago)
                .unwrap();
        }
        let young = tempdir_in(dir.path()).unwrap();
        let claimed = |name: &str| name.starts_with(TEMPDIR_PREFIX) || name.ends_with(".tmp");
        let removed = sweep_stale(dir.path(), claimed, std::time::Duration::from_secs(600));
        assert_eq!(removed, 2);
        assert!(!old_dir.path().exists() && !old_file.exists());
        assert!(unclaimed.exists() && young.path().exists());
    }

    #[test]
    fn creates_an_empty_directory_and_removes_it_with_contents() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
        std::fs::create_dir(path.join("sub")).unwrap();
        std::fs::write(path.join("sub/file"), b"x").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn concurrent_calls_get_distinct_directories() {
        let dirs: Vec<TempDir> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..16).map(|_| s.spawn(|| tempdir().unwrap())).collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut paths: Vec<&Path> = dirs.iter().map(TempDir::path).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), 16);
    }

    #[test]
    fn tempdir_in_uses_the_given_parent() {
        let parent = tempdir().unwrap();
        let child = tempdir_in(parent.path()).unwrap();
        assert_eq!(child.path().parent(), Some(parent.path()));
    }
}
