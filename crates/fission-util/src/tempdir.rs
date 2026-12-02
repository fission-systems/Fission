//! Self-deleting temporary directories (for tests).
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
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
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
            ".tmp-fission-{}-{n}-{nanos:09}",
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

#[cfg(test)]
mod tests {
    use super::*;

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
