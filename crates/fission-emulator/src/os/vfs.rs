//! Guest-facing virtual file system with optional host-file backing.
//!
//! Used by Linux open/openat/read and (when seeded) by the dynlink path so
//! `ld.so` can open the main binary and libraries without a real host FS tree.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The largest a simulated file grows. Its bytes are host memory, and where a
/// write lands is the guest's choice (`lseek` reaches any offset), so without
/// a limit one byte written a terabyte in asks the host for the terabyte.
/// Linux has the same notion -- `RLIMIT_FSIZE`, answered with `EFBIG`.
pub const MAX_FILE_SIZE: usize = 1 << 30;

/// Why a file operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VfsError {
    #[error("bad file descriptor: {0}")]
    BadFd(u64),
    #[error("write would grow the file past {MAX_FILE_SIZE} bytes")]
    TooLarge,
}

impl VfsError {
    /// The Linux `errno` this is reported as.
    pub fn errno(self) -> i64 {
        match self {
            VfsError::BadFd(_) => 9,  // EBADF
            VfsError::TooLarge => 27, // EFBIG
        }
    }
}

type Result<T> = std::result::Result<T, VfsError>;

/// Access mode granted when a guest descriptor is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsOpenAccess {
    ReadOnly,
    WriteOnly,
    ReadWrite,
}

impl VfsOpenAccess {
    /// Decode Linux `O_ACCMODE` (`flags & 0x3`) into a descriptor access mode.
    #[must_use]
    pub fn from_linux_open_flags(flags: u64) -> Self {
        match flags & 0x3 {
            1 => Self::WriteOnly,
            2 => Self::ReadWrite,
            _ => Self::ReadOnly,
        }
    }

    #[must_use]
    pub fn allows_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    #[must_use]
    pub fn allows_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }
}

/// Represents a single file inside the Virtual File System.
#[derive(Clone, Debug)]
pub struct SimFile {
    pub name: String,
    /// Copy-on-write: a TTD snapshot of the VFS shares this buffer until the
    /// guest next writes the file ([`Arc::make_mut`]).
    pub content: Arc<Vec<u8>>,
    pub cursor: usize,
    pub eof: bool,
    pub access: VfsOpenAccess,
    /// Whether `mmap` may map this descriptor (`false` for stdio character streams).
    pub mappable: bool,
    /// Optional host path for re-open / diagnostics.
    pub host_path: Option<PathBuf>,
}

impl SimFile {
    pub fn new(name: impl Into<String>, content: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            content: Arc::new(content),
            cursor: 0,
            eof: false,
            access: VfsOpenAccess::ReadWrite,
            mappable: true,
            host_path: None,
        }
    }

    pub fn with_host(mut self, path: PathBuf) -> Self {
        self.host_path = Some(path);
        self
    }

    /// How many bytes remain between `cursor` and end of file.
    pub fn remaining(&self) -> usize {
        self.content.len().saturating_sub(self.cursor)
    }

    /// Borrow up to `max_len` unread bytes from the current cursor without
    /// advancing `cursor`, setting `eof`, or allocating a copy.
    pub fn peek_at_cursor(&self, max_len: usize) -> &[u8] {
        let start = self.cursor.min(self.content.len());
        let end = start.saturating_add(max_len).min(self.content.len());
        &self.content[start..end]
    }

    /// Commit a read transfer after destination bytes have been copied out.
    pub fn advance_read(&mut self, bytes_committed: usize, reached_eof: bool) {
        let step = bytes_committed.min(self.remaining());
        self.cursor = self.cursor.saturating_add(step);
        if reached_eof {
            self.eof = true;
        }
    }

    pub fn read(&mut self, count: usize) -> Vec<u8> {
        let data = self.peek_at_cursor(count).to_vec();
        let reached_eof = count > 0 && data.len() < count;
        self.advance_read(data.len(), reached_eof);
        data
    }

    /// Store `data` at the cursor and advance it, growing the file (with
    /// zeros in any gap) when the write ends past its end. A write that would
    /// end past [`MAX_FILE_SIZE`] stores nothing and moves nothing.
    pub fn write(&mut self, data: &[u8]) -> Result<usize> {
        let start = self.cursor;
        let end = start
            .checked_add(data.len())
            .filter(|end| *end <= MAX_FILE_SIZE)
            .ok_or(VfsError::TooLarge)?;
        if data.is_empty() {
            return Ok(0);
        }
        let content = Arc::make_mut(&mut self.content);
        if content.len() < end {
            content.resize(end, 0);
        }
        content[start..end].copy_from_slice(data);
        self.cursor = end;
        Ok(data.len())
    }

    pub fn seek(&mut self, offset: usize) {
        self.cursor = offset;
        self.eof = false;
    }

    pub fn clear_eof(&mut self) {
        self.eof = false;
    }

    pub fn size(&self) -> usize {
        self.content.len()
    }
}

/// Whether a guest may reach host files it was not explicitly given.
///
/// `Allow` keeps the historical behaviour: a guest `open` of an existing host
/// path reads it (dynlink / library search depends on this). `Deny` makes the
/// guest's filesystem exactly what the user seeded (`path_seeds`) or aliased
/// (`host_aliases`); every other host path does not exist for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostFiles {
    #[default]
    Allow,
    Deny,
}

/// The Virtual File System (SimVFS) mapping FDs to SimFiles.
#[derive(Clone, Debug)]
pub struct SimVFS {
    /// Host-filesystem policy for guest-driven opens.
    pub host_files: HostFiles,
    pub files: HashMap<u64, SimFile>,
    pub next_fd: u64,
    /// Guest path (or basename) → preloaded content (e.g. main binary for ld.so).
    pub path_seeds: HashMap<String, Arc<Vec<u8>>>,
    /// Guest path → host path for lazy open.
    pub host_aliases: HashMap<String, PathBuf>,
    /// Explicit guest symlinks available to `readlinkat`.
    symlinks: BTreeMap<String, String>,
    /// What the host filesystem first told the guest, while TTD records, so a
    /// replay is told the same. Shared by every clone of this VFS on purpose:
    /// a snapshot's copy must not rewind it, or the replay would ask the host
    /// again, which is what it is for.
    host_log: Option<Arc<Mutex<fission_ttd::trace::HostFileLog>>>,
}

impl SimVFS {
    /// Full content equality of two VFS snapshots (files, cursors, seeds,
    /// aliases and symlinks included).
    pub fn exact_eq(&self, other: &Self) -> bool {
        self.host_files == other.host_files
            && self.next_fd == other.next_fd
            && self.symlinks == other.symlinks
            && self.host_aliases == other.host_aliases
            && self.path_seeds.len() == other.path_seeds.len()
            && self.path_seeds.iter().all(|(name, content)| {
                other
                    .path_seeds
                    .get(name)
                    .is_some_and(|other_content| other_content.as_ref() == content.as_ref())
            })
            && self.files.len() == other.files.len()
            && self.files.iter().all(|(fd, file)| {
                other.files.get(fd).is_some_and(|other_file| {
                    file.name == other_file.name
                        && file.cursor == other_file.cursor
                        && file.eof == other_file.eof
                        && file.access == other_file.access
                        && file.mappable == other_file.mappable
                        && file.host_path == other_file.host_path
                        && (std::sync::Arc::ptr_eq(&file.content, &other_file.content)
                            || file.content.as_ref() == other_file.content.as_ref())
                })
            })
    }

    pub fn new() -> Self {
        let mut files = HashMap::new();
        let mut stdin = SimFile::new("stdin", Vec::new());
        stdin.access = VfsOpenAccess::ReadOnly;
        stdin.mappable = false;
        let mut stdout = SimFile::new("stdout", Vec::new());
        stdout.access = VfsOpenAccess::WriteOnly;
        stdout.mappable = false;
        let mut stderr = SimFile::new("stderr", Vec::new());
        stderr.access = VfsOpenAccess::WriteOnly;
        stderr.mappable = false;
        files.insert(0, stdin);
        files.insert(1, stdout);
        files.insert(2, stderr);
        Self {
            host_files: HostFiles::Allow,
            files,
            next_fd: 3,
            path_seeds: HashMap::new(),
            host_aliases: HashMap::new(),
            symlinks: BTreeMap::new(),
            host_log: None,
        }
    }

    /// Become a copy of `src`, reusing this VFS's tables. Seeded paths are
    /// compared before they are copied: they rarely change between two
    /// restores of one saved state, and they can hold whole images.
    pub fn restore_from(&mut self, src: &SimVFS) {
        // The host-file policy belongs to the live emulator, not to a saved
        // state: restoring a baseline must not undo it.
        let SimVFS {
            host_files: _,
            files,
            next_fd,
            path_seeds,
            host_aliases,
            symlinks,
            // Like the policy above: the live VFS's, not the saved state's.
            host_log: _,
        } = src;
        self.files.clone_from(files);
        self.next_fd = *next_fd;
        if self.path_seeds != *path_seeds {
            self.path_seeds.clone_from(path_seeds);
        }
        if self.host_aliases != *host_aliases {
            self.host_aliases.clone_from(host_aliases);
        }
        if self.symlinks != *symlinks {
            self.symlinks.clone_from(symlinks);
        }
    }

    /// Preload a guest-visible path with bytes (in-memory).
    pub fn seed_path(&mut self, guest_path: impl Into<String>, content: Vec<u8>) {
        self.seed_path_shared(guest_path, Arc::new(content));
    }

    /// Preload a guest-visible path sharing an immutable backing buffer across aliases.
    pub fn seed_path_shared(&mut self, guest_path: impl Into<String>, content: Arc<Vec<u8>>) {
        let g = guest_path.into();
        self.path_seeds.insert(g.clone(), Arc::clone(&content));
        // Also alias basename for open("./prog") style.
        if let Some(base) = Path::new(&g).file_name().and_then(|s| s.to_str()) {
            self.path_seeds.entry(base.to_string()).or_insert(content);
        }
    }

    /// Seed a guest symlink target without consulting the host filesystem.
    pub fn seed_symlink(&mut self, guest_path: impl Into<String>, target: impl Into<String>) {
        self.symlinks.insert(guest_path.into(), target.into());
    }

    /// Read the target of an explicitly seeded guest symlink.
    pub fn readlink(&self, guest_path: &str) -> Option<String> {
        self.symlinks.get(guest_path).cloned()
    }

    /// Map a guest path to a host filesystem file (read on open).
    pub fn alias_host(&mut self, guest_path: impl Into<String>, host: impl Into<PathBuf>) {
        let g = guest_path.into();
        let h = host.into();
        self.host_aliases.insert(g.clone(), h.clone());
        if let Some(base) = Path::new(&g).file_name().and_then(|s| s.to_str()) {
            self.host_aliases.entry(base.to_string()).or_insert(h);
        }
    }

    /// Open by name: seed → host alias → empty buffer.
    pub fn open(&mut self, name: &str, content: Vec<u8>) -> u64 {
        self.open_with_access(name, content, VfsOpenAccess::ReadWrite)
    }

    /// Open by name with explicit descriptor access permissions.
    pub fn open_with_access(&mut self, name: &str, content: Vec<u8>, access: VfsOpenAccess) -> u64 {
        let resolved = self.resolve_content(name, content);
        let fd = self.next_fd;
        self.next_fd += 1;
        let mut file = SimFile::new(name, resolved.0);
        file.access = access;
        file.host_path = resolved.1;
        self.files.insert(fd, file);
        fd
    }

    /// Remember the host's first answers about files (contents, existence,
    /// length) up to `budget` bytes of contents, so a TTD replay is told the
    /// same. Until this is called the host is asked every time.
    pub fn record_host_files(&mut self, budget: usize) {
        if self.host_log.is_none() {
            self.host_log = Some(Arc::new(Mutex::new(fission_ttd::trace::HostFileLog::new(
                budget,
            ))));
        }
    }

    /// Whether a host file was too big for the log to keep, so a replay of the
    /// stretch that read it may be told something else.
    pub fn host_files_overflowed(&self) -> bool {
        self.host_log
            .as_ref()
            .and_then(|log| log.lock().ok())
            .is_some_and(|log| log.overflowed())
    }

    /// The host file at `path`, as the host first said it was.
    fn host_read(&self, path: &Path) -> Option<Vec<u8>> {
        let read = || std::fs::read(path).ok();
        match self.host_log.as_ref().and_then(|log| log.lock().ok()) {
            Some(mut log) => log.content(path, read).map(|bytes| bytes.as_ref().clone()),
            None => read(),
        }
    }

    fn host_is_file(&self, path: &Path) -> bool {
        let probe = || path.is_file();
        match self.host_log.as_ref().and_then(|log| log.lock().ok()) {
            Some(mut log) => log.is_file(path, probe),
            None => probe(),
        }
    }

    /// The length of the host file at `path`, as the host first said it was.
    pub fn host_file_len(&self, path: &Path) -> Option<u64> {
        let probe = || std::fs::metadata(path).ok().map(|meta| meta.len());
        match self.host_log.as_ref().and_then(|log| log.lock().ok()) {
            Some(mut log) => log.len(path, probe),
            None => probe(),
        }
    }

    fn resolve_content(&self, name: &str, fallback: Vec<u8>) -> (Vec<u8>, Option<PathBuf>) {
        if let Some(c) = self.path_seeds.get(name) {
            return (c.as_ref().clone(), self.host_aliases.get(name).cloned());
        }
        // Try absolute/relative normalization of trailing component.
        let base = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(name);
        if base != name {
            if let Some(c) = self.path_seeds.get(base) {
                return (c.as_ref().clone(), self.host_aliases.get(base).cloned());
            }
        }
        if let Some(host) = self
            .host_aliases
            .get(name)
            .or_else(|| self.host_aliases.get(base))
        {
            if let Some(bytes) = self.host_read(host) {
                return (bytes, Some(host.clone()));
            }
        }
        // Direct host open when path exists (dynlink / library search).
        let p = Path::new(name);
        if self.host_files == HostFiles::Allow && self.host_is_file(p) {
            if let Some(bytes) = self.host_read(p) {
                return (bytes, Some(p.to_path_buf()));
            }
        }
        (fallback, None)
    }

    /// Whether `path` names a file: one the VFS was seeded with, one aliased
    /// to a host file, or a host file at that path. A path it does not know
    /// does not exist -- opening it for reading fails rather than reading as
    /// empty. The rule the CRT's `fopen` and Win32 `CreateFile` share.
    pub fn path_known(&self, path: &str) -> bool {
        self.path_seeds.contains_key(path)
            || self.host_aliases.contains_key(path)
            || self.host_path_exists(path)
    }

    /// Whether `path` is a host file the guest may see: only under
    /// [`HostFiles::Allow`].
    pub fn host_path_exists(&self, path: &str) -> bool {
        self.host_files == HostFiles::Allow && self.host_is_file(Path::new(path))
    }

    /// Remove `path` from the guest namespace. A path that exists on the host
    /// (`HostFiles::Allow`), seeded or not, is not removable (`EACCES`): the
    /// host is never modified and the guest never sees a false success. Unknown paths are `ENOENT`.
    pub fn unlink(&mut self, path: &str) -> std::result::Result<(), i32> {
        // A file the host still has would stay visible after a "successful"
        // unlink, so it is refused whether or not it is also seeded.
        if self.host_path_exists(path) {
            return Err(13);
        }
        let seeded = self.path_seeds.remove(path);
        let aliased = self.host_aliases.remove(path);
        if seeded.is_none() && aliased.is_none() {
            return Err(2);
        }
        // `seed_path`/`alias_host` also register the basename; drop it when
        // it still names the same content.
        if let Some(base) = Path::new(path).file_name().and_then(|s| s.to_str()) {
            if base != path {
                if let (Some(c), Some(b)) = (&seeded, self.path_seeds.get(base)) {
                    if Arc::ptr_eq(c, b) {
                        self.path_seeds.remove(base);
                    }
                }
                if let (Some(h), Some(b)) = (&aliased, self.host_aliases.get(base)) {
                    if h == b {
                        self.host_aliases.remove(base);
                    }
                }
            }
        }
        Ok(())
    }

    /// The direct children `(name, is_dir)` of directory `path`, or `None`
    /// when no such directory exists. The VFS keeps no directory objects: `.`
    /// and `/` always exist, any other directory exists when a seeded or
    /// aliased path lies beneath it. Sorted by name.
    pub fn dir_entries(&self, path: &str) -> Option<Vec<(String, bool)>> {
        if path.is_empty() {
            return None;
        }
        let mut dir = path;
        while let Some(rest) = dir.strip_prefix("./") {
            dir = rest;
        }
        let trimmed = dir.trim_end_matches('/');
        let dir = match trimmed {
            "" if dir.starts_with('/') => "/",
            "" | "." => "",
            other => other,
        };
        let prefix = match dir {
            "" | "/" => dir.to_string(),
            d => format!("{d}/"),
        };
        // Basename aliases made by `seed_path`/`alias_host` are not entries.
        let seeds = self.path_seeds.iter().map(|(k, v)| {
            let alias = !k.contains('/')
                && self.path_seeds.iter().any(|(o, ov)| {
                    o.contains('/') && Arc::ptr_eq(v, ov) && o.rsplit('/').next() == Some(k)
                });
            (k, alias)
        });
        let aliases = self.host_aliases.iter().map(|(k, v)| {
            let alias = !k.contains('/')
                && self
                    .host_aliases
                    .iter()
                    .any(|(o, ov)| o.contains('/') && v == ov && o.rsplit('/').next() == Some(k));
            (k, alias)
        });
        let mut children: BTreeMap<String, bool> = BTreeMap::new();
        for (key, alias) in seeds.chain(aliases) {
            if alias {
                continue;
            }
            let mut key = key.as_str();
            while let Some(rest) = key.strip_prefix("./") {
                key = rest;
            }
            if prefix.is_empty() && key.starts_with('/') {
                continue;
            }
            let Some(rest) = key.strip_prefix(prefix.as_str()) else {
                continue;
            };
            let rest = rest.trim_end_matches('/');
            if rest.is_empty() {
                continue;
            }
            let (name, is_dir) = match rest.split_once('/') {
                Some((first, _)) => (first, true),
                None => (rest, false),
            };
            let entry = children.entry(name.to_string()).or_insert(is_dir);
            *entry |= is_dir;
        }
        let exists = matches!(dir, "" | "/") || !children.is_empty();
        exists.then(|| children.into_iter().collect())
    }

    pub fn contains_fd(&self, fd: u64) -> bool {
        self.files.contains_key(&fd)
    }

    pub fn remaining(&self, fd: u64) -> Result<usize> {
        let file = self.files.get(&fd).ok_or(VfsError::BadFd(fd))?;
        Ok(file.remaining())
    }

    /// Borrow up to `max_len` unread bytes starting at `fd`'s current cursor
    /// without mutating `cursor` or `eof`.
    pub fn peek_read(&self, fd: u64, max_len: usize) -> Result<&[u8]> {
        let file = self.files.get(&fd).ok_or(VfsError::BadFd(fd))?;
        Ok(file.peek_at_cursor(max_len))
    }

    /// Advance `fd`'s cursor (and optional `eof` flag) by `bytes_committed`
    /// after guest copy-out has succeeded.
    pub fn commit_read(
        &mut self,
        fd: u64,
        bytes_committed: usize,
        reached_eof: bool,
    ) -> Result<()> {
        let file = self.files.get_mut(&fd).ok_or(VfsError::BadFd(fd))?;
        file.advance_read(bytes_committed, reached_eof);
        Ok(())
    }

    pub fn read(&mut self, fd: u64, count: usize) -> Result<Vec<u8>> {
        let file = self.files.get_mut(&fd).ok_or(VfsError::BadFd(fd))?;
        Ok(file.read(count))
    }

    pub fn write(&mut self, fd: u64, data: &[u8]) -> Result<usize> {
        let file = self.files.get_mut(&fd).ok_or(VfsError::BadFd(fd))?;
        file.write(data)
    }

    pub fn close(&mut self, fd: u64) -> Result<()> {
        if fd <= 2 {
            // Don't close stdio.
            return Ok(());
        }
        if self.files.remove(&fd).is_some() {
            Ok(())
        } else {
            Err(VfsError::BadFd(fd))
        }
    }

    pub fn seek(&mut self, fd: u64, offset: usize) -> Result<usize> {
        let file = self.files.get_mut(&fd).ok_or(VfsError::BadFd(fd))?;
        file.seek(offset);
        Ok(file.cursor)
    }

    pub fn file_size(&self, fd: u64) -> Option<usize> {
        self.files.get(&fd).map(|f| f.size())
    }

    pub fn file_access(&self, fd: u64) -> Result<VfsOpenAccess> {
        let file = self.files.get(&fd).ok_or(VfsError::BadFd(fd))?;
        Ok(file.access)
    }

    pub fn is_mappable(&self, fd: u64) -> Result<bool> {
        let file = self.files.get(&fd).ok_or(VfsError::BadFd(fd))?;
        Ok(file.mappable)
    }

    /// The bytes an open FD holds in `[offset, offset + len)`, without moving
    /// its cursor: fewer than `len` where the file ends first, none where it
    /// ends before `offset`.
    pub fn file_bytes(&self, fd: u64, offset: usize, len: usize) -> Result<&[u8]> {
        let file = self.files.get(&fd).ok_or(VfsError::BadFd(fd))?;
        let size = file.content.len();
        let start = offset.min(size);
        let end = offset.saturating_add(len).min(size);
        Ok(&file.content[start..end])
    }

    /// [`Self::file_bytes`] padded with zeros to exactly `len` bytes, which
    /// is how a file-backed mapping reads past the end of its file. `len` is
    /// a host allocation: pass one the caller has bounded.
    pub fn peek(&self, fd: u64, offset: usize, len: usize) -> Result<Vec<u8>> {
        let mut out = self.file_bytes(fd, offset, len)?.to_vec();
        out.resize(len, 0);
        Ok(out)
    }
}

impl Default for SimVFS {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_hides_unseeded_host_files_and_allow_reads_them() {
        let dir = std::env::temp_dir().join(format!("fission_vfs_policy_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("secret.txt");
        std::fs::write(&host, b"TOPSECRET").unwrap();
        let name = host.to_str().unwrap();

        let mut vfs = SimVFS::new();
        assert!(vfs.path_known(name));
        let fd = vfs.open(name, Vec::new());
        assert_eq!(vfs.read(fd, 64).unwrap(), b"TOPSECRET");

        let mut vfs = SimVFS::new();
        vfs.host_files = HostFiles::Deny;
        assert!(!vfs.path_known(name));
        let fd = vfs.open(name, Vec::new());
        assert!(vfs.read(fd, 64).unwrap().is_empty());

        // An explicit alias (a user-supplied flag) stays readable under Deny.
        vfs.alias_host("input.bin", host.clone());
        assert!(vfs.path_known("input.bin"));
        let fd = vfs.open("input.bin", Vec::new());
        assert_eq!(vfs.read(fd, 64).unwrap(), b"TOPSECRET");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The host-file policy belongs to the live VFS: restoring from a saved
    /// VFS that was captured under `Allow` must not re-open host files.
    #[test]
    fn restore_from_keeps_the_live_host_file_policy() {
        let dir = std::env::temp_dir().join(format!("fission_vfs_restore_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("secret.txt");
        std::fs::write(&host, b"TOPSECRET").unwrap();
        let name = host.to_str().unwrap();

        let allow_source = SimVFS::new();
        assert_eq!(allow_source.host_files, HostFiles::Allow);
        let mut vfs = SimVFS::new();
        vfs.host_files = HostFiles::Deny;
        vfs.restore_from(&allow_source);
        assert_eq!(vfs.host_files, HostFiles::Deny);
        assert!(!vfs.path_known(name));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `lseek` may leave the cursor anywhere a `usize` reaches. A write there
    /// computed `cursor + len` unchecked: an overflow panic in a debug build,
    /// and in a release one a wrapped end that the slice then rejected.
    #[test]
    fn a_write_at_the_end_of_the_offset_range_fails_without_overflowing() {
        let mut vfs = SimVFS::new();
        let fd = vfs.open("scratch", Vec::new());
        vfs.seek(fd, usize::MAX - 1).unwrap();
        assert!(vfs.write(fd, b"abcd").is_err());
        // The failed write moved nothing and stored nothing.
        assert_eq!(vfs.file_size(fd), Some(0));
        assert_eq!(vfs.files[&fd].cursor, usize::MAX - 1);
    }

    /// A file is as large as the host memory behind it, so a sparse write --
    /// one byte a gigabyte past the start -- is refused rather than backed.
    #[test]
    fn a_write_far_past_the_end_is_refused_rather_than_backed_by_host_memory() {
        let mut vfs = SimVFS::new();
        let fd = vfs.open("scratch", Vec::new());
        vfs.seek(fd, MAX_FILE_SIZE).unwrap();
        assert_eq!(vfs.write(fd, b"x"), Err(VfsError::TooLarge));
        assert_eq!(vfs.file_size(fd), Some(0));

        // Positive control: the same write inside the limit is stored, with
        // the gap reading as zeros.
        vfs.seek(fd, 0x2000).unwrap();
        assert_eq!(vfs.write(fd, b"x"), Ok(1));
        assert_eq!(vfs.file_size(fd), Some(0x2001));
        assert_eq!(vfs.peek(fd, 0x1fff, 2).unwrap(), [0, b'x']);
    }

    /// The range read for a mapping added `offset + len` unchecked.
    #[test]
    fn a_range_whose_end_overflows_is_what_the_file_holds_from_there() {
        let mut vfs = SimVFS::new();
        let fd = vfs.open("scratch", b"hello".to_vec());
        assert_eq!(vfs.file_bytes(fd, 1, usize::MAX).unwrap(), b"ello");
        assert_eq!(vfs.file_bytes(fd, usize::MAX, usize::MAX).unwrap(), b"");
        assert_eq!(vfs.peek(fd, 3, 4).unwrap(), [b'l', b'o', 0, 0]);
    }

    /// A snapshot of the VFS shares file buffers copy-on-write: a write after
    /// the snapshot is the guest's, and must not appear in the saved copy.
    #[test]
    fn a_cloned_vfs_does_not_see_later_writes() {
        let mut vfs = SimVFS::new();
        vfs.files.get_mut(&1).unwrap().write(b"one").unwrap();
        let saved = vfs.clone();
        vfs.files.get_mut(&1).unwrap().write(b"two").unwrap();
        assert_eq!(saved.files[&1].content.as_slice(), b"one");
        assert_eq!(vfs.files[&1].content.as_slice(), b"onetwo");

        let mut restored = SimVFS::new();
        restored.restore_from(&saved);
        assert_eq!(restored.files[&1].content.as_slice(), b"one");
    }

    #[test]
    fn peek_read_preserves_cursor_until_commit_read() {
        let mut vfs = SimVFS::new();
        let fd = vfs.open("data", b"abcdef".to_vec());

        assert_eq!(vfs.remaining(fd), Ok(6));
        assert_eq!(vfs.peek_read(fd, 4).unwrap(), b"abcd");
        assert_eq!(vfs.files[&fd].cursor, 0);
        assert!(!vfs.files[&fd].eof);

        vfs.commit_read(fd, 2, false).unwrap();
        assert_eq!(vfs.files[&fd].cursor, 2);
        assert!(!vfs.files[&fd].eof);
        assert_eq!(vfs.peek_read(fd, 10).unwrap(), b"cdef");

        vfs.commit_read(fd, 4, true).unwrap();
        assert_eq!(vfs.files[&fd].cursor, 6);
        assert!(vfs.files[&fd].eof);
        assert_eq!(vfs.remaining(fd), Ok(0));
        assert_eq!(vfs.peek_read(fd, 10).unwrap(), b"");
    }
}
