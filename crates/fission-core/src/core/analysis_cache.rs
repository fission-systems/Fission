//! Persistent cache for derived analysis results.
//!
//! Every command used to redo the program-wide analyses (function discovery,
//! the no-return fixed point, the code cross-reference sweep) and every
//! function it was asked for, on each invocation, for answers that only
//! change when the program, the tool or its configuration does. This module
//! is the store those answers are kept in between processes.
//!
//! # What an entry is keyed by
//!
//! An entry's key is a BLAKE3 digest over everything its value is a function
//! of. The owner of a cached computation builds the key from:
//!
//! * the [`Store::ambient`] digest: the identity of the running executable,
//!   the configuration (`fission.toml`), the resolved resource paths and a
//!   stat listing of every on-disk resource directory;
//! * a digest of the loaded program's state (the loader crate's
//!   `LoadedBinary::state_fingerprint`), which covers the file's bytes and
//!   everything the loader derived from them and from the files beside them;
//! * the request itself.
//!
//! # When the cache is off
//!
//! The store exists only where a host turned it on ([`enable`]); a library
//! user or a test that never calls it reads and writes nothing. A host asks
//! [`ambient_environment`] first, which refuses when
//!
//! * `FISSION_BENCHMARK_NO_CACHE` is set (benchmarks measure the analysis,
//!   not the cache), or
//! * any other `FISSION_*` variable is set: those select diagnostics,
//!   experiments and resource overrides, and a cached answer would neither
//!   print the diagnostic nor follow a file the override points at, or
//! * the host names an option of its own that does the same
//!   ([`HostInputs`]).
//!
//! # Entries kept together
//!
//! Opening a file costs far more than reading one that is open, so a request
//! answered by thousands of small entries (every function of a program)
//! keeps them in a [`Pack`]: a few files that hold many entries each, read
//! back in one read per file.
//!
//! # Failure
//!
//! A missing, damaged, truncated or foreign entry is a miss, never an error,
//! and a failed write only means the next run computes again. Entries are
//! written beside their final name and renamed into place, so a reader sees
//! a whole entry or none. A pack file only grows, one whole record per
//! write, and each record ends in its own checksum, so a reader of a file
//! that is still being written, or that a crash cut short, takes the whole
//! records in front and ignores the rest.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use fission_util::blake3;

/// Bump when the entry file layout below changes.
const LAYOUT: u32 = 1;
const MAGIC: &[u8; 8] = b"FISSNAC\x01";
const HEADER_LEN: usize = MAGIC.len() + 4 + DIGEST_LEN + 8;
const TRAILER_LEN: usize = 8;
const DIGEST_LEN: usize = 32;
const ENTRY_EXTENSION: &str = "fac";

/// Bump when the pack file layout below changes.
const PACK_LAYOUT: u32 = 1;
const PACK_MAGIC: &[u8; 8] = b"FISSNAP\x01";
const PACK_HEADER_LEN: usize = PACK_MAGIC.len() + 4 + DIGEST_LEN;
/// A record's key and the length of its payload.
const RECORD_HEADER_LEN: usize = DIGEST_LEN + 8;
const PACK_EXTENSION: &str = "fap";
/// The directory of a namespace its packs are kept in, one directory per
/// group. No entry bucket has this name: those are two hex digits.
const PACK_DIR: &str = "packs";
/// A run that adds to a group of this many files leaves it as one.
const MAX_PACK_FILES: usize = 8;

/// Entries older than this are removed by [`Store::maintain`].
const MAX_ENTRY_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// [`Store::maintain`] scans the directory at most this often.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Default bound on the bytes the store keeps.
pub const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Environment variable that disables every cache for a measurement.
pub const NO_CACHE_ENV: &str = "FISSION_BENCHMARK_NO_CACHE";
/// Environment variable naming the directory entries are kept in.
pub const CACHE_DIR_ENV: &str = "FISSION_ANALYSIS_CACHE_DIR";

/// `FISSION_*` variables that cannot change what an analysis computes, so
/// they neither turn the cache off nor enter its key:
///
/// * this cache's own location;
/// * the `--contract v1` envelope and its supervisor-to-child handshake,
///   which wrap a command's output without changing it;
/// * the MCP server's per-call time limit, read by the server only;
/// * the number of workers a batch is rendered on: each function is rendered
///   on its own, and the batch reports them in an order fixed by address;
/// * the opt-in error reporting switch;
/// * the location of the compiled SLEIGH images, whose content is checked
///   against the digests compiled into the executable wherever they live.
const NEUTRAL_ENV: &[&str] = &[
    CACHE_DIR_ENV,
    "FISSION_CONTRACT",
    "FISSION_CONTRACT_CHILD",
    "FISSION_CONTRACT_RECORD_NONCE",
    "FISSION_MCP_CALL_TIMEOUT_SECS",
    "FISSION_RUST_DECOMP_WORKERS",
    "FISSION_SENTRY",
    "FISSION_SLEIGH_CACHE_DIR",
];

/// A 32-byte BLAKE3 digest used as a cache key or as part of one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest([u8; DIGEST_LEN]);

impl Digest {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Lowercase hex, 64 characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        fission_util::hex::to_hex(&self.0)
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Digest({})", self.to_hex())
    }
}

/// Streams typed fields into a BLAKE3 digest.
///
/// Every variable-length field is length-prefixed and every digest starts
/// with its domain, so two different field sequences never feed the hash the
/// same bytes. Fields are buffered: a table of a hundred thousand rows costs
/// a hundred thousand small copies, not that many hash updates.
pub struct Fingerprinter {
    hasher: blake3::Hasher,
    buffer: Vec<u8>,
}

impl Fingerprinter {
    const FLUSH_AT: usize = 64 * 1024;

    #[must_use]
    pub fn new(domain: &str) -> Self {
        // The buffer grows with what is fed: most digests are of a few
        // hundred bytes (one key per function), a few of megabytes.
        let mut this = Self {
            hasher: blake3::Hasher::new(),
            buffer: Vec::new(),
        };
        this.str(domain);
        this
    }

    fn raw(&mut self, bytes: &[u8]) {
        if bytes.len() >= Self::FLUSH_AT {
            self.flush();
            self.hasher.update(bytes);
            return;
        }
        self.buffer.extend_from_slice(bytes);
        if self.buffer.len() >= Self::FLUSH_AT {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.buffer.is_empty() {
            self.hasher.update(&self.buffer);
            self.buffer.clear();
        }
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.raw(&[value]);
        self
    }

    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.u8(u8::from(value))
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.raw(&value.to_le_bytes());
        self
    }

    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.raw(&value.to_le_bytes());
        self
    }

    pub fn i64(&mut self, value: i64) -> &mut Self {
        self.raw(&value.to_le_bytes());
        self
    }

    pub fn usize(&mut self, value: usize) -> &mut Self {
        self.u64(value as u64)
    }

    /// A byte string, length first.
    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.usize(value.len());
        self.raw(value);
        self
    }

    pub fn str(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
    }

    pub fn opt_str(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            Some(value) => self.u8(1).str(value),
            None => self.u8(0),
        }
    }

    pub fn opt_u64(&mut self, value: Option<u64>) -> &mut Self {
        match value {
            Some(value) => self.u8(1).u64(value),
            None => self.u8(0),
        }
    }

    pub fn digest(&mut self, value: &Digest) -> &mut Self {
        self.raw(value.as_bytes());
        self
    }

    /// The `Debug` rendering of `value`, as one length-prefixed string.
    ///
    /// For small records whose every field `Debug` prints. A rendering that
    /// is not stable (a hash map printed in iteration order) makes the digest
    /// differ between runs, which is a miss, never a wrong hit.
    pub fn debug(&mut self, value: &impl std::fmt::Debug) -> &mut Self {
        self.str(&format!("{value:?}"))
    }

    #[must_use]
    pub fn finish(mut self) -> Digest {
        self.flush();
        Digest(self.hasher.finalize().into())
    }
}

/// Appends typed fields to an entry's payload. [`Decoder`] reads them back.
#[derive(Debug, Default)]
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
        }
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.bytes.push(value);
        self
    }

    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.u8(u8::from(value))
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn usize(&mut self, value: usize) -> &mut Self {
        self.u64(value as u64)
    }

    /// A byte string, length first.
    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.usize(value.len());
        self.bytes.extend_from_slice(value);
        self
    }

    /// A byte string that `write` appends in place, length first: what a
    /// serializer produces goes straight into the payload instead of through
    /// a buffer of its own. When `write` fails the payload is left as it was
    /// before the call.
    pub fn bytes_with<E>(
        &mut self,
        write: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) -> Result<&mut Self, E> {
        let length_at = self.bytes.len();
        self.usize(0);
        let start = self.bytes.len();
        match write(&mut self.bytes) {
            // A writer may only append: anything else leaves a payload the
            // decoder rejects, never one it misreads.
            Ok(()) if self.bytes.len() >= start => {
                let len = (self.bytes.len() - start) as u64;
                self.bytes[length_at..start].copy_from_slice(&len.to_le_bytes());
                Ok(self)
            }
            Ok(()) => {
                self.bytes.truncate(length_at);
                self.usize(0);
                Ok(self)
            }
            Err(error) => {
                self.bytes.truncate(length_at);
                Err(error)
            }
        }
    }

    pub fn str(&mut self, value: &str) -> &mut Self {
        self.bytes(value.as_bytes())
    }

    pub fn opt_str(&mut self, value: Option<&str>) -> &mut Self {
        match value {
            Some(value) => self.u8(1).str(value),
            None => self.u8(0),
        }
    }

    pub fn opt_u64(&mut self, value: Option<u64>) -> &mut Self {
        match value {
            Some(value) => self.u8(1).u64(value),
            None => self.u8(0),
        }
    }

    pub fn digest(&mut self, value: &Digest) -> &mut Self {
        self.bytes.extend_from_slice(value.as_bytes());
        self
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// Reads the fields an [`Encoder`] wrote, borrowing strings and byte runs
/// from the payload. Every read is bounds-checked and returns `None` on a
/// payload that is shorter or shaped differently than expected: the caller
/// treats that as a miss.
#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    bytes: &'a [u8],
}

impl<'a> Decoder<'a> {
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.bytes.len() < len {
            return None;
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Some(head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    /// `None` for any byte other than 0 or 1.
    pub fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    pub fn usize(&mut self) -> Option<usize> {
        usize::try_from(self.u64()?).ok()
    }

    /// A count of items that each take at least `min_item_len` bytes: a
    /// count the rest of the payload cannot hold is rejected before anything
    /// is allocated for it.
    pub fn count(&mut self, min_item_len: usize) -> Option<usize> {
        let count = self.usize()?;
        (count.checked_mul(min_item_len.max(1))? <= self.bytes.len()).then_some(count)
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.usize()?;
        self.take(len)
    }

    pub fn str(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes()?).ok()
    }

    pub fn opt_str(&mut self) -> Option<Option<&'a str>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.str()?)),
            _ => None,
        }
    }

    pub fn opt_u64(&mut self) -> Option<Option<u64>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.u64()?)),
            _ => None,
        }
    }

    pub fn digest(&mut self) -> Option<Digest> {
        Some(Digest(self.take(DIGEST_LEN)?.try_into().ok()?))
    }

    /// What has not been read yet.
    #[must_use]
    pub fn remaining(&self) -> &'a [u8] {
        self.bytes
    }

    /// `Some` only when every byte was read.
    #[must_use]
    pub fn finish(self) -> Option<()> {
        self.bytes.is_empty().then_some(())
    }
}

/// Hits, misses and writes since the process started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub hits: u64,
    pub misses: u64,
    pub stores: u64,
    /// Entries that were present but failed validation.
    pub rejected: u64,
}

/// The payload of one entry, borrowed from the bytes its file was read
/// into: nothing is copied out of the file's buffer, and the entries of one
/// pack file share it.
#[derive(Clone)]
pub struct Payload {
    bytes: Arc<Vec<u8>>,
    range: Range<usize>,
}

impl std::ops::Deref for Payload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[self.range.clone()]
    }
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Payload({} bytes)", self.range.len())
    }
}

impl PartialEq for Payload {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

/// A directory of entries plus the digest of the environment they were
/// computed in.
pub struct Store {
    root: PathBuf,
    ambient: Digest,
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    rejected: AtomicU64,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("root", &self.root)
            .field("ambient", &self.ambient)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// A store rooted at `root` for results computed under `ambient`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, ambient: Digest) -> Self {
        Self {
            root: root.into(),
            ambient,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stores: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Digest of the executable, configuration and resources. Every key
    /// built for this store starts from it.
    #[must_use]
    pub fn ambient(&self) -> &Digest {
        &self.ambient
    }

    /// A fingerprinter for a key in `namespace`, already holding the ambient
    /// digest and the namespace's own layout `version`.
    #[must_use]
    pub fn key(&self, namespace: &str, version: u32) -> Fingerprinter {
        let mut key = Fingerprinter::new("fission.analysis-cache.key");
        key.digest(&self.ambient).str(namespace).u32(version);
        key
    }

    #[must_use]
    pub fn counters(&self) -> Counters {
        Counters {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            stores: self.stores.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
        }
    }

    fn entry_path(&self, namespace: &str, key: &Digest) -> PathBuf {
        let hex = key.to_hex();
        self.root
            .join(namespace)
            .join(&hex[..2])
            .join(format!("{hex}.{ENTRY_EXTENSION}"))
    }

    /// The payload stored under `key`, if a whole, undamaged entry is there.
    #[must_use]
    pub fn load(&self, namespace: &str, key: &Digest) -> Option<Payload> {
        let path = self.entry_path(namespace, key);
        let Ok(bytes) = std::fs::read(&path) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        match payload_range(&bytes, key) {
            Some(range) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(Payload {
                    bytes: Arc::new(bytes),
                    range,
                })
            }
            None => {
                // Not an entry for this key: remove it so the next run does
                // not read it again, and compute.
                let _ = std::fs::remove_file(&path);
                self.rejected.fetch_add(1, Ordering::Relaxed);
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Store `payload` under `key`. Best effort: `false` means nothing was
    /// written and the next run computes again.
    pub fn store(&self, namespace: &str, key: &Digest, payload: &[u8]) -> bool {
        let path = self.entry_path(namespace, key);
        let Some(dir) = path.parent() else {
            return false;
        };
        if create_private_dirs(dir).is_err() {
            return false;
        }
        let mut bytes = Vec::with_capacity(HEADER_LEN + payload.len() + TRAILER_LEN);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&LAYOUT.to_le_bytes());
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(payload);
        let sum = checksum(&bytes);
        bytes.extend_from_slice(&sum.to_le_bytes());

        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let tmp = path.with_extension(format!(
            "tmp{}-{}",
            crate::core::resource_fs::process_tag(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let written = private_file()
            .create_new(true)
            .open(&tmp)
            .and_then(|mut file| file.write_all(&bytes));
        if written.is_err() || std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        self.stores.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Drop the entry stored under `key`, if there is one.
    pub fn remove(&self, namespace: &str, key: &Digest) {
        let _ = std::fs::remove_file(self.entry_path(namespace, key));
    }

    /// Bound the store: drop entries older than thirty days, then the oldest
    /// ones until at most `max_bytes` remain. Scans at most once an hour
    /// (a stamp file records the last scan), so calling it after every
    /// command costs one `stat`.
    pub fn maintain(&self, max_bytes: u64) {
        let stamp = self.root.join(".maintained");
        let now = SystemTime::now();
        let recent = std::fs::metadata(&stamp)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|at| now.duration_since(at).ok())
            .is_some_and(|age| age < MAINTENANCE_INTERVAL);
        if recent {
            return;
        }
        // Truncating moves the stamp's time on.
        let stamped = create_private_dirs(&self.root)
            .and_then(|()| private_file().create(true).truncate(true).open(&stamp));
        if stamped.is_err() {
            return;
        }
        self.prune(max_bytes, now);
    }

    fn prune(&self, max_bytes: u64, now: SystemTime) {
        let mut entries: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        let mut pending = vec![self.root.clone()];
        while let Some(dir) = pending.pop() {
            let Ok(listing) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in listing.flatten() {
                let path = entry.path();
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.is_dir() {
                    pending.push(path);
                    continue;
                }
                let modified = meta.modified().unwrap_or(now);
                let age = now.duration_since(modified).unwrap_or_default();
                // A pack file is kept or dropped whole, like an entry.
                let is_entry = path
                    .extension()
                    .is_some_and(|ext| ext == ENTRY_EXTENSION || ext == PACK_EXTENSION);
                // A temporary file an hour old belongs to a writer that died.
                let abandoned = !is_entry
                    && age > MAINTENANCE_INTERVAL
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.starts_with("tmp"));
                if abandoned || (is_entry && age > MAX_ENTRY_AGE) {
                    let _ = std::fs::remove_file(&path);
                } else if is_entry {
                    entries.push((modified, meta.len(), path));
                }
            }
        }
        let mut total: u64 = entries.iter().map(|(_, len, _)| len).sum();
        if total <= max_bytes {
            return;
        }
        entries.sort();
        for (_, len, path) in entries {
            if total <= max_bytes {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
            }
        }
    }
}

/// Create `dir` and what is missing above it for the owner only. What is
/// stored is computed from programs that may be private. A directory that is
/// already there keeps its mode; on Windows a new one takes the access list
/// of its parent.
fn create_private_dirs(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// How the store opens a file for writing: one it creates is the owner's
/// only ([`create_private_dirs`]).
fn private_file() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// The entries of one group of a namespace, kept together.
///
/// A group is whatever its owner reads back at once: the rows of one request,
/// say. Its entries live in a few files under one directory, each a header
/// and then one record per entry:
///
/// ```text
/// file   = magic, layout, group digest, record*
/// record = key, payload length, payload, checksum of the three
/// ```
///
/// A handle reads every file of the group once, when it is opened, and
/// writes what it is given to a file of its own, so two processes never
/// write the same file. A key that several records hold is answered by any
/// of them: they were computed for the same key.
pub struct Pack {
    store: Arc<Store>,
    dir: PathBuf,
    group: Digest,
    /// The group's files as they were when this handle was opened.
    files: Vec<PackFile>,
    /// Where each entry of those files sits.
    entries: HashMap<Digest, Located>,
    /// The file this handle writes, and the keys it wrote there.
    writer: PackWriter,
    written: HashSet<Digest>,
    scratch: Vec<u8>,
}

struct PackFile {
    path: PathBuf,
    bytes: Arc<Vec<u8>>,
}

/// One whole record: header, payload and checksum.
struct Located {
    file: usize,
    record: Range<usize>,
}

enum PackWriter {
    /// Nothing was written yet: a handle that only reads creates no file.
    Unopened,
    Open(std::fs::File),
    /// A write failed. The file may end in part of a record, which a reader
    /// skips together with everything behind it, so nothing more goes there.
    Failed,
}

impl std::fmt::Debug for Pack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pack")
            .field("dir", &self.dir)
            .field("files", &self.files.len())
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Pack {
    /// The entries `store` keeps together for `group` in `namespace`. A
    /// group nothing was kept for is empty, and so is one that cannot be
    /// read.
    #[must_use]
    pub fn open(store: &Arc<Store>, namespace: &str, group: &Digest) -> Self {
        let dir = store
            .root
            .join(namespace)
            .join(PACK_DIR)
            .join(group.to_hex());
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == PACK_EXTENSION))
            .collect();
        // The order a directory lists its files in is not fixed.
        paths.sort();
        let mut files = Vec::with_capacity(paths.len());
        let mut entries = HashMap::new();
        for path in paths {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if !is_pack_of(&bytes, group) {
                let _ = std::fs::remove_file(&path);
                store.rejected.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            for (key, record) in records(&bytes) {
                entries.insert(
                    key,
                    Located {
                        file: files.len(),
                        record,
                    },
                );
            }
            files.push(PackFile {
                path,
                bytes: Arc::new(bytes),
            });
        }
        Self {
            store: Arc::clone(store),
            dir,
            group: *group,
            files,
            entries,
            writer: PackWriter::Unopened,
            written: HashSet::new(),
            scratch: Vec::new(),
        }
    }

    /// How many files the group had when this handle was opened.
    #[must_use]
    pub fn files(&self) -> usize {
        self.files.len()
    }

    /// Whether the group holds an entry for `key`, read or written here.
    #[must_use]
    pub fn holds(&self, key: &Digest) -> bool {
        self.written.contains(key) || self.entries.contains_key(key)
    }

    /// The payload the group's files held for `key` when this handle was
    /// opened. A key they do not hold is not counted as a miss: the caller
    /// has other places to look.
    #[must_use]
    pub fn load(&mut self, key: &Digest) -> Option<Payload> {
        let located = self.entries.get(key)?;
        let file = &self.files[located.file];
        if !record_is_whole(&file.bytes[located.record.clone()], key) {
            // What else the file holds is checked record by record as it is
            // asked for; the next run starts without the file, and this one
            // may write the entry again.
            let _ = std::fs::remove_file(&file.path);
            self.store.rejected.fetch_add(1, Ordering::Relaxed);
            self.entries.remove(key);
            return None;
        }
        self.store.hits.fetch_add(1, Ordering::Relaxed);
        Some(Payload {
            bytes: Arc::clone(&file.bytes),
            range: located.record.start + RECORD_HEADER_LEN..located.record.end - TRAILER_LEN,
        })
    }

    /// Keep `payload` under `key`. Best effort: `false` means it was not
    /// written and the next run computes it again. A key the group already
    /// holds is not written twice.
    pub fn append(&mut self, key: &Digest, payload: &[u8]) -> bool {
        if self.holds(key) {
            return true;
        }
        let mut record = std::mem::take(&mut self.scratch);
        record.clear();
        record.extend_from_slice(key.as_bytes());
        record.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        record.extend_from_slice(payload);
        let sum = checksum(&record);
        record.extend_from_slice(&sum.to_le_bytes());
        let written = self.write(&record);
        self.scratch = record;
        if written {
            self.written.insert(*key);
            self.store.stores.fetch_add(1, Ordering::Relaxed);
        }
        written
    }

    /// Append whole records to this handle's file, creating it first when
    /// this is the first write.
    fn write(&mut self, records: &[u8]) -> bool {
        let result = match &mut self.writer {
            PackWriter::Failed => return false,
            PackWriter::Open(file) => file.write_all(records),
            PackWriter::Unopened => match self.create() {
                // The header goes out with the first record, in one write.
                Some(mut file) => {
                    let mut first = Vec::with_capacity(PACK_HEADER_LEN + records.len());
                    first.extend_from_slice(PACK_MAGIC);
                    first.extend_from_slice(&PACK_LAYOUT.to_le_bytes());
                    first.extend_from_slice(self.group.as_bytes());
                    first.extend_from_slice(records);
                    let result = file.write_all(&first);
                    self.writer = PackWriter::Open(file);
                    result
                }
                None => {
                    self.writer = PackWriter::Failed;
                    return false;
                }
            },
        };
        if result.is_err() {
            self.writer = PackWriter::Failed;
        }
        result.is_ok()
    }

    /// A new file of the group that no other handle writes.
    fn create(&self) -> Option<std::fs::File> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        create_private_dirs(&self.dir).ok()?;
        let started = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        // A process id is used again once its process is gone, so a name can
        // be taken; the next sequence number is not.
        for _ in 0..16 {
            let path = self.dir.join(format!(
                "{started:032x}-{:x}-{:x}.{PACK_EXTENSION}",
                crate::core::resource_fs::process_tag(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            match private_file().create_new(true).open(path) {
                Ok(file) => return Some(file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// Close the handle. A handle that added to a group of many files leaves
    /// the group as one: it copies the whole records of the other files into
    /// its own and removes them. A handle that only read changes nothing.
    ///
    /// A process still writing one of the removed files loses what it writes
    /// from then on, and computes it again next time.
    pub fn finish(mut self) {
        if self.written.is_empty() || self.files.len() < MAX_PACK_FILES {
            return;
        }
        let mut others: Vec<(&Digest, &Located)> = self
            .entries
            .iter()
            .filter(|(key, _)| !self.written.contains(key))
            .collect();
        others.sort_by_key(|(_, located)| (located.file, located.record.start));
        // A megabyte or so of records per write.
        let mut batch = std::mem::take(&mut self.scratch);
        batch.clear();
        let mut copied = Vec::with_capacity(others.len());
        for (key, located) in others {
            let record = &self.files[located.file].bytes[located.record.clone()];
            if record_is_whole(record, key) {
                batch.extend_from_slice(record);
                copied.push(*key);
            }
        }
        // Borrowed from `self.entries` until here.
        let mut all_written = true;
        for part in batch.chunks(1 << 20) {
            if !self.write(part) {
                all_written = false;
                break;
            }
        }
        if !all_written {
            return;
        }
        self.written.extend(copied);
        for file in &self.files {
            let _ = std::fs::remove_file(&file.path);
        }
    }
}

/// Whether `bytes` starts like a pack file of `group`.
fn is_pack_of(bytes: &[u8], group: &Digest) -> bool {
    let Some(header) = bytes.get(..PACK_HEADER_LEN) else {
        return false;
    };
    let (magic, rest) = header.split_at(PACK_MAGIC.len());
    let (layout, digest) = rest.split_at(4);
    magic == PACK_MAGIC && layout == PACK_LAYOUT.to_le_bytes() && digest == group.as_bytes()
}

/// The whole records of a pack file, in file order: every key with where its
/// record sits. Stops at the first record the file does not hold all of.
fn records(bytes: &[u8]) -> impl Iterator<Item = (Digest, Range<usize>)> + '_ {
    let mut at = PACK_HEADER_LEN;
    std::iter::from_fn(move || {
        let header = bytes.get(at..at.checked_add(RECORD_HEADER_LEN)?)?;
        let (key, len) = header.split_at(DIGEST_LEN);
        let len = usize::try_from(u64::from_le_bytes(len.try_into().ok()?)).ok()?;
        let end = at
            .checked_add(RECORD_HEADER_LEN)?
            .checked_add(len)?
            .checked_add(TRAILER_LEN)?;
        if end > bytes.len() {
            return None;
        }
        let record = at..end;
        at = end;
        Some((Digest(key.try_into().ok()?), record))
    })
}

/// Whether `record` is an undamaged record for `key`.
fn record_is_whole(record: &[u8], key: &Digest) -> bool {
    let Some(body_len) = record.len().checked_sub(TRAILER_LEN) else {
        return false;
    };
    let (body, trailer) = record.split_at(body_len);
    body.get(..DIGEST_LEN) == Some(key.as_bytes().as_slice())
        && trailer
            .try_into()
            .is_ok_and(|sum| checksum(body) == u64::from_le_bytes(sum))
}

/// Where the payload sits in an entry file, if the file is an undamaged
/// entry for `key`.
fn payload_range(bytes: &[u8], key: &Digest) -> Option<Range<usize>> {
    let body_len = bytes.len().checked_sub(TRAILER_LEN)?;
    if body_len < HEADER_LEN {
        return None;
    }
    let (body, trailer) = bytes.split_at(body_len);
    let mut at = 0usize;
    let mut take = |len: usize| {
        let field = &body[at..at + len];
        at += len;
        field
    };
    if take(MAGIC.len()) != MAGIC || take(4) != LAYOUT.to_le_bytes() {
        return None;
    }
    if take(DIGEST_LEN) != key.as_bytes() {
        return None;
    }
    let payload_len = u64::from_le_bytes(take(8).try_into().ok()?);
    if usize::try_from(payload_len).ok()? != body_len - HEADER_LEN {
        return None;
    }
    if checksum(body) != u64::from_le_bytes(trailer.try_into().ok()?) {
        return None;
    }
    Some(HEADER_LEN..body_len)
}

/// 64-bit checksum that detects a damaged or truncated entry.
///
/// Four independent multiply-rotate lanes over 32-byte blocks, so a large
/// entry is checked at memory speed. It is not a cryptographic hash: the
/// directory is the user's own, and what it guards against is a disk or a
/// crash, not an adversary.
fn checksum(bytes: &[u8]) -> u64 {
    const K: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut lanes = [
        0x243F_6A88_85A3_08D3_u64,
        0x1319_8A2E_0370_7344,
        0xA409_3822_299F_31D0,
        0x082E_FA98_EC4E_6C89,
    ];
    let mut blocks = bytes.chunks_exact(32);
    for block in &mut blocks {
        for (lane, word) in lanes.iter_mut().zip(block.chunks_exact(8)) {
            let word = u64::from_le_bytes(word.try_into().expect("eight bytes"));
            *lane = (lane.rotate_left(27) ^ word).wrapping_mul(K);
        }
    }
    let mut acc = bytes.len() as u64;
    for lane in lanes {
        acc = (acc.rotate_left(31) ^ lane).wrapping_mul(K);
    }
    for &byte in blocks.remainder() {
        acc = (acc.rotate_left(9) ^ u64::from(byte)).wrapping_mul(K);
    }
    acc ^ (acc >> 29)
}

static ACTIVE: RwLock<Option<Arc<Store>>> = RwLock::new(None);

/// Turn the process-wide store on. A host calls this once, early, after
/// [`ambient_environment`] agreed.
pub fn enable(store: Store) {
    if let Ok(mut active) = ACTIVE.write() {
        *active = Some(Arc::new(store));
    }
}

/// Turn the process-wide store off again.
pub fn disable() {
    if let Ok(mut active) = ACTIVE.write() {
        *active = None;
    }
}

/// The process-wide store, when a host turned it on.
#[must_use]
pub fn active() -> Option<Arc<Store>> {
    ACTIVE.read().ok()?.clone()
}

/// Why [`ambient_environment`] refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `FISSION_BENCHMARK_NO_CACHE` is set.
    NoCacheRequested,
    /// A `FISSION_*` variable that may change or annotate the analysis is set.
    EnvironmentOverride(String),
    /// The host said results depend on something the key cannot see.
    HostOverride(String),
    /// No executable identity, or no cache directory, could be determined.
    Unavailable(&'static str),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCacheRequested => write!(f, "{NO_CACHE_ENV} is set"),
            Self::EnvironmentOverride(name) => write!(f, "{name} is set"),
            Self::HostOverride(what) => write!(f, "{what} is in effect"),
            Self::Unavailable(what) => write!(f, "{what} is not available"),
        }
    }
}

/// What a host tells [`ambient_environment`] about its own invocation.
#[derive(Clone, Debug, Default)]
pub struct HostInputs<'a> {
    /// Process-wide options that pick resources by path (`--resource-root`,
    /// `--signature-path`): the files behind them are outside the key, so
    /// any entry turns the cache off. Each is a name for the refusal message.
    pub resource_overrides: Vec<&'a str>,
    /// The option that makes this run a measurement of the analysis
    /// (`--benchmark`), when it was given: a stored answer would be timed in
    /// the analysis's place.
    pub measurement: Option<&'a str>,
}

/// Decide whether this process may use the cache and, if so, where it lives
/// and what its ambient digest is. Reads the process environment.
pub fn ambient_environment(host: &HostInputs<'_>) -> Result<Store, Refusal> {
    let env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(name, value)| {
            Some((
                name.into_string().ok()?,
                value.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    let lookup = |name: &str| {
        env.iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str())
    };
    check_environment(
        env.iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    )?;
    check_host(host)?;
    let root = match lookup(CACHE_DIR_ENV).filter(|value| !value.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => crate::core::resource_roots::fission_cache_dir()
            .ok_or(Refusal::Unavailable("a user cache directory"))?
            .join("analysis"),
    };
    let executable =
        executable_identity().ok_or(Refusal::Unavailable("the executable's identity"))?;
    // Configuration values and resolved resource locations, as loaded.
    let config = format!("{:?}", *crate::core::CONFIG);
    let paths = format!("{:?}", *crate::core::PATHS);
    let working_dir = std::env::current_dir()
        .ok()
        .map(|dir| dir.to_string_lossy().into_owned());
    let mut roots = Vec::new();
    for (dir, present) in resource_roots() {
        let listing = match present {
            true => Some(
                stat_listing(&dir).ok_or(Refusal::Unavailable("a resource directory listing"))?,
            ),
            false => None,
        };
        roots.push((dir, listing));
    }
    let ambient = Ambient {
        executable: &executable,
        config: &config,
        paths: &paths,
        working_dir: working_dir.as_deref(),
        resource_roots: &roots,
    };
    Ok(Store::new(root, ambient.digest()))
}

/// Everything outside a program that a stored answer depends on.
#[derive(Clone, Copy)]
struct Ambient<'a> {
    /// [`executable_identity`]: answers computed by other code are not this
    /// executable's.
    executable: &'a str,
    /// The loaded configuration, in its `Debug` form.
    config: &'a str,
    /// The resolved resource locations, in their `Debug` form.
    paths: &'a str,
    /// The working directory: resource lookups that fall back to relative
    /// paths start there.
    working_dir: Option<&'a str>,
    /// Every directory a resource lookup may read, with the listing of each
    /// one that exists ([`resource_roots`], [`stat_listing`]).
    resource_roots: &'a [(PathBuf, Option<Digest>)],
}

impl Ambient<'_> {
    fn digest(&self) -> Digest {
        let Self {
            executable,
            config,
            paths,
            working_dir,
            resource_roots,
        } = *self;
        let mut ambient = Fingerprinter::new("fission.analysis-cache.ambient");
        ambient.u32(LAYOUT).str(env!("CARGO_PKG_VERSION"));
        ambient.str(executable).str(config).str(paths);
        ambient.opt_str(working_dir);
        ambient.usize(resource_roots.len());
        for (dir, listing) in resource_roots {
            ambient.str(&dir.to_string_lossy());
            match listing {
                Some(listing) => ambient.bool(true).digest(listing),
                None => ambient.bool(false),
            };
        }
        ambient.finish()
    }
}

/// `Err` when the host's own invocation reads files the key does not cover,
/// or measures the analysis.
fn check_host(host: &HostInputs<'_>) -> Result<(), Refusal> {
    match host
        .resource_overrides
        .first()
        .or(host.measurement.as_ref())
    {
        Some(name) => Err(Refusal::HostOverride((*name).to_string())),
        None => Ok(()),
    }
}

/// `Err` when the environment asks for no cache or carries a `FISSION_*`
/// variable that is not known to be neutral.
fn check_environment<'a>(vars: impl Iterator<Item = (&'a str, &'a str)>) -> Result<(), Refusal> {
    let mut overrides: Vec<&str> = Vec::new();
    let mut no_cache = false;
    for (name, value) in vars {
        if name == NO_CACHE_ENV {
            no_cache |= !value.is_empty() && value != "0";
        } else if name.starts_with("FISSION_") && !NEUTRAL_ENV.contains(&name) {
            overrides.push(name);
        }
    }
    if no_cache {
        return Err(Refusal::NoCacheRequested);
    }
    overrides.sort_unstable();
    match overrides.first() {
        Some(name) => Err(Refusal::EnvironmentOverride((*name).to_string())),
        None => Ok(()),
    }
}

/// Identity of the running executable: its path and what the file system
/// says about the file. A rebuilt or replaced executable differs in at least
/// one of them, so results computed by other code are never served.
fn executable_identity() -> Option<String> {
    let path = std::env::current_exe().ok()?;
    let path = std::fs::canonicalize(&path).unwrap_or(path);
    let meta = std::fs::metadata(&path).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?;
    Some(format!(
        "{}|len={}|mtime={}.{:09}{}",
        path.display(),
        meta.len(),
        modified.as_secs(),
        modified.subsec_nanos(),
        platform_file_identity(&meta)
    ))
}

/// What the platform says about a file beyond its size and modification
/// time: the device, inode and change time where there are such things.
#[cfg(unix)]
fn platform_file_identity(meta: &std::fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!(
        "|dev={}|ino={}|ctime={}.{:09}",
        meta.dev(),
        meta.ino(),
        meta.ctime(),
        meta.ctime_nsec()
    )
}

/// What the platform says about a file beyond its size and modification
/// time: when it was created.
#[cfg(windows)]
fn platform_file_identity(meta: &std::fs::Metadata) -> String {
    use std::os::windows::fs::MetadataExt;
    format!("|created={}", meta.creation_time())
}

/// A platform that says nothing more about a file.
#[cfg(not(any(unix, windows)))]
fn platform_file_identity(_meta: &std::fs::Metadata) -> String {
    String::new()
}

/// Every directory a resource lookup may read from disk, as `(path, present)`.
///
/// The path configuration names them (`PathConfig::probed_resource_dirs`). A
/// directory that is absent is reported as absent, so one that appears later
/// changes the digest as well. Directories inside another listed directory
/// are dropped: the outer listing covers them. Embedded resources are part
/// of the executable and need no listing.
fn resource_roots() -> Vec<(PathBuf, bool)> {
    classify_roots(
        crate::core::PATHS
            .probed_resource_dirs()
            .into_iter()
            .filter(|dir| !crate::core::resource_fs::is_in_memory(dir)),
    )
}

/// Split `candidates` into the directories that exist (by their real path,
/// outermost only) and the paths that name no directory, both sorted.
fn classify_roots(candidates: impl Iterator<Item = PathBuf>) -> Vec<(PathBuf, bool)> {
    let mut present: Vec<PathBuf> = Vec::new();
    let mut absent: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        match std::fs::canonicalize(&candidate) {
            Ok(real) if real.is_dir() => present.push(real),
            _ => absent.push(candidate),
        }
    }
    present.sort();
    present.dedup();
    let mut outermost: Vec<PathBuf> = Vec::new();
    for dir in present {
        if !outermost.iter().any(|kept| dir.starts_with(kept)) {
            outermost.push(dir);
        }
    }
    absent.sort();
    absent.dedup();
    outermost
        .into_iter()
        .map(|dir| (dir, true))
        .chain(absent.into_iter().map(|dir| (dir, false)))
        .collect()
}

/// Digest of every file below `dir`: relative path, length and modification
/// time. A symbolic link counts as what it leads to, because the resource
/// walks follow it: the path it resolves to and, for a file, that file's size
/// and time, for a directory, the tree behind it. A link that leads back to a
/// directory it is under is not followed again. `None` when the tree cannot
/// be listed or is too large to list on every start.
fn stat_listing(dir: &Path) -> Option<Digest> {
    const MAX_ENTRIES: usize = 20_000;

    /// What is listed of one entry that is not walked into.
    struct Listed {
        path: PathBuf,
        /// Where a link leads; `None` for what is not a link.
        target: Option<PathBuf>,
        len: u64,
        secs: u64,
        nanos: u32,
    }

    /// A directory still to be listed, with the real paths of it and of
    /// every directory the walk came through to reach it.
    struct Pending {
        path: PathBuf,
        above: Vec<PathBuf>,
    }

    let mut listed: Vec<Listed> = Vec::new();
    let mut entries = 0usize;
    let mut pending = vec![Pending {
        path: dir.to_path_buf(),
        above: vec![std::fs::canonicalize(dir).ok()?],
    }];
    while let Some(Pending { path, above }) = pending.pop() {
        for entry in std::fs::read_dir(&path).ok()? {
            let entry = entry.ok()?;
            entries += 1;
            if entries > MAX_ENTRIES {
                return None;
            }
            let path = entry.path();
            let relative = path.strip_prefix(dir).ok()?.to_path_buf();
            let mut meta = entry.metadata().ok()?;
            let mut target = None;
            if meta.file_type().is_symlink() {
                match std::fs::metadata(&path) {
                    Ok(behind) => {
                        meta = behind;
                        target = Some(std::fs::canonicalize(&path).ok()?);
                    }
                    // It leads nowhere: what it names is all there is to say.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        listed.push(Listed {
                            path: relative,
                            target: Some(std::fs::read_link(&path).ok()?),
                            len: 0,
                            secs: 0,
                            nanos: 0,
                        });
                        continue;
                    }
                    Err(_) => return None,
                }
            }
            if meta.is_dir() {
                let real = match &target {
                    Some(real) => real.clone(),
                    None => above.last()?.join(path.file_name()?),
                };
                if target.is_some() {
                    listed.push(Listed {
                        path: relative,
                        target,
                        len: 0,
                        secs: 0,
                        nanos: 0,
                    });
                }
                if !above.contains(&real) {
                    let mut above = above.clone();
                    above.push(real);
                    pending.push(Pending { path, above });
                }
                continue;
            }
            let modified = meta
                .modified()
                .ok()
                .and_then(|at| at.duration_since(SystemTime::UNIX_EPOCH).ok())
                .unwrap_or_default();
            listed.push(Listed {
                path: relative,
                target,
                len: meta.len(),
                secs: modified.as_secs(),
                nanos: modified.subsec_nanos(),
            });
        }
    }
    // The order a directory lists its entries in is not fixed.
    listed.sort_by(|a, b| a.path.cmp(&b.path));
    let mut listing = Fingerprinter::new("fission.analysis-cache.listing");
    listing.usize(listed.len());
    for entry in &listed {
        listing
            .str(&entry.path.to_string_lossy())
            .opt_str(
                entry
                    .target
                    .as_ref()
                    .map(|target| target.to_string_lossy())
                    .as_deref(),
            )
            .u64(entry.len)
            .u64(entry.secs)
            .u32(entry.nanos);
    }
    Some(listing.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (fission_util::tempdir::TempDir, Store) {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let store = Store::new(dir.path().join("cache"), key_of("ambient"));
        (dir, store)
    }

    fn key_of(text: &str) -> Digest {
        let mut key = Fingerprinter::new("test");
        key.str(text);
        key.finish()
    }

    #[test]
    fn a_stored_payload_is_read_back_whole() {
        let (_dir, store) = store();
        let key = key_of("a");
        assert_eq!(store.load("facts", &key), None);
        let payload: Vec<u8> = (0..100_000u32).flat_map(u32::to_le_bytes).collect();
        assert!(store.store("facts", &key, &payload));
        assert_eq!(
            store.load("facts", &key).as_deref(),
            Some(payload.as_slice())
        );
        // An empty payload is an entry too.
        let empty = key_of("empty");
        assert!(store.store("facts", &empty, &[]));
        assert_eq!(store.load("facts", &empty).as_deref(), Some(&[][..]));
        assert_eq!(
            store.counters(),
            Counters {
                hits: 2,
                misses: 1,
                stores: 2,
                rejected: 0
            }
        );
    }

    fn shared_store() -> (fission_util::tempdir::TempDir, Arc<Store>) {
        let (dir, store) = store();
        (dir, Arc::new(store))
    }

    /// The files of `group`, in name order.
    fn pack_files(store: &Store, namespace: &str, group: &Digest) -> Vec<PathBuf> {
        let dir = store
            .root()
            .join(namespace)
            .join(PACK_DIR)
            .join(group.to_hex());
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        files.sort();
        files
    }

    #[test]
    fn entries_kept_together_are_read_back_by_the_next_handle() {
        let (_dir, store) = shared_store();
        let group = key_of("group");
        let large: Vec<u8> = (0..50_000u32).flat_map(u32::to_le_bytes).collect();
        let entries: [(Digest, &[u8]); 3] = [
            (key_of("a"), b"first"),
            (key_of("empty"), b""),
            (key_of("large"), &large),
        ];

        let mut pack = Pack::open(&store, "rows", &group);
        assert_eq!(pack.files(), 0);
        assert_eq!(pack.load(&entries[0].0), None);
        // A handle that only read leaves nothing behind.
        pack.finish();
        assert!(pack_files(&store, "rows", &group).is_empty());

        let mut pack = Pack::open(&store, "rows", &group);
        for (key, payload) in &entries {
            assert!(!pack.holds(key));
            assert!(pack.append(key, payload));
            assert!(pack.holds(key));
        }
        // What a handle wrote is read back by the next one, not by itself.
        assert_eq!(pack.load(&entries[0].0), None);
        pack.finish();
        assert_eq!(pack_files(&store, "rows", &group).len(), 1);

        let mut pack = Pack::open(&store, "rows", &group);
        assert_eq!(pack.files(), 1);
        for (key, payload) in &entries {
            assert_eq!(pack.load(key).as_deref(), Some(*payload));
        }
        assert_eq!(pack.load(&key_of("absent")), None);
        // Another group, and the same group of another namespace, hold
        // nothing.
        assert_eq!(
            Pack::open(&store, "rows", &key_of("other")).load(&entries[0].0),
            None
        );
        assert_eq!(
            Pack::open(&store, "facts", &group).load(&entries[0].0),
            None
        );
        // An entry of its own is a different thing from a packed one.
        assert_eq!(store.load("rows", &entries[0].0), None);
        assert_eq!(
            store.counters(),
            Counters {
                hits: 3,
                misses: 1,
                stores: 3,
                rejected: 0
            }
        );
    }

    #[test]
    fn an_entry_the_group_holds_is_not_written_again() {
        let (_dir, store) = shared_store();
        let group = key_of("group");
        let key = key_of("a");
        let mut pack = Pack::open(&store, "rows", &group);
        assert!(pack.append(&key, b"payload"));
        assert!(pack.append(&key, b"payload"));
        pack.finish();
        let files = pack_files(&store, "rows", &group);
        let record_len = RECORD_HEADER_LEN + b"payload".len() + TRAILER_LEN;
        assert_eq!(
            std::fs::metadata(&files[0]).unwrap().len() as usize,
            PACK_HEADER_LEN + record_len
        );

        // Nor by a later handle that finds it in the file.
        let mut pack = Pack::open(&store, "rows", &group);
        assert!(pack.append(&key, b"payload"));
        pack.finish();
        assert_eq!(pack_files(&store, "rows", &group), files);
        assert_eq!(store.counters().stores, 1);
    }

    #[test]
    fn a_pack_file_cut_short_keeps_the_whole_records_in_front() {
        let (_dir, store) = shared_store();
        let group = key_of("group");
        let entries: Vec<(Digest, Vec<u8>)> = (0..4u8)
            .map(|i| (key_of(&format!("k{i}")), vec![i; 10 + usize::from(i) * 7]))
            .collect();
        let mut pack = Pack::open(&store, "rows", &group);
        for (key, payload) in &entries {
            assert!(pack.append(key, payload));
        }
        pack.finish();
        let path = pack_files(&store, "rows", &group).remove(0);
        let whole = std::fs::read(&path).unwrap();
        // Where each record ends: a file cut there holds that many.
        let mut ends = Vec::new();
        let mut at = PACK_HEADER_LEN;
        for (_, payload) in &entries {
            at += RECORD_HEADER_LEN + payload.len() + TRAILER_LEN;
            ends.push(at);
        }
        assert_eq!(at, whole.len());

        for cut in 0..=whole.len() {
            std::fs::write(&path, &whole[..cut]).unwrap();
            let mut pack = Pack::open(&store, "rows", &group);
            let expected = ends.iter().filter(|&&end| end <= cut).count();
            for (index, (key, payload)) in entries.iter().enumerate() {
                let loaded = pack.load(key);
                if index < expected {
                    assert_eq!(loaded.as_deref(), Some(payload.as_slice()), "cut {cut}");
                } else {
                    assert_eq!(loaded, None, "cut {cut}, entry {index}");
                }
            }
            if cut < PACK_HEADER_LEN {
                // Not a pack file at all: removed, like a bad entry.
                assert!(!path.exists(), "cut {cut}");
            }
        }
        assert_eq!(store.counters().rejected, PACK_HEADER_LEN as u64);
    }

    #[test]
    fn a_damaged_record_is_a_miss_and_its_file_is_removed() {
        let (_dir, store) = shared_store();
        let group = key_of("group");
        let keys = [key_of("a"), key_of("b"), key_of("c")];
        let payload = vec![7u8; 4096];
        let record_len = RECORD_HEADER_LEN + payload.len() + TRAILER_LEN;
        // A flipped bit in the second record's key, payload and checksum.
        for offset in [5, RECORD_HEADER_LEN + 100, record_len - 1] {
            let mut pack = Pack::open(&store, "rows", &group);
            for key in &keys {
                assert!(pack.append(key, &payload));
            }
            pack.finish();
            let path = pack_files(&store, "rows", &group).remove(0);
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[PACK_HEADER_LEN + record_len + offset] ^= 1;
            std::fs::write(&path, &bytes).unwrap();

            let mut pack = Pack::open(&store, "rows", &group);
            assert_eq!(
                pack.load(&keys[0]).as_deref(),
                Some(payload.as_slice()),
                "offset {offset}"
            );
            assert_eq!(pack.load(&keys[1]), None, "offset {offset}");
            assert_eq!(
                pack.load(&keys[2]).as_deref(),
                Some(payload.as_slice()),
                "offset {offset}"
            );
            if offset >= DIGEST_LEN {
                // The record is found under its key and fails its checksum.
                assert!(!path.exists(), "offset {offset}: the bad file is removed");
                // The entry can be written again by the run that missed it.
                assert!(!pack.holds(&keys[1]));
                assert!(pack.append(&keys[1], &payload));
            } else {
                // The record sits under a key nobody asks for.
                std::fs::remove_file(&path).unwrap();
            }
            pack.finish();
            for file in pack_files(&store, "rows", &group) {
                std::fs::remove_file(file).unwrap();
            }
        }
        assert_eq!(store.counters().rejected, 2);
    }

    #[test]
    fn a_file_of_another_group_or_layout_is_not_read() {
        let (_dir, store) = shared_store();
        let group = key_of("group");
        let other = key_of("other");
        let key = key_of("a");
        let mut pack = Pack::open(&store, "rows", &group);
        assert!(pack.append(&key, b"payload"));
        pack.finish();
        let source = pack_files(&store, "rows", &group).remove(0);
        let bytes = std::fs::read(&source).unwrap();

        // The same bytes under another group's directory.
        let foreign_dir = store
            .root()
            .join("rows")
            .join(PACK_DIR)
            .join(other.to_hex());
        std::fs::create_dir_all(&foreign_dir).unwrap();
        let foreign = foreign_dir.join(source.file_name().unwrap());
        std::fs::write(&foreign, &bytes).unwrap();
        assert_eq!(Pack::open(&store, "rows", &other).load(&key), None);
        assert!(!foreign.exists());

        // A later layout, and something that is not a pack file.
        let mut later = bytes.clone();
        later[PACK_MAGIC.len()] ^= 0xFF;
        std::fs::write(&source, &later).unwrap();
        assert_eq!(Pack::open(&store, "rows", &group).load(&key), None);
        assert!(!source.exists());
        std::fs::write(&source, b"not a pack").unwrap();
        assert_eq!(Pack::open(&store, "rows", &group).load(&key), None);
        assert!(!source.exists());
        assert_eq!(store.counters().rejected, 3);

        // A file with another extension is nobody's.
        let stray = source.with_extension("txt");
        std::fs::write(&stray, &bytes).unwrap();
        assert_eq!(Pack::open(&store, "rows", &group).load(&key), None);
        assert!(stray.exists());
    }

    #[test]
    fn a_group_of_many_files_becomes_one_when_it_is_added_to() {
        let (_dir, store) = shared_store();
        let group = key_of("group");
        let payload_of = |index: usize| vec![index as u8; 100 + index];
        // One file per handle that wrote.
        for index in 0..MAX_PACK_FILES {
            let mut pack = Pack::open(&store, "rows", &group);
            assert_eq!(pack.files(), index);
            assert!(pack.append(&key_of(&format!("k{index}")), &payload_of(index)));
            pack.finish();
        }
        assert_eq!(pack_files(&store, "rows", &group).len(), MAX_PACK_FILES);

        // A handle that only reads leaves them.
        let mut pack = Pack::open(&store, "rows", &group);
        assert!(pack.load(&key_of("k0")).is_some());
        pack.finish();
        assert_eq!(pack_files(&store, "rows", &group).len(), MAX_PACK_FILES);

        // One that adds takes the others' records into its own file. A
        // damaged record is left out.
        let damaged = pack_files(&store, "rows", &group).remove(3);
        let mut bytes = std::fs::read(&damaged).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&damaged, &bytes).unwrap();
        let mut pack = Pack::open(&store, "rows", &group);
        assert!(pack.append(&key_of("new"), b"new"));
        pack.finish();
        let files = pack_files(&store, "rows", &group);
        assert_eq!(files.len(), 1);

        let mut pack = Pack::open(&store, "rows", &group);
        assert_eq!(pack.load(&key_of("new")).as_deref(), Some(&b"new"[..]));
        for index in 0..MAX_PACK_FILES {
            let loaded = pack.load(&key_of(&format!("k{index}")));
            if index == 3 {
                assert_eq!(loaded, None);
            } else {
                assert_eq!(loaded.as_deref(), Some(payload_of(index).as_slice()));
            }
        }
        // Every record is there once.
        let records_len: usize = (0..MAX_PACK_FILES)
            .filter(|&index| index != 3)
            .map(|index| RECORD_HEADER_LEN + payload_of(index).len() + TRAILER_LEN)
            .sum::<usize>()
            + RECORD_HEADER_LEN
            + b"new".len()
            + TRAILER_LEN;
        assert_eq!(
            std::fs::metadata(&files[0]).unwrap().len() as usize,
            PACK_HEADER_LEN + records_len
        );
    }

    #[test]
    fn a_removed_entry_is_a_miss() {
        let (_dir, store) = store();
        let key = key_of("a");
        assert!(store.store("facts", &key, b"payload"));
        store.remove("facts", &key);
        assert_eq!(store.load("facts", &key), None);
        // Removing what is not there is not an error.
        store.remove("facts", &key);
        assert_eq!(store.counters().rejected, 0);
    }

    #[test]
    fn keys_and_namespaces_do_not_share_entries() {
        let (_dir, store) = store();
        assert!(store.store("facts", &key_of("a"), b"one"));
        assert_eq!(store.load("facts", &key_of("b")), None);
        assert_eq!(store.load("rows", &key_of("a")), None);
        assert_eq!(
            store.load("facts", &key_of("a")).as_deref(),
            Some(&b"one"[..])
        );
    }

    #[test]
    fn a_damaged_entry_is_a_miss_and_is_removed() {
        let (_dir, store) = store();
        let key = key_of("a");
        let payload = vec![7u8; 4096];
        let damages = [
            "flip",
            "truncate",
            "extend",
            "foreign-key",
            "other-magic",
            "other-layout",
            "empty",
        ];
        for damage in damages {
            assert!(store.store("facts", &key, &payload));
            let path = store.entry_path("facts", &key);
            let mut bytes = std::fs::read(&path).unwrap();
            match damage {
                "flip" => bytes[HEADER_LEN + 100] ^= 1,
                "truncate" => bytes.truncate(bytes.len() - 1),
                "extend" => bytes.push(0),
                "other-magic" | "other-layout" => {
                    // A whole entry as another tool, or another layout of
                    // this one, seals it: the checksum agrees.
                    let at = if damage == "other-magic" {
                        0
                    } else {
                        MAGIC.len()
                    };
                    bytes[at] ^= 1;
                    let body_len = bytes.len() - TRAILER_LEN;
                    let sum = checksum(&bytes[..body_len]);
                    bytes[body_len..].copy_from_slice(&sum.to_le_bytes());
                }
                "foreign-key" => {
                    // A whole, checksummed entry written for another key.
                    let other = key_of("b");
                    assert!(store.store("facts", &other, &payload));
                    bytes = std::fs::read(store.entry_path("facts", &other)).unwrap();
                }
                _ => bytes.clear(),
            }
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(store.load("facts", &key), None, "{damage}");
            assert!(!path.exists(), "{damage}: the bad entry is removed");
        }
        assert_eq!(store.counters().rejected, damages.len() as u64);
    }

    #[test]
    fn the_checksum_sees_every_byte_and_the_length() {
        let base: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
        let sum = checksum(&base);
        for at in 0..base.len() {
            let mut changed = base.clone();
            changed[at] ^= 0x10;
            assert_ne!(checksum(&changed), sum, "byte {at}");
        }
        assert_ne!(checksum(&base[..base.len() - 1]), sum);
        let mut longer = base.clone();
        longer.push(0);
        assert_ne!(checksum(&longer), sum);
        assert_ne!(checksum(&[]), checksum(&[0]));
    }

    #[test]
    fn a_fingerprint_separates_field_boundaries_and_domains() {
        let digest = |domain: &str, parts: &[&str]| {
            let mut f = Fingerprinter::new(domain);
            for part in parts {
                f.str(part);
            }
            f.finish()
        };
        assert_eq!(digest("d", &["ab", "c"]), digest("d", &["ab", "c"]));
        assert_ne!(digest("d", &["ab", "c"]), digest("d", &["a", "bc"]));
        assert_ne!(digest("d", &["abc"]), digest("d", &["abc", ""]));
        assert_ne!(digest("d", &["abc"]), digest("e", &["abc"]));
        let mut some = Fingerprinter::new("d");
        some.opt_u64(Some(0)).opt_str(None);
        let mut none = Fingerprinter::new("d");
        none.opt_u64(None).opt_str(Some(""));
        assert_ne!(some.finish(), none.finish());
    }

    #[test]
    fn a_payload_decodes_to_the_fields_it_was_encoded_from() {
        let mut encoder = Encoder::new();
        encoder
            .u8(7)
            .bool(true)
            .u32(0xDEAD_BEEF)
            .u64(u64::MAX)
            .usize(3)
            .str("name")
            .opt_str(None)
            .opt_str(Some(""))
            .opt_u64(Some(9))
            .opt_u64(None)
            .bytes(&[1, 2, 3])
            .digest(&key_of("d"));
        // A field written in place reads back like one that was copied in,
        // and a writer that fails leaves nothing behind.
        encoder
            .bytes_with(|out| -> Result<(), ()> {
                out.extend_from_slice(b"in place");
                Ok(())
            })
            .expect("the writer succeeds");
        let before = encoder.len();
        let failed = encoder.bytes_with(|out| {
            out.extend_from_slice(b"half a field");
            Err("the writer fails")
        });
        assert_eq!(failed.err(), Some("the writer fails"));
        assert_eq!(encoder.len(), before);
        encoder.u8(9);
        let payload = encoder.finish();
        let mut decoder = Decoder::new(&payload);
        assert_eq!(decoder.u8(), Some(7));
        assert_eq!(decoder.bool(), Some(true));
        assert_eq!(decoder.u32(), Some(0xDEAD_BEEF));
        assert_eq!(decoder.u64(), Some(u64::MAX));
        assert_eq!(decoder.usize(), Some(3));
        assert_eq!(decoder.str(), Some("name"));
        assert_eq!(decoder.opt_str(), Some(None));
        assert_eq!(decoder.opt_str(), Some(Some("")));
        assert_eq!(decoder.opt_u64(), Some(Some(9)));
        assert_eq!(decoder.opt_u64(), Some(None));
        assert_eq!(decoder.bytes(), Some(&[1u8, 2, 3][..]));
        assert_eq!(decoder.digest(), Some(key_of("d")));
        assert_eq!(decoder.bytes(), Some(&b"in place"[..]));
        assert_eq!(decoder.u8(), Some(9));
        assert_eq!(decoder.finish(), Some(()));
    }

    #[test]
    fn a_short_or_misshapen_payload_decodes_to_nothing() {
        let mut encoder = Encoder::new();
        encoder.str("abcdef").u64(1);
        let payload = encoder.finish();
        // Every proper prefix fails somewhere instead of reading past the end.
        for len in 0..payload.len() {
            let mut decoder = Decoder::new(&payload[..len]);
            let read = decoder.str().and_then(|_| decoder.u64());
            assert_eq!(read, None, "prefix of {len} bytes");
        }
        // Unread bytes are not a complete decode.
        let mut decoder = Decoder::new(&payload);
        assert_eq!(decoder.str(), Some("abcdef"));
        assert_eq!(decoder.clone().finish(), None);
        // A flag byte that is neither 0 nor 1, and text that is not UTF-8.
        assert_eq!(Decoder::new(&[2]).bool(), None);
        assert_eq!(Decoder::new(&[2]).opt_u64(), None);
        let mut bad_text = Encoder::new();
        bad_text.bytes(&[0xFF, 0xFE]);
        assert_eq!(Decoder::new(&bad_text.finish()).str(), None);
        // A count the payload cannot hold is refused before allocation.
        let mut huge = Encoder::new();
        huge.u64(u64::MAX / 2).u64(0);
        assert_eq!(Decoder::new(&huge.finish()).count(8), None);
        let mut fits = Encoder::new();
        fits.u64(2).u64(10).u64(20);
        assert_eq!(Decoder::new(&fits.finish()).count(8), Some(2));
    }

    #[test]
    fn a_large_field_hashes_like_the_same_bytes_in_small_fields() {
        // Fields above the buffer size bypass it; the digest must not depend
        // on which path the bytes took.
        let big = vec![0xA5u8; Fingerprinter::FLUSH_AT * 2 + 17];
        let mut whole = Fingerprinter::new("d");
        whole.u8(1);
        whole.raw(&big);
        let mut pieces = Fingerprinter::new("d");
        pieces.u8(1);
        for piece in big.chunks(1000) {
            pieces.raw(piece);
        }
        assert_eq!(whole.finish(), pieces.finish());
    }

    #[test]
    fn a_store_key_depends_on_ambient_namespace_and_version() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let a = Store::new(dir.path(), key_of("ambient-a"));
        let b = Store::new(dir.path(), key_of("ambient-b"));
        let key = |store: &Store, namespace: &str, version: u32| {
            let mut key = store.key(namespace, version);
            key.u64(1);
            key.finish()
        };
        assert_eq!(key(&a, "facts", 1), key(&a, "facts", 1));
        assert_ne!(key(&a, "facts", 1), key(&b, "facts", 1));
        assert_ne!(key(&a, "facts", 1), key(&a, "rows", 1));
        assert_ne!(key(&a, "facts", 1), key(&a, "facts", 2));
    }

    #[test]
    fn the_environment_decides_whether_the_cache_may_run() {
        let check = |vars: &[(&str, &str)]| check_environment(vars.iter().copied());
        assert_eq!(check(&[("PATH", "/bin"), ("HOME", "/home/u")]), Ok(()));
        // Transport and placement variables are neutral.
        assert_eq!(
            check(&[
                ("FISSION_CONTRACT", "v1"),
                ("FISSION_CONTRACT_CHILD", "1"),
                (CACHE_DIR_ENV, "/tmp/c"),
            ]),
            Ok(())
        );
        assert_eq!(
            check(&[(NO_CACHE_ENV, "1")]),
            Err(Refusal::NoCacheRequested)
        );
        assert_eq!(check(&[(NO_CACHE_ENV, "")]), Ok(()));
        assert_eq!(check(&[(NO_CACHE_ENV, "0")]), Ok(()));
        // Any other FISSION_ variable is an override: a diagnostic switch, an
        // experiment, or a path to files the key does not cover.
        assert_eq!(
            check(&[("FISSION_PREVIEW_DIAG", "1")]),
            Err(Refusal::EnvironmentOverride("FISSION_PREVIEW_DIAG".into()))
        );
        assert_eq!(
            check(&[("FISSION_SLEIGH_SPEC_DIR", "/specs"), ("FISSION_A", "")]),
            Err(Refusal::EnvironmentOverride("FISSION_A".into()))
        );
        // The no-cache request wins over naming an override.
        assert_eq!(
            check(&[("FISSION_PREVIEW_DIAG", "1"), (NO_CACHE_ENV, "1")]),
            Err(Refusal::NoCacheRequested)
        );
    }

    #[test]
    fn a_host_override_or_a_measurement_turns_the_cache_off() {
        assert_eq!(check_host(&HostInputs::default()), Ok(()));
        let refused =
            |host: HostInputs<'_>| check_host(&host).map_err(|refusal| refusal.to_string());
        assert_eq!(
            refused(HostInputs {
                resource_overrides: vec!["--resource-root"],
                measurement: None,
            }),
            Err("--resource-root is in effect".to_string())
        );
        assert_eq!(
            refused(HostInputs {
                resource_overrides: Vec::new(),
                measurement: Some("--benchmark"),
            }),
            Err("--benchmark is in effect".to_string())
        );
        // Both: the override is the one named.
        assert_eq!(
            refused(HostInputs {
                resource_overrides: vec!["--signature-path", "--resource-root"],
                measurement: Some("--benchmark"),
            }),
            Err("--signature-path is in effect".to_string())
        );
    }

    /// An answer is served only to the executable, configuration, working
    /// directory and resource files it was computed with: each of them is
    /// part of the digest every key starts from.
    #[test]
    fn the_ambient_digest_follows_everything_outside_the_program() {
        let roots = vec![
            (PathBuf::from("/r/signatures"), Some(key_of("listing"))),
            (PathBuf::from("/r/utils"), None),
        ];
        let base = Ambient {
            executable: "/bin/fission_cli|len=10|mtime=20.000000030",
            config: "Config { limit: 1 }",
            paths: "Paths { root: None }",
            working_dir: Some("/work"),
            resource_roots: &roots,
        };
        let digest = base.digest();
        assert_eq!(Ambient { ..base }.digest(), digest);

        let with_roots = |roots: Vec<(PathBuf, Option<Digest>)>| {
            Ambient {
                resource_roots: &roots,
                ..base
            }
            .digest()
        };
        let changed = [
            (
                "a rebuilt executable",
                Ambient {
                    executable: "/bin/fission_cli|len=10|mtime=20.000000031",
                    ..base
                }
                .digest(),
            ),
            (
                "the configuration",
                Ambient {
                    config: "Config { limit: 2 }",
                    ..base
                }
                .digest(),
            ),
            (
                "the resource locations",
                Ambient {
                    paths: "Paths { root: Some(\"/r\") }",
                    ..base
                }
                .digest(),
            ),
            (
                "the working directory",
                Ambient {
                    working_dir: Some("/elsewhere"),
                    ..base
                }
                .digest(),
            ),
            (
                "no working directory",
                Ambient {
                    working_dir: None,
                    ..base
                }
                .digest(),
            ),
            (
                "a resource file that changed",
                with_roots(vec![
                    (
                        PathBuf::from("/r/signatures"),
                        Some(key_of("other listing")),
                    ),
                    (PathBuf::from("/r/utils"), None),
                ]),
            ),
            (
                "a resource directory that appeared",
                with_roots(vec![
                    (PathBuf::from("/r/signatures"), Some(key_of("listing"))),
                    (PathBuf::from("/r/utils"), Some(key_of("listing"))),
                ]),
            ),
            (
                "a resource directory that went away",
                with_roots(vec![
                    (PathBuf::from("/r/signatures"), None),
                    (PathBuf::from("/r/utils"), None),
                ]),
            ),
            (
                "another resource directory",
                with_roots(vec![
                    (PathBuf::from("/s/signatures"), Some(key_of("listing"))),
                    (PathBuf::from("/r/utils"), None),
                ]),
            ),
            (
                "one resource directory fewer",
                with_roots(vec![(
                    PathBuf::from("/r/signatures"),
                    Some(key_of("listing")),
                )]),
            ),
            (
                "configuration and locations swapped",
                Ambient {
                    config: base.paths,
                    paths: base.config,
                    ..base
                }
                .digest(),
            ),
        ];
        let mut seen = vec![digest];
        for (what, other) in changed {
            assert!(!seen.contains(&other), "{what} is part of the digest");
            seen.push(other);
        }
    }

    #[test]
    fn a_listing_follows_names_sizes_and_times() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.fpk"), b"one").unwrap();
        std::fs::write(root.join("sub").join("b.fpk"), b"two").unwrap();
        let first = stat_listing(root).unwrap();
        assert_eq!(stat_listing(root).unwrap(), first);

        std::fs::write(root.join("sub").join("c.fpk"), b"").unwrap();
        let added = stat_listing(root).unwrap();
        assert_ne!(added, first);

        std::fs::write(root.join("a.fpk"), b"longer").unwrap();
        assert_ne!(stat_listing(root).unwrap(), added);
        assert_eq!(stat_listing(&root.join("missing")), None);

        // Each of the three on its own. The size: other content under the
        // same modification time.
        let file = root.join("a.fpk");
        let set_modified = |path: &Path, at: SystemTime| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(at).unwrap();
        };
        let stamp = std::fs::metadata(&file).unwrap().modified().unwrap();
        let before = stat_listing(root).unwrap();
        std::fs::write(&file, b"even longer").unwrap();
        set_modified(&file, stamp);
        assert_ne!(stat_listing(root).unwrap(), before, "size");
        // The time: the same content written later, by seconds and by less
        // than a second.
        let before = stat_listing(root).unwrap();
        set_modified(&file, stamp + Duration::from_secs(5));
        let later = stat_listing(root).unwrap();
        assert_ne!(later, before, "seconds");
        set_modified(
            &file,
            stamp + Duration::from_secs(5) + Duration::from_millis(1),
        );
        assert_ne!(stat_listing(root).unwrap(), later, "sub-second time");
        // The name: the same file under another one.
        let before = stat_listing(root).unwrap();
        std::fs::rename(&file, root.join("renamed.fpk")).unwrap();
        assert_ne!(stat_listing(root).unwrap(), before, "name");
    }

    /// Resource walks follow symbolic links, so the listing does too: what
    /// changes behind a link changes the listing.
    #[cfg(unix)]
    #[test]
    fn a_listing_follows_symbolic_links_to_what_they_lead_to() {
        use std::os::unix::fs::symlink;
        let dir = fission_util::tempdir::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(outside.join("tree")).unwrap();
        let file = outside.join("linked.sla");
        let deep = outside.join("tree").join("deep.sla");
        std::fs::write(&file, b"one").unwrap();
        std::fs::write(&deep, b"one").unwrap();
        symlink(&file, root.join("file.sla")).unwrap();
        symlink(outside.join("tree"), root.join("tree")).unwrap();
        let first = stat_listing(&root).unwrap();
        assert_eq!(stat_listing(&root).unwrap(), first);

        std::fs::write(&file, b"changed").unwrap();
        let changed_file = stat_listing(&root).unwrap();
        assert_ne!(changed_file, first, "a file behind a link");
        std::fs::write(&deep, b"changed").unwrap();
        let changed_tree = stat_listing(&root).unwrap();
        assert_ne!(
            changed_tree, changed_file,
            "a file behind a linked directory"
        );

        // The link leads somewhere else: the same bytes, written at the
        // same time, under another name.
        let twin = outside.join("twin.sla");
        std::fs::write(&twin, b"changed").unwrap();
        let stamp = std::fs::metadata(&file).unwrap().modified().unwrap();
        std::fs::File::options()
            .write(true)
            .open(&twin)
            .unwrap()
            .set_modified(stamp)
            .unwrap();
        std::fs::remove_file(root.join("file.sla")).unwrap();
        symlink(&twin, root.join("file.sla")).unwrap();
        assert_ne!(stat_listing(&root).unwrap(), changed_tree, "another target");

        // A link that leads nowhere yet, then somewhere.
        symlink(outside.join("later.sla"), root.join("later.sla")).unwrap();
        let dangling = stat_listing(&root).unwrap();
        std::fs::write(outside.join("later.sla"), b"x").unwrap();
        assert_ne!(
            stat_listing(&root).unwrap(),
            dangling,
            "a target that appeared"
        );
    }

    /// Links that lead back into the tree end there instead of going round.
    #[cfg(unix)]
    #[test]
    fn a_listing_of_links_that_lead_round_ends() {
        use std::os::unix::fs::symlink;
        let dir = fission_util::tempdir::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::write(root.join("a").join("one.sla"), b"one").unwrap();
        symlink(&root, root.join("a").join("up")).unwrap();
        symlink(root.join("b"), root.join("a").join("to_b")).unwrap();
        symlink(root.join("a"), root.join("b").join("to_a")).unwrap();
        let first = stat_listing(&root).expect("a finite listing");
        std::fs::write(root.join("a").join("one.sla"), b"longer").unwrap();
        assert_ne!(stat_listing(&root).unwrap(), first);
    }

    /// Entries hold what was computed from a program that may be private.
    #[cfg(unix)]
    #[test]
    fn what_the_store_writes_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = shared_store();
        let key = key_of("a");
        assert!(store.store("facts", &key, b"payload"));
        let mut pack = Pack::open(&store, "rows", &key_of("group"));
        assert!(pack.append(&key, b"payload"));
        pack.finish();
        store.maintain(u64::MAX);

        let mut pending = vec![store.root().to_path_buf()];
        let mut files = 0;
        while let Some(path) = pending.pop() {
            let meta = std::fs::metadata(&path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode & 0o077, 0, "{}: {mode:o}", path.display());
            if meta.is_dir() {
                for entry in std::fs::read_dir(&path).unwrap() {
                    pending.push(entry.unwrap().path());
                }
            } else {
                files += 1;
            }
        }
        // An entry, a pack file and the maintenance stamp.
        assert_eq!(files, 3);
    }

    #[test]
    fn resource_roots_keep_the_outermost_directories_and_name_the_absent_ones() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("bundle").join("signatures").join("typeinfo")).unwrap();
        std::fs::create_dir_all(root.join("other")).unwrap();
        std::fs::write(root.join("file"), b"not a directory").unwrap();

        let roots = classify_roots(
            [
                root.join("bundle").join("signatures").join("typeinfo"),
                root.join("other"),
                root.join("bundle").join("signatures"),
                root.join("bundle"),
                root.join("other"),
                root.join("missing"),
                root.join("file"),
                root.join("missing"),
            ]
            .into_iter(),
        );
        assert_eq!(
            roots,
            vec![
                (root.join("bundle"), true),
                (root.join("other"), true),
                (root.join("file"), false),
                (root.join("missing"), false),
            ]
        );
        // A sibling whose name merely starts with a kept name is not inside it.
        std::fs::create_dir_all(root.join("bundle-2")).unwrap();
        let roots = classify_roots([root.join("bundle"), root.join("bundle-2")].into_iter());
        assert_eq!(
            roots,
            vec![(root.join("bundle"), true), (root.join("bundle-2"), true)]
        );
    }

    #[test]
    fn pruning_drops_old_entries_then_the_oldest_until_under_the_bound() {
        let (_dir, store) = store();
        let now = SystemTime::now();
        let keys: Vec<Digest> = (0..4).map(|i| key_of(&format!("k{i}"))).collect();
        for key in &keys {
            assert!(store.store("facts", key, &[0u8; 1000]));
        }
        let age = |key: &Digest, secs: u64| {
            let file = std::fs::File::options()
                .write(true)
                .open(store.entry_path("facts", key))
                .unwrap();
            file.set_modified(now - Duration::from_secs(secs)).unwrap();
        };
        age(&keys[0], MAX_ENTRY_AGE.as_secs() + 60);
        age(&keys[1], 300);
        age(&keys[2], 200);
        age(&keys[3], 100);
        let entry_len = (HEADER_LEN + 1000 + TRAILER_LEN) as u64;

        // Everything fits: only the expired entry goes.
        store.prune(u64::MAX, now);
        assert_eq!(store.load("facts", &keys[0]), None);
        assert!(store.load("facts", &keys[1]).is_some());

        // Room for two: the oldest of the three goes.
        store.prune(entry_len * 2, now);
        assert_eq!(store.load("facts", &keys[1]), None);
        assert!(store.load("facts", &keys[2]).is_some());
        assert!(store.load("facts", &keys[3]).is_some());
    }

    #[test]
    fn pruning_keeps_or_drops_a_pack_file_whole() {
        let (_dir, store) = shared_store();
        let now = SystemTime::now();
        let groups = [key_of("old"), key_of("large"), key_of("recent")];
        for (group, len) in groups.iter().zip([10, 5000, 10]) {
            let mut pack = Pack::open(&store, "rows", group);
            assert!(pack.append(&key_of("a"), &vec![0u8; len]));
            pack.finish();
        }
        let file_of = |group: &Digest| pack_files(&store, "rows", group).remove(0);
        let age = |group: &Digest, secs: u64| {
            let file = std::fs::File::options()
                .write(true)
                .open(file_of(group))
                .unwrap();
            file.set_modified(now - Duration::from_secs(secs)).unwrap();
        };
        age(&groups[0], MAX_ENTRY_AGE.as_secs() + 60);
        age(&groups[1], 200);
        age(&groups[2], 100);

        store.prune(u64::MAX, now);
        assert!(pack_files(&store, "rows", &groups[0]).is_empty());
        assert_eq!(pack_files(&store, "rows", &groups[1]).len(), 1);

        // Over the bound: the older file goes, and with it its entries.
        store.prune(1000, now);
        assert!(pack_files(&store, "rows", &groups[1]).is_empty());
        assert!(
            Pack::open(&store, "rows", &groups[2])
                .load(&key_of("a"))
                .is_some()
        );
    }

    #[test]
    fn maintenance_scans_once_per_interval() {
        let (_dir, store) = store();
        let key = key_of("a");
        assert!(store.store("facts", &key, &[0u8; 100]));
        // First call scans (and, with a zero bound, removes the entry).
        store.maintain(0);
        assert_eq!(store.load("facts", &key), None);
        // A second call inside the interval does not scan.
        assert!(store.store("facts", &key, &[0u8; 100]));
        store.maintain(0);
        assert!(store.load("facts", &key).is_some());
    }

    #[test]
    fn the_process_wide_store_is_off_until_a_host_turns_it_on() {
        // Other tests in this binary never enable it, so this is the state a
        // library user sees.
        assert!(active().is_none());
    }
}
