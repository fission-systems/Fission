//! The executable constructors of one subtable.
//!
//! A table is either built in memory (what lowering produces) or backed by a
//! runtime artifact: each constructor is a serialized byte range in a shared
//! buffer and is decoded the first time it is asked for. A short command
//! touches a handful of an ISA's thousands of constructors, so decoding them
//! all up front was most of a warm process's frontend cost (#1199).
//!
//! A lazy table never hides a constructor. The artifact loader checks every
//! range and a digest of the whole file before a table is built from it, so a
//! range that later fails to decode is an internal error, and [`get`] returns
//! it as one rather than `None`.
//!
//! [`get`]: ExecutableConstructors::get

use std::fmt;
use std::sync::{Arc, OnceLock};

use serde::de::Deserializer;
use serde::ser::{Error as _, SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};

use super::types::CompiledExecutableConstructor;

/// A lazily held constructor whose bytes did not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstructorDecodeError {
    pub index: usize,
    pub reason: String,
}

impl fmt::Display for ConstructorDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "constructor {} of a runtime artifact did not decode: {}",
            self.index, self.reason
        )
    }
}

impl std::error::Error for ConstructorDecodeError {}

/// Shared read-only byte backing for lazily decoded runtime constructors.
///
/// Host disk artifacts keep only the open read-only `File` handle and read
/// individual constructor ranges with positional `pread` (`read_exact_at`),
/// avoiding `unsafe` mmap (`forbid(unsafe_code)`), `SIGBUS` on truncation,
/// and loading/hashing tens of megabytes of untouched constructors.
/// In-memory/WASM artifacts keep an `Arc<[u8]>`.
#[derive(Clone)]
pub struct LazyArtifactBytes(LazyArtifactBytesInner);

#[derive(Clone)]
enum LazyArtifactBytesInner {
    Shared(Arc<[u8]>),
    #[cfg(unix)]
    File {
        file: Arc<std::fs::File>,
        len: usize,
    },
    #[cfg(all(not(unix), not(target_arch = "wasm32")))]
    File {
        file: Arc<std::sync::Mutex<std::fs::File>>,
        len: usize,
    },
}

impl From<Arc<[u8]>> for LazyArtifactBytes {
    fn from(bytes: Arc<[u8]>) -> Self {
        Self(LazyArtifactBytesInner::Shared(bytes))
    }
}

impl LazyArtifactBytes {
    /// Wrap a read-only file handle for safe, demand-paged positional reads.
    #[cfg(unix)]
    pub fn from_file(file: std::fs::File, len: usize) -> Self {
        Self(LazyArtifactBytesInner::File {
            file: Arc::new(file),
            len,
        })
    }

    /// Wrap a read-only file handle for safe, demand-paged positional reads.
    #[cfg(all(not(unix), not(target_arch = "wasm32")))]
    pub fn from_file(file: std::fs::File, len: usize) -> Self {
        Self(LazyArtifactBytesInner::File {
            file: Arc::new(std::sync::Mutex::new(file)),
            len,
        })
    }

    pub fn len(&self) -> usize {
        match &self.0 {
            LazyArtifactBytesInner::Shared(bytes) => bytes.len(),
            #[cfg(not(target_arch = "wasm32"))]
            LazyArtifactBytesInner::File { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn read_range(
        &self,
        start: usize,
        len: usize,
    ) -> std::io::Result<std::borrow::Cow<'_, [u8]>> {
        let end = start.checked_add(len).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "range overflow")
        })?;
        match &self.0 {
            LazyArtifactBytesInner::Shared(bytes) => bytes
                .get(start..end)
                .map(std::borrow::Cow::Borrowed)
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("range {start}+{len} outside a {}-byte buffer", bytes.len()),
                    )
                }),
            #[cfg(unix)]
            LazyArtifactBytesInner::File { file, len: total } => {
                use std::os::unix::fs::FileExt as _;
                if end > *total {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("range {start}+{len} outside a {total}-byte file"),
                    ));
                }
                let mut buf = vec![0u8; len];
                file.read_exact_at(&mut buf, start as u64)?;
                Ok(std::borrow::Cow::Owned(buf))
            }
            #[cfg(all(not(unix), not(target_arch = "wasm32")))]
            LazyArtifactBytesInner::File { file, len: total } => {
                use std::io::{Read as _, Seek as _, SeekFrom};
                if end > *total {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("range {start}+{len} outside a {total}-byte file"),
                    ));
                }
                let mut buf = vec![0u8; len];
                let mut guard = file
                    .lock()
                    .map_err(|_| std::io::Error::other("artifact file lock poisoned"))?;
                guard.seek(SeekFrom::Start(start as u64))?;
                guard.read_exact(&mut buf)?;
                Ok(std::borrow::Cow::Owned(buf))
            }
        }
    }
}

/// Where one lazily held constructor's bytes are, and the facts about it the
/// artifact recorded so they need no decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LazyConstructorEntry {
    /// Byte range in the shared buffer.
    pub start: usize,
    pub len: usize,
    pub constructor_id: u32,
    /// Optional content fingerprint of the serialized constructor bytes,
    /// verified lazily on first decode.
    pub digest: Option<u64>,
    /// `CompiledExecutableConstructor::consumes_sequential_operand_bytes`,
    /// when the artifact's writer had computed it.
    pub consumes_sequential_operand_bytes: Option<bool>,
}

#[derive(Clone)]
struct Lazy {
    bytes: LazyArtifactBytes,
    entries: Arc<[LazyConstructorEntry]>,
    cells: Box<[OnceLock<Arc<CompiledExecutableConstructor>>]>,
}

#[derive(Clone)]
enum Repr {
    Built(Vec<Arc<CompiledExecutableConstructor>>),
    Lazy(Lazy),
}

/// The constructors of a subtable, by constructor index.
#[derive(Clone)]
pub struct ExecutableConstructors(Repr);

impl Default for ExecutableConstructors {
    fn default() -> Self {
        Self(Repr::Built(Vec::new()))
    }
}

impl From<Vec<Arc<CompiledExecutableConstructor>>> for ExecutableConstructors {
    fn from(constructors: Vec<Arc<CompiledExecutableConstructor>>) -> Self {
        Self(Repr::Built(constructors))
    }
}

impl ExecutableConstructors {
    /// A table over `bytes`, one constructor per entry. The caller has
    /// checked every range against `bytes`.
    pub fn lazy(bytes: impl Into<LazyArtifactBytes>, entries: Vec<LazyConstructorEntry>) -> Self {
        let cells = (0..entries.len()).map(|_| OnceLock::new()).collect();
        Self(Repr::Lazy(Lazy {
            bytes: bytes.into(),
            entries: entries.into(),
            cells,
        }))
    }

    pub fn len(&self) -> usize {
        match &self.0 {
            Repr::Built(built) => built.len(),
            Repr::Lazy(lazy) => lazy.entries.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The constructor at `index`, decoding it on first use; `Ok(None)` only
    /// when `index` is out of range.
    pub fn get(
        &self,
        index: usize,
    ) -> Result<Option<&Arc<CompiledExecutableConstructor>>, ConstructorDecodeError> {
        match &self.0 {
            Repr::Built(built) => Ok(built.get(index)),
            Repr::Lazy(lazy) => {
                let (Some(entry), Some(cell)) = (lazy.entries.get(index), lazy.cells.get(index))
                else {
                    return Ok(None);
                };
                if let Some(constructor) = cell.get() {
                    return Ok(Some(constructor));
                }
                let bytes = lazy.bytes.read_range(entry.start, entry.len).map_err(|e| {
                    ConstructorDecodeError {
                        index,
                        reason: e.to_string(),
                    }
                })?;
                if let Some(expected) = entry.digest {
                    let actual = crate::compiler::content_fingerprint(&[&bytes]);
                    if actual != expected {
                        return Err(ConstructorDecodeError {
                            index,
                            reason: format!(
                                "digest mismatch (got {actual:016x}, expected {expected:016x})"
                            ),
                        });
                    }
                }
                // `bincode::serialize`'s encoding, bounded by the range: a
                // misread length prefix is an error here, not an allocation
                // that aborts the process.
                let constructor: CompiledExecutableConstructor = {
                    use bincode::Options as _;
                    bincode::DefaultOptions::new()
                        .with_fixint_encoding()
                        .with_limit(bytes.len() as u64)
                        .deserialize(&bytes)
                }
                .map_err(|e| ConstructorDecodeError {
                    index,
                    reason: e.to_string(),
                })?;
                if let Some(consumes) = entry.consumes_sequential_operand_bytes {
                    constructor.consumes_sequential_operand_bytes.set(consumes);
                }
                // Two threads may decode the same constructor; the first one
                // stored is the one every caller sees, so `Arc` identity is
                // stable.
                let _ = cell.set(Arc::new(constructor));
                Ok(cell.get())
            }
        }
    }

    /// The `constructor_id` at `index`, without decoding it.
    pub fn constructor_id(&self, index: usize) -> Option<u32> {
        match &self.0 {
            Repr::Built(built) => built.get(index).map(|c| c.constructor_id),
            Repr::Lazy(lazy) => lazy.entries.get(index).map(|e| e.constructor_id),
        }
    }

    /// The first index whose `constructor_id` is `id`, without decoding.
    pub fn position_of_constructor_id(&self, id: u32) -> Option<usize> {
        (0..self.len()).find(|&index| self.constructor_id(index) == Some(id))
    }

    /// Every constructor in index order, each decoded on first use.
    pub fn iter(
        &self,
    ) -> impl Iterator<Item = Result<&Arc<CompiledExecutableConstructor>, ConstructorDecodeError>>
    {
        (0..self.len()).map(move |index| {
            self.get(index)
                .map(|constructor| constructor.expect("index below len"))
        })
    }

    /// Every constructor, or the first decode error.
    pub fn try_all(
        &self,
    ) -> Result<Vec<&Arc<CompiledExecutableConstructor>>, ConstructorDecodeError> {
        self.iter().collect()
    }

    /// Append to a built table. A lazy table is decoded and turned into a
    /// built one first; this is for building tables, not for runtime use.
    pub fn push(&mut self, constructor: Arc<CompiledExecutableConstructor>) {
        if let Repr::Lazy(_) = &self.0 {
            let built = self
                .try_all()
                .expect("decode a lazy constructor table before appending to it")
                .into_iter()
                .cloned()
                .collect();
            self.0 = Repr::Built(built);
        }
        if let Repr::Built(built) = &mut self.0 {
            built.push(constructor);
        }
    }

    /// How many constructors are decoded or built: all of a built table,
    /// those asked for so far of a lazy one.
    pub fn materialized_count(&self) -> usize {
        match &self.0 {
            Repr::Built(built) => built.len(),
            Repr::Lazy(lazy) => lazy
                .cells
                .iter()
                .filter(|cell| cell.get().is_some())
                .count(),
        }
    }

    /// The constructors of a table built in memory. Compiler-side code
    /// (lowering, codegen, manifests) only ever holds built tables; a lazy
    /// table exists only in a runtime artifact, and asking it for this is a
    /// programming error.
    pub fn expect_built(&self) -> &[Arc<CompiledExecutableConstructor>] {
        match &self.0 {
            Repr::Built(built) => built,
            Repr::Lazy(_) => {
                panic!("compiler-side code was handed a runtime artifact's lazy table")
            }
        }
    }

    /// Where a lazy table's constructor at `index` lies in its buffer.
    pub fn lazy_entry(&self, index: usize) -> Option<LazyConstructorEntry> {
        match &self.0 {
            Repr::Built(_) => None,
            Repr::Lazy(lazy) => lazy.entries.get(index).copied(),
        }
    }

    pub fn is_lazy(&self) -> bool {
        matches!(self.0, Repr::Lazy(_))
    }
}

/// Equal when both hold equal constructors in the same order; a constructor
/// that does not decode makes the tables unequal.
impl PartialEq for ExecutableConstructors {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self.iter().zip(other.iter()).all(|pair| match pair {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            })
    }
}

impl Eq for ExecutableConstructors {}

impl fmt::Debug for ExecutableConstructors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for constructor in self.iter() {
            match constructor {
                Ok(constructor) => list.entry(constructor),
                Err(error) => list.entry(&error),
            };
        }
        list.finish()
    }
}

/// Serialized exactly as the `Vec<Arc<CompiledExecutableConstructor>>` it
/// replaced, so bincode and JSON forms are unchanged.
impl Serialize for ExecutableConstructors {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for constructor in self.iter() {
            seq.serialize_element(&**constructor.map_err(S::Error::custom)?)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for ExecutableConstructors {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<Arc<CompiledExecutableConstructor>>::deserialize(deserializer).map(Self::from)
    }
}
