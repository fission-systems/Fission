//! What the host filesystem told the guest, kept so a replay is told the same.
//!
//! The emulator's guest filesystem is in memory and the host's is never
//! written, but it is *read*: opening a path the VFS was not seeded with reads
//! the host file, and "does this path exist" and "how long is it" ask the
//! host too. A replay that re-executes an `open` from an earlier snapshot
//! would ask again, and a file that changed or went away in between hands the
//! guest a different machine.
//!
//! The log is a first-observation-wins memo: the first answer the host gave
//! for a path (and for each kind of question) is the answer for the rest of the
//! recording, live and replayed alike. That also makes a live run see one
//! stable host while it records, which is the property a replay needs and a
//! guest cannot tell apart from a host that did not change.
//!
//! Contents are bounded. A file that does not fit is read from the host every
//! time and the log is marked [`HostFileLog::overflowed`], so a caller knows
//! its replay of that stretch may not be the first run's.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The first answers the host gave, by path.
#[derive(Clone, Debug)]
pub struct HostFileLog {
    /// `None`: the read failed (missing, unreadable).
    contents: BTreeMap<PathBuf, Option<Arc<Vec<u8>>>>,
    is_file: BTreeMap<PathBuf, bool>,
    lens: BTreeMap<PathBuf, Option<u64>>,
    held: usize,
    budget: usize,
    overflowed: bool,
}

impl HostFileLog {
    /// An empty log that keeps at most `budget` bytes of file contents.
    pub fn new(budget: usize) -> Self {
        Self {
            contents: BTreeMap::new(),
            is_file: BTreeMap::new(),
            lens: BTreeMap::new(),
            held: 0,
            budget,
            overflowed: false,
        }
    }

    /// Bytes of file contents held.
    pub fn held_bytes(&self) -> usize {
        self.held
    }

    /// Whether a file's contents were too big to keep. Everything the log
    /// answered is still the first answer; what it could not keep was read
    /// from the host again each time.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// The contents of `path`, read by `read` the first time it is asked for
    /// and remembered. `None` is a failed read, remembered the same way.
    pub fn content(
        &mut self,
        path: &Path,
        read: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Option<Arc<Vec<u8>>> {
        if let Some(known) = self.contents.get(path) {
            return known.clone();
        }
        let Some(bytes) = read() else {
            self.contents.insert(path.to_path_buf(), None);
            return None;
        };
        let bytes = Arc::new(bytes);
        if self.held.saturating_add(bytes.len()) > self.budget {
            self.overflowed = true;
            return Some(bytes);
        }
        self.held += bytes.len();
        self.contents
            .insert(path.to_path_buf(), Some(Arc::clone(&bytes)));
        Some(bytes)
    }

    /// Whether `path` is a file on the host, asked once.
    pub fn is_file(&mut self, path: &Path, probe: impl FnOnce() -> bool) -> bool {
        *self.is_file.entry(path.to_path_buf()).or_insert_with(probe)
    }

    /// The host's length for `path`, asked once. `None` is a failed query.
    pub fn len(&mut self, path: &Path, probe: impl FnOnce() -> Option<u64>) -> Option<u64> {
        *self.lens.entry(path.to_path_buf()).or_insert_with(probe)
    }
}
