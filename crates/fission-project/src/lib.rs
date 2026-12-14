//! What an analyst decided about a binary, kept between runs.
//!
//! Every other artefact this tool produces is *derived*: run it again and you
//! get it again. A name someone chose for `FUN_00401230`, a note about why a
//! loop matters, the breakpoint that took an hour to find -- none of that can
//! be re-derived, and until now there was nowhere to put it. Each invocation
//! started from the file and ended with the terminal, so work did not
//! accumulate. That is the difference between a set of tools and a platform,
//! and it is the one thing Ghidra, radare2 and x64dbg all have.
//!
//! A project is deliberately small and deliberately plain JSON. It holds
//! decisions, not analysis: no function bodies, no control-flow graphs, no
//! caches. Everything in it is something a person or an agent chose, so it
//! stays readable, diffable, and small enough to commit next to the sample.
//!
//! # Binding
//!
//! A project names the binary by content hash. Applying one to a different
//! file would silently move every decision onto the wrong addresses, which is
//! worse than having no project at all, so [`Project::apply`] refuses rather
//! than guesses. The path is recorded too, but only as a hint for a human --
//! files get moved and renamed, and the hash is what decides.
//!
//! # Editing and history
//!
//! Hold [`ProjectLock`] across read, mutation, [`Project::record_edit`], and
//! [`ProjectLock::write_if_revision`] for a recorded edit, or use
//! [`Project::commit_edit`] / [`Project::write_if_revision`] for optimistic
//! compare-and-swap commits. Low-level setters do not record revisions
//! automatically. [`Project::undo`] and [`Project::redo`] preflight all touched
//! decisions before applying a revision. Schema 1 files are read as a baseline
//! with empty history and upgraded on the first recorded edit.
//! [`Project::write_unconditional`] replaces unconditionally when explicitly
//! requested, while checked commits reject stale revisions without overwriting.
//!
//! # Concurrency guarantees
//!
//! Checked commits are compare-and-swap **between cooperating writers**,
//! i.e. everything that commits through [`ProjectLock`]: no update is lost
//! as long as nobody deletes a live lock (a writer that notices its lock is
//! gone refuses to commit, but cannot close every window).
//! Writers that ignore the lock are detected only if they finish before the
//! comparison; one landing between the comparison and the rename is
//! overwritten, because atomic replacement is not atomic compare-and-replace.
//! Create-if-absent is the exception and is atomic against every writer
//! (exclusive hard link) where the filesystem supports hard links. A revision
//! is equal only for byte-identical files, so a stale commit that is accepted
//! never discards state. See `docs/CLI.md` ("Storage and compatibility").

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use fission_loader::loader::LoadedBinary;
use serde::{Deserialize, Serialize};

mod history;
mod storage;
pub use history::{DecisionChange, EditHistory, Revision};
pub use storage::{
    AbandonedTempFile, CommitDurability, CommitPrecondition, CommitReceipt, InspectedLock,
    LockIdentity, LockLiveness, MAX_INSPECTED_TEMP_FILES, MAX_LOCK_INSPECT_BYTES,
    MAX_PROJECT_BYTES, ProjectLock, ProjectRevision, ProjectStateStatus, RecoveryCleanupReport,
    RecoveryInspection, StaleLockConfirmation, inspect_recovery, recover_abandoned_temps,
    remove_stale_lock,
};

/// The schema this crate writes. Bumped when a change would make an older
/// reader misunderstand a file rather than merely miss a field.
pub const SCHEMA_VERSION: u32 = 2;

/// The extension appended to a binary's path to find its project.
pub const PROJECT_SUFFIX: &str = ".fission.json";

/// Address-keyed maps, written as `"0x…"`.
mod hex_keys {
    use super::BTreeMap;
    use serde::de::{Deserialize, Deserializer, Error};
    use serde::ser::{Serialize, SerializeMap, Serializer};

    pub fn serialize<S, V>(map: &BTreeMap<u64, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        V: Serialize,
    {
        let mut out = serializer.serialize_map(Some(map.len()))?;
        for (address, value) in map {
            out.serialize_entry(&format!("{address:#x}"), value)?;
        }
        out.end()
    }

    pub fn deserialize<'de, D, V>(deserializer: D) -> Result<BTreeMap<u64, V>, D::Error>
    where
        D: Deserializer<'de>,
        V: Deserialize<'de>,
    {
        struct AddressMapVisitor<V>(std::marker::PhantomData<V>);

        impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for AddressMapVisitor<V> {
            type Value = BTreeMap<u64, V>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map keyed by unique hex or decimal addresses")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, V>()? {
                    let address = super::parse_address(&key)
                        .ok_or_else(|| A::Error::custom(format!("{key:?} is not an address")))?;
                    if out.insert(address, value).is_some() {
                        return Err(A::Error::custom(format!(
                            "duplicate address key {key:?} (0x{address:x})"
                        )));
                    }
                }
                Ok(out)
            }
        }

        // Decimal is accepted too, because an earlier version of this file
        // wrote it and a reader that rejects its own history is a bad reader.
        deserializer.deserialize_map(AddressMapVisitor(std::marker::PhantomData))
    }
}

/// Address lists, written as `["0x…"]` for the same reason.
mod hex_list {
    use serde::de::{Deserialize, Deserializer, Error};
    use serde::ser::{SerializeSeq, Serializer};

    pub fn serialize<S: Serializer>(list: &[u64], serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_seq(Some(list.len()))?;
        for address in list {
            out.serialize_element(&format!("{address:#x}"))?;
        }
        out.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u64>, D::Error> {
        // A number is accepted too: that is what an earlier version wrote.
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Address {
            Text(String),
            Number(u64),
        }
        Vec::<Address>::deserialize(deserializer)?
            .into_iter()
            .map(|address| match address {
                Address::Number(n) => Ok(n),
                Address::Text(text) => super::parse_address(&text)
                    .ok_or_else(|| D::Error::custom(format!("{text:?} is not an address"))),
            })
            .collect()
    }
}

/// `0x…`, `0X…` or decimal.
fn parse_address(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse::<u64>().ok(),
    }
}

/// One address, written as `"0x…"`.
mod hex_scalar {
    use serde::Serializer;
    use serde::de::{Deserialize, Deserializer, Error};

    pub fn serialize<S: Serializer>(address: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{address:#x}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Address {
            Text(String),
            Number(u64),
        }
        match Address::deserialize(deserializer)? {
            Address::Number(n) => Ok(n),
            Address::Text(text) => super::parse_address(&text)
                .ok_or_else(|| D::Error::custom(format!("{text:?} is not an address"))),
        }
    }
}

/// Errors that can occur while reading, writing or editing a project.
#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    /// The project history is invalid.
    #[error("invalid project history: {0}")]
    History(String),
    /// The project is locked by another writer.
    #[error(
        "project is being edited (lock {0}); if its writer has stopped, remove this stale lock"
    )]
    Locked(PathBuf),
    #[error(
        "project lock {0} was removed or replaced while this writer held it; another writer may \
         be active, so nothing was saved"
    )]
    /// The project lock was removed or replaced while this writer held it.
    LockLost(PathBuf),
    #[error("could not read project at {path}: {source}")]
    /// Reading the project file failed.
    Read {
        /// Path of the project file that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    #[error("could not write project at {path}: {source}")]
    /// Writing the project file failed.
    Write {
        /// Path of the project file that could not be written.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    #[error("{path} is not a Fission project: {source}")]
    /// Parsing the project file failed.
    Parse {
        /// Path of the project file that could not be parsed.
        path: PathBuf,
        /// Underlying JSON error.
        source: serde_json::Error,
    },
    #[error(
        "this project was made for a different binary (project {expected}, this file {actual}); \
         applying it would move every decision onto the wrong addresses"
    )]
    /// The project belongs to a different binary.
    WrongBinary { expected: String, actual: String },
    #[error(
        "this project was written by a newer Fission (schema {found}, this one understands {known})"
    )]
    /// The project uses a newer schema than this build understands.
    NewerSchema { found: u32, known: u32 },
    #[error(
        "project commit conflict at {path}: expected revision {expected}, persisted state is {current}"
    )]
    Conflict {
        path: PathBuf,
        expected: ProjectRevision,
        current: ProjectRevision,
    },
    #[error("project recovery refused for {path}: {reason}")]
    RecoveryRefused { path: PathBuf, reason: String },
    #[error("project file {path} exceeds maximum allowed size of {max_bytes} bytes")]
    TooLarge { path: PathBuf, max_bytes: u64 },
    #[error("invalid project data{}: {reason}", path.as_ref().map(|p| format!(" at {}", p.display())).unwrap_or_default())]
    Validation {
        path: Option<PathBuf>,
        reason: String,
    },
}

/// Resource and complexity bounds enforced when loading or applying a [`Project`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectLimits {
    pub max_file_bytes: u64,
    pub max_json_depth: usize,
    pub max_names: usize,
    /// Maximum number of comments accepted in a project.
    pub max_comments: usize,
    /// Maximum number of signatures accepted in a project.
    pub max_signatures: usize,
    /// Maximum number of breakpoints accepted in a project.
    pub max_breakpoints: usize,
    /// Maximum number of watchpoints accepted in a project.
    pub max_watchpoints: usize,
    /// Maximum number of history revisions a project keeps. Reading a project
    /// and recording an edit trim the oldest revisions to this count; the
    /// validator rejects a history longer than it.
    pub max_history_revisions: usize,
    /// Maximum number of changes accepted in a history revision.
    pub max_changes_per_revision: usize,
    /// Maximum number of parameters accepted in a signature.
    pub max_params_per_signature: usize,
    /// Maximum byte length accepted for a string in a project.
    pub max_string_bytes: usize,
}

impl Default for ProjectLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_PROJECT_BYTES,
            max_json_depth: 64,
            max_names: 100_000,
            max_comments: 100_000,
            max_signatures: 100_000,
            max_breakpoints: 10_000,
            max_watchpoints: 10_000,
            max_history_revisions: 10_000,
            max_changes_per_revision: 10_000,
            max_params_per_signature: 128,
            max_string_bytes: 64 * 1024,
        }
    }
}

fn check_json_nesting_depth(
    bytes: &[u8],
    max_depth: usize,
    path: &Path,
) -> Result<(), ProjectError> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(ProjectError::Validation {
                        path: Some(path.to_path_buf()),
                        reason: format!("JSON nesting depth exceeds limit {max_depth}"),
                    });
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// A function signature somebody chose.
///
/// The half of a decision that a name cannot carry. A name says *what* a
/// function is; a signature says what goes in and what comes out, and that
/// propagates -- a parameter typed `char *` makes its uses inside the
/// function read as a string, and its arguments at every call site read as
/// one too. It is the lever Ghidra's type editor is, and the reason renaming
/// alone plateaus.
///
/// Types are the strings a person writes (`char *`, `struct stat *`). The
/// layers below take type *names* -- `NirFunctionHints` is a map of index to
/// `String` -- so there is nothing to parse them into.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    /// Return type. Absent leaves whatever was inferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<String>,
    /// Parameters, in order, as `(type, name)`. A name may be empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<Param>,
}

/// One parameter of a [`Signature`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    #[serde(rename = "type")]
    /// Type of the parameter.
    pub type_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    /// Name of the parameter.
    pub name: String,
}

/// A note attached to an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comment {
    /// Text of the comment.
    pub text: String,
}

/// A memory range worth stopping on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watch {
    #[serde(with = "hex_scalar")]
    /// Starting address of the watched memory range.
    pub address: u64,
    /// Size of the watched memory range.
    pub size: u64,
    #[serde(default)]
    /// Whether reads of the range are watched.
    pub on_read: bool,
    #[serde(default = "yes")]
    /// Whether writes to the range are watched.
    pub on_write: bool,
}

fn yes() -> bool {
    true
}

/// Everything decided about one binary.
///
/// Addresses key the maps, and JSON object keys are strings whatever the
/// type says, so they are written the way every other part of this tool
/// writes an address: `"0x140001000"`. Serde's own rendering of a `u64` key
/// is decimal -- `"5368713216"` -- which is correct, unreadable, and useless
/// in a diff, and this file exists to be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    /// Version number of the project file schema.
    pub schema_version: u32,
    /// Content hash of the binary this describes -- the only thing that
    /// decides whether a project belongs to a file.
    pub binary_hash: String,
    /// Where the binary was when this was written. A hint for a person
    /// reading the file; nothing trusts it.
    #[serde(default)]
    pub binary_path: String,
    /// Function entry point -> the name someone chose for it.
    #[serde(default, with = "hex_keys")]
    pub names: BTreeMap<u64, String>,
    /// Address -> a note about it.
    #[serde(default, with = "hex_keys")]
    pub comments: BTreeMap<u64, Comment>,
    /// Function entry point -> the signature someone chose for it.
    #[serde(default, with = "hex_keys", skip_serializing_if = "BTreeMap::is_empty")]
    pub signatures: BTreeMap<u64, Signature>,
    /// Addresses a debug session should break on.
    #[serde(default, with = "hex_list")]
    pub breakpoints: Vec<u64>,
    /// Memory a debug session should watch.
    #[serde(default)]
    pub watchpoints: Vec<Watch>,
    /// Reversible edits made through the project transaction API.
    #[serde(default, skip_serializing_if = "EditHistory::is_empty")]
    pub history: EditHistory,
}

/// Detailed report of decisions applied to a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProjectApplyReport {
    /// Number of function names applied to the binary.
    pub names_applied: usize,
    /// Number of signatures applied to the binary.
    pub signatures_applied: usize,
    /// Number of comments applied to the binary.
    pub comments_applied: usize,
    /// Number of breakpoints applied to the binary.
    pub breakpoints_applied: usize,
    /// Number of watchpoints applied to the binary.
    pub watchpoints_applied: usize,
}

impl ProjectApplyReport {
    /// Return the sum of all applied item counts.
    pub fn total_applied(&self) -> usize {
        self.names_applied
            + self.signatures_applied
            + self.comments_applied
            + self.breakpoints_applied
            + self.watchpoints_applied
    }
}

impl PartialEq<usize> for ProjectApplyReport {
    fn eq(&self, other: &usize) -> bool {
        self.total_applied() == *other
    }
}

impl PartialEq<ProjectApplyReport> for usize {
    fn eq(&self, other: &ProjectApplyReport) -> bool {
        *self == other.total_applied()
    }
}

impl Project {
    /// An empty project bound to `binary`.
    pub fn for_binary(binary: &LoadedBinary) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            binary_hash: binary.hash.clone(),
            binary_path: binary.path.clone(),
            names: BTreeMap::new(),
            comments: BTreeMap::new(),
            signatures: BTreeMap::new(),
            breakpoints: Vec::new(),
            watchpoints: Vec::new(),
            history: EditHistory::default(),
        }
    }

    /// Where a binary's project lives by default: beside it, with
    /// [`PROJECT_SUFFIX`] appended to the whole file name.
    ///
    /// Appended rather than substituted, so `cat` and `cat.exe` do not share
    /// one project and neither shadows the other.
    pub fn default_path(binary_path: &Path) -> PathBuf {
        let mut name = binary_path.as_os_str().to_os_string();
        name.push(PROJECT_SUFFIX);
        PathBuf::from(name)
    }

    /// Bring state written by older versions into the shape the validator
    /// requires, without changing any decision.
    ///
    /// Older writers could store a repeated breakpoint address (the history
    /// tests keep such a state reversible) and an unbounded history. Neither
    /// is a decision, so reading tolerates both: breakpoint lists, including
    /// those inside history entries, keep their first occurrence of each
    /// address in order, and history is trimmed to `limits` the same way a
    /// new edit trims it. New duplicates are never written: `add_breakpoint`
    /// refuses them and validation runs before every commit.
    fn normalize_legacy(&mut self, limits: &ProjectLimits) {
        fn dedupe(list: &mut Vec<u64>) {
            let mut seen = BTreeSet::new();
            list.retain(|addr| seen.insert(*addr));
        }
        dedupe(&mut self.breakpoints);
        for rev in &mut self.history.revisions {
            for change in &mut rev.changes {
                if let DecisionChange::Breakpoints { before, after } = change {
                    dedupe(before);
                    dedupe(after);
                }
            }
        }
        if self.history.validate().is_ok() {
            self.history.trim_to(limits.max_history_revisions);
        }
    }

    /// Validates structural and budget invariants against `limits` without modifying `self`.
    pub fn validate_with_limits(&self, limits: &ProjectLimits) -> Result<(), ProjectError> {
        let invalid = |reason: String| ProjectError::Validation { path: None, reason };
        if self.schema_version == 0 {
            return Err(invalid("schema_version must be >= 1".to_string()));
        }
        if self.schema_version > SCHEMA_VERSION {
            return Err(ProjectError::NewerSchema {
                found: self.schema_version,
                known: SCHEMA_VERSION,
            });
        }
        if self.binary_hash.trim().is_empty() {
            return Err(invalid("binary_hash must not be empty".to_string()));
        }
        if self.binary_hash.len() > limits.max_string_bytes {
            return Err(invalid("binary_hash exceeds max_string_bytes".to_string()));
        }
        if self.binary_path.len() > limits.max_string_bytes {
            return Err(invalid("binary_path exceeds max_string_bytes".to_string()));
        }
        if self.names.len() > limits.max_names {
            return Err(invalid(format!(
                "names count {} exceeds limit {}",
                self.names.len(),
                limits.max_names
            )));
        }
        for name in self.names.values() {
            if name.len() > limits.max_string_bytes {
                return Err(invalid(
                    "function name exceeds max_string_bytes".to_string(),
                ));
            }
        }
        if self.comments.len() > limits.max_comments {
            return Err(invalid(format!(
                "comments count {} exceeds limit {}",
                self.comments.len(),
                limits.max_comments
            )));
        }
        for comment in self.comments.values() {
            if comment.text.len() > limits.max_string_bytes {
                return Err(invalid("comment text exceeds max_string_bytes".to_string()));
            }
        }
        if self.signatures.len() > limits.max_signatures {
            return Err(invalid(format!(
                "signatures count {} exceeds limit {}",
                self.signatures.len(),
                limits.max_signatures
            )));
        }
        for sig in self.signatures.values() {
            Self::validate_signature(sig, limits)?;
        }
        Self::validate_breakpoints(&self.breakpoints, limits)?;
        Self::validate_watchpoints(&self.watchpoints, limits)?;

        if self.history.revisions.len() > limits.max_history_revisions {
            return Err(invalid(format!(
                "history revision count {} exceeds limit {}",
                self.history.revisions.len(),
                limits.max_history_revisions
            )));
        }
        for rev in &self.history.revisions {
            if rev.changes.len() > limits.max_changes_per_revision {
                return Err(invalid(format!(
                    "revision {} change count {} exceeds limit {}",
                    rev.id,
                    rev.changes.len(),
                    limits.max_changes_per_revision
                )));
            }
            for change in &rev.changes {
                match change {
                    DecisionChange::Name { before, after, .. } => {
                        for s in before.iter().chain(after.iter()) {
                            if s.len() > limits.max_string_bytes {
                                return Err(invalid(
                                    "history name exceeds max_string_bytes".to_string(),
                                ));
                            }
                        }
                    }
                    DecisionChange::Comment { before, after, .. } => {
                        for c in before.iter().chain(after.iter()) {
                            if c.text.len() > limits.max_string_bytes {
                                return Err(invalid(
                                    "history comment exceeds max_string_bytes".to_string(),
                                ));
                            }
                        }
                    }
                    DecisionChange::Signature { before, after, .. } => {
                        for sig in before.iter().chain(after.iter()) {
                            Self::validate_signature(sig, limits)?;
                        }
                    }
                    DecisionChange::Breakpoints { before, after } => {
                        Self::validate_breakpoints(before, limits)?;
                        Self::validate_breakpoints(after, limits)?;
                    }
                    DecisionChange::Watchpoints { before, after } => {
                        Self::validate_watchpoints(before, limits)?;
                        Self::validate_watchpoints(after, limits)?;
                    }
                }
            }
        }
        self.history.validate()?;
        Ok(())
    }

    fn validate_signature(sig: &Signature, limits: &ProjectLimits) -> Result<(), ProjectError> {
        let invalid = |reason: String| ProjectError::Validation { path: None, reason };
        if let Some(ret) = &sig.returns
            && ret.len() > limits.max_string_bytes
        {
            return Err(invalid(
                "signature return type exceeds max_string_bytes".to_string(),
            ));
        }
        if sig.params.len() > limits.max_params_per_signature {
            return Err(invalid(format!(
                "signature params {} exceeds limit {}",
                sig.params.len(),
                limits.max_params_per_signature
            )));
        }
        for param in &sig.params {
            if param.type_name.len() > limits.max_string_bytes
                || param.name.len() > limits.max_string_bytes
            {
                return Err(invalid(
                    "signature parameter exceeds max_string_bytes".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn validate_breakpoints(list: &[u64], limits: &ProjectLimits) -> Result<(), ProjectError> {
        if list.len() > limits.max_breakpoints {
            return Err(ProjectError::Validation {
                path: None,
                reason: format!(
                    "breakpoints count {} exceeds limit {}",
                    list.len(),
                    limits.max_breakpoints
                ),
            });
        }
        let mut seen = BTreeSet::new();
        for &addr in list {
            if !seen.insert(addr) {
                return Err(ProjectError::Validation {
                    path: None,
                    reason: format!("duplicate breakpoint address 0x{addr:x}"),
                });
            }
        }
        Ok(())
    }

    fn validate_watchpoints(list: &[Watch], limits: &ProjectLimits) -> Result<(), ProjectError> {
        if list.len() > limits.max_watchpoints {
            return Err(ProjectError::Validation {
                path: None,
                reason: format!(
                    "watchpoints count {} exceeds limit {}",
                    list.len(),
                    limits.max_watchpoints
                ),
            });
        }
        let mut seen = BTreeSet::new();
        for watch in list {
            if !seen.insert(watch.address) {
                return Err(ProjectError::Validation {
                    path: None,
                    reason: format!("duplicate watchpoint address 0x{:x}", watch.address),
                });
            }
            if watch.size == 0 {
                return Err(ProjectError::Validation {
                    path: None,
                    reason: format!("watchpoint at 0x{:x} has size 0", watch.address),
                });
            }
            if watch.address.checked_add(watch.size).is_none() {
                return Err(ProjectError::Validation {
                    path: None,
                    reason: format!(
                        "watchpoint at 0x{:x} with size {} overflows u64 address space",
                        watch.address, watch.size
                    ),
                });
            }
            if !watch.on_read && !watch.on_write {
                return Err(ProjectError::Validation {
                    path: None,
                    reason: format!(
                        "watchpoint at 0x{:x} enables neither on_read nor on_write",
                        watch.address
                    ),
                });
            }
        }
        Ok(())
    }

    /// Read a project and its opaque persisted [`ProjectRevision`] token under explicit limits.
    pub fn read_with_revision_and_limits(
        path: &Path,
        limits: &ProjectLimits,
    ) -> Result<(Option<Self>, ProjectRevision), ProjectError> {
        let Some((bytes, revision)) =
            storage::read_persisted_bytes_and_revision_bounded(path, limits.max_file_bytes)?
        else {
            return Ok((None, ProjectRevision::absent()));
        };
        Ok((Some(Self::parse_checked(&bytes, limits, path)?), revision))
    }

    /// The checks every read makes, on bytes already in memory: nesting
    /// depth, the schema, legacy normalisation and validation. `path` only
    /// names the source in an error.
    fn parse_checked(
        bytes: &[u8],
        limits: &ProjectLimits,
        path: &Path,
    ) -> Result<Self, ProjectError> {
        check_json_nesting_depth(bytes, limits.max_json_depth, path)?;
        let mut project: Self =
            serde_json::from_slice(bytes).map_err(|source| ProjectError::Parse {
                path: path.to_path_buf(),
                source,
            })?;
        project.normalize_legacy(limits);
        project
            .validate_with_limits(limits)
            .map_err(|err| match err {
                ProjectError::Validation { path: None, reason } => ProjectError::Validation {
                    path: Some(path.to_path_buf()),
                    reason,
                },
                other => other,
            })?;
        Ok(project)
    }

    /// Read a project from the text of a project file, for a host that has
    /// the text and no file (the browser build). The same size limit and
    /// checks as [`Project::read`]; `source` names where the text came from
    /// in an error.
    pub fn from_json_bytes(bytes: &[u8], source: &str) -> Result<Self, ProjectError> {
        let limits = ProjectLimits::default();
        let path = Path::new(source);
        if bytes.len() as u64 > limits.max_file_bytes {
            return Err(ProjectError::TooLarge {
                path: path.to_path_buf(),
                max_bytes: limits.max_file_bytes,
            });
        }
        Self::parse_checked(bytes, &limits, path)
    }

    /// The text a commit writes to the project file: indented JSON and a
    /// final newline.
    pub fn to_json_text(&self) -> Result<String, serde_json::Error> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        Ok(text)
    }

    /// Read a project and its opaque persisted [`ProjectRevision`] token, or
    /// `(None, ProjectRevision::absent())` if there is no file there.
    ///
    /// A missing project is the ordinary case -- most binaries have never been
    /// looked at -- so it is not an error; an unreadable or malformed one is.
    pub fn read_with_revision(
        path: &Path,
    ) -> Result<(Option<Self>, ProjectRevision), ProjectError> {
        Self::read_with_revision_and_limits(path, &ProjectLimits::default())
    }

    /// Read a project, or `Ok(None)` if there is no file there.
    pub fn read(path: &Path) -> Result<Option<Self>, ProjectError> {
        Ok(Self::read_with_revision(path)?.0)
    }

    /// Commit `self` under [`ProjectLock`] only when `precondition` holds.
    pub fn commit_checked(
        &self,
        path: &Path,
        precondition: CommitPrecondition,
    ) -> Result<ProjectRevision, ProjectError> {
        Ok(self
            .commit_checked_with_receipt(path, precondition)?
            .revision)
    }

    /// Commit `self` under [`ProjectLock`] and return its [`CommitReceipt`]
    /// detailing the achieved durability barrier.
    pub fn commit_checked_with_receipt(
        &self,
        path: &Path,
        precondition: CommitPrecondition,
    ) -> Result<CommitReceipt, ProjectError> {
        ProjectLock::acquire(path)?.write_checked_with_receipt(self, precondition)
    }

    /// Create the project file only if it does not already exist.
    pub fn create_if_absent(&self, path: &Path) -> Result<ProjectRevision, ProjectError> {
        self.commit_checked(path, CommitPrecondition::IfAbsent)
    }

    /// Commit `self` only if the persisted state matches `expected`.
    pub fn write_if_revision(
        &self,
        path: &Path,
        expected: &ProjectRevision,
    ) -> Result<ProjectRevision, ProjectError> {
        self.commit_checked(path, CommitPrecondition::IfRevision(expected.clone()))
    }

    /// Explicitly overwrite any persisted state without comparing revisions.
    ///
    /// Pretty-printed on purpose: this file is meant to be read by people and
    /// to produce a legible diff when a name changes.
    pub fn write_unconditional(&self, path: &Path) -> Result<(), ProjectError> {
        self.commit_checked(path, CommitPrecondition::Unconditional)?;
        Ok(())
    }

    /// Stage a decision edit, record history against `self`, and commit under
    /// compare-and-swap in one transaction.
    ///
    /// On conflict or error, neither `self` nor the persisted file is altered.
    pub fn commit_edit(
        &self,
        path: &Path,
        expected: &ProjectRevision,
        mutate: impl FnOnce(&mut Self) -> Result<(), ProjectError>,
    ) -> Result<(Self, Option<u64>, ProjectRevision), ProjectError> {
        let mut staged = self.clone();
        mutate(&mut staged)?;
        let recorded = staged.record_edit(self)?;
        let committed_rev = staged.write_if_revision(path, expected)?;
        Ok((staged, recorded, committed_rev))
    }

    /// Undo the latest applied revision and persist under compare-and-swap.
    pub fn commit_undo(
        &self,
        path: &Path,
        expected: &ProjectRevision,
    ) -> Result<(Self, u64, ProjectRevision), ProjectError> {
        let mut staged = self.clone();
        let revision = staged.undo()?;
        let committed_rev = staged.write_if_revision(path, expected)?;
        Ok((staged, revision, committed_rev))
    }

    /// Redo the next undone revision and persist under compare-and-swap.
    pub fn commit_redo(
        &self,
        path: &Path,
        expected: &ProjectRevision,
    ) -> Result<(Self, u64, ProjectRevision), ProjectError> {
        let mut staged = self.clone();
        let revision = staged.redo()?;
        let committed_rev = staged.write_if_revision(path, expected)?;
        Ok((staged, revision, committed_rev))
    }

    #[deprecated(
        note = "use write_if_revision, create_if_absent, or commit_edit (or write_unconditional when overwriting unconditionally)"
    )]
    /// Overwrite the file at `path` unconditionally, with no revision or
    /// existence check; the same as [`Self::write_unconditional`].
    pub fn write(&self, path: &Path) -> Result<(), ProjectError> {
        self.write_unconditional(path)
    }

    /// Whether this project describes `binary`.
    pub fn matches(&self, binary: &LoadedBinary) -> bool {
        self.binary_hash == binary.hash
    }

    /// Put the project's decisions onto a freshly loaded binary.
    ///
    /// This is the whole point: after it, every command downstream --
    /// listing, decompiling, disassembling -- sees the chosen names rather
    /// than `FUN_00401230`, because they all read the same `LoadedBinary`.
    ///
    /// Refuses a binary it was not made for. A project applied to the wrong
    /// file would rename whatever happened to live at those addresses, and
    /// the result would look like analysis.
    pub fn apply(&self, binary: &mut LoadedBinary) -> Result<ProjectApplyReport, ProjectError> {
        self.validate_with_limits(&ProjectLimits::default())?;
        if !self.matches(binary) {
            return Err(ProjectError::WrongBinary {
                expected: self.binary_hash.clone(),
                actual: binary.hash.clone(),
            });
        }
        if self.names.is_empty()
            && self.signatures.is_empty()
            && self.comments.is_empty()
            && self.breakpoints.is_empty()
            && self.watchpoints.is_empty()
        {
            return Ok(ProjectApplyReport::default());
        }

        let inner = binary.inner_mut();
        let mut report = ProjectApplyReport::default();

        for (address, name) in &self.names {
            // Naming a function is a decision that it exists. A start discovery
            // inferred from a scan alone stops being only that, so it is kept
            // when the decompiler reads the table without scan-only starts.
            let vouch = |function: &mut fission_loader::loader::types::FunctionInfo| {
                function.name = name.clone();
                if function.is_scan_inferred() {
                    function.origin = Some("project".to_string());
                }
            };
            let index = if let Some(&index) = inner.function_addr_index.get(address) {
                vouch(&mut inner.functions[index]);
                index
            } else if let Some((index, function)) = inner
                .functions
                .iter_mut()
                .enumerate()
                .find(|(_, f)| f.address == *address)
            {
                vouch(function);
                inner.function_addr_index.insert(*address, index);
                index
            } else {
                // Address is not currently indexed as a function.
                // Insert a synthesized FunctionInfo placeholder and register it in
                // both function_addr_index and global_symbols so the user's chosen
                // label is never dropped.
                let index = inner.functions.len();
                inner
                    .functions
                    .push(fission_loader::loader::types::FunctionInfo {
                        name: name.clone(),
                        address: *address,
                        size: 0,
                        is_export: false,
                        is_import: false,
                        origin: Some("project".to_string()),
                        kind: Some("code".to_string()),
                        source_section: None,
                        external_library: None,
                        is_thunk_like: false,
                        thunk_target: None,
                    });
                inner.function_addr_index.insert(*address, index);
                index
            };
            inner.global_symbols.insert(*address, name.clone());
            let _ = index;
            report.names_applied += 1;
        }

        // Signatures ride along the same way, and are read by the decompiler
        // ahead of anything it inferred.
        for (address, signature) in &self.signatures {
            inner.user_signatures.insert(
                *address,
                fission_loader::loader::types::UserSignature {
                    return_type: signature.returns.clone(),
                    param_types: signature
                        .params
                        .iter()
                        .map(|p| p.type_name.clone())
                        .collect(),
                    param_names: signature.params.iter().map(|p| p.name.clone()).collect(),
                },
            );
            report.signatures_applied += 1;
        }

        for (address, comment) in &self.comments {
            inner.user_comments.insert(*address, comment.text.clone());
            report.comments_applied += 1;
        }

        for &addr in &self.breakpoints {
            if !inner.user_breakpoints.contains(&addr) {
                inner.user_breakpoints.push(addr);
                report.breakpoints_applied += 1;
            }
        }

        for w in &self.watchpoints {
            let wp = fission_loader::loader::types::UserWatchpoint {
                address: w.address,
                size: w.size,
                on_read: w.on_read,
                on_write: w.on_write,
            };
            if !inner.user_watchpoints.contains(&wp) {
                inner.user_watchpoints.push(wp);
                report.watchpoints_applied += 1;
            }
        }

        // The name and address indexes map to positions, so they are stale the moment a
        // name or function is added. Rebuilt rather than patched.
        inner.function_addr_index = inner
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| (f.address, i))
            .collect();
        inner.function_name_index = inner
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| (f.name.clone(), i))
            .collect();

        Ok(report)
    }

    /// Name the function entered at `address`. Returns the previous name.
    pub fn set_name(&mut self, address: u64, name: impl Into<String>) -> Option<String> {
        self.names.insert(address, name.into())
    }

    /// Remove the name at `address` and return it if present.
    pub fn clear_name(&mut self, address: u64) -> Option<String> {
        self.names.remove(&address)
    }

    /// Set the comment at `address` and return the previous comment if present.
    pub fn set_comment(&mut self, address: u64, text: impl Into<String>) -> Option<Comment> {
        self.comments.insert(address, Comment { text: text.into() })
    }

    /// Remove the comment at `address` and return it if present.
    pub fn clear_comment(&mut self, address: u64) -> Option<Comment> {
        self.comments.remove(&address)
    }

    /// Set the signature at `address` and return the previous signature if present.
    pub fn set_signature(&mut self, address: u64, signature: Signature) -> Option<Signature> {
        self.signatures.insert(address, signature)
    }

    /// Remove the signature at `address` and return it if present.
    pub fn clear_signature(&mut self, address: u64) -> Option<Signature> {
        self.signatures.remove(&address)
    }

    /// Remember a breakpoint. Returns whether it was new.
    pub fn add_breakpoint(&mut self, address: u64) -> bool {
        if self.breakpoints.contains(&address) {
            return false;
        }
        self.breakpoints.push(address);
        self.breakpoints.sort_unstable();
        true
    }

    /// Remove the breakpoint at `address` and return whether one was present.
    pub fn remove_breakpoint(&mut self, address: u64) -> bool {
        let before = self.breakpoints.len();
        self.breakpoints.retain(|a| *a != address);
        before != self.breakpoints.len()
    }

    /// Remember a watchpoint, replacing any at the same address.
    pub fn add_watchpoint(&mut self, watch: Watch) {
        self.watchpoints.retain(|w| w.address != watch.address);
        self.watchpoints.push(watch);
        self.watchpoints.sort_unstable_by_key(|w| w.address);
    }

    /// Remove the watchpoint at `address` and return whether one was present.
    pub fn remove_watchpoint(&mut self, address: u64) -> bool {
        let before = self.watchpoints.len();
        self.watchpoints.retain(|w| w.address != address);
        before != self.watchpoints.len()
    }

    /// Whether there is anything in here worth writing.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
            && self.signatures.is_empty()
            && self.comments.is_empty()
            && self.breakpoints.is_empty()
            && self.watchpoints.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::FunctionInfo;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    fn binary(hash: &str) -> LoadedBinary {
        let mut loaded =
            LoadedBinaryBuilder::new("sample.bin".into(), DataBuffer::Heap(vec![0x90; 16]))
                .format("TEST")
                .image_base(0x400000)
                .is_64bit(true)
                .add_function(FunctionInfo {
                    name: "FUN_00401230".into(),
                    address: 0x401230,
                    size: 16,
                    ..Default::default()
                })
                .add_function(FunctionInfo {
                    name: "FUN_00401300".into(),
                    address: 0x401300,
                    size: 16,
                    ..Default::default()
                })
                .build()
                .expect("fixture");
        loaded.inner_mut().hash = hash.to_string();
        loaded
    }

    #[test]
    fn a_name_survives_a_round_trip_and_reaches_the_binary() {
        let mut b = binary("abc123");
        let mut project = Project::for_binary(&b);
        project.set_name(0x401230, "parse_header");

        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let path = dir.path().join("sample.bin.fission.json");
        project.create_if_absent(&path).expect("write");

        let read = Project::read(&path).expect("read").expect("a project");
        assert_eq!(read, project);

        assert_eq!(read.apply(&mut b).expect("apply"), 1);
        assert_eq!(b.functions[0].name, "parse_header");
        // And the untouched one is untouched.
        assert_eq!(b.functions[1].name, "FUN_00401300");
    }

    /// Text in memory reads back the way the file does: what a commit
    /// writes is `to_json_text`, and `from_json_bytes` makes the same checks
    /// as `read` (a newer schema and a too-deep document are refused).
    #[test]
    fn project_text_in_memory_reads_like_the_file() {
        let b = binary("abc123");
        let mut project = Project::for_binary(&b);
        project.set_name(0x401230, "parse_header");
        project.add_breakpoint(0x401300);

        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let path = dir.path().join("sample.bin.fission.json");
        project.create_if_absent(&path).expect("write");
        let on_disk = std::fs::read_to_string(&path).expect("read back");
        assert_eq!(on_disk, project.to_json_text().expect("text"));

        let read = Project::from_json_bytes(on_disk.as_bytes(), "import").expect("parse");
        assert_eq!(read, project);

        let newer = on_disk.replace(
            &format!("\"schema_version\": {SCHEMA_VERSION}"),
            &format!("\"schema_version\": {}", SCHEMA_VERSION + 1),
        );
        assert!(matches!(
            Project::from_json_bytes(newer.as_bytes(), "import"),
            Err(ProjectError::NewerSchema { .. })
        ));
        let deep = "[".repeat(ProjectLimits::default().max_json_depth + 1);
        assert!(matches!(
            Project::from_json_bytes(deep.as_bytes(), "import"),
            Err(ProjectError::Validation { .. })
        ));
        let error = Project::from_json_bytes(b"{}", "import").expect_err("not a project");
        assert!(
            error
                .to_string()
                .starts_with("import is not a Fission project"),
            "{error}"
        );
    }

    /// The failure that would look like analysis.
    #[test]
    fn a_project_refuses_a_binary_it_was_not_made_for() {
        let mine = binary("abc123");
        let mut other = binary("def456");
        let mut project = Project::for_binary(&mine);
        project.set_name(0x401230, "parse_header");

        let error = project.apply(&mut other).expect_err("must refuse");
        assert!(
            matches!(error, ProjectError::WrongBinary { .. }),
            "wrong error: {error}"
        );
        assert_eq!(
            other.functions[0].name, "FUN_00401230",
            "it renamed something anyway"
        );
    }

    /// A binary nobody has looked at is the ordinary case, not an error.
    #[test]
    fn a_missing_project_is_not_a_failure() {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let missing = dir.path().join("never-analysed.fission.json");
        assert!(Project::read(&missing).expect("not an error").is_none());
    }

    #[test]
    fn a_project_from_a_newer_fission_is_refused_rather_than_misread() {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let path = dir.path().join("future.fission.json");
        std::fs::write(
            &path,
            r#"{"schema_version": 9999, "binary_hash": "abc", "names": {}}"#,
        )
        .expect("write");
        let error = Project::read(&path).expect_err("must refuse");
        assert!(
            matches!(error, ProjectError::NewerSchema { found: 9999, .. }),
            "wrong error: {error}"
        );
    }

    /// The default path is appended, not substituted, so `cat` and `cat.exe`
    /// do not share one project.
    #[test]
    fn two_binaries_that_differ_only_by_extension_get_two_projects() {
        let a = Project::default_path(Path::new("/tmp/cat"));
        let b = Project::default_path(Path::new("/tmp/cat.exe"));
        assert_ne!(a, b);
        assert_eq!(a, PathBuf::from("/tmp/cat.fission.json"));
    }

    /// The file is meant to be read and diffed, so an address in it looks
    /// like an address.
    #[test]
    fn addresses_are_written_in_hex_and_read_back_either_way() {
        let b = binary("abc123");
        let mut project = Project::for_binary(&b);
        project.set_name(0x401230, "parse_header");
        project.set_comment(0x401244, "off by one");

        let text = serde_json::to_string_pretty(&project).expect("serialise");
        assert!(
            text.contains("\"0x401230\"") && text.contains("\"0x401244\""),
            "addresses are not hex:\n{text}"
        );
        assert!(
            !text.contains("4198960"),
            "an address leaked out in decimal:\n{text}"
        );
        let back: Project = serde_json::from_str(&text).expect("round trip");
        assert_eq!(back, project);

        // Breakpoints and watch addresses too, so the whole file reads the
        // same way.
        let mut with_stops = project.clone();
        with_stops.add_breakpoint(0x401230);
        with_stops.add_watchpoint(Watch {
            address: 0x500010,
            size: 8,
            on_read: false,
            on_write: true,
        });
        let text = serde_json::to_string(&with_stops).expect("serialise");
        assert!(
            text.contains("\"0x401230\"") && text.contains("\"0x500010\""),
            "{text}"
        );
        assert_eq!(
            serde_json::from_str::<Project>(&text).expect("round trip"),
            with_stops
        );
        // And the shapes an earlier version wrote.
        let old = r#"{"schema_version":1,"binary_hash":"abc123","breakpoints":[4198960],
                      "watchpoints":[{"address":5242896,"size":8,"on_write":true}]}"#;
        let old: Project = serde_json::from_str(old).expect("numeric addresses still read");
        assert_eq!(old.breakpoints, vec![0x401230]);
        assert_eq!(old.watchpoints[0].address, 0x500010);

        // And a file written before the hex change still reads.
        let decimal = r#"{"schema_version":1,"binary_hash":"abc123","names":{"4198960":"old"}}"#;
        let old: Project = serde_json::from_str(decimal).expect("decimal keys still read");
        assert_eq!(old.names.get(&0x401230).map(String::as_str), Some("old"));
    }

    #[test]
    fn breakpoints_and_watchpoints_do_not_accumulate_duplicates() {
        let b = binary("abc123");
        let mut project = Project::for_binary(&b);
        assert!(project.add_breakpoint(0x401230));
        assert!(!project.add_breakpoint(0x401230));
        assert_eq!(project.breakpoints, vec![0x401230]);

        project.add_watchpoint(Watch {
            address: 0x500000,
            size: 8,
            on_read: false,
            on_write: true,
        });
        project.add_watchpoint(Watch {
            address: 0x500000,
            size: 64,
            on_read: true,
            on_write: true,
        });
        assert_eq!(project.watchpoints.len(), 1);
        assert_eq!(project.watchpoints[0].size, 64);
    }

    #[test]
    fn apply_ingests_comments_breakpoints_and_watchpoints_when_names_are_empty() {
        let mut b = binary("abc123");
        let mut project = Project::for_binary(&b);
        project.set_comment(0x401230, "important entry point");
        project.add_breakpoint(0x401230);
        project.add_watchpoint(Watch {
            address: 0x405000,
            size: 4,
            on_read: true,
            on_write: true,
        });

        let report = project.apply(&mut b).expect("apply");
        assert_eq!(report.names_applied, 0);
        assert_eq!(report.comments_applied, 1);
        assert_eq!(report.breakpoints_applied, 1);
        assert_eq!(report.watchpoints_applied, 1);
        assert_eq!(report.total_applied(), 3);

        assert_eq!(
            b.user_comments.get(&0x401230).map(String::as_str),
            Some("important entry point")
        );
        assert_eq!(b.user_breakpoints, vec![0x401230]);
        assert_eq!(b.user_watchpoints.len(), 1);
        assert_eq!(b.user_watchpoints[0].address, 0x405000);
    }

    #[test]
    fn naming_a_scan_inferred_function_keeps_it_in_the_decompiler_view() {
        let mut b = binary("abc123");
        b.functions
            .push(fission_loader::loader::types::FunctionInfo {
                name: "sub_409999".to_string(),
                address: 0x409999,
                origin: Some(
                    fission_loader::loader::types::FunctionInfo::SCAN_INFERRED_ORIGIN.to_string(),
                ),
                ..Default::default()
            });
        b.functions
            .push(fission_loader::loader::types::FunctionInfo {
                name: "sub_40a000".to_string(),
                address: 0x40a000,
                origin: Some(
                    fission_loader::loader::types::FunctionInfo::SCAN_INFERRED_ORIGIN.to_string(),
                ),
                ..Default::default()
            });
        b.rebuild_function_indices();

        let mut project = Project::for_binary(&b);
        project.set_name(0x409999, "chosen_helper");
        project.apply(&mut b).expect("apply");

        let view = b.without_scan_inferred_functions();
        assert_eq!(
            view.function_at(0x409999).map(|f| f.name.as_str()),
            Some("chosen_helper"),
            "a name someone chose is a decision that the function exists"
        );
        assert!(
            view.function_at(0x40a000).is_none(),
            "an unnamed scan-only start stays out of the decompiler's view"
        );
        assert!(
            b.function_at(0x40a000).is_some(),
            "the inventory itself still lists it"
        );
    }

    #[test]
    fn apply_handles_unindexed_function_rename() {
        let mut b = binary("abc123");
        let mut project = Project::for_binary(&b);
        // 0x409999 is not in b.functions
        project.set_name(0x409999, "discovered_helper");

        let report = project.apply(&mut b).expect("apply");
        assert_eq!(report.names_applied, 1);
        assert_eq!(report.total_applied(), 1);

        // Name is present in functions and global_symbols
        let f = b.functions.iter().find(|f| f.address == 0x409999);
        assert!(f.is_some(), "synthesized function placeholder should exist");
        assert_eq!(f.unwrap().name, "discovered_helper");
        assert_eq!(
            b.global_symbols.get(&0x409999).map(String::as_str),
            Some("discovered_helper")
        );
        assert!(b.function_name_index.contains_key("discovered_helper"));
        assert!(b.function_addr_index.contains_key(&0x409999));
    }
}

/// Parsing what a person writes into a [`Signature`].
///
/// A C declarator is a small grammar and this reads the part of it people
/// actually type at a prompt: `int (char *buf, int len)`, `void (void)`,
/// `(int)` to set the parameters and leave the return alone. It is
/// deliberately not a C parser -- a wrong parse here would attach a type
/// nobody chose and the output would look like analysis, so anything it
/// cannot read confidently is an error rather than a guess.
pub mod signature_syntax {
    use super::{Param, Signature};

    /// Split `text` at the parenthesis that opens the parameter list.
    ///
    /// The list is the last balanced `( ... )` group, which must end the text.
    /// What precedes it is the return type, minus a function name if one was
    /// written: `int parse_header(char *buf)` returns `int`, not
    /// `int parse_header`.
    fn split_at_params(text: &str) -> Result<(String, &str), String> {
        let trimmed = text.trim_end();
        if !text.contains('(') {
            return Err(format!(
                "{text:?} has no parameter list; write e.g. `int (char *)`"
            ));
        }
        if !trimmed.ends_with(')') {
            return Err(format!("{text:?} is missing its closing parenthesis"));
        }
        // Walk back from the final `)` to its matching `(`.
        let mut depth = 0i32;
        let mut open = None;
        for (i, c) in trimmed.char_indices().rev() {
            match c {
                ')' => depth += 1,
                '(' => {
                    depth -= 1;
                    if depth == 0 {
                        open = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(open) = open else {
            return Err(format!("unbalanced parentheses in {text:?}"));
        };
        let returns = text[..open].trim();
        if returns.contains(['(', ')']) {
            return Err(format!("unbalanced parentheses in {text:?}"));
        }
        let params = trimmed[open + 1..trimmed.len() - 1].trim();
        Ok((strip_function_name(returns), params))
    }

    /// `int parse_header` -> `int`: a trailing identifier after a complete
    /// return type is the function's name. A lone word (`int`) or a type made
    /// only of keywords/tags (`struct stat`, `unsigned int`) is the type itself.
    fn strip_function_name(returns: &str) -> String {
        let (type_name, name) = split_declaration(returns);
        if name.is_empty() {
            returns.to_string()
        } else {
            type_name
        }
    }

    /// Split a parameter list on commas that are not inside brackets.
    ///
    /// `void (*)(int, int)` is one parameter, not two.
    fn split_params(text: &str) -> Result<Vec<&str>, String> {
        let mut out = Vec::new();
        let mut depth = 0i32;
        let mut start = 0usize;
        for (i, c) in text.char_indices() {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(format!("unbalanced brackets in {text:?}"));
                    }
                }
                ',' if depth == 0 => {
                    out.push(text[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        if depth != 0 {
            return Err(format!("unbalanced brackets in {text:?}"));
        }
        out.push(text[start..].trim());
        Ok(out)
    }

    /// Separate a declaration into its type and the name it declares.
    ///
    /// The name, if there is one, is the trailing identifier: in
    /// `char *buf` it is `buf` and the type is `char *`; in `char *` there is
    /// none. `unsigned int` has no name even though it ends in a word, which
    /// is why a trailing word only counts when what precedes it is not empty
    /// *and* the word is not a type keyword.
    fn split_declaration(text: &str) -> (String, String) {
        const KEYWORDS: [&str; 14] = [
            "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
            "const", "volatile", "struct", "union", "enum",
        ];
        let text = text.trim();

        // `void (*cmp)(int, int)`: the name sits right after the `*` inside the
        // first parenthesis. The type keeps its shape with the name taken out.
        if let Some(open) = text.find("(*") {
            let after = &text[open + 2..];
            if let Some(close) = after.find(')') {
                let name = after[..close].trim();
                if is_plain_identifier(name) {
                    let type_name = format!("{}(*){}", &text[..open], &after[close + 1..]);
                    return (type_name.trim().to_string(), name.to_string());
                }
            }
        }
        // `char buf[64]`, `int items[]`: a trailing array suffix at top level
        // (outside parentheses) belongs to the declarator; ignore `[` nested
        // inside parameter lists such as `void (*)(int a[4])`.
        if let Some(bracket) = find_top_level_bracket(text) {
            let (decl, suffix) = text.split_at(bracket);
            let (type_name, name) = split_declaration(decl);
            if !name.is_empty() {
                let type_name = format!("{} {}", type_name.trim_end(), suffix.trim());
                return (type_name.replace("* [", "*[").trim().to_string(), name);
            }
        }
        let Some((last_space, sep_char)) = text
            .char_indices()
            .rev()
            .find(|&(_, c)| c.is_whitespace() || c == '*')
        else {
            return (text.to_string(), String::new());
        };
        let (head, tail) = text.split_at(last_space + sep_char.len_utf8());
        let tail = tail.trim();
        let is_identifier = is_plain_identifier(tail) && !KEYWORDS.contains(&tail);
        if is_identifier && !head.trim().is_empty() && !completes_the_type(head, tail) {
            (head.trim().to_string(), tail.to_string())
        } else {
            (text.to_string(), String::new())
        }
    }

    fn find_top_level_bracket(text: &str) -> Option<usize> {
        let mut paren_depth = 0i32;
        for (idx, ch) in text.char_indices() {
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth = (paren_depth - 1).max(0),
                '[' if paren_depth == 0 => return Some(idx),
                _ => {}
            }
        }
        None
    }

    fn is_plain_identifier(word: &str) -> bool {
        !word.is_empty()
            && word.chars().all(|c| c.is_alphanumeric() || c == '_')
            && word
                .chars()
                .next()
                .is_some_and(|c| c.is_alphabetic() || c == '_')
    }

    /// Whether `tail` is the last word of the *type* in `head tail`, not a name.
    ///
    /// A trailing identifier is a parameter name only when what precedes it is
    /// already a whole type. After nothing but tag and qualifier words it is
    /// not: in `struct stat` the word is the tag, in `const uint32_t` it is the
    /// typedef, and `struct`/`const` alone were being returned as the type.
    /// `unsigned`/`signed` are the one place a word can go either way
    /// (`unsigned x` names `x`, `unsigned __int64` does not), so only the MSVC
    /// sized-integer spellings count as completing them.
    fn completes_the_type(head: &str, tail: &str) -> bool {
        const TAGS: [&str; 3] = ["struct", "union", "enum"];
        const QUALIFIERS: [&str; 2] = ["const", "volatile"];
        const SIGNEDNESS: [&str; 2] = ["signed", "unsigned"];
        const MSVC_INTEGERS: [&str; 4] = ["__int8", "__int16", "__int32", "__int64"];

        let words: Vec<&str> = head
            .split(|c: char| c.is_whitespace() || c == '*')
            .filter(|word| !word.is_empty())
            .collect();
        let is_prefix_word = |word: &&str| {
            TAGS.contains(word) || QUALIFIERS.contains(word) || SIGNEDNESS.contains(word)
        };
        if words.is_empty() || !words.iter().all(is_prefix_word) || head.contains('*') {
            return false;
        }
        match words.last().copied() {
            Some(last) if TAGS.contains(&last) || QUALIFIERS.contains(&last) => true,
            Some(_) => MSVC_INTEGERS.contains(&tail),
            None => false,
        }
    }

    /// Read `<return> (<params>)`.
    pub fn parse(text: &str) -> Result<Signature, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("empty signature".to_string());
        }
        let (returns, params_text) = split_at_params(text)?;

        let returns = (!returns.is_empty()).then_some(returns);

        let mut params = Vec::new();
        if !params_text.is_empty() && params_text != "void" {
            for piece in split_params(params_text)? {
                if piece.is_empty() {
                    return Err(format!("empty parameter in {text:?}"));
                }
                if piece == "..." {
                    // A variadic tail is not a parameter with a type; the
                    // layers below have no way to say "and then some", so
                    // saying so is better than dropping it silently.
                    return Err(
                        "variadic parameters (`...`) are not supported; give the fixed ones"
                            .to_string(),
                    );
                }
                let (type_name, name) = split_declaration(piece);
                params.push(Param { type_name, name });
            }
        }
        Ok(Signature { returns, params })
    }

    /// Render a signature the way it would be written.
    pub fn render(signature: &Signature) -> String {
        let params = if signature.params.is_empty() {
            "void".to_string()
        } else {
            signature
                .params
                .iter()
                .map(|p| {
                    if p.name.is_empty() {
                        p.type_name.clone()
                    } else if p.type_name.ends_with('*') {
                        format!("{}{}", p.type_name, p.name)
                    } else {
                        format!("{} {}", p.type_name, p.name)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        match &signature.returns {
            Some(r) => format!("{r} ({params})"),
            None => format!("({params})"),
        }
    }
}

#[cfg(test)]
mod signature_tests {
    use super::signature_syntax::{parse, render};

    #[test]
    fn a_signature_reads_the_way_it_is_written() {
        let s = parse("int (char *buf, int len)").expect("parse");
        assert_eq!(s.returns.as_deref(), Some("int"));
        assert_eq!(s.params.len(), 2);
        assert_eq!(s.params[0].type_name, "char *");
        assert_eq!(s.params[0].name, "buf");
        assert_eq!(s.params[1].type_name, "int");
        assert_eq!(s.params[1].name, "len");
    }

    /// A type made of several words is not a type plus a name.
    #[test]
    fn a_multi_word_type_without_a_name_stays_a_type() {
        let s = parse("(unsigned int, const char *, struct stat *st)").expect("parse");
        assert_eq!(s.returns, None, "no return type was given");
        assert_eq!(s.params[0].type_name, "unsigned int");
        assert_eq!(s.params[0].name, "");
        assert_eq!(s.params[1].type_name, "const char *");
        assert_eq!(s.params[1].name, "");
        assert_eq!(s.params[2].type_name, "struct stat *");
        assert_eq!(s.params[2].name, "st");
    }

    /// After only a tag or qualifier word, the last identifier is the type, not
    /// a name: `struct` and `const` alone used to come back as the type.
    #[test]
    fn an_unnamed_tagged_or_qualified_type_is_not_split_into_a_keyword_and_a_name() {
        let s = parse(
            "int (struct stat, enum mode, const uint32_t, unsigned __int64, \
             const struct stat, volatile uint32_t)",
        )
        .expect("parse");
        let got: Vec<(&str, &str)> = s
            .params
            .iter()
            .map(|p| (p.type_name.as_str(), p.name.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("struct stat", ""),
                ("enum mode", ""),
                ("const uint32_t", ""),
                ("unsigned __int64", ""),
                ("const struct stat", ""),
                ("volatile uint32_t", ""),
            ]
        );
    }

    /// The same words with a name after them still have a name, and
    /// `unsigned x` still names `x`.
    #[test]
    fn a_name_after_a_complete_type_is_still_a_name() {
        let s = parse(
            "int (struct stat st, const uint32_t n, unsigned x, unsigned __int64 big, \
             const char *p)",
        )
        .expect("parse");
        let got: Vec<(&str, &str)> = s
            .params
            .iter()
            .map(|p| (p.type_name.as_str(), p.name.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("struct stat", "st"),
                ("const uint32_t", "n"),
                ("unsigned", "x"),
                ("unsigned __int64", "big"),
                ("const char *", "p"),
            ]
        );
    }

    /// A function pointer parameter contains a comma and is still one
    /// parameter.
    #[test]
    fn a_comma_inside_brackets_does_not_split_a_parameter() {
        let s = parse("int (void (*cmp)(int, int), int n)").expect("parse");
        assert_eq!(s.params.len(), 2, "{:?}", s.params);
        assert_eq!(s.params[1].type_name, "int");
        assert_eq!(s.params[1].name, "n");
    }

    #[test]
    fn void_and_nothing_both_mean_no_parameters() {
        assert!(parse("void (void)").expect("parse").params.is_empty());
        assert!(parse("void ()").expect("parse").params.is_empty());
    }

    /// Anything it cannot read confidently is an error: a wrong parse would
    /// attach a type nobody chose.
    #[test]
    fn what_it_cannot_read_is_refused() {
        for bad in ["int", "int (char *", "int (a,, b)", "int (int, ...)"] {
            assert!(parse(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn rendering_round_trips() {
        for text in [
            "int (char *buf, int len)",
            "void (void)",
            "char * (const char *, unsigned int n)",
        ] {
            let once = parse(text).expect("parse");
            let again = parse(&render(&once)).expect("re-parse");
            assert_eq!(once, again, "{text:?} did not survive a round trip");
        }
    }

    /// The declared name of a function-pointer or array parameter is a name,
    /// not part of its type.
    #[test]
    fn function_pointer_and_array_parameters_keep_their_names() {
        let s = parse("void (void (*cmp)(int, int), char buf[64], int items[], char *argv[])")
            .expect("parse");
        let got: Vec<(&str, &str)> = s
            .params
            .iter()
            .map(|p| (p.type_name.as_str(), p.name.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("void (*)(int, int)", "cmp"),
                ("char [64]", "buf"),
                ("int []", "items"),
                ("char *[]", "argv"),
            ]
        );
        // Rendered and read again, the same signature comes back.
        let again = parse(&render(&s)).expect("re-parse");
        assert_eq!(again.params.len(), s.params.len());
        for (a, b) in again.params.iter().zip(&s.params) {
            assert_eq!((&a.type_name, &a.name), (&b.type_name, &b.name));
        }
        // An unnamed function pointer stays a type.
        let unnamed = parse("int (void (*)(int), int)").expect("parse");
        assert_eq!(unnamed.params[0].type_name, "void (*)(int)");
        assert_eq!(unnamed.params[0].name, "");
    }

    /// A function's own name is not part of its return type, and a parameter
    /// list that is not balanced is refused.
    #[test]
    fn a_function_name_is_not_the_return_type_and_unbalanced_parens_are_refused() {
        let s = parse("int parse_header(char *buf, int len)").expect("parse");
        assert_eq!(s.returns.as_deref(), Some("int"));
        assert_eq!(s.params.len(), 2);
        // Positive controls: plain return types are unchanged.
        assert_eq!(parse("int (char)").unwrap().returns.as_deref(), Some("int"));
        assert_eq!(
            parse("unsigned int (char)").unwrap().returns.as_deref(),
            Some("unsigned int")
        );
        assert_eq!(
            parse("struct stat (char)").unwrap().returns.as_deref(),
            Some("struct stat")
        );
        for bad in ["int )(int)", "int ((int)", "int (int))"] {
            assert!(parse(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn array_return_declarators_and_multibyte_whitespace_do_not_corrupt_or_panic() {
        let ptr_arr = parse("char *buf[64](int)").expect("parse ptr array return");
        assert_eq!(ptr_arr.returns.as_deref(), Some("char *[64]"));

        let val_arr = parse("char buf[64](int)").expect("parse array return");
        assert_eq!(val_arr.returns.as_deref(), Some("char [64]"));

        let wide_gap = parse("char    é[64](int)").expect("parse utf8 name after spaces");
        assert_eq!(wide_gap.returns.as_deref(), Some("char [64]"));

        let nbsp = parse("int\u{00A0}foo(int\u{3000}bar)").expect("parse multibyte whitespace");
        assert_eq!(nbsp.returns.as_deref(), Some("int"));
        assert_eq!(nbsp.params.len(), 1);
        assert_eq!(nbsp.params[0].type_name, "int");
        assert_eq!(nbsp.params[0].name, "bar");

        let fn_ptr_arr_param =
            parse("int (void (*)(int a[4]), int)").expect("parse unnamed fn ptr with array param");
        assert_eq!(fn_ptr_arr_param.params[0].type_name, "void (*)(int a[4])");
        assert_eq!(fn_ptr_arr_param.params[0].name, "");
    }
}

#[cfg(test)]
mod project_apply_tests {
    use super::*;

    #[test]
    fn apply_updates_global_symbols_and_function_addr_index() {
        let existing = fission_loader::loader::types::FunctionInfo {
            name: "sub_1000".to_string(),
            address: 0x1000,
            size: 16,
            is_export: false,
            is_import: false,
            origin: Some("scan".to_string()),
            kind: Some("code".to_string()),
            source_section: None,
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let mut loaded = fission_loader::loader::types::LoadedBinaryBuilder::new(
            "test.bin".to_string(),
            fission_loader::loader::types::DataBuffer::Heap(vec![0xc3; 32]),
        )
        .add_function(existing)
        .add_global_symbol(0x1000, "sub_1000".to_string())
        .build()
        .expect("build binary");

        let mut project = Project::for_binary(&loaded);
        project.names.insert(0x1000, "renamed_existing".to_string());
        project.names.insert(0x2000, "synthesized_fn".to_string());

        let report = project.apply(&mut loaded).expect("apply project");
        assert_eq!(report.names_applied, 2);

        let inner = loaded.inner();
        assert_eq!(
            inner.global_symbols.get(&0x1000).map(String::as_str),
            Some("renamed_existing")
        );
        assert_eq!(
            inner.global_symbols.get(&0x2000).map(String::as_str),
            Some("synthesized_fn")
        );
        let synth_idx = inner
            .function_addr_index
            .get(&0x2000)
            .copied()
            .expect("synthesized function indexed");
        assert_eq!(inner.functions[synth_idx].name, "synthesized_fn");
    }
}
