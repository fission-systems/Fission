//! Durable trace storage (RFC #1076, P1).
//!
//! The launch a recording was made from ([`LaunchManifest`]), the recorded
//! inputs a replay is fed ([`StdinLog`], [`HostFileLog`]) and the `.fisstrace` container that
//! stores them ([`TraceWriter`], [`Trace`]): a versioned header, checksummed
//! sections and a committing footer. What the other sections hold
//! (checkpoints, deltas) is added by the modules that produce them; the
//! in-memory [`crate::TTDRecorder`] stays as it is.

mod codec;
mod container;
mod host_files;
mod launch_manifest;
mod manifest_codec;
mod stdin;

pub use codec::DecodeError;
pub use container::{
    FORMAT_VERSION, MAGIC, MIN_READER_VERSION, SectionTag, TAG_MANIFEST, Trace, TraceError,
    TraceView, TraceWriter, write_atomic,
};

pub use host_files::HostFileLog;
pub use launch_manifest::{
    DynlinkManifest, HostFileIdentity, LaunchManifest, LaunchMismatch, LibraryIdentity,
};
pub use stdin::{StdinLog, StdinOutcome, StdinPosition, StdinReplay};
