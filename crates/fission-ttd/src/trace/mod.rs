//! The launch a recording was made from ([`LaunchManifest`]) and the
//! `.fisstrace` container that stores it ([`TraceWriter`], [`Trace`]): a
//! versioned header, checksummed sections and a committing footer. What the
//! other sections hold (input logs, checkpoints, deltas) is added by the
//! modules that produce them; the in-memory [`crate::TTDRecorder`] stays as
//! it is.

mod codec;
mod container;
mod launch_manifest;
mod manifest_codec;

pub use codec::DecodeError;
pub use container::{
    FORMAT_VERSION, MAGIC, MIN_READER_VERSION, SectionTag, TAG_MANIFEST, Trace, TraceError,
    TraceWriter, write_atomic,
};

pub use launch_manifest::{
    DynlinkManifest, HostFileIdentity, LaunchManifest, LaunchMismatch, LibraryIdentity,
};
