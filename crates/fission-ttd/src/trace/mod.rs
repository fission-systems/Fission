//! Durable trace storage (RFC #1076, P1).
//!
//! The launch a recording was made from ([`LaunchManifest`]) lives here today.
//! The versioned trace container (manifest, bounded compressed chunks,
//! checkpoint-plus-delta packets, checksums, crash-safe commit) is still to
//! come; the in-memory [`crate::TTDRecorder`] stays as it is.

mod launch_manifest;

pub use launch_manifest::{
    DynlinkManifest, HostFileIdentity, LaunchManifest, LaunchMismatch, LibraryIdentity,
};
