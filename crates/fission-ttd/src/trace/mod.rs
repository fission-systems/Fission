//! Durable trace storage (RFC #1076, P1).
//!
//! The recorded inputs a replay is fed ([`StdinLog`]) live here today. The
//! versioned trace container (manifest, bounded compressed chunks,
//! checkpoint-plus-delta packets, checksums, crash-safe commit) is still to
//! come; the in-memory [`crate::TTDRecorder`] stays as it is.

mod stdin;

pub use stdin::{StdinLog, StdinOutcome, StdinPosition, StdinReplay};
