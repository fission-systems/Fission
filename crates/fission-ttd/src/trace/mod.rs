//! Durable trace storage (RFC #1076, P1).
//!
//! Reserved for the versioned trace container: manifest, bounded compressed
//! chunks, checkpoint-plus-delta packets, checksums and crash-safe commit.
//! The in-memory [`crate::TTDRecorder`] stays as it is; this module is where a
//! persistent store will sit beside it. Nothing is implemented here yet.
