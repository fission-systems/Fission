//! Temporal indexes over a recorded trace (RFC #1076, P3).
//!
//! Reserved for byte-range write indexes and `last-write` / `writes` /
//! `reverse-watch` queries. A result must be backed by a stored write event
//! and say so when the trace is sparse or truncated. Nothing is implemented
//! here yet.
