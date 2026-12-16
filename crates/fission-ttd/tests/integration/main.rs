//! The crate's integration tests, one binary with a module per public
//! module (ADR 0029). Every test goes through the public API only; the
//! crate keeps no inline `#[cfg(test)]` in `src/`.
//!
//! - `host_file_log`: the first-observation memo of host file answers;
//! - `recorder`: `TTDRecorder` recording, amending and seeking;
//! - `snapshot`: `ExecutionSnapshot` memory accounting and deltas;
//! - `types`: `RegisterState` and the per-ISA register names.

mod host_file_log;
mod recorder;
mod snapshot;
mod types;
