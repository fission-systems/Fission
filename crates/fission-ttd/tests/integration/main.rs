//! The crate's integration tests, one binary with a module per public
//! module (ADR 0029). Every test goes through the public API only; the
//! crate keeps no inline `#[cfg(test)]` in `src/`.
//!
//! - `host_file_log`: the first-observation memo of host file answers;
//! - `container`: the `.fisstrace` container and the manifest section;
//! - `launch_manifest`: comparing two launches of one guest;
//! - `recorder`: `TTDRecorder` recording, amending and seeking;
//! - `snapshot`: `ExecutionSnapshot` memory accounting and deltas;
//! - `stdin_log`: `trace::StdinLog` recording and replay of host stdin;
//! - `types`: `RegisterState` and the per-ISA register names.

mod container;
mod host_file_log;
mod launch_manifest;
mod recorder;
mod snapshot;
mod stdin_log;
mod types;
