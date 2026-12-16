//! The crate's integration tests, one binary with a module per public
//! module (ADR 0029). Every test goes through the public API only; the
//! crate keeps no inline `#[cfg(test)]` in `src/`.
//!
//! - `recorder`: `TTDRecorder` recording, amending and seeking;
//! - `snapshot`: `ExecutionSnapshot` memory accounting and deltas;
//! - `stdin_log`: `trace::StdinLog` recording and replay of host stdin;
//! - `types`: `RegisterState` and the per-ISA register names.

mod recorder;
mod snapshot;
mod stdin_log;
mod types;
