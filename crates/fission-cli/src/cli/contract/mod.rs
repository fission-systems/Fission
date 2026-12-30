//! Agent-first CLI contract, `--contract v1` (see
//! `docs/proposals/2026-10-26-agent-first-cli-contract.md`).
//!
//! The contract is opt-in: without `--contract v1` (or `FISSION_CONTRACT=v1`)
//! the CLI behaves exactly as before. In contract mode the binary supervises a
//! copy of itself, so every command gets the same envelope and exit codes
//! without each one having to return a typed payload.

mod capabilities;
mod errors;
mod schema;
mod supervisor;

#[cfg(feature = "debugger")]
pub(crate) use errors::provider_code;
pub(crate) use errors::{
    AddressUnmapped, FunctionNotFoundAt, FunctionSelectorError, MEMBER_SELECTION_FAILED,
    QualityBudgetExceeded, mark_input_read_error, mark_input_read_io_error,
};
pub use errors::{ERROR_CODES, ErrorKind, classify_error};
pub use schema::run_schema;
pub(crate) use supervisor::{
    build_child_envelope, command_name_from_strs, emit_child_warning, new_record_nonce,
};
pub use supervisor::{emit_child_error, is_child, maybe_supervise};

/// Identifies the envelope version. Changes only on an incompatible envelope change.
pub const CONTRACT_ID: &str = "fission-cli/1";

/// Marks the re-executed child of a contract-mode run.
pub(crate) const CHILD_ENV: &str = "FISSION_CONTRACT_CHILD";

/// Per-invocation secret that authenticates records emitted by the child.
pub(crate) const RECORD_NONCE_ENV: &str = "FISSION_CONTRACT_RECORD_NONCE";

/// Prefix of the single machine-readable error line a child writes to stderr.
pub(crate) const ERROR_RECORD_PREFIX: &str = "@fission-error ";

/// Prefix of a machine-readable warning line a child writes to stderr; the
/// supervisor moves each one into the envelope's `warnings`.
pub(crate) const WARNING_RECORD_PREFIX: &str = "@fission-warning ";
