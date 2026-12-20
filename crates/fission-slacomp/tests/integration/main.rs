//! The crate's error-path tests, one binary with a module per concern
//! (ADR 0029). Both go through the public API with an in-memory source
//! reader, so they need no spec tree.
//!
//! - `preprocessor_errors`: include cycles, unknown directives, an unmatched
//!   `@elif` and self-expanding macros come back as `CompileError`, and a
//!   compiler can parse again after a failed parse;
//! - `spec_error_contract`: a spec that does not compile returns an error
//!   carrying the compiler's diagnostics, and the library prints nothing.
//!
//! `tests/golden.rs`, the shipped specs against their pinned digests, stays a
//! binary of its own.

mod preprocessor_errors;
mod spec_error_contract;
