//! The crate's integration tests, one binary with a module per concern
//! (ADR 0029): the crate links `fission-pcode`, `fission-sleigh` and
//! `fission-static`, so test binaries are kept to one. nextest still runs
//! each test in a process of its own.
//!
//! - `concurrency`: the single-flight callee-summary cache under contention
//!   (same-key storms, unrelated keys, unwinding owners, eviction,
//!   cancellation, nested Rayon), issue #1289.
//! - `incomplete_lift`: a decompile that dropped instructions says so.

mod concurrency;
mod incomplete_lift;
