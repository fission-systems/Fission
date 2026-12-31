//! The crate's integration tests, one binary with a module per concern
//! (ADR 0029): the crate links `fission-pcode`, `fission-sleigh` and
//! `fission-static`, so test binaries are kept to one. nextest still runs
//! each test in a process of its own.
//!
//! - `concurrency`: the single-flight callee-summary cache under contention
//!   (same-key storms, unrelated keys, unwinding owners, eviction,
//!   cancellation, nested Rayon), issue #1289.
//! - `incomplete_lift`: a decompile that dropped instructions says so.
//! - `noreturn_syscall`: a direct `exit` system call ends a Linux function and
//!   no other system's.
//! - `register_merge`: the variable of a register that two paths write holds
//!   all of what is read of it.

mod concurrency;
mod incomplete_lift;
mod noreturn_syscall;
mod register_merge;
