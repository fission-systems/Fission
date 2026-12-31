//! Ghidra Sleigh compiler and runtime glue for Fission.

// `cargo clippy -- -D warnings` is CI policy; keep style/complexity/perf
// suppressed while re-enabling `clippy::correctness` and `clippy::suspicious`.
#![cfg_attr(not(test), forbid(unsafe_code))]
#![allow(clippy::style, clippy::complexity, clippy::perf)]
#![allow(dead_code)]
#![allow(hidden_glob_reexports)]
#![allow(unused_imports)]
#![allow(unused_mut)]
#![allow(unused_variables)]
#![allow(unused_assignments)]

pub mod compiler;
pub mod instruction_form;
pub mod packed_context;
pub mod runtime;
