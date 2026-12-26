//! Small in-house building blocks that replace external crates.
//!
//! Leaf crate: no workspace dependencies, and outside the standard library
//! only the OS bindings (`libc` on Unix, `windows-sys` on Windows). See
//! `docs/DEPENDENCY_REDUCTION.md` for what each module replaces and why.

pub mod blake3;
pub mod dirs;
pub mod hex;
#[cfg(windows)]
pub mod job;
pub mod lru;
pub mod process_tree;
pub mod sha256;
pub mod tempdir;
