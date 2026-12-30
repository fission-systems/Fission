//! Opt-in p-code to host machine-code compiler (ADR 0044).
//!
//! It compiles straight-line register arithmetic with direct branches, and
//! nothing else. [`GuestBlock::push_instruction`] checks an instruction's
//! p-code as it is added and refuses what the backends do not implement:
//! loads and stores, calls, indirect and relative branches, user ops,
//! floating point, division, operands wider than eight bytes. A refused
//! instruction leaves the block as it was, so every block that reaches
//! [`JitEngine::install`] is compiled whole; there is no partial block and no
//! hand-over to an interpreter in the middle of one. The caller runs what was
//! refused on its reference interpreter.
//!
//! Compiled code reads and writes one [`JitContext`], an array of integers.
//! It is never given a guest or host address, so guest memory is out of its
//! reach.
//!
//! [`JitEngine::is_supported_host`] names the hosts: Linux and Windows on
//! x86-64, macOS on AArch64. Everywhere else the crate builds and
//! [`JitEngine::new`] fails.
//!
//! All `unsafe` is in `exec_mem` (executable memory) and the one call into
//! it from `engine`.

#![deny(unsafe_code)]

// Feature unification only (ADR 0042).
use fission_workspace_hack as _;

mod block;
mod context;
mod engine;
mod error;
mod exec_mem;
mod lower;

// The host's backend, and in a test build both, so that neither can stop
// covering an operation the other has.
#[cfg(any(not(target_arch = "x86_64"), test))]
mod aarch64;
#[cfg(any(target_arch = "x86_64", test))]
mod x86_64;

pub use block::{GuestBlock, GuestSpaces, MAX_BLOCK_INSTRUCTIONS, Unsupported};
pub use context::{JitContext, JitExit, JitExitReason, MAX_JIT_REGS, MAX_JIT_TEMPS};
pub use engine::JitEngine;
pub use error::JitError;
pub use exec_mem::MAX_SLAB_BYTES;
