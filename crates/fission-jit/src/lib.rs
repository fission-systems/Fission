//! Opt-in, zero-dependency lightweight p-code → native x86-64 JIT backend (ADR 0044).
//!
//! Consumes `fission-pcode-ir` blocks lifted by `fission-sleigh`. All W^X
//! executable-memory management is isolated in [`exec_mem`].

use fission_workspace_hack as _;

pub mod aarch64;
pub mod chain;
pub mod compiler;
pub mod context;
pub mod engine;
pub mod exec_mem;
pub mod ibtc;
pub mod tlb;
pub mod x86_64;

pub use aarch64::A64BlockCompiler;
pub use chain::{BlockRegistry, ChainEncoding, ChainSlot};
pub use compiler::{BlockCompiler, CompileError, CompiledBlock, HostAbi};
pub use context::{JitContext, JitExitReason};
pub use engine::{JitEngine, JitEngineError, JitIoBus};
pub use ibtc::{IBTC_ENTRIES, IBTC_INVALID_PC, IBTC_MASK, IbtcEntry, IbtcTable};
pub use tlb::{SOFT_TLB_ENTRIES, SOFT_TLB_MASK, SoftTlb, TLB_INVALID_TAG, TlbEntry};
