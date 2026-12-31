//! Compact zero-dependency AArch64 host backend (macOS Apple Silicon, Linux ARM64, Windows ARM64).
//!
//! Enables live native execution, differential verification, and IPS measurement
//! on ARM64 developer hosts alongside the primary Windows x86-64 backend.

pub mod compiler;
pub mod emit;

pub use compiler::A64BlockCompiler;
pub use emit::{A64Cond, A64Emitter, A64Reg};
