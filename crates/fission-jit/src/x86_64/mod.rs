//! Native x86-64 machine-code emitter for `fission-jit` (Win64 & SysV ABIs).

pub mod emit;

pub use emit::{Cond, Gpr, PatchOffset, X64Emitter};
