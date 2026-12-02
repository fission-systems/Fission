//! FSL M0: a minimal typed fragment of the proposed FSL/FIR language, with
//! an executable reference semantics and a conservative projection to
//! p-code (research prototype, #1235).
//!
//! The formal rules are in `docs/proposals/2026-12-02-fsl-m0-calculus.md`;
//! this module is their executable form. It exists to test the proposal
//! (`docs/proposals/2026-08-19-fsl-modern-isa-spec.md`) before anything is
//! built on it, and it is **not wired into anything**: no lifter, loader or
//! pass reads FSL. p-code stays the canonical substrate (ADR 0002), and the
//! SLEIGH compiler (#1199) neither uses nor depends on this module.
//!
//! * [`syntax`]: tokens, AST and parser; every node keeps its byte span.
//! * [`check`]: names, operand directions and widths. A width parameter
//!   ranges over a finite declared set (`W: 8|16|32|64`), so typing checks
//!   each instance and needs no solver. Nothing is coerced: an unsized
//!   literal takes the width its context fixes or is an error, and every
//!   change of width is an explicit `zext`/`sext`/`trunc`.
//! * [`eval`]: the reference evaluator and a decoder for `encoding`
//!   declarations. Decoding selects an op instance and its operand
//!   bindings; execution never looks at bytes.
//! * [`lower`]: projection of an instance to p-code, refusing whatever it
//!   cannot express exactly.
//!
//! Placed in `fission-sleigh` because FSL is proposed as a successor spec
//! language to SLEIGH and its tests compare against the SLEIGH runtime of
//! this crate; that comparison is differential, not an oracle (ADR 0017).
//! The oracle for the real-instruction subset is native execution.

pub mod check;
pub mod eval;
pub mod lower;
pub mod syntax;

#[cfg(test)]
mod tests;
