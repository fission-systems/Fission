//! The crate's integration tests, one binary with a module per concern
//! (ADR 0029). The crate links `fission-loader` through
//! `fission-midend-core`, so its integration tests share one binary.
//!
//! - `canonical_alias_analysis`: the public alias-query surface
//!   (`AliasAnalysisContext`) and redundant-load elimination on hand-built
//!   PreHIR: identity that survives renaming, frame-slot overlap, escapes,
//!   width wraparound, SSA memory facts, a concrete-execution oracle for
//!   redundant-load elimination, addresses held in binding initializers under
//!   memory heritage and dead-store elimination, and a precision and timing
//!   report.
//! - `invariants`: normalize's pure bit-vector rewrite rules, run on their
//!   own patterns and proved with `fission-solver` at every width they admit,
//!   with the DRAT/RUP certificate check on (issue #1685).

mod canonical_alias_analysis;
mod invariants;
