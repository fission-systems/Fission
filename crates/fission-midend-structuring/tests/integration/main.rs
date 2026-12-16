//! The crate's integration tests, one binary with a module per concern
//! (ADR 0029). The crate links `fission-loader` through
//! `fission-midend-core`, so the two former test binaries are one.
//!
//! - `collapse_graph_property`: seeded property campaign for `CollapseGraph`
//!   contraction against an independent quotient-graph model, with a
//!   shrinker, replayed minimized cases, and test-local faulty mutants the
//!   harness must catch;
//! - `virtual_goto_soundness`: regression tests for virtualized `Cond` and
//!   `Fallthrough` edges across `collapse_driver` and `reaching_driver`.

mod collapse_graph_property;
mod virtual_goto_soundness;
