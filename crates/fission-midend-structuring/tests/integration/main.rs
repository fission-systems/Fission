//! The crate's integration tests, one binary with a module per concern
//! (ADR 0029). The crate links `fission-loader` through
//! `fission-midend-core`, so the two former test binaries are one.
//!
//! - `collapse_graph_property`: seeded property campaign for `CollapseGraph`
//!   contraction against an independent quotient-graph model, with a
//!   shrinker, replayed minimized cases, and test-local faulty mutants the
//!   harness must catch;
//! - `fcs`: the experimental FCS planner, Oracle and local checker (RFC
//!   `docs/proposals/2026-12-19-fcs-p0a-formal-spec.md`);
//! - `virtual_goto_soundness`: regression tests for virtualized `Cond` and
//!   `Fallthrough` edges across `collapse_driver` and `reaching_driver`.

mod collapse_graph_property;
mod fcs;
mod virtual_goto_soundness;
