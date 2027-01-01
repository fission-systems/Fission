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
//! - `fcs_dispatch`: `switch`es of the FCS host adapter, run against the
//!   comparisons and tables they stand for;
//! - `fcs_flat`: direct `&FlatPreHirFunction` FCS adapter (ADR 0046, NB-02),
//!   with zero `StructuringHost` dependency;
//! - `fcs_host`: the FCS host adapter over a mock `StructuringHost`
//!   (admission, decline, emission, and an interpreter-based trace check);
//! - `fcs_large`: FCS on graphs with more blocks, or a `switch` with more arms,
//!   than fit a bit set;
//! - `fcs_loops`: FCS certificates of graphs with cycles and several entries,
//!   judged by running them;
//! - `fcs_planner`: the one-pass FCS planner: shapes, random graphs with and
//!   without cycles, the nesting limit, long functions, and its `goto`s against
//!   the exhaustive search and, on cyclic graphs, against PR #2842;
//! - `fcs_run`: what those tests share: an interpreter of emitted statements, a
//!   walk over the graph to compare it with, a one-line print, and random
//!   programs with their graphs;
//! - `virtual_goto_soundness`: regression tests for virtualized `Cond` and
//!   `Fallthrough` edges across `collapse_driver` and `reaching_driver`.

mod collapse_graph_property;
mod fcs;
mod fcs_dispatch;
mod fcs_flat;
mod fcs_host;
mod fcs_large;
mod fcs_loops;
mod fcs_planner;
mod fcs_run;
mod virtual_goto_soundness;
