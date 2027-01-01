//! Frontier-Constrained Structuring (FCS), P0-B draft.
//!
//! An experiment, not a default driver: nothing here runs unless
//! `FISSION_FCS=1` is set, and then only as one more candidate in
//! `try_alternative_structurings` (owner decision, 2026-12-19: standalone;
//! 2026-12-19, later: an opt-in, default-off hook so `verify` can judge it), or
//! `FISSION_FCS=only`, which makes it the only structurer
//! (`docs/proposals/2026-12-25-fcs-linear-planner.md`, step 10). The specification is
//! `docs/proposals/2026-12-19-fcs-p0a-formal-spec.md`; section numbers in the
//! module docs refer to it. No quality, speed or novelty claim is made.
//!
//! - [`cfg`]: the abstract CFG and its admission (§2), of any size;
//! - [`bitset`]: a small CFG as bit sets, for what enumerates sets of blocks;
//! - [`cert`]: the grammar as a certificate, and the cost vector (§3, §6);
//! - [`rules`]: interface algebra and inference rules (§4);
//! - [`oracle`]: exhaustive enumeration, independent of the chart (§5.2);
//! - [`chart`]: Exact, Restricted and Bounded region charts (§5);
//! - `bound`: what a full chart must spend, known before it is filled;
//! - [`planner`]: one pass over the dominator tree, for any graph with one entry,
//!   loops and irreducible cycles included; what [`host`] plans with;
//! - [`seed`]: the certificate with every edge a `goto`, for any graph;
//! - [`emit`]: certificate to statements over opaque host-lowered pieces (§7);
//! - [`check`]: the independent local checker (§7);
//! - [`check_view`]: the same for the graph planned over (ADR 0038);
//! - [`census`]: every decline reason of a function (diagnostics only);
//! - [`dispatch`]: the blocks that choose one way by one value (ADR 0038, P2);
//! - [`view`]: the abstract graph and every question put to the host (ADR 0038);
//! - [`flat_adapter`]: direct adapter over an immutable `FlatPreHirFunction`
//!   with zero `StructuringHost` callbacks or builder cloning (ADR 0046, NB-02);
//! - [`host`]: the standalone adapter over a real `StructuringHost`, emitting
//!   `PreHirStmt` (admission A2/A4-A6, one observed read, one isolated commit).

pub mod bitset;
mod bound;
pub mod census;
pub mod cert;
pub mod cfg;
pub mod chart;
pub mod check;
mod check_dispatch;
pub mod check_view;
pub mod dispatch;
pub mod emit;
pub mod flat_adapter;
pub mod host;
pub mod oracle;
pub mod planner;
pub mod rules;
pub mod seed;
mod short_circuit;
mod survivors;
pub mod view;

use std::slice::from_ref;

pub use cert::{After, Arm, Cost, Edge, Exit, LoopForm, Region};
pub use cfg::{Cfg, Decline, Term};
pub use chart::{Config, Family, Label, Mode, Outcome, Plan, plan};
pub use check::{CheckError, Clause, check};
pub use emit::{Case, CaseTable, LoopTest, Stmt, Tables, materialize};
pub use flat_adapter::{
    FlatFcsConfig, FlatFcsDecline, FlatFcsOutcome, structure_flat_prehir_by_fcs,
    structure_flat_prehir_by_fcs_detailed,
};
pub use oracle::{OracleResult, oracle};
pub use rules::Scope;

/// Result of a full standalone run.
#[derive(Debug)]
pub enum Run<B, T> {
    Declined(Decline),
    Inconclusive {
        work: u64,
    },
    /// The checker rejected FCS's own output; nothing is emitted.
    Rejected {
        plan: Plan,
        error: CheckError,
    },
    Emitted {
        plan: Plan,
        stmts: Vec<Stmt<B, T>>,
    },
}

/// Plan, materialize and check. Statements are returned only when the checker
/// accepts them (the host rule of §1.2: commit only on acceptance).
pub fn run<B: Clone + PartialEq, T: Clone + PartialEq>(
    cfg: &Cfg,
    tables: &Tables<B, T>,
    config: &Config,
) -> Run<B, T> {
    let plan = match chart::plan(cfg, config) {
        Outcome::Declined(d) => return Run::Declined(d),
        Outcome::Inconclusive { work } => return Run::Inconclusive { work },
        Outcome::Closed(p) => p,
    };
    let stmts = match materialize(cfg, from_ref(&plan.cert), tables) {
        Ok(s) => s,
        Err(e) => {
            return Run::Rejected {
                plan,
                error: CheckError {
                    clause: Clause::Malformed,
                    detail: format!("{e:?}"),
                },
            };
        }
    };
    match check(cfg, tables, from_ref(&plan.cert), &stmts) {
        Ok(()) => Run::Emitted { plan, stmts },
        Err(error) => Run::Rejected { plan, error },
    }
}
