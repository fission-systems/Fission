//! Frontier-Constrained Structuring (FCS), P0-B draft.
//!
//! An experiment, not a driver: nothing here is registered in
//! `try_alternative_structurings`, and nothing here runs on a production path
//! (owner decision, 2026-12-19). The specification is
//! `docs/proposals/2026-12-19-fcs-p0a-formal-spec.md`; section numbers in the
//! module docs refer to it. No quality, speed or novelty claim is made.
//!
//! - [`cfg`]: admission over an abstract acyclic CFG (§2);
//! - [`cert`]: the grammar as a certificate, and the cost vector (§3, §6);
//! - [`rules`]: interface algebra and inference rules (§4);
//! - [`oracle`]: exhaustive enumeration, independent of the chart (§5.2);
//! - [`chart`]: Exact, Restricted and Bounded region charts (§5);
//! - [`emit`]: certificate to statements over opaque host-lowered pieces (§7);
//! - [`check`]: the independent local checker (§7).
//!
//! Not implemented in this draft: the adapter that reads a real
//! `StructuringHost` and emits `PreHirStmt` (needs the host's lowered bodies;
//! see the PR description), and so T-11b, T-12 and T-14 of the RFC.

pub mod cert;
pub mod cfg;
pub mod chart;
pub mod check;
pub mod emit;
pub mod oracle;
pub mod rules;

pub use cert::{Arm, Cost, Edge, Exit, Region};
pub use cfg::{Cfg, Decline, Term};
pub use chart::{Config, Family, Label, Mode, Outcome, Plan, plan};
pub use check::{CheckError, Clause, check};
pub use emit::{Stmt, Tables, materialize};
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
    let stmts = match materialize(cfg, &plan.cert, tables) {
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
    match check(cfg, tables, &plan.cert, &stmts) {
        Ok(()) => Run::Emitted { plan, stmts },
        Err(error) => Run::Rejected { plan, error },
    }
}
