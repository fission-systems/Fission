//! Frontier-Constrained Structuring (FCS), P0-B draft.
//!
//! An experiment, not a default driver: nothing here runs unless
//! `FISSION_FCS=1` is set, and then only as one more candidate in
//! `try_alternative_structurings` (owner decision, 2026-12-19: standalone;
//! 2026-12-19, later: an opt-in, default-off hook so `verify` can judge it). The specification is
//! `docs/proposals/2026-12-19-fcs-p0a-formal-spec.md`; section numbers in the
//! module docs refer to it. No quality, speed or novelty claim is made.
//!
//! - [`cfg`]: admission over an abstract CFG (§2);
//! - [`partition`]: the region tree, a loop being one node of the region
//!   around it (ADR 0036, P3);
//! - [`assemble`]: the regions planned, and one certificate from them;
//! - [`cert`]: the grammar as a certificate, and the cost vector (§3, §6);
//! - [`rules`]: interface algebra and inference rules (§4);
//! - [`oracle`]: exhaustive enumeration, independent of the chart (§5.2);
//! - [`chart`]: Exact, Restricted and Bounded region charts (§5);
//! - [`emit`]: certificate to statements over opaque host-lowered pieces (§7);
//! - `loop_form`: which of C's loops a loop is written as;
//! - [`check`]: the independent local checker (§7);
//! - [`census`]: every decline reason of a function (diagnostics only);
//! - [`dispatch`]: the blocks that choose one way by one value (ADR 0036, P2);
//! - [`view`]: the abstract graph and every question put to the host (ADR 0036);
//! - [`host`]: the standalone adapter over a real `StructuringHost`, emitting
//!   `PreHirStmt` (admission A2/A4-A6, one observed read, one isolated commit).

pub mod assemble;
pub mod census;
pub mod cert;
pub mod cfg;
pub mod chart;
pub mod check;
mod check_dispatch;
pub mod dispatch;
pub mod emit;
pub mod host;
mod loop_form;
pub mod oracle;
pub mod partition;
pub mod rules;
pub mod view;

pub use assemble::structure;
pub use cert::{After, Arm, Cost, Edge, Exit, Region};
pub use cfg::{Cfg, Decline, Sink, Term};
pub use chart::{Config, Family, Label, Mode, Outcome, Plan, plan};
pub use check::{CheckError, Clause, check};
pub use emit::{Case, CaseTable, Stmt, Tables, materialize};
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
    let plan = match structure(cfg, config) {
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
