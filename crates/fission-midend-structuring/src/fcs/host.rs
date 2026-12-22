//! The standalone adapter: FCS over a real [`StructuringHost`] (RFC §1, §2, §7).
//!
//! Off by default. The only registration is an opt-in research hook
//! ([`fcs_driver_enabled`], `FISSION_FCS=1`) that lets `try_alternative_structurings`
//! offer FCS as one more candidate, so that `fission_cli verify` can judge its
//! output; it is not part of any default run. A caller that wants to try FCS on
//! a function calls [`structure_by_fcs`] (or [`structure_by_fcs_detailed`]) and
//! decides what to do with the body; a decline leaves the host exactly as a
//! caller that never asked would find it (RFC §1.2, T-12):
//!
//! - admission reads every terminator once, inside one `lower_observed`, which
//!   discards everything it touched;
//! - the body table and the statements are produced inside one
//!   `lower_isolated`, which commits only on `Ok(Some(_))`, and this adapter
//!   returns `Some` only after the independent checker accepted the output.

use fission_midend_core::ir::{MlilPreviewError, StmtOrigin, UnsupportedControlFamily};
use fission_midend_prehir::{PreHirExpr, PreHirStmt, negate_expr};

use std::collections::BTreeSet;

use super::cfg::{Cfg, Decline, MAX_BLOCKS, Term, bits};
use super::chart::{Config, Outcome, Plan, plan};
use super::check::{CheckError, check};
use super::emit::{Stmt, Tables, materialize};
use crate::helpers::block_label;
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;

/// A host-lowered terminator that FCS carries opaquely: the condition of a
/// `Cond` block (the host's snapshot variable, never re-lowered), the value
/// of a `Ret` block, or the statement of a block that leaves the function by a
/// jump. The last two are the same leaf to the planner and the checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostTerm {
    Cond(PreHirExpr, StmtOrigin),
    Ret(Option<PreHirExpr>, StmtOrigin),
    /// What `emit_unsupported_control_surface` made of a branch out of the
    /// function (`return callee(..)`, or a call followed by `return`). Every
    /// path through it ends in a `Return` ([`ends_in_return`]).
    Leave(PreHirStmt),
}

/// A block body exactly as `lower_block_stmts` returned it.
pub type HostBody = Vec<PreHirStmt>;

/// Why FCS did not run on this function. The existing path then runs
/// unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostDecline {
    /// The abstract CFG was not admitted (cycle, unreachable block, size...).
    Admission(Decline),
    /// A block ends in a `Switch`, an unsupported transfer that is not a
    /// branch out of the function, or has no successor and no return (A5).
    /// Carries the block index.
    UnsupportedTerminator(usize),
    /// Virtual blocks, feedback-arc or irreducible edges (A2).
    VirtualOrIrreducible,
    /// Exception landing pads or active switch targets: entries FCS cannot see (A6).
    OutOfBandEntry,
    /// A `Return` block with several predecessors whose value the host
    /// recovers per incoming edge (`lower_return_join_expr_for_predecessor`).
    /// The predecessor's body does not materialize that value, so one opaque
    /// `Return` for all edges would drop it. Carries the join's block index.
    ReturnJoinCarriesValue(usize),
    /// A terminator's target address names no block.
    UnresolvedTarget(usize),
    /// The terminators and the host's successor lists disagree.
    SuccessorMismatch,
    /// Lowering a block failed while reading terminators or building the table.
    LoweringFailed,
    /// The terminators of the committing lowering differ from the planned ones.
    TableDrift,
}

/// Order in which the body table is captured.
///
/// RFC §1.1 warns that the host resolves a value from what it has already
/// lowered. Measured (RFC T-11b), on a builder in the production state
/// (heritage, call-result priming, SSA and join-web plans prepared): on a
/// diamond into a join and then a `Return`, the two topological orders agree
/// byte for byte with the SSA plan accepted and declined, and lowering the
/// `Return` before its predecessor reads `rcx` where the other orders read
/// `rax` (equal values, different statements). So the order is observable,
/// and every block is captured after all of its predecessors. (An earlier
/// probe on a bare `PreviewBuilder::new` showed a different difference; that
/// state is not the one structuring runs in and is not evidence.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CaptureOrder {
    /// Kahn's algorithm, smallest ready block index first.
    #[default]
    Topological,
    /// Kahn's algorithm, largest ready block index first.
    TopologicalLargestFirst,
    /// Descending block index. Not topological; diagnostic only.
    AntiTopological,
}

fn capture_order(cfg: &Cfg, order: CaptureOrder) -> Vec<usize> {
    let n = cfg.n();
    if order == CaptureOrder::AntiTopological {
        return (0..n).rev().collect();
    }
    let mut indegree: Vec<usize> = (0..n).map(|b| bits(cfg.pred(b)).count()).collect();
    let mut ready: BTreeSet<usize> = (0..n).filter(|&b| indegree[b] == 0).collect();
    let mut out = Vec::with_capacity(n);
    while let Some(b) = take_ready(&mut ready, order) {
        out.push(b);
        for s in bits(cfg.succ(b)) {
            indegree[s] -= 1;
            if indegree[s] == 0 {
                ready.insert(s);
            }
        }
    }
    out
}

/// Remove the next ready block: smallest or largest index first.
fn take_ready(ready: &mut BTreeSet<usize>, order: CaptureOrder) -> Option<usize> {
    match order {
        CaptureOrder::TopologicalLargestFirst => ready.pop_last(),
        _ => ready.pop_first(),
    }
}

/// Rule applications Exact mode may spend on one function in a host run.
///
/// Measured (quick-release, one 12-block, 8-conditional function from a real
/// binary): about 370 thousand applications per second, 100,000 in 0.18 s,
/// 10,000,000 in 27 s, and no end in sight (12 minutes, 4 GB) with no budget.
/// The planner's own `max_n = 12` admits such a function, so a host run bounds
/// the work; exhausting it is `Inconclusive` and FCS emits nothing (RFC §5.3).
pub const HOST_EXACT_BUDGET: u64 = 200_000;

#[derive(Clone, Debug)]
pub struct HostConfig {
    pub fcs: Config,
    pub order: CaptureOrder,
}

impl Default for HostConfig {
    fn default() -> Self {
        HostConfig {
            fcs: Config {
                exact_budget: Some(HOST_EXACT_BUDGET),
                ..Config::default()
            },
            order: CaptureOrder::default(),
        }
    }
}

/// What an attempt produced.
#[derive(Debug)]
pub enum HostOutcome {
    Declined(HostDecline),
    /// Exact mode ran out of its own budget: no output (RFC §5.3).
    Inconclusive {
        work: u64,
    },
    /// The checker refused FCS's own output; nothing was committed.
    Rejected {
        plan: Plan,
        error: CheckError,
    },
    /// The body, accepted by the checker, committed on the host.
    Emitted {
        plan: Plan,
        body: Vec<PreHirStmt>,
    },
}

impl HostOutcome {
    /// The reason an attempt produced no body, as a short stable word (no
    /// block indices or counts, so a log of many functions can be tallied).
    pub fn reason(&self) -> &'static str {
        match self {
            HostOutcome::Declined(d) => match d {
                HostDecline::Admission(a) => match a {
                    Decline::Cyclic => "cyclic",
                    Decline::TooLargeForMode { .. } | Decline::TooManyBlocks => "too-many-blocks",
                    _ => "admission-other",
                },
                HostDecline::UnsupportedTerminator(_) => "unsupported-terminator",
                HostDecline::VirtualOrIrreducible => "virtual-or-irreducible",
                HostDecline::OutOfBandEntry => "out-of-band-entry",
                HostDecline::ReturnJoinCarriesValue(_) => "return-join-carries-value",
                HostDecline::UnresolvedTarget(_) => "unresolved-target",
                HostDecline::SuccessorMismatch => "successor-mismatch",
                HostDecline::LoweringFailed => "lowering-failed",
                HostDecline::TableDrift => "table-drift",
            },
            HostOutcome::Inconclusive { .. } => "budget",
            HostOutcome::Rejected { .. } => "checker-rejected",
            HostOutcome::Emitted { .. } => "emitted",
        }
    }
}

/// FCS as a standalone structurer: `Ok(None)` is a decline of any kind.
pub fn structure_by_fcs(
    host: &mut impl StructuringHost,
    config: &HostConfig,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    Ok(match structure_by_fcs_detailed(host, config)? {
        HostOutcome::Emitted { body, .. } => Some(body),
        _ => None,
    })
}

/// Research switch: offer FCS as a candidate in `try_alternative_structurings`.
///
/// `FISSION_FCS=1` (or `true`/`on`/`yes`). Anything else, or no variable, is
/// off, and off is the default: no production run reaches FCS. To make the
/// output of FCS reach `fission_cli verify` regardless of the quality
/// comparison, combine it with the existing research controls
/// (`FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1`,
/// `FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS`); a function FCS declines keeps
/// the established structuring, so such a run says nothing about it.
pub fn fcs_driver_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| enabled_from(std::env::var("FISSION_FCS").ok().as_deref()))
}

/// Research switch, on top of [`fcs_driver_enabled`]: also take FCS's body when
/// it ties the baseline on every measured axis (`FISSION_FCS_TIES=1`).
///
/// Off by default and inert without `FISSION_FCS=1`. It exists to measure how
/// many ties there are and what moves when they are taken
/// (`docs/proposals/2026-12-20-fcs-selection-on-ties.md`, stage 1); it is not
/// a quality claim.
pub fn fcs_ties_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| enabled_from(std::env::var("FISSION_FCS_TIES").ok().as_deref()))
}

fn enabled_from(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "on" | "yes"))
}

/// What FCS would emit, priced on a fork that is thrown away.
///
/// Like `lower_observed` callers elsewhere, the body may be inspected but not
/// emitted: its bindings do not exist on the host that does the real lowering.
/// A winner is committed by [`structure_by_fcs`], which reproduces it.
pub fn preview_by_fcs<H: StructuringHost>(
    host: &mut H,
    config: &HostConfig,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    Ok(match run_attempt(host, config, false)? {
        HostOutcome::Emitted { body, .. } => Some(body),
        other => {
            if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
                let all: Vec<_> = super::census::decline_reasons(host).into_iter().collect();
                eprintln!(
                    "[DIAG] FCS declined: {}; blocks: {}; reasons: {}",
                    other.reason(),
                    host.block_count(),
                    all.join(",")
                );
            }
            None
        }
    })
}

/// A2: virtual blocks, feedback-arc or irreducible edges.
pub(super) fn has_virtual_or_irreducible(host: &impl StructuringHost) -> bool {
    let n = host.block_count();
    let map = host.virtual_block_map();
    let identity =
        map.is_empty() || (map.len() == n && map.iter().enumerate().all(|(i, &v)| i == v));
    !identity || !host.fas_virtual_edges().is_empty() || !host.irreducible_edges().is_empty()
}

/// A6: entries into the function that FCS cannot see.
pub(super) fn has_out_of_band_entry(host: &impl StructuringHost) -> bool {
    !host.lsda_landing_pad_labels().is_empty() || !host.active_switch_targets().is_empty()
}

/// A2 and A6: state FCS cannot model. Read without lowering anything.
fn static_admission(host: &impl StructuringHost) -> Result<(), HostDecline> {
    match host.block_count() {
        0 => Err(HostDecline::Admission(Decline::Empty)),
        n if n > MAX_BLOCKS => Err(HostDecline::Admission(Decline::TooManyBlocks)),
        _ if has_virtual_or_irreducible(host) => Err(HostDecline::VirtualOrIrreducible),
        _ if has_out_of_band_entry(host) => Err(HostDecline::OutOfBandEntry),
        _ => Ok(()),
    }
}

/// Whether block `b` ends in a branch out of the function: the host says the
/// target is external and the CFG gives the block no successor. A conditional
/// branch to an external target keeps its fall-through edge and is not one; a
/// jump whose targets are merely unresolved may land in this function.
pub(super) fn leaves_function(
    host: &impl StructuringHost,
    b: usize,
    t: &LoweredTerminator,
) -> bool {
    matches!(t, LoweredTerminator::Unsupported { evidence, .. }
        if evidence.failure_family == UnsupportedControlFamily::ExternalTarget)
        && host.successors().get(b).is_some_and(Vec::is_empty)
}

/// Whether running `stmt` always ends the function by a `Return` in it.
fn ends_in_return(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Return(..) => true,
        PreHirStmt::Block(body) => body.last().is_some_and(ends_in_return),
        _ => false,
    }
}

/// A4 and A5: one abstract terminator per block, or the reason there is none.
fn terms_of(
    host: &impl StructuringHost,
    lowered: &[LoweredTerminator],
) -> Result<Vec<Term>, HostDecline> {
    let index = |b: usize, address: u64| {
        host.find_block_index_by_address(address)
            .ok_or(HostDecline::UnresolvedTarget(b))
    };
    let mut terms = Vec::with_capacity(lowered.len());
    for (b, t) in lowered.iter().enumerate() {
        terms.push(match t {
            LoweredTerminator::Fallthrough(Some(a)) | LoweredTerminator::Goto(a) => {
                Term::Br(index(b, *a)?)
            }
            LoweredTerminator::Cond {
                true_target,
                false_target,
                ..
            } => {
                let t = index(b, *true_target)?;
                let f = match false_target {
                    Some(a) => index(b, *a)?,
                    None => host
                        .fallthrough_index(b)
                        .ok_or(HostDecline::UnresolvedTarget(b))?,
                };
                Term::Cond(t, f)
            }
            LoweredTerminator::Return(..) => Term::Ret,
            t if leaves_function(host, b, t) => Term::Ret,
            LoweredTerminator::Fallthrough(None)
            | LoweredTerminator::Switch { .. }
            | LoweredTerminator::Unsupported { .. } => {
                return Err(HostDecline::UnsupportedTerminator(b));
            }
        });
    }
    Ok(terms)
}

/// The host's successor lists must say what the terminators say.
fn successors_agree(host: &impl StructuringHost, cfg: &Cfg) -> bool {
    let succ = host.successors();
    succ.len() == cfg.n()
        && (0..cfg.n()).all(|b| {
            let mut have: Vec<usize> = succ[b].clone();
            have.sort_unstable();
            have.dedup();
            let want: Vec<usize> = super::cfg::bits(cfg.succ(b)).collect();
            have == want
        })
}

/// The opaque table entry of block `b`'s lowered terminator. A branch out of
/// the function gets one only if the host's statement for it ends the path:
/// whatever is printed after a leaf must not run.
fn host_term<H: StructuringHost>(
    host: &mut H,
    b: usize,
    t: &LoweredTerminator,
) -> Option<HostTerm> {
    match t {
        LoweredTerminator::Cond { cond, origin, .. } => Some(HostTerm::Cond(cond.clone(), *origin)),
        LoweredTerminator::Return(e, origin) => Some(HostTerm::Ret(e.clone(), *origin)),
        LoweredTerminator::Unsupported {
            evidence,
            target_expr,
        } if leaves_function(host, b, t) => {
            let stmt = host.emit_unsupported_control_surface(evidence.clone(), target_expr.clone());
            ends_in_return(&stmt).then_some(HostTerm::Leave(stmt))
        }
        _ => None,
    }
}

type HostTables = Tables<HostBody, HostTerm>;

/// Lower every block once, bodies before terminators, in `order`.
fn capture<H: StructuringHost>(
    host: &mut H,
    n: usize,
    blocks: &[usize],
) -> Result<(HostTables, Vec<LoweredTerminator>), MlilPreviewError> {
    let mut bodies: Vec<Option<HostBody>> = vec![None; n];
    let mut lowered: Vec<Option<LoweredTerminator>> = vec![None; n];
    let mut terms: Vec<Option<HostTerm>> = vec![None; n];
    for &b in blocks {
        bodies[b] = Some(host.lower_block_stmts(b)?);
        let t = host.lower_block_terminator(b)?;
        terms[b] = host_term(host, b, &t);
        lowered[b] = Some(t);
    }
    let lowered: Vec<LoweredTerminator> = lowered.into_iter().flatten().collect();
    let tables = Tables {
        bodies: bodies.into_iter().flatten().collect(),
        terms,
    };
    Ok((tables, lowered))
}

/// Statements of the abstract program, as `PreHirStmt`s.
fn to_pre_hir(host: &impl StructuringHost, stmts: &[Stmt<HostBody, HostTerm>]) -> Vec<PreHirStmt> {
    let mut out = Vec::new();
    for s in stmts {
        match s {
            Stmt::Label(b) => out.push(PreHirStmt::Label(block_label(host.block_target_key(*b)))),
            Stmt::Body(body) => out.extend(body.iter().cloned()),
            Stmt::Goto(b) => out.push(PreHirStmt::Goto(block_label(host.block_target_key(*b)))),
            Stmt::Return(HostTerm::Ret(expr, origin)) => {
                out.push(PreHirStmt::Return(expr.clone(), *origin))
            }
            Stmt::Return(HostTerm::Leave(stmt)) => out.push(stmt.clone()),
            Stmt::Return(HostTerm::Cond(..)) => {
                unreachable!("a Return statement carries a Ret or Leave terminator")
            }
            Stmt::If {
                cond: HostTerm::Cond(expr, origin),
                negated,
                then_,
                else_,
            } => out.push(PreHirStmt::If {
                cond: if *negated {
                    negate_expr(expr.clone())
                } else {
                    expr.clone()
                },
                then_body: std::rc::Rc::new(to_pre_hir(host, then_)),
                else_body: std::rc::Rc::new(to_pre_hir(host, else_)),
                origin: *origin,
            }),
            Stmt::If { .. } => unreachable!("an If statement carries a Cond terminator"),
        }
    }
    out
}

/// Read every terminator once on a fork that is thrown away, and admit the
/// abstract CFG they describe.
fn read_cfg<H: StructuringHost>(host: &mut H) -> Result<Cfg, HostDecline> {
    let n = host.block_count();
    let observed = host
        .lower_observed(|h| {
            (0..n)
                .map(|b| h.lower_block_terminator(b))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(|_| HostDecline::LoweringFailed)?;
    let cfg = Cfg::new(terms_of(host, &observed)?).map_err(HostDecline::Admission)?;
    if !successors_agree(host, &cfg) {
        return Err(HostDecline::SuccessorMismatch);
    }
    match return_join_carrying_a_value(host, &cfg) {
        Ok(None) => Ok(cfg),
        Ok(Some(join)) => Err(HostDecline::ReturnJoinCarriesValue(join)),
        Err(_) => Err(HostDecline::LoweringFailed),
    }
}

/// The first shared `Return` block (two or more predecessors) for which the
/// host recovers a value along some incoming edge, asked on a fork that is
/// thrown away. The host's own drivers replace such an edge by
/// `return <that value>`; its body statements do not carry the value, so an
/// opaque `Return` shared by every edge is not the host's meaning (measured:
/// a join whose predecessor computes the result lazily lost that computation).
fn return_join_carrying_a_value<H: StructuringHost>(
    host: &mut H,
    cfg: &Cfg,
) -> Result<Option<usize>, MlilPreviewError> {
    let edges: Vec<(usize, usize)> = (0..cfg.n())
        .filter(|&b| cfg.term(b) == Term::Ret && bits(cfg.pred(b)).count() >= 2)
        .flat_map(|b| bits(cfg.pred(b)).map(move |p| (p, b)))
        .collect();
    if edges.is_empty() {
        return Ok(None);
    }
    host.lower_observed(|h| {
        for &(pred, join) in &edges {
            if h.lower_return_join_expr_for_predecessor(pred, join)?
                .is_some()
            {
                return Ok(Some(join));
            }
        }
        Ok(None)
    })
}

/// What lowering, materializing and checking produced.
enum Attempt {
    Body(Vec<PreHirStmt>),
    Rejected(CheckError),
    Declined(HostDecline),
}

/// Capture the table, require it to agree with the plan, materialize and
/// check. Pure with respect to the host's commit: the caller decides.
fn attempt<H: StructuringHost>(host: &mut H, cfg: &Cfg, plan: &Plan, blocks: &[usize]) -> Attempt {
    let n = cfg.n();
    let Ok((tables, lowered)) = capture(host, n, blocks) else {
        return Attempt::Declined(HostDecline::LoweringFailed);
    };
    // The committing lowering must agree with what was planned.
    match terms_of(host, &lowered) {
        Ok(t) if (0..n).all(|b| t[b] == cfg.term(b)) => {}
        _ => return Attempt::Declined(HostDecline::TableDrift),
    }
    let unplaceable = |b: &usize| cfg.term(*b) == Term::Ret && tables.terms[*b].is_none();
    if let Some(b) = (0..n).find(unplaceable) {
        return Attempt::Declined(HostDecline::UnsupportedTerminator(b));
    }
    let Ok(stmts) = materialize(cfg, &plan.cert, &tables) else {
        return Attempt::Declined(HostDecline::TableDrift);
    };
    match check(cfg, &tables, &plan.cert, &stmts) {
        Ok(()) => Attempt::Body(to_pre_hir(host, &stmts)),
        Err(e) => Attempt::Rejected(e),
    }
}

/// Plan, lower, materialize, check and commit, or decline.
pub fn structure_by_fcs_detailed<H: StructuringHost>(
    host: &mut H,
    config: &HostConfig,
) -> Result<HostOutcome, MlilPreviewError> {
    run_attempt(host, config, true)
}

/// The attempt itself. `commit` picks the fork that keeps its host state on
/// success (`lower_isolated`) or the one that never does (`lower_observed`).
fn run_attempt<H: StructuringHost>(
    host: &mut H,
    config: &HostConfig,
    commit: bool,
) -> Result<HostOutcome, MlilPreviewError> {
    if let Err(d) = static_admission(host) {
        return Ok(HostOutcome::Declined(d));
    }
    let cfg = match read_cfg(host) {
        Ok(cfg) => cfg,
        Err(d) => return Ok(HostOutcome::Declined(d)),
    };
    let plan = match plan(&cfg, &config.fcs) {
        Outcome::Declined(d) => return Ok(HostOutcome::Declined(HostDecline::Admission(d))),
        Outcome::Inconclusive { work } => return Ok(HostOutcome::Inconclusive { work }),
        Outcome::Closed(p) => p,
    };
    // Lowering, materialization and the check happen on one fork that commits
    // only if the checker accepts.
    let blocks = capture_order(&cfg, config.order);
    let mut failed = None;
    let lower = |h: &mut H| match attempt(h, &cfg, &plan, &blocks) {
        Attempt::Body(body) => Ok(Some(body)),
        other => {
            failed = Some(other);
            Ok(None)
        }
    };
    let body = if commit {
        host.lower_isolated(lower)?
    } else {
        host.lower_observed(lower)?
    };
    Ok(match (body, failed) {
        (Some(body), _) => HostOutcome::Emitted { plan, body },
        (None, Some(Attempt::Rejected(error))) => HostOutcome::Rejected { plan, error },
        (None, Some(Attempt::Declined(d))) => HostOutcome::Declined(d),
        (None, _) => HostOutcome::Declined(HostDecline::LoweringFailed),
    })
}

#[cfg(test)]
mod tests {
    use super::{Decline, HostDecline, HostOutcome, enabled_from};

    #[test]
    fn a_decline_reason_is_a_stable_word_without_indices() {
        // Logs of many functions are tallied by this word, so it must not carry
        // a block index or a count, and distinct causes must stay distinct.
        let declines = [
            HostDecline::Admission(Decline::Cyclic),
            HostDecline::Admission(Decline::TooManyBlocks),
            HostDecline::Admission(Decline::Unreachable),
            HostDecline::UnsupportedTerminator(7),
            HostDecline::VirtualOrIrreducible,
            HostDecline::OutOfBandEntry,
            HostDecline::ReturnJoinCarriesValue(9),
            HostDecline::UnresolvedTarget(3),
            HostDecline::SuccessorMismatch,
            HostDecline::LoweringFailed,
            HostDecline::TableDrift,
        ];
        let words: Vec<&str> = declines
            .into_iter()
            .map(|d| HostOutcome::Declined(d).reason())
            .collect();
        assert!(words.iter().all(|w| !w.chars().any(|c| c.is_ascii_digit())));
        let unique: std::collections::HashSet<_> = words.iter().collect();
        assert_eq!(unique.len(), words.len(), "{words:?}");
        assert_eq!(
            HostOutcome::Declined(HostDecline::UnsupportedTerminator(1)).reason(),
            HostOutcome::Declined(HostDecline::UnsupportedTerminator(2)).reason()
        );
        assert_eq!(HostOutcome::Inconclusive { work: 5 }.reason(), "budget");
    }

    #[test]
    fn the_research_switch_is_off_unless_asked_for() {
        assert!(!enabled_from(None));
        for off in ["", "0", "false", "off", "no", "FCS", "2"] {
            assert!(!enabled_from(Some(off)), "{off:?}");
        }
        for on in ["1", "true", "on", "yes"] {
            assert!(enabled_from(Some(on)), "{on:?}");
        }
    }
}
