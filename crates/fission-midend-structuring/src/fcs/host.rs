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

use std::rc::Rc;

use fission_midend_core::ir::{MlilPreviewError, NirType, StmtOrigin};
use fission_midend_prehir::{PreHirExpr, PreHirStmt, PreHirSwitchCase, negate_expr};

use super::cert::Region;
use super::cfg::{Cfg, Decline, Term};
use super::check::{CheckError, check};
use super::check_view::check_view;
use super::dispatch::Original;
use super::emit::{Case, LoopTest, Stmt, materialize};
use super::planner::{self, Nodes};
use super::seed::all_gotos;
pub use super::view::{CaptureOrder, HostBody, HostTerm};
use super::view::{
    View, capture, drop_jump_targets, edge_returns, landing_pads, rewrite, successors_agree,
    terms_of,
};
use crate::helpers::block_label;
use crate::host::StructuringHost;

/// Why FCS did not run on this function. The existing path then runs
/// unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostDecline {
    /// The abstract CFG was not admitted (unreachable block...).
    Admission(Decline),
    /// A block ends in a `Switch` whose table the host does not have whole, an
    /// unsupported transfer that keeps a successor or whose statement does not
    /// end in a `return`, or has no successor and no return (A5).
    /// Carries the block index.
    UnsupportedTerminator(usize),
    /// Virtual blocks, feedback-arc or irreducible edges (A2).
    VirtualOrIrreducible,
    /// Active switch targets: entries FCS cannot see (A6). Landing pads are
    /// entries of the graph.
    OutOfBandEntry,
    /// An edge into a shared `Return` carries a value of its own, and the
    /// join's body does more than move registers for the `return`, or the
    /// value makes a call. Neither the shared `return` nor one on the edge is
    /// then the host's meaning. Carries the join's block index.
    ReturnJoinCarriesValue(usize),
    /// A terminator's target address names no block.
    UnresolvedTarget(usize),
    /// The terminators and the host's successor lists disagree.
    SuccessorMismatch,
    /// Lowering a block failed while reading terminators or building the table.
    LoweringFailed,
    /// The terminators of the committing lowering differ from the admitted ones.
    TableDrift,
    /// The graph to plan does not say what the host's CFG says.
    ViewMismatch(CheckError),
}

/// Which certificate a host run makes for the graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HostPlan {
    /// The one-pass planner's.
    #[default]
    OnePass,
    /// The one that structures nothing ([`all_gotos`]). The host's lowering, the
    /// view, the emitter and the checker are the same, so what is wrong in this
    /// output too is not the planner's fault.
    AllGotos,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HostConfig {
    pub plan: HostPlan,
    pub order: CaptureOrder,
}

/// What an attempt produced.
#[derive(Debug)]
pub enum HostOutcome {
    Declined(HostDecline),
    /// The checker refused FCS's own output; nothing was committed.
    Rejected {
        cert: Vec<Rc<Region>>,
        error: CheckError,
    },
    /// The body, accepted by the checker, committed on the host.
    Emitted {
        cert: Vec<Rc<Region>>,
        body: Vec<PreHirStmt>,
    },
}

impl HostOutcome {
    /// The reason an attempt produced no body, as a short stable word (no
    /// block indices or counts, so a log of many functions can be tallied).
    pub fn reason(&self) -> &'static str {
        match self {
            HostOutcome::Declined(d) => match d {
                HostDecline::Admission(_) => "admission-other",
                HostDecline::UnsupportedTerminator(_) => "unsupported-terminator",
                HostDecline::VirtualOrIrreducible => "virtual-or-irreducible",
                HostDecline::OutOfBandEntry => "out-of-band-entry",
                HostDecline::ReturnJoinCarriesValue(_) => "return-join-carries-value",
                HostDecline::UnresolvedTarget(_) => "unresolved-target",
                HostDecline::SuccessorMismatch => "successor-mismatch",
                HostDecline::LoweringFailed => "lowering-failed",
                HostDecline::TableDrift => "table-drift",
                HostDecline::ViewMismatch(_) => "view-mismatch",
            },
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
    commit_by_fcs(host, config)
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
    *ENABLED.get_or_init(|| {
        let value = std::env::var("FISSION_FCS").ok();
        enabled_from(value.as_deref()) || only_from(value.as_deref())
    })
}

/// `FISSION_FCS=only`: FCS is the only structurer (design step 10). No other
/// driver runs and nothing is previewed; a function FCS declines prints gotos.
/// It implies [`fcs_driver_enabled`].
pub fn fcs_only_enabled() -> bool {
    static ONLY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONLY.get_or_init(|| only_from(std::env::var("FISSION_FCS").ok().as_deref()))
}

fn only_from(value: Option<&str>) -> bool {
    value == Some("only")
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

/// How a research run configures FCS: [`HostConfig::default`], or
/// [`HostPlan::AllGotos`] with `FISSION_FCS_SEED=1`.
///
/// The seed is the control for a wrong output: if it is wrong as well, the
/// host's lowering is; if not, what FCS made of it is. Like
/// [`fcs_ties_enabled`], it does nothing without `FISSION_FCS=1`.
pub fn host_config() -> HostConfig {
    static SEED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let seed =
        *SEED.get_or_init(|| enabled_from(std::env::var("FISSION_FCS_SEED").ok().as_deref()));
    HostConfig {
        plan: match seed {
            true => HostPlan::AllGotos,
            false => HostPlan::OnePass,
        },
        ..HostConfig::default()
    }
}

fn enabled_from(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true" | "on" | "yes"))
}

/// What FCS would emit, priced on a fork that is thrown away.
///
/// Like `lower_observed` callers elsewhere, the body may be inspected but not
/// emitted: its bindings do not exist on the host that does the real lowering.
/// A winner is committed by [`commit_by_fcs`], which reproduces it.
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

/// [`structure_by_fcs`] after [`preview_by_fcs`]: every block is lowered, and
/// the function planned and checked, once more.
pub fn commit_by_fcs<H: StructuringHost>(
    host: &mut H,
    config: &HostConfig,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    Ok(match run_attempt(host, config, true)? {
        HostOutcome::Emitted { body, .. } => Some(body),
        _ => None,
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
    !host.active_switch_targets().is_empty()
}

/// A2 and A6: state FCS cannot model. Read without lowering anything.
fn static_admission(host: &impl StructuringHost) -> Result<(), HostDecline> {
    match host.block_count() {
        0 => Err(HostDecline::Admission(Decline::Empty)),
        _ if has_virtual_or_irreducible(host) => Err(HostDecline::VirtualOrIrreducible),
        _ if has_out_of_band_entry(host) => Err(HostDecline::OutOfBandEntry),
        _ => Ok(()),
    }
}

/// The condition a loop asks to go on, and where it came from.
fn asked(test: &HostTerm, negated: bool) -> (PreHirExpr, StmtOrigin) {
    let HostTerm::Cond(cond, origin) = test else {
        unreachable!("a loop's test carries a Cond terminator")
    };
    let cond = match negated {
        true => negate_expr(cond.clone()),
        false => cond.clone(),
    };
    (cond, *origin)
}

/// A loop as a statement.
fn loop_stmt(test: &LoopTest<HostTerm>, body: Vec<PreHirStmt>) -> PreHirStmt {
    let body = Rc::new(body);
    match test {
        LoopTest::Forever => PreHirStmt::While {
            cond: PreHirExpr::Const(1, NirType::Bool),
            body,
            origin: StmtOrigin::NONE,
        },
        LoopTest::While { cond, negated } => {
            let (cond, origin) = asked(cond, *negated);
            PreHirStmt::While { cond, body, origin }
        }
        LoopTest::DoWhile { cond, negated } => {
            let (cond, origin) = asked(cond, *negated);
            PreHirStmt::DoWhile { body, cond, origin }
        }
    }
}

/// Statements of the abstract program, as `PreHirStmt`s. `label` names a node.
///
/// `None` when a `goto` goes to a node that has no name.
pub(super) fn to_pre_hir(
    label: &dyn Fn(usize) -> Option<String>,
    stmts: &[Stmt<HostBody, HostTerm>],
) -> Option<Vec<PreHirStmt>> {
    let nested = |stmts: &[Stmt<HostBody, HostTerm>]| Some(Rc::new(to_pre_hir(label, stmts)?));
    let mut out = Vec::new();
    for s in stmts {
        match s {
            Stmt::Label(b) => out.push(PreHirStmt::Label(label(*b)?)),
            Stmt::Body(body) => out.extend(body.iter().cloned()),
            Stmt::Goto(b) => out.push(PreHirStmt::Goto(label(*b)?)),
            Stmt::Break => out.push(PreHirStmt::Break),
            Stmt::Continue => out.push(PreHirStmt::Continue),
            Stmt::Loop { test, body } => out.push(loop_stmt(test, to_pre_hir(label, body)?)),
            Stmt::Return(HostTerm::Ret(expr, origin)) => {
                out.push(PreHirStmt::Return(expr.clone(), *origin))
            }
            Stmt::Return(HostTerm::Leave(stmt)) => out.push(stmt.clone()),
            Stmt::Return(HostTerm::Cond(..) | HostTerm::Switch(..) | HostTerm::Open { .. }) => {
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
                then_body: nested(then_)?,
                else_body: nested(else_)?,
                origin: *origin,
            }),
            Stmt::Switch {
                selector: HostTerm::Switch(expr, origin),
                cases,
            } => {
                let is_default = |case: &&Case<_, _>| case.is_default;
                let default = cases.iter().find(is_default);
                let listed = cases.iter().filter(|case| !case.is_default);
                let listed = listed.map(|case| {
                    Some(PreHirSwitchCase {
                        values: case.values.clone(),
                        body: nested(&case.body)?,
                    })
                });
                out.push(PreHirStmt::Switch {
                    expr: expr.clone(),
                    cases: listed.collect::<Option<_>>()?,
                    default: nested(default.map_or(&[], |case| &case.body))?,
                    origin: *origin,
                })
            }
            Stmt::Switch { .. } => unreachable!("a Switch statement carries a selector"),
            Stmt::If { .. } => unreachable!("an If statement carries a Cond terminator"),
        }
    }
    Some(out)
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
    let pads = landing_pads(host);
    let terms = terms_of(host, &pads, &observed)?;
    let entries = std::iter::once(0).chain(pads).collect();
    let cfg = Cfg::whole(terms, entries).map_err(HostDecline::Admission)?;
    if !successors_agree(host, &cfg) {
        return Err(HostDecline::SuccessorMismatch);
    }
    Ok(cfg)
}

/// Lower every block once and build the graph to plan. The committing lowering
/// must describe the same CFG the function was admitted with.
fn view_of<H: StructuringHost>(
    host: &mut H,
    cfg: &Cfg,
    order: CaptureOrder,
) -> Result<View, HostDecline> {
    let mut captured = capture(host, cfg, order).map_err(|_| HostDecline::LoweringFailed)?;
    match terms_of(host, &cfg.entries()[1..], &captured.lowered) {
        Ok(t) if (0..cfg.n()).all(|b| t[b] == cfg.term(b)) => {}
        _ => return Err(HostDecline::TableDrift),
    }
    let unplaceable = |b: &usize| cfg.term(*b) == Term::Ret && captured.tables.terms[*b].is_none();
    if let Some(b) = (0..cfg.n()).find(unplaceable) {
        return Err(HostDecline::UnsupportedTerminator(b));
    }
    let own = edge_returns(&captured)?;
    drop_jump_targets(&mut captured, cfg, &own);
    let original = Original {
        cfg,
        tables: &captured.tables,
        own: &own,
        computes_only: &captured.computes_only,
        widths: &captured.widths,
    };
    let view = rewrite(original)?;
    check_view(original, &view).map_err(HostDecline::ViewMismatch)?;
    Ok(view)
}

/// The plan of the view, which [`check_view`] accepted: each node that is no
/// block is a leaf with one way in.
pub(super) fn certificate(view: &View, plan: HostPlan) -> Vec<Rc<Region>> {
    let named = view.blocks.len();
    match plan {
        HostPlan::AllGotos => all_gotos(&view.cfg, named),
        HostPlan::OnePass => {
            let empty = &view.tables.empty;
            let can_leave = &view.tables.can_leave;
            planner::plan_entries(
                &view.cfg,
                Nodes {
                    named,
                    empty,
                    can_leave,
                },
            )
        }
    }
}

/// View, plan, materialize and check. Pure with respect to the host's commit:
/// the caller decides.
fn attempt<H: StructuringHost>(host: &mut H, cfg: &Cfg, config: &HostConfig) -> HostOutcome {
    let view = match view_of(host, cfg, config.order) {
        Ok(view) => view,
        Err(d) => return HostOutcome::Declined(d),
    };
    let cert = certificate(&view, config.plan);
    let Ok(stmts) = materialize(&view.cfg, &cert, &view.tables) else {
        return HostOutcome::Declined(HostDecline::TableDrift);
    };
    if let Err(error) = check(&view.cfg, &view.tables, &cert, &stmts) {
        return HostOutcome::Rejected { cert, error };
    }
    // A node that is no block, the `return` of one arm, has no address to name
    // it by. Neither plan jumps there.
    let label = |node: usize| Some(block_label(host.block_target_key(*view.blocks.get(node)?)));
    match to_pre_hir(&label, &stmts) {
        Some(body) => HostOutcome::Emitted { cert, body },
        None => HostOutcome::Declined(HostDecline::TableDrift),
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
    // Everything after admission happens on one fork that commits only if the
    // checker accepts.
    let mut outcome = HostOutcome::Declined(HostDecline::LoweringFailed);
    let lower = |h: &mut H| {
        outcome = attempt(h, &cfg, config);
        Ok(matches!(outcome, HostOutcome::Emitted { .. }).then_some(()))
    };
    if commit {
        host.lower_isolated(lower)?;
    } else {
        host.lower_observed(lower)?;
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test of a block at address `0x40`.
    fn test() -> HostTerm {
        HostTerm::Cond(PreHirExpr::Var("c".into()), StmtOrigin::at(0x40))
    }

    /// Whether the test is negated, and the condition that is then printed.
    fn polarities() -> [(bool, PreHirExpr); 2] {
        let cond = PreHirExpr::Var("c".into());
        [(false, cond.clone()), (true, negate_expr(cond))]
    }

    #[test]
    fn a_first_test_is_a_while() {
        for (negated, cond) in polarities() {
            let body = vec![PreHirStmt::Label("inside".into())];
            let want = PreHirStmt::While {
                cond,
                body: Rc::new(body.clone()),
                origin: StmtOrigin::at(0x40),
            };
            let test = LoopTest::While {
                cond: test(),
                negated,
            };
            let got = loop_stmt(&test, body);
            assert_eq!(got, want);
            // Any two origins are equal, so the address is asked for.
            assert_eq!(got.origin().address(), Some(0x40));
        }
    }

    #[test]
    fn a_last_test_is_a_do_while() {
        for (negated, cond) in polarities() {
            let body = vec![PreHirStmt::Label("inside".into())];
            let want = PreHirStmt::DoWhile {
                body: Rc::new(body.clone()),
                cond,
                origin: StmtOrigin::at(0x40),
            };
            let test = LoopTest::DoWhile {
                cond: test(),
                negated,
            };
            let got = loop_stmt(&test, body);
            assert_eq!(got, want);
            // Any two origins are equal, so the address is asked for.
            assert_eq!(got.origin().address(), Some(0x40));
        }
    }

    #[test]
    fn an_untested_loop_repeats_forever() {
        let body = vec![PreHirStmt::Label("inside".into())];
        let want = PreHirStmt::While {
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: Rc::new(body.clone()),
            origin: StmtOrigin::NONE,
        };
        let got = loop_stmt(&LoopTest::Forever, body);
        assert_eq!(got, want);
        assert_eq!(got.origin().address(), None);
    }

    /// `do { while (1) { if (c) break; else continue; } } while (!c);`
    #[test]
    fn a_break_and_a_continue_stay_what_they_are() {
        let leaves = Stmt::If {
            cond: test(),
            negated: false,
            then_: vec![Stmt::Break],
            else_: vec![Stmt::Continue],
        };
        let inner = Stmt::Loop {
            test: LoopTest::Forever,
            body: vec![leaves],
        };
        let outer = Stmt::Loop {
            test: LoopTest::DoWhile {
                cond: test(),
                negated: true,
            },
            body: vec![inner],
        };
        let got = to_pre_hir(&|_| None, &[outer]).expect("no label to name");

        let [(_, cond), (_, negated)] = polarities();
        let leaves = PreHirStmt::If {
            cond,
            then_body: Rc::new(vec![PreHirStmt::Break]),
            else_body: Rc::new(vec![PreHirStmt::Continue]),
            origin: StmtOrigin::at(0x40),
        };
        let inner = PreHirStmt::While {
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: Rc::new(vec![leaves]),
            origin: StmtOrigin::NONE,
        };
        let outer = PreHirStmt::DoWhile {
            body: Rc::new(vec![inner]),
            cond: negated,
            origin: StmtOrigin::at(0x40),
        };
        assert_eq!(got, [outer]);
    }

    #[test]
    fn a_decline_reason_is_a_stable_word_without_indices() {
        // Logs of many functions are tallied by this word, so it must not carry
        // a block index or a count, and distinct causes must stay distinct.
        let declines = [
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

    #[test]
    fn only_the_word_only_makes_fcs_the_only_structurer() {
        assert!(only_from(Some("only")));
        for off in [None, Some(""), Some("1"), Some("true"), Some("ONLY")] {
            assert!(!only_from(off), "{off:?}");
        }
    }
}
