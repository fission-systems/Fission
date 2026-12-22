//! View: the abstract graph FCS plans over, and every question put to the host
//! (ADR 0036, stage 1).
//!
//! The planner sees blocks, edges and leaves. What a host block means is settled
//! here: which terminators are leaves, what a branch out of the function prints,
//! and which value an edge into a shared `return` carries. Nothing here chooses
//! a shape.
//!
//! One rewrite of the graph is made, [`split_returns`]. A merged `ret` block is
//! lowered once and its `return` names whatever its own lowering finds, which is
//! right for some ways in and not for others; the host answers per edge
//! ([`StructuringHost::lower_return_join_expr_for_predecessor`]). An edge with
//! its own answer *leaves the function there*: it stops being an edge into the
//! join. The planner needs no rule for it, and
//! [`check_view`](super::check::check_view) compares the result with the original
//! graph edge by edge.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use fission_midend_core::ir::{MlilPreviewError, StmtOrigin, UnsupportedControlFamily};
use fission_midend_prehir::util::expr_has_side_effecting_call;
use fission_midend_prehir::{PreHirExpr, PreHirStmt, negate_expr};

use super::cfg::{Cfg, Term, bits};
use super::emit::Tables;
use super::host::HostDecline;
use crate::collapse_driver::is_register_moves;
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

pub type HostTables = Tables<HostBody, HostTerm>;

/// The leaf each edge `(pred, join)` takes instead of entering `join`.
pub type EdgeReturns = BTreeMap<(usize, usize), HostTerm>;

/// The graph to plan: the host block each node stands for, and their pieces.
#[derive(Clone, Debug)]
pub struct View {
    pub blocks: Vec<usize>,
    pub cfg: Cfg,
    pub tables: HostTables,
}

/// Whether some way into `b` still enters it: block 0, or an edge without a
/// `return` of its own.
fn is_entered(cfg: &Cfg, own: &EdgeReturns, b: usize) -> bool {
    b == 0 || bits(cfg.pred(b)).any(|p| !own.contains_key(&(p, b)))
}

/// `if (cond) <leaf>`, the test negated for the false arm.
fn guard(cond: &HostTerm, negated: bool, leaf: &HostTerm) -> Option<PreHirStmt> {
    let (HostTerm::Cond(cond, origin), HostTerm::Ret(value, at)) = (cond, leaf) else {
        return None;
    };
    Some(PreHirStmt::If {
        cond: match negated {
            true => negate_expr(cond.clone()),
            false => cond.clone(),
        },
        then_body: Rc::new(vec![PreHirStmt::Return(value.clone(), *at)]),
        else_body: Rc::new(Vec::new()),
        origin: *origin,
    })
}

/// A node before the blocks are renumbered: its terminator still names blocks.
struct Piece {
    body: HostBody,
    term: Term,
    leaf: Option<HostTerm>,
}

/// Block `b` with every edge in `own` that leaves it stated in place.
fn piece(cfg: &Cfg, tables: &HostTables, own: &EdgeReturns, b: usize) -> Option<Piece> {
    let mut body = tables.bodies[b].clone();
    let leaf = tables.terms[b].clone();
    let own = |x: usize| own.get(&(b, x));
    let (term, leaf) = match cfg.term(b) {
        Term::Br(x) => match own(x) {
            Some(value) => (Term::Ret, Some(value.clone())),
            None => (Term::Br(x), leaf),
        },
        Term::Cond(t, f) => {
            let mut leave = |negated, value| {
                body.push(guard(leaf.as_ref()?, negated, value)?);
                Some(())
            };
            match (own(t), own(f)) {
                (None, None) => (Term::Cond(t, f), leaf),
                (Some(value), None) => {
                    leave(false, value)?;
                    (Term::Br(f), None)
                }
                (None, Some(value)) => {
                    leave(true, value)?;
                    (Term::Br(t), None)
                }
                (Some(value), Some(last)) => {
                    leave(false, value)?;
                    (Term::Ret, Some(last.clone()))
                }
            }
        }
        Term::Ret => (Term::Ret, leaf),
    };
    Some(Piece { body, term, leaf })
}

/// Give every edge in `own` its `return`, where the edge leaves.
///
/// A block that only jumps to the join ends in the `return` itself; an arm of a
/// conditional becomes `if (c) return v;` at the end of the block, which then
/// has one way on. That costs the planner nothing: a leaf with one way in can
/// always stand in the arm that enters it without adding a `goto`, and leaving
/// it out makes the graph smaller instead of larger. A join nobody enters any
/// more is gone.
pub fn split_returns(
    cfg: &Cfg,
    tables: &HostTables,
    own: &EdgeReturns,
) -> Result<View, HostDecline> {
    let blocks: Vec<usize> = (0..cfg.n()).filter(|&b| is_entered(cfg, own, b)).collect();
    let mut at = vec![usize::MAX; cfg.n()];
    for (node, &b) in blocks.iter().enumerate() {
        at[b] = node;
    }
    let mut terms = Vec::with_capacity(blocks.len());
    let mut view = Tables {
        bodies: Vec::with_capacity(blocks.len()),
        terms: Vec::with_capacity(blocks.len()),
    };
    for &b in &blocks {
        let piece = piece(cfg, tables, own, b).ok_or(HostDecline::TableDrift)?;
        terms.push(match piece.term {
            Term::Br(x) => Term::Br(at[x]),
            Term::Cond(t, f) => Term::Cond(at[t], at[f]),
            Term::Ret => Term::Ret,
        });
        view.bodies.push(piece.body);
        view.terms.push(piece.leaf);
    }
    Ok(View {
        blocks,
        cfg: Cfg::new(terms).map_err(HostDecline::Admission)?,
        tables: view,
    })
}

/// The edges into one shared `return` that need a `return` of their own, given
/// the host's value for each, or `None` when that cannot be said.
///
/// An edge whose value is the join's own (`return x` either way, and nothing
/// before it) enters the join: one `return` states both. Every other edge skips
/// the join's body, which is only right when that body moves registers for the
/// `return`, and evaluates its value at the end of the predecessor, which is
/// only right when that calls nothing.
pub(super) fn edges_with_own_return(
    body: &HostBody,
    term: Option<&HostTerm>,
    values: &[(usize, PreHirExpr)],
) -> Option<Vec<(usize, HostTerm)>> {
    let shared = match term {
        Some(HostTerm::Ret(value, _)) if body.is_empty() => value.as_ref(),
        _ => None,
    };
    let own: Vec<_> = values.iter().filter(|(_, v)| Some(v) != shared).collect();
    let replaceable = is_register_moves(body)
        && !own
            .iter()
            .any(|(_, value)| expr_has_side_effecting_call(value));
    if !own.is_empty() && !replaceable {
        return None;
    }
    let leaf = |v: &PreHirExpr| HostTerm::Ret(Some(v.clone()), StmtOrigin::NONE);
    Some(own.into_iter().map(|(p, v)| (*p, leaf(v))).collect())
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

pub(super) fn capture_order(cfg: &Cfg, order: CaptureOrder) -> Vec<usize> {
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
pub(super) fn terms_of(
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
pub(super) fn successors_agree(host: &impl StructuringHost, cfg: &Cfg) -> bool {
    let succ = host.successors();
    succ.len() == cfg.n()
        && (0..cfg.n()).all(|b| {
            let mut have: Vec<usize> = succ[b].clone();
            have.sort_unstable();
            have.dedup();
            let want: Vec<usize> = bits(cfg.succ(b)).collect();
            have == want
        })
}

/// The opaque table entry of block `b`'s lowered terminator. A branch out of
/// the function gets one only if the host's statement for it ends the path:
/// whatever is printed after a leaf must not run.
pub(super) fn host_term<H: StructuringHost>(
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

/// Whether `b` is a `return` with more than one way in.
fn is_shared_return(cfg: &Cfg, b: usize) -> bool {
    cfg.term(b) == Term::Ret && bits(cfg.pred(b)).count() >= 2
}

pub(super) fn shared_returns(cfg: &Cfg) -> usize {
    (0..cfg.n()).filter(|&b| is_shared_return(cfg, b)).count()
}

/// One lowering of every block.
pub(super) struct Capture {
    pub tables: HostTables,
    pub lowered: Vec<LoweredTerminator>,
    /// The host's value for each edge `(pred, join)` into a shared `return`.
    values: Vec<(usize, usize, PreHirExpr)>,
}

/// Lower every block once in `order`: its body, its terminator, then the value
/// it carries into a shared `return`.
pub(super) fn capture<H: StructuringHost>(
    host: &mut H,
    cfg: &Cfg,
    order: CaptureOrder,
) -> Result<Capture, MlilPreviewError> {
    let n = cfg.n();
    let mut bodies: Vec<Option<HostBody>> = vec![None; n];
    let mut lowered: Vec<Option<LoweredTerminator>> = vec![None; n];
    let mut terms: Vec<Option<HostTerm>> = vec![None; n];
    let mut values = Vec::new();
    for b in capture_order(cfg, order) {
        bodies[b] = Some(host.lower_block_stmts(b)?);
        let t = host.lower_block_terminator(b)?;
        terms[b] = host_term(host, b, &t);
        lowered[b] = Some(t);
        for join in bits(cfg.succ(b)).filter(|&j| is_shared_return(cfg, j)) {
            if let Some(value) = host.lower_return_join_expr_for_predecessor(b, join)? {
                values.push((b, join, value));
            }
        }
    }
    Ok(Capture {
        tables: Tables {
            bodies: bodies.into_iter().flatten().collect(),
            terms,
        },
        lowered: lowered.into_iter().flatten().collect(),
        values,
    })
}

/// The edges of a capture that take a `return` of their own.
pub(super) fn edge_returns(captured: &Capture) -> Result<EdgeReturns, HostDecline> {
    let mut by_join: BTreeMap<usize, Vec<(usize, PreHirExpr)>> = BTreeMap::new();
    for (pred, join, value) in &captured.values {
        by_join
            .entry(*join)
            .or_default()
            .push((*pred, value.clone()));
    }
    let mut own = EdgeReturns::new();
    for (join, values) in by_join {
        let tables = &captured.tables;
        let leaves =
            edges_with_own_return(&tables.bodies[join], tables.terms[join].as_ref(), &values)
                .ok_or(HostDecline::ReturnJoinCarriesValue(join))?;
        own.extend(leaves.into_iter().map(|(pred, leaf)| ((pred, join), leaf)));
    }
    Ok(own)
}
