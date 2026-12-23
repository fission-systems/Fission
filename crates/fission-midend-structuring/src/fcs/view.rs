//! View: the abstract graph FCS plans over, and every question put to the host
//! (ADR 0038, stage 1).
//!
//! The planner sees blocks, edges and leaves. What a host block means is settled
//! here: which terminators are leaves, what a branch out of the function prints,
//! which value an edge into a shared `return` carries, and which block each
//! value of a `switch` goes to. Nothing here chooses a shape.
//!
//! Two rewrites of the graph are made, both by [`rewrite`]. Blocks that compare
//! one value with constants become the `switch` they are
//! ([`dispatch`](super::dispatch)): the first of them ends in it and the others
//! are gone. And a merged `ret` block is
//! lowered once and its `return` names whatever its own lowering finds, which is
//! right for some ways in and not for others; the host answers per edge
//! ([`StructuringHost::lower_return_join_expr_for_predecessor`]). An edge with
//! its own answer *leaves the function there*: it stops being an edge into the
//! join. The planner needs no rule for either, and
//! [`check_view`](super::check::check_view) compares the result with the original
//! graph edge by edge.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use fission_midend_core::ir::{MlilPreviewError, StmtOrigin, UnsupportedControlFamily};
use fission_midend_prehir::util::expr_has_side_effecting_call;
use fission_midend_prehir::{PreHirExpr, PreHirStmt, negate_expr};

use super::cfg::{Cfg, Term, bits};
use super::dispatch::{Dispatch, Original, Widths, compared_untyped, computed, find};
use super::emit::{CaseTable, Tables};
use super::host::HostDecline;
use crate::collapse_driver::is_register_moves;
use crate::helpers::recovered_switch_case_values;
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;
use crate::regions::EmitReadyDecision;
use crate::switch::statements_ahead_of_the_target_computation;

/// A host-lowered terminator that FCS carries opaquely: the condition of a
/// `Cond` block (the host's snapshot variable, never re-lowered), the selector
/// of a `Switch` block, the value of a `Ret` block, or the statement of a block
/// that leaves the function by a jump. The last two are the same leaf to the
/// planner and the checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostTerm {
    Cond(PreHirExpr, StmtOrigin),
    Switch(PreHirExpr, StmtOrigin),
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

/// The graph to plan. Its first nodes stand for the host blocks in `blocks`;
/// each further one is a `return` that an arm of a `switch` has of its own.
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

/// A node: its body, how it ends, and what that needs.
struct Piece {
    body: HostBody,
    term: Term,
    leaf: Option<HostTerm>,
    cases: Option<CaseTable>,
}

impl Piece {
    fn new(body: HostBody, term: Term, leaf: Option<HostTerm>) -> Piece {
        Piece {
            body,
            term,
            leaf,
            cases: None,
        }
    }
}

/// The nodes of a view while they are made.
struct Rewrite<'a> {
    from: Original<'a>,
    /// The node of each block that stays.
    at: Vec<Option<usize>>,
    dispatches: BTreeMap<usize, Dispatch<'a>>,
    /// The `return`s of their own that arms of a `switch` lead to.
    leaves: Vec<HostTerm>,
}

impl Rewrite<'_> {
    /// Block `b` with every edge that leaves by a `return` of its own stated in
    /// place, and its way out if it dispatches.
    fn piece(&mut self, b: usize) -> Option<Piece> {
        if let Some(dispatch) = self.dispatches.get(&b).cloned() {
            return self.dispatching(b, &dispatch);
        }
        let mut body = self.from.tables.bodies[b].clone();
        let leaf = self.from.tables.terms[b].clone();
        let own = |x: usize| self.from.own.get(&(b, x));
        Some(match self.from.cfg.term(b) {
            Term::Br(x) => match own(x) {
                Some(value) => Piece::new(body, Term::Ret, Some(value.clone())),
                None => Piece::new(body, Term::Br(self.at[x]?), leaf),
            },
            Term::Cond(t, f) => {
                let mut leave = |negated, value| {
                    body.push(guard(leaf.as_ref()?, negated, value)?);
                    Some(())
                };
                match (own(t), own(f)) {
                    (None, None) => Piece::new(body, Term::Cond(self.at[t]?, self.at[f]?), leaf),
                    (Some(value), None) => {
                        leave(false, value)?;
                        Piece::new(body, Term::Br(self.at[f]?), None)
                    }
                    (None, Some(value)) => {
                        leave(true, value)?;
                        Piece::new(body, Term::Br(self.at[t]?), None)
                    }
                    (Some(value), Some(last)) => {
                        leave(false, value)?;
                        Piece::new(body, Term::Ret, Some(last.clone()))
                    }
                }
            }
            Term::Switch(_) | Term::Loop { .. } => return None,
            Term::Ret => Piece::new(body, Term::Ret, leaf),
        })
    }

    /// Block `b` ending in the `switch` it dispatches by. An arm that leaves
    /// the function has a node for its `return`.
    fn dispatching(&mut self, b: usize, dispatch: &Dispatch) -> Option<Piece> {
        let mut values = Vec::new();
        let mut default = None;
        for (i, choice) in dispatch.choices.iter().enumerate() {
            let node = match choice.way.leaf {
                Some(leaf) => {
                    self.leaves.push(leaf.clone());
                    self.at.iter().flatten().count() + self.leaves.len() - 1
                }
                None => self.at[choice.way.block]?,
            };
            values.extend(choice.values.iter().map(|&value| (value, node)));
            if dispatch.default == Some(i) {
                default = Some(node);
            }
        }
        let body = self.from.tables.bodies[b].clone();
        let leaf = HostTerm::Switch(dispatch.selector.clone(), dispatch.origin);
        let nodes = self.at.iter().flatten().count() + self.leaves.len();
        if nodes > super::cfg::MAX_BLOCKS {
            return None;
        }
        let cases = CaseTable::new(values, default);
        Some(Piece {
            cases: Some(cases.clone()),
            ..Piece::new(body, Term::Switch(cases.targets()), Some(leaf))
        })
    }
}

/// The graph to plan: `from` with its dispatches folded and its edge returns
/// given where the edges leave.
///
/// A block that only jumps to the join ends in the `return` itself; an arm of a
/// conditional becomes `if (c) return v;` at the end of the block, which then
/// has one way on; an arm of a `switch` gets a node that is that `return`. That
/// costs the planner nothing: a leaf with one way in can always stand in the arm
/// that enters it without adding a `goto`, and leaving it out makes the graph
/// smaller instead of larger. A join nobody enters any more is gone.
pub fn rewrite(from: Original) -> Result<View, HostDecline> {
    let Original { cfg, own, .. } = from;
    let found = find(from, &capture_order(cfg, CaptureOrder::Topological));
    let folded: BTreeSet<usize> = found.iter().flat_map(|(_, d)| d.folded.clone()).collect();
    let stays = |&b: &usize| !folded.contains(&b) && is_entered(cfg, own, b);
    let blocks: Vec<usize> = (0..cfg.n()).filter(stays).collect();
    let mut at = vec![None; cfg.n()];
    for (node, &b) in blocks.iter().enumerate() {
        at[b] = Some(node);
    }
    let mut nodes = Rewrite {
        from,
        at,
        dispatches: found.into_iter().collect(),
        leaves: Vec::new(),
    };
    let mut pieces = Vec::with_capacity(blocks.len());
    for &b in &blocks {
        pieces.push(nodes.piece(b).ok_or(HostDecline::TableDrift)?);
    }
    let leaves = nodes.leaves.into_iter();
    pieces.extend(leaves.map(|leaf| Piece::new(Vec::new(), Term::Ret, Some(leaf))));
    let terms = pieces.iter().map(|piece| piece.term).collect();
    let mut tables = HostTables {
        bodies: Vec::with_capacity(pieces.len()),
        terms: Vec::with_capacity(pieces.len()),
        cases: Vec::with_capacity(pieces.len()),
    };
    for piece in pieces {
        tables.bodies.push(piece.body);
        tables.terms.push(piece.leaf);
        tables.cases.push(piece.cases);
    }
    Ok(View {
        blocks,
        cfg: Cfg::whole(terms).map_err(HostDecline::Admission)?,
        tables,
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

///
/// In a loop the first block comes after what enters the loop, not after what
/// ends a round: the edges that lead back in a depth-first walk do not count.
pub(super) fn capture_order(cfg: &Cfg, order: CaptureOrder) -> Vec<usize> {
    let n = cfg.n();
    if order == CaptureOrder::AntiTopological {
        return (0..n).rev().collect();
    }
    let forward = forward_edges(cfg);
    let mut indegree = vec![0usize; n];
    for x in forward.iter().flat_map(|&set| bits(set)) {
        indegree[x] += 1;
    }
    let mut ready: BTreeSet<usize> = (0..n).filter(|&b| indegree[b] == 0).collect();
    let mut out = Vec::with_capacity(n);
    while let Some(b) = take_ready(&mut ready, order) {
        out.push(b);
        for s in bits(forward[b]) {
            indegree[s] -= 1;
            if indegree[s] == 0 {
                ready.insert(s);
            }
        }
    }
    out
}

/// The successors of each block, without the edges that lead back to a block
/// whose walk is not over in a depth-first walk from the entry.
fn forward_edges(cfg: &Cfg) -> Vec<u64> {
    fn walk(cfg: &Cfg, b: usize, (open, seen): (u64, &mut u64), forward: &mut [u64]) {
        let open = open | 1 << b;
        *seen |= 1 << b;
        for x in cfg.term(b).targets() {
            if open & (1 << x) == 0 {
                forward[b] |= 1 << x;
                if *seen & (1 << x) == 0 {
                    walk(cfg, x, (open, seen), forward);
                }
            }
        }
    }
    let mut forward = vec![0u64; cfg.n()];
    walk(cfg, 0, (0, &mut 0), &mut forward);
    forward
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

/// The block each value of a jump table goes to, when the host has the table
/// whole. Its default counts only when the block really goes there: values the
/// range check in front keeps out are that check's to send.
pub(super) fn case_table(
    host: &impl StructuringHost,
    b: usize,
    t: &LoweredTerminator,
) -> Option<CaseTable> {
    let LoweredTerminator::Switch {
        targets,
        default_target,
        min_val,
        proof,
        ..
    } = t
    else {
        return None;
    };
    if !EmitReadyDecision::from_dispatcher_proof(proof.as_ref()).emit_ready {
        return None;
    }
    let (listed, _) =
        recovered_switch_case_values(targets, *default_target, *min_val, proof.as_ref());
    let mut values = BTreeMap::new();
    for (value, address) in listed {
        let block = host.find_block_index_by_address(address)?;
        if *values.entry(value).or_insert(block) != block {
            return None;
        }
    }
    let goes_to = |block: &usize| host.successors()[b].contains(block);
    let default = default_target
        .and_then(|address| host.find_block_index_by_address(address))
        .filter(goes_to);
    let table = CaseTable::new(values.into_iter().collect(), default);
    (table.targets().count_ones() >= 2).then_some(table)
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
            LoweredTerminator::Switch { .. } => {
                let table = case_table(host, b, t).ok_or(HostDecline::UnsupportedTerminator(b))?;
                Term::Switch(table.targets())
            }
            LoweredTerminator::Fallthrough(None) | LoweredTerminator::Unsupported { .. } => {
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
        LoweredTerminator::Switch { expr, origin, .. } => {
            Some(HostTerm::Switch(expr.clone(), *origin))
        }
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
    /// Blocks that store nothing and call nothing.
    pub computes_only: Vec<bool>,
    pub widths: Widths,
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
    let mut cases: Vec<Option<CaseTable>> = vec![None; n];
    let mut values = Vec::new();
    for b in capture_order(cfg, order) {
        bodies[b] = Some(host.lower_block_stmts(b)?);
        let t = host.lower_block_terminator(b)?;
        terms[b] = host_term(host, b, &t);
        cases[b] = case_table(host, b, &t);
        lowered[b] = Some(t);
        for join in bits(cfg.succ(b)).filter(|&j| is_shared_return(cfg, j)) {
            if let Some(value) = host.lower_return_join_expr_for_predecessor(b, join)? {
                values.push((b, join, value));
            }
        }
    }
    let bodies: Vec<HostBody> = bodies.into_iter().flatten().collect();
    Ok(Capture {
        widths: widths_compared(host, &bodies, &terms),
        tables: Tables {
            bodies,
            terms,
            cases,
        },
        computes_only: (0..n).map(|b| host.block_only_computes(b)).collect(),
        lowered: lowered.into_iter().flatten().collect(),
        values,
    })
}

/// What the host knows of the names compared with a constant without a type.
fn widths_compared<H: StructuringHost>(
    host: &H,
    bodies: &[HostBody],
    terms: &[Option<HostTerm>],
) -> Widths {
    let assigned = bodies.iter().flatten().filter_map(computed);
    let tested = terms.iter().flatten().filter_map(|term| match term {
        HostTerm::Cond(cond, _) => Some(cond),
        _ => None,
    });
    let mut names = Vec::new();
    for expr in assigned.map(|(_, value)| value).chain(tested) {
        compared_untyped(expr, &mut names);
    }
    let known = |name: &str| Some((name.to_string(), host.variable_bits(name)?));
    names.into_iter().filter_map(known).collect()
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

/// The bodies without the statements at the end of a table's dispatch block
/// that only work out where to jump: the `switch` is that computation.
pub(super) fn drop_jump_targets(captured: &mut Capture, cfg: &Cfg, own: &EdgeReturns) {
    for b in 0..cfg.n() {
        let Some(HostTerm::Switch(selector, _)) = &captured.tables.terms[b] else {
            continue;
        };
        if !captured.computes_only[b] {
            continue;
        }
        let from = Original {
            cfg,
            tables: &captured.tables,
            own,
            computes_only: &captured.computes_only,
            widths: &captured.widths,
        };
        let body = &captured.tables.bodies[b];
        let mut read_later = |name: &str| {
            let written = (body.iter())
                .filter_map(computed)
                .find(|(other, _)| *other == name);
            Ok(written.is_none_or(|(name, _)| from.is_read_after(b, vec![name])))
        };
        let keep = statements_ahead_of_the_target_computation(body, selector, &mut read_later);
        captured.tables.bodies[b].truncate(keep.unwrap_or(usize::MAX));
    }
}
