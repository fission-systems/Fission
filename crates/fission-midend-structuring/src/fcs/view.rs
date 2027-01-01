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
//! [`check_view`](super::check_view::check_view) compares the result with the original
//! graph edge by edge.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use fission_midend_core::ir::{
    IndirectControlSurface, MlilPreviewError, StmtOrigin, UnsupportedControlEvidence,
    UnsupportedControlFamily,
};
use fission_midend_prehir::util::expr_has_side_effecting_call;
use fission_midend_prehir::{PreHirExpr, PreHirStmt};
use rustc_hash::FxHashSet;

use super::cert::Edge;
use super::cfg::{Cfg, Term};
use super::dispatch::{Dispatch, Original, Widths, computed, find};
use super::emit::{CaseTable, Tables};
use super::host::HostDecline;
use super::short_circuit::{self, Dest, FoldedCond};
use crate::collapse_driver::is_register_moves;
use crate::guarded_tail_pure::for_each_expr_var_name;
use crate::helpers::{block_label, recovered_switch_case_values};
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
    /// What `emit_unsupported_control_surface` made of a transfer that
    /// [`leaves_function`] (`return callee(..)`, or a call followed by
    /// `return`). Every path through it ends in a `Return`
    /// ([`ends_in_return`]).
    Leave(PreHirStmt),
    /// A jump table the host does not have whole (design section 2.7): the
    /// value the jump goes to, each successor under its address, and the
    /// host's statement for a jump elsewhere. [`rewrite`] makes it a `switch`
    /// whose `default` is that statement.
    Open {
        target: PreHirExpr,
        origin: StmtOrigin,
        cases: Vec<(i64, usize)>,
        otherwise: Box<PreHirStmt>,
    },
}

/// A block body exactly as `lower_block_stmts` returned it.
pub type HostBody = Vec<PreHirStmt>;

pub type HostTables = Tables<HostBody, HostTerm>;

/// The leaf each edge `(pred, join)` takes instead of entering `join`.
pub type EdgeReturns = BTreeMap<(usize, usize), HostTerm>;

/// The graph to plan. Its first nodes stand for the host blocks in `blocks`;
/// each further one is a `return` that an arm of a `Cond` or a `switch` has of
/// its own: an empty body, one way in, and no label.
#[derive(Clone, Debug)]
pub struct View {
    pub blocks: Vec<usize>,
    pub cfg: Cfg,
    pub tables: HostTables,
}

/// Whether some way into `b` still enters it: from outside, or an edge without a
/// `return` of its own.
fn is_entered(cfg: &Cfg, own: &EdgeReturns, b: usize) -> bool {
    cfg.entries().contains(&b) || cfg.pred(b).iter().any(|&p| !own.contains_key(&(p, b)))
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

/// Whether a terminator is a `Ret` whose value makes no side-effecting call.
/// Tail jumps (`HostTerm::Leave`) are calls and are never copied by `Leave`.
pub(super) fn is_pure_return_term(term: Option<&HostTerm>) -> bool {
    matches!(
        term,
        Some(HostTerm::Ret(expr, _))
            if expr.as_ref().is_none_or(|e| !expr_has_side_effecting_call(e))
    )
}

/// Whether a node may be copied by `Exit::Leave` / `After::Leave`.
pub(super) fn can_leave_node(body: &HostBody, term: Option<&HostTerm>) -> bool {
    body.is_empty() && is_pure_return_term(term)
}

/// The nodes of a view while they are made.
struct Rewrite<'a> {
    from: Original<'a>,
    /// How many blocks stay. The nodes of `leaves` come after theirs.
    named: usize,
    /// The node of each block that stays.
    at: Vec<Option<usize>>,
    dispatches: BTreeMap<usize, Dispatch<'a>>,
    short_circuits: BTreeMap<usize, FoldedCond<'a>>,
    /// The `return`s of their own that arms lead to.
    leaves: Vec<HostTerm>,
}

impl Rewrite<'_> {
    /// The node an arm to block `to` leads to: one that is its own `return`, or
    /// the block's.
    fn arm(&mut self, to: usize, own: Option<&HostTerm>) -> Option<usize> {
        match own {
            Some(leaf) => Some(self.leaf(leaf.clone())),
            None => self.at[to],
        }
    }

    fn arm_dest(&mut self, dest: Dest<'_>) -> Option<usize> {
        match dest {
            Dest::Block(to) => self.at[to],
            Dest::Own(leaf) => Some(self.leaf(leaf.clone())),
        }
    }

    /// A further node, which is `leaf`.
    fn leaf(&mut self, leaf: HostTerm) -> usize {
        self.leaves.push(leaf);
        self.named + self.leaves.len() - 1
    }

    /// Block `b` with every edge that leaves by a `return` of its own stated in
    /// place, and its way out if it dispatches or folds a short-circuit chain.
    fn piece(&mut self, b: usize) -> Option<Piece> {
        if let Some(dispatch) = self.dispatches.get(&b).cloned() {
            return self.dispatching(b, &dispatch);
        }
        if let Some((cond, origin, t, f)) = self
            .short_circuits
            .get(&b)
            .map(|sc| (sc.cond.clone(), sc.origin, sc.t, sc.f))
        {
            let body = self.from.tables.bodies[b].clone();
            let (t, f) = (self.arm_dest(t)?, self.arm_dest(f)?);
            return Some(Piece::new(
                body,
                Term::Cond(t, f),
                Some(HostTerm::Cond(cond, origin)),
            ));
        }
        let from = self.from;
        let body = from.tables.bodies[b].clone();
        let leaf = from.tables.terms[b].clone();
        let own = |x: usize| from.own.get(&(b, x));
        if let Some(HostTerm::Open {
            target,
            origin,
            cases,
            otherwise,
        }) = &leaf
        {
            let mut values = Vec::with_capacity(cases.len());
            for &(value, to) in cases {
                values.push((value, self.arm(to, own(to))?));
            }
            let default = self.leaf(HostTerm::Leave((**otherwise).clone()));
            let table = CaseTable::new(values, Some(default));
            let term = Term::switch(table.targets());
            let leaf = HostTerm::Switch(target.clone(), *origin);
            return Some(Piece {
                cases: Some(table),
                ..Piece::new(body, term, Some(leaf))
            });
        }
        Some(match from.cfg.term(b) {
            Term::Br(x) => match own(x) {
                Some(value) => Piece::new(body, Term::Ret, Some(value.clone())),
                None => Piece::new(body, Term::Br(self.at[x]?), leaf),
            },
            Term::Cond(t, f) => {
                let (t, f) = (self.arm(t, own(t))?, self.arm(f, own(f))?);
                Piece::new(body, Term::Cond(t, f), leaf)
            }
            Term::Switch(_) => return None,
            Term::Ret => Piece::new(body, Term::Ret, leaf),
        })
    }

    /// Block `b` ending in the `switch` it dispatches by. An arm that leaves
    /// the function has a node for its `return`.
    fn dispatching(&mut self, b: usize, dispatch: &Dispatch) -> Option<Piece> {
        let mut values = Vec::new();
        let mut default = None;
        for (i, choice) in dispatch.choices.iter().enumerate() {
            let node = self.arm(choice.way.block, choice.way.leaf)?;
            values.extend(choice.values.iter().map(|&value| (value, node)));
            if dispatch.default == Some(i) {
                default = Some(node);
            }
        }
        let body = self.from.tables.bodies[b].clone();
        let leaf = HostTerm::Switch(dispatch.selector.clone(), dispatch.origin);
        let cases = CaseTable::new(values, default);
        Some(Piece {
            cases: Some(cases.clone()),
            ..Piece::new(body, Term::switch(cases.targets()), Some(leaf))
        })
    }
}

/// The graph to plan: `from` with its dispatches folded and its edge returns
/// given where the edges leave.
///
/// A block that only jumps to the join ends in the `return` itself; an arm of a
/// conditional or a `switch` gets a node that is that `return`. That costs the
/// planner nothing: a leaf with one way in always stands in the arm that enters
/// it, without a `goto`. A join nobody enters any more is gone.
///
/// The graph may have cycles, and blocks besides block 0 where control comes in
/// (landing pads); those stay, and are the view's entries too.
pub fn rewrite(from: Original) -> Result<View, HostDecline> {
    let Original { cfg, own, .. } = from;
    let order = capture_order(cfg, CaptureOrder::Topological);
    let found = find(from, &order);
    let dispatches: BTreeMap<usize, Dispatch<'_>> = found.into_iter().collect();
    let short_circuits = short_circuit::find(from, &order, &dispatches);
    let folded: BTreeSet<usize> = dispatches
        .values()
        .flat_map(|d| d.folded.iter().copied())
        .chain(
            short_circuits
                .values()
                .flat_map(|sc| sc.absorbed.iter().copied()),
        )
        .collect();
    let stays = |&b: &usize| !folded.contains(&b) && is_entered(cfg, own, b);
    let blocks: Vec<usize> = (0..cfg.n()).filter(stays).collect();
    let mut at = vec![None; cfg.n()];
    for (node, &b) in blocks.iter().enumerate() {
        at[b] = Some(node);
    }
    let mut nodes = Rewrite {
        from,
        named: blocks.len(),
        at,
        dispatches,
        short_circuits,
        leaves: Vec::new(),
    };
    let mut pieces = Vec::with_capacity(blocks.len());
    for &b in &blocks {
        pieces.push(nodes.piece(b).ok_or(HostDecline::TableDrift)?);
    }
    let leaves = std::mem::take(&mut nodes.leaves).into_iter();
    pieces.extend(leaves.map(|leaf| Piece::new(Vec::new(), Term::Ret, Some(leaf))));
    let mut terms = Vec::with_capacity(pieces.len());
    let mut tables = HostTables {
        bodies: Vec::with_capacity(pieces.len()),
        terms: Vec::with_capacity(pieces.len()),
        cases: Vec::with_capacity(pieces.len()),
        empty: Vec::with_capacity(pieces.len()),
        can_leave: Vec::with_capacity(pieces.len()),
    };
    for piece in pieces {
        let is_empty = piece.body.is_empty();
        let leavable =
            piece.term == Term::Ret && is_empty && is_pure_return_term(piece.leaf.as_ref());
        terms.push(piece.term);
        tables.empty.push(is_empty);
        tables.can_leave.push(leavable);
        tables.bodies.push(piece.body);
        tables.terms.push(piece.leaf);
        tables.cases.push(piece.cases);
    }
    let entries = cfg.entries().iter().map(|&b| nodes.at[b]);
    let entries: Option<Vec<usize>> = entries.collect();
    let entries = entries.ok_or(HostDecline::TableDrift)?;
    Ok(View {
        blocks,
        cfg: Cfg::whole(terms, entries).map_err(HostDecline::Admission)?,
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
/// and every block is captured after all of its predecessors, but for those
/// that a loop leads back from ([`edges_back`]). (An earlier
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

/// The edges to a block that is still open in a depth-first walk from the
/// entries, block 0 first, which follows the slots in order. Without them no
/// cycle is left, and in a loop with one way in they are the edges back to its
/// head. Also: which blocks the walk from block 0 does not reach.
fn edges_back(cfg: &Cfg) -> (HashSet<(usize, usize)>, Vec<bool>) {
    let mut seen = vec![false; cfg.n()];
    let mut is_open = vec![false; cfg.n()];
    let mut back = HashSet::new();
    let mut is_later = vec![false; cfg.n()];
    for &entry in cfg.entries() {
        if std::mem::replace(&mut seen[entry], true) {
            continue;
        }
        // The way down from the entry: each block with the next slot to follow.
        let mut path = vec![(entry, 0)];
        is_open[entry] = true;
        is_later[entry] = entry != 0;
        while let Some((b, slot)) = path.last_mut() {
            let edge = Edge {
                src: *b,
                slot: *slot,
            };
            *slot += 1;
            match cfg.edge_target(edge) {
                Some(x) if is_open[x] => {
                    back.insert((edge.src, x));
                }
                Some(x) if !seen[x] => {
                    (seen[x], is_open[x]) = (true, true);
                    is_later[x] = entry != 0;
                    path.push((x, 0));
                }
                Some(_) => {}
                None => {
                    is_open[edge.src] = false;
                    path.pop();
                }
            }
        }
    }
    (back, is_later)
}

/// Of the blocks that are ready, those block 0 reaches come before those only a
/// landing pad does; among each, the smallest or largest index first.
pub(super) fn capture_order(cfg: &Cfg, order: CaptureOrder) -> Vec<usize> {
    let n = cfg.n();
    if order == CaptureOrder::AntiTopological {
        return (0..n).rev().collect();
    }
    let (back, is_later) = edges_back(cfg);
    let mut indegree: Vec<usize> = (0..n).map(|b| cfg.pred(b).len()).collect();
    back.iter().for_each(|&(_, head)| indegree[head] -= 1);
    // The position of a ready block among the others.
    let key = |b: usize| match order {
        CaptureOrder::TopologicalLargestFirst => (is_later[b], n - b, b),
        _ => (is_later[b], b, b),
    };
    let mut ready: BTreeSet<_> = (0..n).filter(|&b| indegree[b] == 0).map(key).collect();
    let mut out = Vec::with_capacity(n);
    while let Some((_, _, b)) = ready.pop_first() {
        out.push(b);
        for &s in cfg.succ(b).iter().filter(|&&s| !back.contains(&(b, s))) {
            indegree[s] -= 1;
            if indegree[s] == 0 {
                ready.insert(key(s));
            }
        }
    }
    out
}

/// The blocks besides block 0 that control enters from outside: those the
/// landing pads of the function's exception table start. The unwinder goes there
/// from a call, so no terminator says it; the host's successor lists do.
///
/// A landing pad that starts no block (it lies in another part of the function,
/// or in the middle of a block) is not one.
pub(super) fn landing_pads(host: &impl StructuringHost) -> Vec<usize> {
    let labels = host.lsda_landing_pad_labels();
    if labels.is_empty() {
        return Vec::new();
    }
    let starts_one = |&b: &usize| labels.contains(&block_label(host.block_target_key(b)));
    (1..host.block_count()).filter(starts_one).collect()
}

/// Whether the host gives block `b` no successor but the landing pads its calls
/// may unwind to.
fn has_no_successor(host: &impl StructuringHost, pads: &[usize], b: usize) -> bool {
    let only_pads = |succ: &Vec<usize>| succ.iter().all(|s| pads.contains(s));
    host.successors().get(b).is_some_and(only_pads)
}

/// Whether block `b` ends in a transfer that the function's text stops at: the
/// CFG gives the block no successor, and the host says the target is external or
/// the transfer is an indirect jump (design section 2.7: that statement alone, as
/// a leaf). The builder reads such a jump the same way
/// (`transfer_leaves_function`), and every driver prints it where it ends.
///
/// A conditional branch to an external target keeps its fall-through edge and is
/// not one, nor is a direct jump whose target is merely unresolved. If an
/// indirect jump does land in this function, on blocks nothing else leads to,
/// the graph is refused as unreachable.
pub(super) fn leaves_function(
    host: &impl StructuringHost,
    pads: &[usize],
    b: usize,
    t: &LoweredTerminator,
) -> bool {
    matches!(t, LoweredTerminator::Unsupported { evidence, .. }
        if evidence.failure_family == UnsupportedControlFamily::ExternalTarget
            || evidence.opcode == "BranchInd")
        && has_no_successor(host, pads, b)
}

/// Whether block `b` falls off the end of the function with no successor (for
/// example a trailing runtime or no-return call whose CFG block has no outgoing
/// edge, matching `collapse_driver`). A `Fallthrough(None)` whose block still
/// has successors lost its CFG edge and must be declined.
pub(super) fn falls_off_end(
    host: &impl StructuringHost,
    pads: &[usize],
    b: usize,
    t: &LoweredTerminator,
) -> bool {
    matches!(t, LoweredTerminator::Fallthrough(None)) && has_no_successor(host, pads, b)
}

/// Whether running `stmt` always ends the function by a `Return` in it.
pub(super) fn ends_in_return(stmt: &PreHirStmt) -> bool {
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
    (table.targets().len() >= 2).then_some(table)
}

/// The condition of a `Cond` whose two arms go to the same block.
fn pointless_test<'a>(
    host: &impl StructuringHost,
    b: usize,
    t: &'a LoweredTerminator,
) -> Option<&'a PreHirExpr> {
    let LoweredTerminator::Cond {
        cond,
        true_target,
        false_target,
        ..
    } = t
    else {
        return None;
    };
    let t = host.find_block_index_by_address(*true_target)?;
    let f = match false_target {
        Some(a) => host.find_block_index_by_address(*a)?,
        None => host.fallthrough_index(b)?,
    };
    (t == f).then_some(cond)
}

/// The cases of a jump table the host does not have whole: each successor under
/// its address. `None` unless what the host dispatches on is the jump's target
/// itself (it recovered no index) and every target it names is a successor,
/// none a landing pad.
pub(super) fn open_cases(
    host: &impl StructuringHost,
    pads: &[usize],
    b: usize,
    t: &LoweredTerminator,
) -> Option<Vec<(i64, usize)>> {
    let LoweredTerminator::Switch {
        expr,
        targets,
        proof: Some(proof),
        ..
    } = t
    else {
        return None;
    };
    if proof.normalization.is_some()
        || EmitReadyDecision::from_dispatcher_proof(Some(proof)).emit_ready
        || expr_has_side_effecting_call(expr)
    {
        return None;
    }
    let mut cases = BTreeMap::new();
    for &target in targets {
        let block = host.find_block_index_by_address(target)?;
        let address = host.block_start_address(block) as i64;
        if pads.contains(&block) || *cases.entry(address).or_insert(block) != block {
            return None;
        }
    }
    let mut named: Vec<usize> = cases.values().copied().collect();
    named.sort_unstable();
    let successors = host.successors()[b].iter().copied();
    let mut have: Vec<usize> = successors.filter(|s| !pads.contains(s)).collect();
    have.sort_unstable();
    have.dedup();
    (!named.is_empty() && named == have).then(|| cases.into_iter().collect())
}

/// The host's statement for the jump of block `b` to an address that is none of
/// its cases. Control that takes it leaves the function, so it ends in a
/// `return`, as the host ends a jump that has no successor.
fn jump_elsewhere(
    host: &mut impl StructuringHost,
    b: usize,
    targets: Vec<u64>,
    target: PreHirExpr,
) -> PreHirStmt {
    let evidence = UnsupportedControlEvidence {
        opcode: "BranchInd".into(),
        source_block: Some(host.block_start_address(b)),
        target_expr: None,
        successor_targets: targets,
        failure_family: UnsupportedControlFamily::MissingTargets,
        surface: IndirectControlSurface::BranchInd,
        confidence: 0,
    };
    match host.emit_unsupported_control_surface(evidence, Some(target)) {
        stmt if ends_in_return(&stmt) => stmt,
        PreHirStmt::Expr(call @ PreHirExpr::Call { .. }, origin) => {
            PreHirStmt::Return(Some(call), origin)
        }
        stmt => {
            let end = PreHirStmt::Return(None, Default::default());
            PreHirStmt::Block(vec![stmt, end].into())
        }
    }
}

/// A4 and A5: one abstract terminator per block, or the reason there is none.
pub(super) fn terms_of(
    host: &impl StructuringHost,
    pads: &[usize],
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
                // Both arms to one block is a plain jump (design section
                // 2.7); `capture` keeps what the condition does.
                if t == f {
                    Term::Br(t)
                } else {
                    Term::Cond(t, f)
                }
            }
            LoweredTerminator::Return(..) => Term::Ret,
            t if leaves_function(host, pads, b, t) || falls_off_end(host, pads, b, t) => Term::Ret,
            LoweredTerminator::Switch { .. } => match case_table(host, b, t) {
                Some(table) => Term::switch(table.targets()),
                None => {
                    let cases = open_cases(host, pads, b, t)
                        .ok_or(HostDecline::UnsupportedTerminator(b))?;
                    match cases[..] {
                        [(_, only)] => Term::Br(only),
                        _ => Term::switch(cases.iter().map(|&(_, block)| block)),
                    }
                }
            },
            LoweredTerminator::Fallthrough(None) | LoweredTerminator::Unsupported { .. } => {
                return Err(HostDecline::UnsupportedTerminator(b));
            }
        });
    }
    Ok(terms)
}

/// The host's successor lists must say what the terminators say, but for the
/// edges to the landing pads that a block's calls may unwind to.
pub(super) fn successors_agree(host: &impl StructuringHost, cfg: &Cfg) -> bool {
    let succ = host.successors();
    let pads = &cfg.entries()[1..];
    succ.len() == cfg.n()
        && (0..cfg.n()).all(|b| {
            let said = |s: &usize| cfg.succ(b).contains(s) || !pads.contains(s);
            let mut have: Vec<usize> = succ[b].iter().copied().filter(said).collect();
            have.sort_unstable();
            have.dedup();
            have == cfg.succ(b)
        })
}

/// The opaque table entry of block `b`'s lowered terminator. A branch out of
/// the function gets one only if the host's statement for it ends the path:
/// whatever is printed after a leaf must not run.
pub(super) fn host_term<H: StructuringHost>(
    host: &mut H,
    pads: &[usize],
    b: usize,
    t: &LoweredTerminator,
) -> Option<HostTerm> {
    match t {
        LoweredTerminator::Cond { cond, origin, .. } => Some(HostTerm::Cond(cond.clone(), *origin)),
        LoweredTerminator::Switch {
            expr,
            origin,
            targets,
            ..
        } => match case_table(host, b, t).map_or_else(|| open_cases(host, pads, b, t), |_| None) {
            Some(cases) => Some(HostTerm::Open {
                target: expr.clone(),
                origin: *origin,
                cases,
                otherwise: Box::new(jump_elsewhere(host, b, targets.clone(), expr.clone())),
            }),
            None => Some(HostTerm::Switch(expr.clone(), *origin)),
        },
        LoweredTerminator::Return(e, origin) => Some(HostTerm::Ret(e.clone(), *origin)),
        LoweredTerminator::Fallthrough(None) if falls_off_end(host, pads, b, t) => {
            Some(HostTerm::Ret(None, StmtOrigin::NONE))
        }
        LoweredTerminator::Unsupported {
            evidence,
            target_expr,
        } if leaves_function(host, pads, b, t) => {
            let stmt = host.emit_unsupported_control_surface(evidence.clone(), target_expr.clone());
            ends_in_return(&stmt).then_some(HostTerm::Leave(stmt))
        }
        _ => None,
    }
}

/// Whether `b` is a `return` with more than one way in.
fn is_shared_return(cfg: &Cfg, b: usize) -> bool {
    cfg.term(b) == Term::Ret && cfg.pred(b).len() >= 2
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
        let mut body = host.lower_block_stmts(b)?;
        let t = host.lower_block_terminator(b)?;
        match pointless_test(host, b, &t) {
            // A jump: the test is not asked, but what it calls still happens,
            // after the block's statements.
            Some(cond) => {
                if expr_has_side_effecting_call(cond) {
                    body.push(PreHirStmt::Expr(cond.clone(), Default::default()));
                }
            }
            None => terms[b] = host_term(host, &cfg.entries()[1..], b, &t),
        }
        bodies[b] = Some(body);
        cases[b] = case_table(host, b, &t);
        lowered[b] = Some(t);
        for &join in cfg.succ(b).iter().filter(|&&j| is_shared_return(cfg, j)) {
            if let Some(value) = host.lower_return_join_expr_for_predecessor(b, join)? {
                values.push((b, join, value));
            }
        }
    }
    let bodies: Vec<HostBody> = bodies.into_iter().flatten().collect();
    let can_leave = (0..n)
        .map(|b| cfg.term(b) == Term::Ret && can_leave_node(&bodies[b], terms[b].as_ref()))
        .collect();
    Ok(Capture {
        widths: declared_widths(host, cfg, &bodies, &terms),
        tables: Tables {
            empty: bodies.iter().map(Vec::is_empty).collect(),
            can_leave,
            bodies,
            terms,
            cases,
        },
        computes_only: (0..n).map(|b| host.block_only_computes(b)).collect(),
        lowered: lowered.into_iter().flatten().collect(),
        values,
    })
}

/// How wide the host declares every variable that a block which decides tests,
/// or computes with: a dispatch is made of such blocks only, so [`find`] and
/// [`check_view`](super::check_view::check_view) look up no other name.
fn declared_widths<H: StructuringHost>(
    host: &H,
    cfg: &Cfg,
    bodies: &[HostBody],
    terms: &[Option<HostTerm>],
) -> Widths {
    let mut names = FxHashSet::default();
    for b in (0..cfg.n()).filter(|&b| cfg.term(b).is_decision()) {
        for (name, value) in bodies[b].iter().filter_map(computed) {
            names.insert(name);
            for_each_expr_var_name(value, &mut |name| {
                names.insert(name);
            });
        }
        if let Some(HostTerm::Cond(expr, _) | HostTerm::Switch(expr, _)) = &terms[b] {
            for_each_expr_var_name(expr, &mut |name| {
                names.insert(name);
            });
        }
    }
    let known = |name: &str| {
        let bits = host.variable_bits(name)?;
        Some((name.to_string(), bits))
    };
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
    // A landing pad is entered from calls, which no edge says, so what is read
    // after a block is not known.
    if cfg.entries().len() > 1 {
        return;
    }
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
        let tables = &mut captured.tables;
        tables.bodies[b].truncate(keep.unwrap_or(usize::MAX));
        tables.empty[b] = tables.bodies[b].is_empty();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_prehir::PreHirLValue;

    const FORWARD: [CaptureOrder; 2] = [
        CaptureOrder::Topological,
        CaptureOrder::TopologicalLargestFirst,
    ];

    #[test]
    fn a_loop_is_captured_after_what_enters_it() {
        let terms = vec![Term::Br(2), Term::Ret, Term::Cond(3, 1), Term::Br(2)];
        let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
        assert_eq!(
            FORWARD.map(|o| capture_order(&cfg, o)),
            [vec![0, 2, 1, 3], vec![0, 2, 3, 1]]
        );
        // The loop reaches the first block of the function.
        let terms = vec![Term::Cond(1, 2), Term::Br(0), Term::Ret];
        let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
        assert_eq!(capture_order(&cfg, FORWARD[0]), [0, 1, 2]);
    }

    /// Kahn's algorithm with every edge a way in.
    fn plain_kahn(cfg: &Cfg, order: CaptureOrder) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        loop {
            let is_ready =
                |b: &usize| !out.contains(b) && cfg.pred(*b).iter().all(|p| out.contains(p));
            let mut ready = (0..cfg.n()).filter(is_ready);
            let next = match order {
                CaptureOrder::TopologicalLargestFirst => ready.next_back(),
                _ => ready.next(),
            };
            match next {
                Some(b) => out.push(b),
                None => return out,
            }
        }
    }

    #[test]
    fn the_order_of_a_loop_free_graph_is_plain_kahn() {
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut below = |n: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005);
            state = state.wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) as usize % n
        };
        let mut graphs = 0;
        while graphs < 500 {
            let n = 2 + below(11);
            // What the block at each place is called; the first one is block 0.
            let mut name: Vec<usize> = (0..n).collect();
            (2..n).for_each(|i| name.swap(i, 1 + below(i)));
            let mut terms = vec![Term::Ret; n];
            for at in 0..n - 1 {
                let [x, y] = [0; 2].map(|_| name[at + 1 + below((n - 1 - at).min(4))]);
                terms[name[at]] = match below(6) {
                    0 => Term::Ret,
                    _ if x == y => Term::Br(x),
                    _ => Term::Cond(x, y),
                };
            }
            let Ok(cfg) = Cfg::new(terms) else { continue };
            graphs += 1;
            for order in FORWARD {
                let want = plain_kahn(&cfg, order);
                assert_eq!(want.len(), n);
                assert_eq!(capture_order(&cfg, order), want, "{order:?} {cfg:?}");
            }
        }
    }

    /// A table's block computes `i` and `to` from `x`, and jumps back to itself
    /// or on. `check_view` never sees what is dropped here.
    #[test]
    fn a_jump_target_read_in_the_next_round_is_kept() {
        let var = |name: &str| PreHirExpr::Var(name.into());
        let assign = |name: &str, rhs| PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name.into()),
            rhs,
            origin: StmtOrigin::NONE,
        };
        let terms = vec![Term::Br(1), Term::switch([2, 3]), Term::Br(1), Term::Ret];
        let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
        // How many statements of block 1 stay when it starts with `first` and
        // block 2, the rest of the loop, does `rest`.
        let kept = |first: Option<PreHirStmt>, rest: Vec<PreHirStmt>| {
            let targets = [assign("i", var("x")), assign("to", var("i"))];
            let bodies = vec![
                vec![],
                first.into_iter().chain(targets).collect(),
                rest,
                vec![],
            ];
            let table = CaseTable::new(vec![(0, 2), (1, 3)], None);
            let mut captured = Capture {
                tables: Tables {
                    empty: bodies.iter().map(Vec::is_empty).collect(),
                    can_leave: (0..4).map(|b| b == 3 && bodies[b].is_empty()).collect(),
                    bodies,
                    terms: vec![
                        None,
                        Some(HostTerm::Switch(var("x"), StmtOrigin::NONE)),
                        None,
                        Some(HostTerm::Ret(None, StmtOrigin::NONE)),
                    ],
                    cases: vec![None, Some(table), None, None],
                },
                lowered: Vec::new(),
                computes_only: vec![true; 4],
                widths: Widths::new(),
                values: Vec::new(),
            };
            drop_jump_targets(&mut captured, &cfg, &EdgeReturns::new());
            let left = captured.tables.bodies[1].len();
            assert_eq!(captured.tables.empty[1], left == 0);
            left
        };
        assert_eq!(kept(None, vec![]), 0);
        // By the rest of the loop, and by the block itself.
        assert_eq!(kept(None, vec![assign("y", var("to"))]), 2);
        assert_eq!(kept(None, vec![assign("y", var("i"))]), 1);
        assert_eq!(kept(Some(assign("y", var("to"))), vec![]), 3);
        // Written first, it is another value.
        let one = PreHirExpr::Const(1, fission_midend_core::ir::NirType::Unknown);
        let rewritten = vec![assign("to", one), assign("y", var("to"))];
        assert_eq!(kept(Some(assign("z", var("to"))), rewritten), 0);
    }
}
