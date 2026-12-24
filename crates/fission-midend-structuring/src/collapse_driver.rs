//! Match-fold structuring driver.
//!
//! The loop every reference structurer runs, now expressible because the
//! substrate shrinks: find a foldable region, lower it, fold it into one
//! node, repeat. When nothing matches, concede exactly one edge to a jump and
//! try again. Finish when a single node remains, and its body is the
//! function.
//!
//! # Relationship to the existing driver
//!
//! `sese_driver::build_sese_region_body` scans block indices over a fixed
//! graph, records winners in `active_child_map`, and emits whatever was never
//! claimed as residual blocks with their edges as jumps. Region boundaries
//! come from a SESE tree computed up front. This driver has no index scan, no
//! side table, and no precomputed boundaries: regions are node sets
//! discovered against the current graph.
//!
//! # Safety posture
//!
//! Two deliberate properties, both learned from earlier failures in this
//! work:
//!
//! - **Discovery cannot touch anything.** Shape matching is a pure graph
//!   query ([`crate::collapse_shapes`]); the host is consulted only to lower
//!   a region that has already been chosen. Attempting a rule can therefore
//!   never perturb builder state, which is what forced the earlier recursive
//!   complex-arm work to be reverted.
//! - **All or nothing.** The driver either folds the function to a single
//!   node and returns its body, or returns `None` and leaves the caller to
//!   use the existing path. It never returns a partially structured result,
//!   so there is no half-state for a later stage to misread.
//!
//! # Why the whole fold runs isolated
//!
//! The "discovery cannot touch anything" argument above is **incomplete, and
//! measurement proved it.** Shape matching is pure, but [`lower_shape`] calls
//! `lower_block_stmts` and `lower_block_terminator` to build a region's body
//! *before* the driver knows whether it will commit. When the fold then fails
//! and the driver returns `None`, those lowering side effects have already
//! landed on the host and perturb the existing path that runs next.
//!
//! This was measured, not theorised. With concessions capped at zero -- so
//! every committed body is jump-free and could only reduce the count -- the
//! corpus still moved by +8 gotos with 16 files regressed, and files the
//! driver *declined* changed. That is only possible through leaked lowering.
//!
//! So [`structure_by_match_fold`] runs its entire fold inside
//! [`StructuringHost::lower_isolated`]. Nothing reaches the host unless the
//! graph reduced to a single node, which makes the all-or-nothing property
//! above true of host state and not just of the return value.
//!
//! Gated off by default; see [`match_fold_driver_enabled`].

use crate::collapse_graph::{CollapseGraph, NodeId};
use crate::collapse_shapes::{Shape, ShapeKind, find_shape};
use crate::host::StructuringHost;
use crate::linear_types::LoweredTerminator;
use fission_midend_core::ir::MlilPreviewError;
use fission_midend_prehir::util::{expr_has_side_effecting_call, negate_expr};
use fission_midend_prehir::{PreHirExpr, PreHirStmt};

/// Ceiling on fold/concession rounds, proportional to graph size.
const MAX_ROUNDS_PER_NODE: usize = 8;

/// How many edges the driver may concede to a jump and still commit.
///
/// Zero, deliberately. Folding to a single node is not by itself a win: each
/// concession is a `goto`, so a function that folds only after twenty of them
/// lands worse than the existing driver would. Measured on the corpus with
/// concessions unlimited, the driver removed 40 gotos across 12 functions
/// (five reaching zero) but added 90 across 25 others, for a net loss.
///
/// Requiring a concession-free fold makes the result unconditionally better:
/// the structured body contains no jumps at all, so committing it can only
/// reduce the count. This is the same discipline as angr's
/// `strictly_less_gotos`, expressed as a precondition instead of an
/// after-the-fact comparison -- which matters here because measuring the
/// alternative would mean lowering the function twice.
const MAX_CONCESSIONS: usize = 0;

/// On by default; opt out with `FISSION_MATCH_FOLD=0`.
///
/// Safe to default on only because it no longer runs *first*. It offers a
/// candidate to `try_alternative_structurings`, which keeps the existing
/// structuring unless this one strictly wins on jumps while giving up nothing
/// on `crate::structuring_quality`'s other axes. That is what retires the
/// three failures this driver used to cause -- the empty `if` shell where the
/// existing path folds a short-circuit `&&` among them. They are not fixed;
/// they are simply never chosen.
pub fn match_fold_driver_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        !matches!(
            std::env::var("FISSION_MATCH_FOLD").as_deref(),
            Ok("0" | "false" | "off" | "no")
        )
    })
}

/// Structure a whole function by folding its graph to a single node.
///
/// Returns `None` when the graph could not be reduced to one node, leaving
/// the caller on its existing path with host state untouched -- the fold runs
/// against a fork that is committed only if it succeeds.
pub fn structure_by_match_fold(
    host: &mut impl StructuringHost,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    host.lower_isolated(fold_to_single_node)
}

/// Price a match-fold candidate without committing the identities it mints.
///
/// A successful fold is still only a candidate until the caller's quality
/// comparator admits it. The caller must rerun [`structure_by_match_fold`] for
/// the winner; a body returned here must never be emitted directly.
pub fn preview_match_fold(
    host: &mut impl StructuringHost,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    host.lower_observed(fold_to_single_node)
}

fn fold_to_single_node(
    host: &mut impl StructuringHost,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    let successors: Vec<Vec<usize>> = host.successors().to_vec();
    if successors.is_empty() {
        return Ok(None);
    }
    let mut graph = CollapseGraph::from_cfg(&successors);
    let budget = successors.len().saturating_mul(MAX_ROUNDS_PER_NODE);
    let mut concessions = 0usize;

    let reachable = blocks_reachable_from_entry(&successors);

    for _ in 0..budget {
        if let Some(sole) = graph.sole_live_node() {
            let Some(node) = graph.node(sole) else {
                return Ok(None);
            };
            if !covers_every_reachable_block(node, &reachable) {
                return Ok(None);
            }
            return Ok(node.body.clone().or_else(|| Some(Vec::new())));
        }
        if let Some(shape) = find_shape(&graph) {
            // Check before lowering: a fold that would delete control flow is
            // not worth building a body for.
            let expressible = fold_accounts_for_every_internal_edge(&graph, &shape);
            let lowered = if expressible {
                lower_shape(host, &graph, &shape)?
            } else {
                None
            };
            let Some(body) = lowered else {
                // The shape is graph-legal but not expressible yet. Concede an
                // edge so the next round sees a different graph rather than
                // rediscovering the same unlowerable region forever.
                concessions += 1;
                if concessions > MAX_CONCESSIONS || !concede_one_edge(&mut graph, Some(&shape)) {
                    return Ok(None);
                }
                continue;
            };
            if graph.collapse(&shape.members, shape.entry, body).is_err() {
                return Ok(None);
            }
            continue;
        }
        concessions += 1;
        if concessions > MAX_CONCESSIONS || !concede_one_edge(&mut graph, None) {
            return Ok(None);
        }
    }
    Ok(None)
}

/// The edges a shape's emitted body actually accounts for.
///
/// `None` when the member list does not match the kind, which is itself a
/// reason to decline.
fn expected_internal_edges(shape: &Shape) -> Option<Vec<(NodeId, NodeId)>> {
    Some(match (shape.kind, &shape.members[..]) {
        (ShapeKind::Sequence, &[n, s]) => vec![(n, s)],
        (ShapeKind::IfThen | ShapeKind::IfNoExit, &[n, clause]) => vec![(n, clause)],
        (ShapeKind::IfThenElse, &[n, t, e]) => vec![(n, t), (n, e)],
        (ShapeKind::WhileDo, &[n, inner]) => vec![(n, inner), (inner, n)],
        (ShapeKind::DoWhile, &[n, cond]) => vec![(n, cond), (cond, n)],
        (ShapeKind::SelfLoop, &[n]) => vec![(n, n)],
        (ShapeKind::InfLoop, &[n]) => vec![(n, n)],
        // A ring's internal edges depend on which members are vestibules, so
        // they are derived from the graph in
        // `fold_accounts_for_every_internal_edge` instead.
        (ShapeKind::RingLoop, _) => return None,
        (ShapeKind::InfLoop, &[n, s]) => vec![(n, s), (s, n)],
        _ => return None,
    })
}

/// Whether folding `shape` would delete control flow its body does not
/// express.
///
/// **The obligation node coverage cannot express.** [`CollapseGraph::collapse`]
/// detaches every edge internal to the region, on the assumption that the
/// emitted body says what those edges said. Any internal edge the shape does
/// not account for is therefore silently deleted -- and an acyclic shape
/// matched over a region containing a back edge deletes the loop.
///
/// That is exactly what happened: `for_simple_fn` folded with all five of its
/// blocks present and correctly owned, and came back as a straight line whose
/// loop had become `if (0 < 10) { return 0; }`. Every block survived; the
/// cycle did not. Checking membership alone reports that fold as sound, which
/// is why this check exists separately.
pub(crate) fn fold_accounts_for_every_internal_edge(graph: &CollapseGraph, shape: &Shape) -> bool {
    let expected = match shape.kind {
        ShapeKind::RingLoop => ring_internal_edges(graph, shape),
        _ => expected_internal_edges(shape),
    };
    let Some(mut expected) = expected else {
        return false;
    };
    let set: crate::HashSet<NodeId> = shape.members.iter().copied().collect();
    let mut actual: Vec<(NodeId, NodeId)> = Vec::new();
    for &m in &shape.members {
        for &s in graph.successors(m) {
            if set.contains(&s) {
                actual.push((m, s));
            }
        }
    }
    actual.sort_unstable();
    actual.dedup();
    expected.sort_unstable();
    expected.dedup();
    actual == expected
}

/// The edges a `RingLoop`'s emitted body accounts for: each step round the
/// ring, and each member's edge into the vestibule it leaves through.
///
/// Derived from the graph rather than from the member list, because the list
/// carries the ring and its vestibules together and only the graph says which
/// is which.
fn ring_internal_edges(graph: &CollapseGraph, shape: &Shape) -> Option<Vec<(NodeId, NodeId)>> {
    let follow = shape.follow?;
    let mut edges = Vec::new();
    let mut current = shape.entry;
    let mut seen = vec![shape.entry];
    loop {
        let onward: Vec<NodeId> = graph
            .successors(current)
            .iter()
            .copied()
            .filter(|&s| {
                s != follow
                    && !crate::collapse_shapes::ring_exit_vestibule(graph, s, follow)
                    && !crate::collapse_shapes::ring_terminal_exit(graph, s, follow)
            })
            .collect();
        let [next] = onward[..] else {
            return None;
        };
        edges.push((current, next));
        for &s in graph.successors(current) {
            if s != follow && s != next {
                edges.push((current, s));
            }
        }
        if next == shape.entry {
            break;
        }
        if seen.contains(&next) {
            return None;
        }
        seen.push(next);
        current = next;
        if seen.len() > shape.members.len() {
            return None;
        }
    }
    Some(edges)
}

/// Blocks reachable from the function entry, which is always block 0.
pub(crate) fn blocks_reachable_from_entry(successors: &[Vec<usize>]) -> Vec<usize> {
    let mut seen = vec![false; successors.len()];
    let mut stack = vec![0usize];
    seen[0] = true;
    let mut out = Vec::new();
    while let Some(b) = stack.pop() {
        out.push(b);
        for &s in &successors[b] {
            if let Some(flag) = seen.get_mut(s) {
                if !*flag {
                    *flag = true;
                    stack.push(s);
                }
            }
        }
    }
    out
}

/// Whether the folded node still stands for the whole function.
///
/// **The obligation the goto metric cannot express.** Folding to one node with
/// no conceded edges bounds how many jumps the body contains; it says nothing
/// about whether the body still contains the function. Those are independent,
/// and the cheapest way to score a perfect zero is to lose a region: a
/// `for` loop came back as `return 0;` -- init, test, and body gone, not a
/// jump anywhere in it -- and every goto-density check called that an
/// improvement.
///
/// So the surviving node must be entered at the function entry and own every
/// block reachable from it. `BlockOwnership` is merged through every collapse
/// precisely so this is answerable at the end.
///
/// Unreachable blocks are excluded deliberately: they contribute no behaviour,
/// and requiring them would decline folds that are entirely correct.
pub(crate) fn covers_every_reachable_block(
    node: &crate::collapse_graph::CollapseNode,
    reachable: &[usize],
) -> bool {
    node.entry_block == 0 && reachable.iter().all(|&b| node.members.contains(b))
}

/// Drop one edge so the next round faces a different graph.
///
/// Prefers an edge out of the region that just failed, then any back edge
/// (the classic unstructured jump), then any edge at all. Returns `false`
/// when there is nothing left to concede, which ends the loop.
fn concede_one_edge(graph: &mut CollapseGraph, failed: Option<&Shape>) -> bool {
    if let Some(shape) = failed {
        for &m in &shape.members {
            let outs: Vec<NodeId> = graph.successors(m).to_vec();
            for s in outs {
                if !shape.members.contains(&s) && graph.virtualize_edge(m, s) {
                    return true;
                }
            }
        }
    }
    // A back edge -- an edge to a node that already reaches its source -- is
    // the least damaging thing to express as a jump.
    let live: Vec<NodeId> = graph.live_nodes().collect();
    for &u in &live {
        let outs: Vec<NodeId> = graph.successors(u).to_vec();
        for v in outs {
            if v <= u && graph.virtualize_edge(u, v) {
                return true;
            }
        }
    }
    for &u in &live {
        let outs: Vec<NodeId> = graph.successors(u).to_vec();
        if let Some(&v) = outs.first() {
            if graph.virtualize_edge(u, v) {
                return true;
            }
        }
    }
    false
}

/// Give every edge into a return join a `return` of the value that edge
/// carries, as a copy of the join of its own.
///
/// A merged `ret` block is lowered once, and on x86-64 its own `return`
/// names whatever value its block-local lowering finds -- right for some
/// predecessors and not others (the join moves a register the predecessors
/// set differently, or restores callee-saved registers over it). The builder
/// owns the per-edge answer, [`StructuringHost::lower_return_join_expr_for_predecessor`],
/// which the linear and SESE paths use on every edge into such a block. A
/// driver that folds the graph instead must ask the same question, or a
/// jump to, a fold through, or a copy of the join returns the wrong value on
/// every other way in.
///
/// Runs on the graph as built, while every node is still one block, so a
/// predecessor node is exactly the block whose edge it is. Only a join whose
/// statements are register moves -- assignments to variables, with no call
/// that could have an effect -- is rewritten: those are what the per-edge
/// value replaces. A predecessor the builder has no answer for keeps the
/// shared join. Returns how many edges were given their own `return`.
pub(crate) fn split_return_joins(
    host: &mut impl StructuringHost,
    graph: &mut CollapseGraph,
) -> Result<usize, MlilPreviewError> {
    let joins: Vec<NodeId> = graph
        .live_nodes()
        .filter(|&n| graph.successors(n).is_empty() && graph.predecessors(n).len() >= 2)
        .collect();
    let mut given = 0usize;
    for join in joins {
        let Some(node) = graph.node(join) else {
            continue;
        };
        if node.body.is_some() {
            continue;
        }
        let join_block = node.entry_block;
        let Some(generic) = node_statements(host, graph, join)? else {
            continue;
        };
        if !is_register_move_return(&generic) {
            continue;
        }
        let preds: Vec<NodeId> = graph.predecessors(join).to_vec();
        let mut own: Vec<(NodeId, PreHirExpr)> = Vec::new();
        for &pred in &preds {
            let Some(pred_node) = graph.node(pred) else {
                continue;
            };
            if pred_node.body.is_some() {
                continue;
            }
            let pred_block = pred_node.entry_block;
            if let Some(value) =
                host.lower_return_join_expr_for_predecessor(pred_block, join_block)?
            {
                own.push((pred, value));
            }
        }
        if own.is_empty() {
            continue;
        }
        // The join keeps one way in. When every way in has its own value it
        // keeps the first, rewritten too; otherwise it keeps the ways in the
        // builder has no answer for, unchanged.
        let keep = (own.len() == preds.len()).then(|| own.remove(0));
        for (pred, value) in own {
            if graph
                .split_exit_for(
                    join,
                    pred,
                    vec![PreHirStmt::Return(Some(value), Default::default())],
                )
                .is_some()
            {
                given += 1;
            }
        }
        if let Some((_, value)) = keep {
            graph.set_body(
                join,
                vec![PreHirStmt::Return(Some(value), Default::default())],
            );
            graph.set_governing_block(join, None);
            given += 1;
        }
    }
    Ok(given)
}

/// Whether `body` is register moves followed by its `return`.
fn is_register_move_return(body: &[PreHirStmt]) -> bool {
    matches!(body.split_last(), Some((PreHirStmt::Return(_, _), rest)) if is_register_moves(rest))
}

/// Whether `body` is assignments to variables, none making a call that
/// could have an effect.
pub(crate) fn is_register_moves(body: &[PreHirStmt]) -> bool {
    body.iter().all(|stmt| {
        matches!(
            stmt,
            PreHirStmt::Assign {
                lhs: fission_midend_prehir::PreHirLValue::Var(_),
                rhs, .. } if !expr_has_side_effecting_call(rhs)
        )
    })
}

/// Statements a node contributes, including the `return` a terminal block
/// ends with.
///
/// A node's *outgoing* control flow is carried by graph edges, and the shape
/// that claimed the node is what expresses them, so a branch or jump
/// terminator contributes no statement here. A `return` is the exception: no
/// edge carries it, so leaving it out silently changes what the function
/// does. It did -- a function whose body folded cleanly came back with its
/// trailing `return r0` gone and its return type degraded to `undefined`,
/// while the goto count looked like it had improved.
///
/// Anything else a terminal block can end with is control flow this driver
/// cannot place, so the region is declined rather than emitted without it.
///
/// `None` means "not expressible", propagated by every caller.
pub(crate) fn node_statements(
    host: &mut impl StructuringHost,
    graph: &CollapseGraph,
    id: NodeId,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    let Some(node) = graph.node(id) else {
        return Ok(Some(Vec::new()));
    };
    if let Some(body) = &node.body {
        return Ok(Some(body.clone()));
    }
    let block = node.entry_block;
    if host
        .fas_virtual_edges()
        .iter()
        .any(|&(from, to)| from == block && !host.successors()[block].contains(&to))
    {
        return Ok(None);
    }
    let terminal = host.successors()[block].is_empty();
    let mut stmts = host.lower_block_stmts(block)?;
    match host.lower_block_terminator(block)? {
        // No edge carries a return, so it has to become a statement here.
        LoweredTerminator::Return(expr, _) if terminal => {
            stmts.push(PreHirStmt::Return(expr, Default::default()))
        }
        // Running off the end of the function places nothing; an internal
        // fallthrough target on a successor-less block lost its CFG edge and
        // must not be dropped silently.
        LoweredTerminator::Fallthrough(None) if terminal => {}
        LoweredTerminator::Fallthrough(Some(target))
            if terminal && host.find_block_index_by_address(target).is_none() => {}
        // Outgoing control flow: the graph edge expresses it and the shape
        // that claimed this node places it. A branch is re-derived by
        // `condition_towards` at the shape that owns the condition.
        LoweredTerminator::Fallthrough(_)
        | LoweredTerminator::Goto(_)
        | LoweredTerminator::Cond { .. }
            if !terminal => {}
        // An unresolved transfer out of a terminal block is still
        // expressible: the linear path emits it as a residual
        // unsupported-control statement, and emitting the same thing here
        // keeps the transfer rather than dropping it. This was the single
        // largest remaining refusal -- 18 of the 19 `IfNoExit` regions the
        // DREAM driver could not fold ended in a clause exactly like this.
        LoweredTerminator::Unsupported {
            evidence,
            target_expr,
        } if terminal => {
            stmts.push(host.emit_unsupported_control_surface(evidence, target_expr));
        }
        // A switch dispatch, or a jump whose target left the graph: control
        // flow this driver has no way to place. Decline rather than drop it.
        _ => return Ok(None),
    }
    Ok(Some(stmts))
}

/// Whether `id` is the node entered at `address`.
fn node_is_at(
    graph: &CollapseGraph,
    host: &impl StructuringHost,
    id: NodeId,
    address: u64,
) -> bool {
    graph
        .node(id)
        .is_some_and(|n| host.block_target_key(n.entry_block) == address)
}

/// The entry's branch condition, oriented so it is true when control goes to
/// `taken`. `None` when the entry does not end in a two-way branch, or the
/// targets cannot be matched to the nodes.
pub(crate) fn condition_towards(
    host: &mut impl StructuringHost,
    graph: &CollapseGraph,
    entry: NodeId,
    taken: NodeId,
    other: NodeId,
) -> Result<
    Option<(
        fission_midend_prehir::PreHirExpr,
        fission_midend_core::ir::StmtOrigin,
    )>,
    MlilPreviewError,
> {
    let Some(node) = graph.node(entry) else {
        return Ok(None);
    };
    // A leaf is governed by its own terminator; a folded region only by the
    // one its body left unexpressed (see `CollapseNode::governing_block`).
    // Anything else has no decision left to recover.
    let Some(governing) = node.governing_block else {
        return Ok(None);
    };
    let LoweredTerminator::Cond {
        cond,
        true_target,
        false_target,
        origin,
    } = host.lower_block_terminator(governing)?
    else {
        return Ok(None);
    };
    let Some(false_target) = false_target else {
        return Ok(None);
    };
    if node_is_at(graph, host, taken, true_target) && node_is_at(graph, host, other, false_target) {
        return Ok(Some((cond, origin)));
    }
    if node_is_at(graph, host, taken, false_target) && node_is_at(graph, host, other, true_target) {
        return Ok(Some((negate_expr(cond), origin)));
    }
    Ok(None)
}

/// Build the statements a matched region becomes.
///
/// `None` means the region is graph-legal but not expressible as this shape
/// with the information available -- the driver then concedes an edge rather
/// than forcing it.
pub(crate) fn lower_shape(
    host: &mut impl StructuringHost,
    graph: &CollapseGraph,
    shape: &Shape,
) -> Result<Option<Vec<PreHirStmt>>, MlilPreviewError> {
    match shape.kind {
        ShapeKind::Sequence => {
            let [n, s] = shape.members[..] else {
                return Ok(None);
            };
            let (Some(mut body), Some(tail)) = (
                node_statements(host, graph, n)?,
                node_statements(host, graph, s)?,
            ) else {
                return Ok(None);
            };
            body.extend(tail);
            Ok(Some(body))
        }
        ShapeKind::IfThen | ShapeKind::IfNoExit => {
            let [n, clause] = shape.members[..] else {
                return Ok(None);
            };
            let Some(other) = shape.follow else {
                return Ok(None);
            };
            let Some((cond, origin)) = condition_towards(host, graph, n, clause, other)? else {
                return Ok(None);
            };
            let (Some(mut body), Some(then_body)) = (
                node_statements(host, graph, n)?,
                node_statements(host, graph, clause)?,
            ) else {
                return Ok(None);
            };
            body.push(PreHirStmt::If {
                origin,
                cond,
                then_body: std::rc::Rc::new(then_body),
                else_body: std::rc::Rc::new(Vec::new()),
            });
            Ok(Some(body))
        }
        ShapeKind::IfThenElse => {
            let [n, t, e] = shape.members[..] else {
                return Ok(None);
            };
            let Some((cond, origin)) = condition_towards(host, graph, n, t, e)? else {
                return Ok(None);
            };
            let (Some(mut body), Some(then_body), Some(else_body)) = (
                node_statements(host, graph, n)?,
                node_statements(host, graph, t)?,
                node_statements(host, graph, e)?,
            ) else {
                return Ok(None);
            };
            body.push(PreHirStmt::If {
                origin,
                cond,
                then_body: std::rc::Rc::new(then_body),
                else_body: std::rc::Rc::new(else_body),
            });
            Ok(Some(body))
        }
        ShapeKind::WhileDo => {
            let [n, inner] = shape.members[..] else {
                return Ok(None);
            };
            let Some(exit) = shape.follow else {
                return Ok(None);
            };
            let Some((cond, origin)) = condition_towards(host, graph, n, inner, exit)? else {
                return Ok(None);
            };
            let (Some(test_stmts), Some(body)) = (
                node_statements(host, graph, n)?,
                node_statements(host, graph, inner)?,
            ) else {
                return Ok(None);
            };
            if test_stmts.is_empty() {
                return Ok(Some(vec![PreHirStmt::While {
                    origin,
                    cond,
                    body: std::rc::Rc::new(body),
                }]));
            }
            if let Some(mut rotated) =
                rotate_while_test_to_preheader_latch(&test_stmts, cond.clone(), body.clone())
            {
                // The rotated `while` tests the same branch.
                if let Some(test) = rotated.last_mut() {
                    test.fill_origin(origin);
                }
                return Ok(Some(rotated));
            }
            // The test block computes something every iteration, so it belongs
            // *inside* the loop, ahead of the test -- which a `while (cond)`
            // header cannot express, because the header runs before the body.
            // `while (true) { S; if (!cond) break; B; }` puts each part where
            // it actually runs.
            //
            // Declining this instead was the second largest reason the DREAM
            // driver could not reduce a graph, on 25 of the 106 functions it
            // refused for a surviving cycle. Real loop tests compute their
            // comparison, so "the test block contributes nothing" is the
            // uncommon case, not the common one.
            let mut loop_body = test_stmts;
            loop_body.push(PreHirStmt::If {
                origin,
                cond: negate_expr(cond),
                then_body: std::rc::Rc::new(vec![PreHirStmt::Break]),
                else_body: std::rc::Rc::new(Vec::new()),
            });
            loop_body.extend(body);
            Ok(Some(vec![PreHirStmt::While {
                origin: Default::default(),
                cond: crate::reaching_conditions::always(),
                body: std::rc::Rc::new(loop_body),
            }]))
        }
        ShapeKind::DoWhile => {
            let [n, cond_node] = shape.members[..] else {
                return Ok(None);
            };
            let Some(exit) = shape.follow else {
                return Ok(None);
            };
            let Some((cond, origin)) = condition_towards(host, graph, cond_node, n, exit)? else {
                return Ok(None);
            };
            let (Some(mut body), Some(tail)) = (
                node_statements(host, graph, n)?,
                node_statements(host, graph, cond_node)?,
            ) else {
                return Ok(None);
            };
            body.extend(tail);
            Ok(Some(vec![PreHirStmt::DoWhile {
                origin,
                body: std::rc::Rc::new(body),
                cond,
            }]))
        }
        ShapeKind::RingLoop => {
            let Some(follow) = shape.follow else {
                return Ok(None);
            };
            // Re-derive the ring from the graph: members carry the ring in
            // order followed by the vestibules, and lowering needs to know
            // which is which.
            let mut ring: Vec<NodeId> = vec![shape.entry];
            let mut current = shape.entry;
            loop {
                let onward: Vec<NodeId> = graph
                    .successors(current)
                    .iter()
                    .copied()
                    .filter(|&s| {
                        s != follow
                            && !crate::collapse_shapes::ring_exit_vestibule(graph, s, follow)
                            && !crate::collapse_shapes::ring_terminal_exit(graph, s, follow)
                    })
                    .collect();
                let [next] = onward[..] else {
                    return Ok(None);
                };
                if next == shape.entry {
                    break;
                }
                if ring.contains(&next) {
                    return Ok(None);
                }
                ring.push(next);
                current = next;
                if ring.len() > shape.members.len() {
                    return Ok(None);
                }
            }

            let mut loop_body = Vec::new();
            for (i, &m) in ring.iter().enumerate() {
                let Some(stmts) = node_statements(host, graph, m)? else {
                    return Ok(None);
                };
                loop_body.extend(stmts);
                let next = ring[(i + 1) % ring.len()];
                // Where this member goes when it does not go round again.
                let exit = graph
                    .successors(m)
                    .iter()
                    .copied()
                    .find(|&s| s != next)
                    .filter(|&s| {
                        s == follow
                            || crate::collapse_shapes::ring_exit_vestibule(graph, s, follow)
                            || crate::collapse_shapes::ring_terminal_exit(graph, s, follow)
                    });
                let Some(exit) = exit else {
                    continue;
                };
                let Some((cond, origin)) = condition_towards(host, graph, m, exit, next)? else {
                    return Ok(None);
                };
                // A vestibule runs on the way out, inside the loop, before the
                // break -- it belongs to the exit, not to the code after.
                let terminal_exit = crate::collapse_shapes::ring_terminal_exit(graph, exit, follow);
                let mut taken = if exit == follow {
                    Vec::new()
                } else {
                    match node_statements(host, graph, exit)? {
                        Some(stmts) => stmts,
                        None => return Ok(None),
                    }
                };
                taken.push(PreHirStmt::Break);
                loop_body.push(PreHirStmt::If {
                    origin,
                    cond,
                    then_body: std::rc::Rc::new(taken),
                    else_body: std::rc::Rc::new(Vec::new()),
                });
            }
            Ok(Some(vec![PreHirStmt::While {
                origin: Default::default(),
                cond: crate::reaching_conditions::always(),
                body: std::rc::Rc::new(loop_body),
            }]))
        }
        ShapeKind::InfLoop => {
            let mut body = Vec::new();
            for &m in &shape.members {
                let Some(stmts) = node_statements(host, graph, m)? else {
                    return Ok(None);
                };
                body.extend(stmts);
            }
            Ok(Some(vec![PreHirStmt::While {
                origin: Default::default(),
                cond: crate::reaching_conditions::always(),
                body: std::rc::Rc::new(body),
            }]))
        }
        ShapeKind::SelfLoop => {
            // A block that branches to itself runs its statements and then
            // decides whether to go round again -- which is `do { } while`,
            // with the test already in the right place. This was previously
            // declined outright, and it was the single largest reason the
            // DREAM driver could not reduce a graph: 36 of the 106 functions
            // it refused for a surviving cycle got stuck here.
            let [n] = shape.members[..] else {
                return Ok(None);
            };
            let Some(exit) = shape.follow else {
                return Ok(None);
            };
            // `condition_towards` declines a node that already carries a body,
            // so a region that loops back to itself after folding stays
            // refused -- its test lives inside the body and cannot be lifted
            // out.
            let Some((cond, origin)) = condition_towards(host, graph, n, n, exit)? else {
                return Ok(None);
            };
            let Some(body) = node_statements(host, graph, n)? else {
                return Ok(None);
            };
            Ok(Some(vec![PreHirStmt::DoWhile {
                origin,
                body: std::rc::Rc::new(body),
                cond,
            }]))
        }
    }
}

/// Express a top-test node without an artificial infinite loop.
///
/// In the graph, `test; cond` runs before the first body iteration and after
/// every normal path through the body. Rotating it to
/// `test; while (cond) { body; test; }` has exactly that schedule. A
/// loop-scoped `continue` would skip the appended test, so those bodies retain
/// the explicit guard representation. Continues inside nested loops target the
/// nested loop and are irrelevant.
fn rotate_while_test_to_preheader_latch(
    test_stmts: &[PreHirStmt],
    cond: PreHirExpr,
    mut body: Vec<PreHirStmt>,
) -> Option<Vec<PreHirStmt>> {
    if test_stmts.is_empty()
        || !test_stmts
            .iter()
            .all(|stmt| matches!(stmt, PreHirStmt::Assign { .. } | PreHirStmt::Expr(_, _)))
        || !test_stmts
            .iter()
            .any(test_stmt_requires_scheduled_evaluation)
        || contains_current_loop_continue(&body)
    {
        return None;
    }
    body.extend(test_stmts.iter().cloned());
    let mut out = test_stmts.to_vec();
    out.push(PreHirStmt::While {
        origin: Default::default(),
        cond,
        body: std::rc::Rc::new(body),
    });
    Some(out)
}

fn test_stmt_requires_scheduled_evaluation(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            !matches!(lhs, fission_midend_prehir::PreHirLValue::Var(_))
                || expr_observes_runtime_state(rhs)
        }
        PreHirStmt::Expr(expr, _) => expr_observes_runtime_state(expr),
        _ => false,
    }
}

/// Pure arithmetic and flag scaffolding can be folded into the loop condition
/// by the existing cleanup. Calls and memory observations cannot: their place
/// in the iteration schedule must remain explicit.
fn expr_observes_runtime_state(expr: &PreHirExpr) -> bool {
    if expr_has_side_effecting_call(expr) {
        return true;
    }
    match expr {
        PreHirExpr::Load { .. }
        | PreHirExpr::Index { .. }
        | PreHirExpr::FieldAccess { .. }
        | PreHirExpr::AggregateCopy { .. } => true,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => {
            expr_observes_runtime_state(expr)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_observes_runtime_state(lhs) || expr_observes_runtime_state(rhs)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_observes_runtime_state(cond)
                || expr_observes_runtime_state(then_expr)
                || expr_observes_runtime_state(else_expr)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(expr_observes_runtime_state),
        PreHirExpr::PtrOffset { base, .. } => expr_observes_runtime_state(base),
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

fn contains_current_loop_continue(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::Continue => true,
        PreHirStmt::Block(body) => contains_current_loop_continue(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_current_loop_continue(then_body) || contains_current_loop_continue(else_body),
        PreHirStmt::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|case| contains_current_loop_continue(&case.body))
                || contains_current_loop_continue(default)
        }
        PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. } => false,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_gate_is_on_unless_explicitly_disabled() {
        if std::env::var_os("FISSION_MATCH_FOLD").is_none() {
            assert!(match_fold_driver_enabled());
        }
    }

    #[test]
    fn while_test_preheader_latch_rotates_ordered_linear_statements() {
        let first_test = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: fission_midend_prehir::PreHirLValue::Var("item".to_string()),
            rhs: PreHirExpr::Call {
                origin: None,
                target: "next_item".to_string(),
                args: Vec::new(),
                ty: fission_midend_core::ir::NirType::Unknown,
            },
        };
        let second_test = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: fission_midend_prehir::PreHirLValue::Var("ready".to_string()),
            rhs: PreHirExpr::Var("item".to_string()),
        };
        let cond = PreHirExpr::Var("item".to_string());
        let body_stmt =
            PreHirStmt::Expr(PreHirExpr::Var("consume".to_string()), Default::default());
        let tests = vec![first_test, second_test];

        let rotated =
            rotate_while_test_to_preheader_latch(&tests, cond.clone(), vec![body_stmt.clone()])
                .expect("a linear test sequence is rotatable");
        assert_eq!(&rotated[..tests.len()], tests.as_slice());
        assert!(matches!(
            rotated.last(),
            Some(PreHirStmt::While { cond: actual_cond, body, .. })
                if actual_cond == &cond
                    && body.as_slice()[0] == body_stmt
                    && &body.as_slice()[1..] == tests.as_slice()
        ));
    }

    #[test]
    fn while_test_preheader_latch_rejects_control_and_current_loop_continue() {
        let cond = PreHirExpr::Var("keep_going".to_string());
        assert!(
            rotate_while_test_to_preheader_latch(&[PreHirStmt::Continue], cond.clone(), Vec::new())
                .is_none()
        );
        assert!(
            rotate_while_test_to_preheader_latch(
                &[PreHirStmt::Expr(
                    PreHirExpr::Var("test".to_string()),
                    Default::default()
                )],
                cond,
                vec![PreHirStmt::Continue],
            )
            .is_none()
        );
        let pure_test = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: fission_midend_prehir::PreHirLValue::Var("value".to_string()),
            rhs: PreHirExpr::Binary {
                op: fission_midend_prehir::PreHirBinaryOp::Ne,
                lhs: Box::new(PreHirExpr::Var("value".to_string())),
                rhs: Box::new(PreHirExpr::Const(
                    0,
                    fission_midend_core::ir::NirType::Unknown,
                )),
                ty: fission_midend_core::ir::NirType::Bool,
            },
        };
        assert!(
            rotate_while_test_to_preheader_latch(
                &[pure_test],
                PreHirExpr::Var("value".to_string()),
                Vec::new(),
            )
            .is_none()
        );
    }

    #[test]
    fn a_back_edge_inside_an_acyclic_shape_is_not_foldable() {
        // 0 -> 1 -> 0. Read as a Sequence, folding {0,1} would detach 1 -> 0
        // and the loop would be gone -- with every block still present, which
        // is why membership coverage cannot catch this.
        let g = CollapseGraph::from_cfg(&[vec![1], vec![0]]);
        let seq = Shape {
            kind: ShapeKind::Sequence,
            entry: 0,
            members: vec![0, 1],
            follow: None,
        };
        assert!(
            !fold_accounts_for_every_internal_edge(&g, &seq),
            "a sequence does not express a back edge"
        );
        // The same two nodes as a loop do account for both edges.
        let loop_shape = Shape {
            kind: ShapeKind::WhileDo,
            entry: 0,
            members: vec![0, 1],
            follow: None,
        };
        assert!(fold_accounts_for_every_internal_edge(&g, &loop_shape));
    }

    #[test]
    fn an_extra_internal_edge_blocks_the_fold() {
        // 0 -> {1,2}, 1 -> 2: an if/then whose clause also reaches the follow
        // *inside* the region. IfThen expresses only 0 -> 1, so folding
        // {0,1,2} as one would drop two edges.
        let g = CollapseGraph::from_cfg(&[vec![1, 2], vec![2], vec![]]);
        let shape = Shape {
            kind: ShapeKind::IfThen,
            entry: 0,
            members: vec![0, 1, 2],
            follow: None,
        };
        assert!(!fold_accounts_for_every_internal_edge(&g, &shape));
    }

    #[test]
    fn a_plain_if_then_accounts_for_its_only_internal_edge() {
        let g = CollapseGraph::from_cfg(&[vec![1, 2], vec![2], vec![]]);
        let shape = Shape {
            kind: ShapeKind::IfThen,
            entry: 0,
            members: vec![0, 1],
            follow: Some(2),
        };
        assert!(fold_accounts_for_every_internal_edge(&g, &shape));
    }

    #[test]
    fn conceding_prefers_a_back_edge_then_gives_up() {
        // 0 -> 1 -> 0: the only edges are the pair, so two concessions strip
        // the graph and the third reports nothing left.
        let mut g = CollapseGraph::from_cfg(&[vec![1], vec![0]]);
        assert!(concede_one_edge(&mut g, None));
        assert!(concede_one_edge(&mut g, None));
        assert!(!concede_one_edge(&mut g, None), "nothing left to concede");
        assert_eq!(g.live_count(), 2, "concessions never fold the graph");
    }

    #[test]
    fn conceding_targets_the_failed_region_first() {
        // 0 -> {1,2}; the failed region is {0,1}, so its edge out to 2 goes
        // before anything else is touched.
        let mut g = CollapseGraph::from_cfg(&[vec![1, 2], vec![2], vec![]]);
        let failed = Shape {
            kind: ShapeKind::IfThen,
            entry: 0,
            members: vec![0, 1],
            follow: Some(2),
        };
        assert!(concede_one_edge(&mut g, Some(&failed)));
        assert!(
            !g.successors(0).contains(&2) || !g.successors(1).contains(&2),
            "an edge leaving the failed region was conceded"
        );
    }
}
