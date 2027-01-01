//! Short-circuit condition folding in the FCS View (design §2.5, NB-07).
//!
//! Runs after [`dispatch::find`](super::dispatch::find) so comparison chains
//! that become a `switch` are never broken up, and before edge-return leaves
//! are materialized as nodes.
//!
//! Two `Cond` nodes `a` and `b` are merged when `a` branches to `b` on one arm,
//! `b` is a non-entry, non-dispatched block with an empty body and `a` as its
//! sole predecessor, and `b` shares `a`'s other arm destination (either the
//! same block or an equal pure `own` return). The loop is strictly iterative
//! so deep chains cannot overflow the stack.

use std::collections::{BTreeMap, BTreeSet};

use fission_midend_core::ir::{NirType, StmtOrigin};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, negate_expr};

use super::cfg::Term;
use super::dispatch::{Dispatch, Original};
use super::view::{EdgeReturns, HostTerm, is_pure_return_term};

/// Maximum number of original `Cond` tests combined into one folded condition.
const MAX_SHORT_CIRCUIT_TERMS: usize = 64;

/// Where an edge ends before own-return leaf nodes exist in the view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dest<'a> {
    Block(usize),
    Own(&'a HostTerm),
}

pub(super) fn edge_dest<'a>(own: &'a EdgeReturns, src: usize, to: usize) -> Dest<'a> {
    match own.get(&(src, to)) {
        Some(leaf) => Dest::Own(leaf),
        None => Dest::Block(to),
    }
}

/// Whether two edge destinations can be merged by short-circuit folding.
/// Own-return leaves match only when they carry equal pure (call-free) returns.
pub(super) fn same_dest(a: Dest<'_>, b: Dest<'_>) -> bool {
    match (a, b) {
        (Dest::Block(x), Dest::Block(y)) => x == y,
        (Dest::Own(x), Dest::Own(y)) => x == y && is_pure_return_term(Some(x)),
        _ => false,
    }
}

pub(super) struct FoldedCond<'a> {
    pub cond: PreHirExpr,
    pub origin: StmtOrigin,
    pub t: Dest<'a>,
    pub f: Dest<'a>,
    pub absorbed: BTreeSet<usize>,
    terms: usize,
}

fn live_predecessors(
    from: Original<'_>,
    dispatches: &BTreeMap<usize, Dispatch<'_>>,
) -> Vec<BTreeSet<usize>> {
    let n = from.cfg.n();
    let dispatch_folded: BTreeSet<usize> = dispatches
        .values()
        .flat_map(|d| d.folded.iter().copied())
        .collect();
    let mut preds = vec![BTreeSet::new(); n];
    for u in 0..n {
        if dispatch_folded.contains(&u) {
            continue;
        }
        if let Some(d) = dispatches.get(&u) {
            for choice in &d.choices {
                if choice.way.leaf.is_none() {
                    preds[choice.way.block].insert(u);
                }
            }
        } else if let Some(HostTerm::Open { cases, .. }) = &from.tables.terms[u] {
            for &(_, to) in cases {
                if !from.own.contains_key(&(u, to)) {
                    preds[to].insert(u);
                }
            }
        } else {
            for to in from.cfg.term(u).targets() {
                if !from.own.contains_key(&(u, to)) {
                    preds[to].insert(u);
                }
            }
        }
    }
    preds
}

enum MergeKind<'a> {
    And {
        negate_rhs: bool,
        new_t: Dest<'a>,
        new_f: Dest<'a>,
    },
    Or {
        negate_rhs: bool,
        new_t: Dest<'a>,
        new_f: Dest<'a>,
    },
}

fn match_merge<'a>(
    a_t: Dest<'a>,
    a_f: Dest<'a>,
    b_t: Dest<'a>,
    b_f: Dest<'a>,
    via_true: bool,
) -> Option<MergeKind<'a>> {
    if via_true {
        if same_dest(b_f, a_f) && b_t != a_f {
            Some(MergeKind::And {
                negate_rhs: false,
                new_t: b_t,
                new_f: a_f,
            })
        } else if same_dest(b_t, a_f) && b_f != a_f {
            Some(MergeKind::And {
                negate_rhs: true,
                new_t: b_f,
                new_f: a_f,
            })
        } else {
            None
        }
    } else if same_dest(b_t, a_t) && a_t != b_f {
        Some(MergeKind::Or {
            negate_rhs: false,
            new_t: a_t,
            new_f: b_f,
        })
    } else if same_dest(b_f, a_t) && a_t != b_t {
        Some(MergeKind::Or {
            negate_rhs: true,
            new_t: a_t,
            new_f: b_t,
        })
    } else {
        None
    }
}

fn update_preds(
    preds: &mut [BTreeSet<usize>],
    a: usize,
    b: usize,
    old_a: (Dest<'_>, Dest<'_>),
    old_b: (Dest<'_>, Dest<'_>),
    new_a: (Dest<'_>, Dest<'_>),
) {
    for dest in [old_a.0, old_a.1] {
        if let Dest::Block(to) = dest {
            preds[to].remove(&a);
        }
    }
    for dest in [old_b.0, old_b.1] {
        if let Dest::Block(to) = dest {
            preds[to].remove(&b);
        }
    }
    for dest in [new_a.0, new_a.1] {
        if let Dest::Block(to) = dest {
            preds[to].insert(a);
        }
    }
}

/// Find short-circuit `&&` / `||` folds over `from`, leaving every dispatch
/// root and dispatch-folded block untouched.
pub(super) fn find<'a>(
    from: Original<'a>,
    order: &[usize],
    dispatches: &BTreeMap<usize, Dispatch<'a>>,
) -> BTreeMap<usize, FoldedCond<'a>> {
    let n = from.cfg.n();
    let mut locked = vec![false; n];
    for (&root, dispatch) in dispatches {
        locked[root] = true;
        for &folded in &dispatch.folded {
            locked[folded] = true;
        }
    }
    let mut is_entry = vec![false; n];
    for &entry in from.cfg.entries() {
        is_entry[entry] = true;
    }

    let mut conds: BTreeMap<usize, FoldedCond<'a>> = BTreeMap::new();
    for b in 0..n {
        if locked[b] {
            continue;
        }
        if let (Term::Cond(t, f), Some(HostTerm::Cond(expr, origin))) =
            (from.cfg.term(b), &from.tables.terms[b])
        {
            conds.insert(
                b,
                FoldedCond {
                    cond: expr.clone(),
                    origin: *origin,
                    t: edge_dest(from.own, b, t),
                    f: edge_dest(from.own, b, f),
                    absorbed: BTreeSet::new(),
                    terms: 1,
                },
            );
        }
    }

    let mut preds = live_predecessors(from, dispatches);
    let can_absorb =
        |a: usize, b: usize, conds: &BTreeMap<usize, FoldedCond<'a>>, preds: &[BTreeSet<usize>]| {
            a != b
                && !is_entry[b]
                && !locked[b]
                && from.tables.bodies[b].is_empty()
                && preds[b].len() == 1
                && preds[b].contains(&a)
                && conds
                    .get(&a)
                    .zip(conds.get(&b))
                    .is_some_and(|(ca, cb)| ca.terms + cb.terms <= MAX_SHORT_CIRCUIT_TERMS)
        };

    let mut changed = true;
    while changed {
        changed = false;
        for &a in order.iter().rev() {
            while let Some((a_t, a_f)) = conds.get(&a).map(|ca| (ca.t, ca.f)) {
                if a_t == a_f {
                    break;
                }
                let candidate = match (a_t, a_f) {
                    (Dest::Block(b), _)
                        if can_absorb(a, b, &conds, &preds)
                            && match_merge(a_t, a_f, conds[&b].t, conds[&b].f, true).is_some() =>
                    {
                        Some((b, true))
                    }
                    (_, Dest::Block(b))
                        if can_absorb(a, b, &conds, &preds)
                            && match_merge(a_t, a_f, conds[&b].t, conds[&b].f, false).is_some() =>
                    {
                        Some((b, false))
                    }
                    _ => None,
                };
                let Some((b, via_true)) = candidate else {
                    break;
                };
                let fb = conds.remove(&b).expect("candidate is active");
                let Some(merge) = match_merge(a_t, a_f, fb.t, fb.f, via_true) else {
                    conds.insert(b, fb);
                    break;
                };
                let (op, negate_rhs, new_t, new_f) = match merge {
                    MergeKind::And {
                        negate_rhs,
                        new_t,
                        new_f,
                    } => (PreHirBinaryOp::LogicalAnd, negate_rhs, new_t, new_f),
                    MergeKind::Or {
                        negate_rhs,
                        new_t,
                        new_f,
                    } => (PreHirBinaryOp::LogicalOr, negate_rhs, new_t, new_f),
                };
                let rhs = if negate_rhs {
                    negate_expr(fb.cond)
                } else {
                    fb.cond
                };
                update_preds(&mut preds, a, b, (a_t, a_f), (fb.t, fb.f), (new_t, new_f));
                let fa = conds.get_mut(&a).expect("root is active");
                let lhs = std::mem::replace(&mut fa.cond, PreHirExpr::Const(0, NirType::Bool));
                fa.cond = PreHirExpr::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    ty: NirType::Bool,
                };
                fa.t = new_t;
                fa.f = new_f;
                fa.terms += fb.terms;
                fa.absorbed.insert(b);
                fa.absorbed.extend(fb.absorbed);
                changed = true;
            }
        }
    }

    conds.retain(|_, fc| !fc.absorbed.is_empty());
    conds
}
