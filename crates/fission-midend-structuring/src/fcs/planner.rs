//! The one-pass planner (`docs/proposals/2026-12-25-fcs-linear-planner.md`,
//! section 2), so far for graphs without loops.
//!
//! Code nests as the dominator tree does. A block whose only way in is a branch
//! of `D` stands inside that branch; a *join*, which has several, stands behind
//! `D`'s statement in the same list. So every block that jumps to a join stands
//! in or under the list that holds it, and its label is in scope. What is left
//! to choose is the order of several joins and which arm of an `if` to nest.
//! There is no search and no budget.
//!
//! The joins are ordered bottom-up ([`Shape::new`]), and the text is laid out
//! top-down ([`Planner::list`]). Both ask which edges leave the text of a block
//! at its very end. The last thing in a block's text is its last join, or each
//! of its arms if it has no join, so those blocks form a forest, and an edge
//! leaves the text of `s` at its end iff its source is under `s` there.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::rc::Rc;

use super::cert::{Arm, Edge, Exit, Region};
use super::cfg::{Cfg, Decline, Term};
use crate::cfg_analysis::ImmDomTree;

/// Lists nested deeper than this are not made for a block that can have a label.
pub const MAX_DEPTH: usize = 64;

/// One certificate for `cfg`, always.
///
/// Nodes `0..named` are host blocks and can have a label (`View::blocks.len()`).
/// The others must be leaves with one way in; none is ever jumped to.
/// `Err(Decline::Cyclic)` unless `cfg.is_loop_free()`.
pub fn plan(cfg: &Cfg, named: usize) -> Result<Rc<Region>, Decline> {
    if !cfg.is_loop_free() {
        return Err(Decline::Cyclic);
    }
    debug_assert!(
        (named..cfg.n()).all(|b| cfg.succ(b).is_empty() && is_arm(cfg, b)),
        "a node without a label is a leaf with one way in"
    );
    let shape = Shape::new(cfg);
    let planner = Planner { cfg, named, shape };
    Ok(in_a_row(planner.list(0, None, 0)))
}

/// The regions of `items` in a row; one alone is itself.
fn in_a_row(mut items: Vec<Rc<Region>>) -> Rc<Region> {
    match items.len() {
        1 => items.remove(0),
        _ => Rc::new(Region::Sequence(items)),
    }
}

/// Whether `b` has one way in, which is then a branch of its dominator.
fn is_arm(cfg: &Cfg, b: usize) -> bool {
    cfg.pred(b).len() == 1
}

// ---- bottom-up: the order of the joins -------------------------------------

/// A forest that grows by linking roots, asked for the root over a block.
struct Roots(Vec<usize>);

impl Roots {
    fn of(&mut self, mut b: usize) -> usize {
        while self.0[b] != b {
            self.0[b] = self.0[self.0[b]];
            b = self.0[b];
        }
        b
    }
}

/// What is known of each block before any text is laid out.
struct Shape {
    /// The joins the block dominates immediately, in the order of the text.
    joins: Vec<Vec<usize>>,
    /// How many blocks the block dominates, itself included.
    size: Vec<usize>,
    ends: Ends,
}

impl Shape {
    fn new(cfg: &Cfg) -> Shape {
        let n = cfg.n();
        let lists = |of: fn(&Cfg, usize) -> &[usize]| -> Vec<Vec<usize>> {
            (0..n).map(|b| of(cfg, b).to_vec()).collect()
        };
        let tree = ImmDomTree::from_entry(0, &lists(Cfg::succ), &lists(Cfg::pred));
        let rpo = cfg.rpo();
        let mut joins = vec![Vec::new(); n];
        for &b in &rpo {
            if let Some(d) = tree.immediate_dominator(b)
                && !is_arm(cfg, b)
            {
                joins[d].push(b);
            }
        }

        let mut size = vec![1; n];
        let mut order = JoinOrder::new(cfg, &rpo);
        // A block stands before what it dominates.
        for &d in rpo.iter().rev() {
            if !joins[d].is_empty() {
                joins[d] = order.sorted(d, &joins[d]);
            }
            let targets = cfg.term(d).targets();
            let arms: Vec<usize> = targets.into_iter().filter(|&t| is_arm(cfg, t)).collect();
            size[d] += (arms.iter().chain(&joins[d]))
                .map(|&b| size[b])
                .sum::<usize>();
            order.finish(d, &arms, &joins[d]);
        }
        let ends = Ends::new(cfg, &rpo, &order);
        Shape { joins, size, ends }
    }
}

/// Orders the joins of one block after another, dominated blocks first.
struct JoinOrder<'a> {
    cfg: &'a Cfg,
    /// The position in reverse postorder.
    rank: Vec<usize>,
    /// The finished blocks under the immediate dominator that took them in: the
    /// root over a block is the child of the current block that dominates it.
    within: Roots,
    /// The same for what ends a text: the root over a block is the outermost
    /// text that ends where the block's does.
    ending: Roots,
    /// The links of `ending` as they were made.
    ends_in: Vec<Option<usize>>,
    /// Whether the block has no join, so that its own edges leave its text at
    /// the end.
    is_last: Vec<bool>,
    /// How many edges leave the block's text at its end.
    tail: Vec<usize>,
    /// Of a join not placed yet: the edges into it from joins not placed yet,
    /// and those from the text just in front.
    waits: Vec<usize>,
    falling: Vec<usize>,
    /// Of a join: the joins its edges lead to, once per edge, all of them and
    /// those that leave its text at the end.
    leads_to: Vec<Vec<usize>>,
    falls_into: Vec<Vec<usize>>,
}

impl JoinOrder<'_> {
    fn new<'a>(cfg: &'a Cfg, rpo: &[usize]) -> JoinOrder<'a> {
        let n = cfg.n();
        let mut rank = vec![0; n];
        for (at, &b) in rpo.iter().enumerate() {
            rank[b] = at;
        }
        JoinOrder {
            cfg,
            rank,
            within: Roots((0..n).collect()),
            ending: Roots((0..n).collect()),
            ends_in: vec![None; n],
            is_last: vec![false; n],
            tail: vec![0; n],
            waits: vec![0; n],
            falling: vec![0; n],
            leads_to: vec![Vec::new(); n],
            falls_into: vec![Vec::new(); n],
        }
    }

    /// Read every edge into the `joins` of `d`; the joins fallen into from `d`
    /// itself and from its arms. Such an edge comes from `d` or from under one
    /// of its children.
    fn read_edges(&mut self, d: usize, joins: &[usize]) -> Vec<usize> {
        let cfg = self.cfg;
        let mut fallen = Vec::new();
        for &j in joins {
            for &from in cfg.pred(j) {
                let child = self.within.of(from);
                let falls = from == d || (self.is_last[from] && self.ending.of(from) == child);
                if child != d && !is_arm(cfg, child) {
                    self.waits[j] += 1;
                    self.leads_to[child].push(j);
                    if falls {
                        self.falls_into[child].push(j);
                    }
                } else if falls {
                    fallen.push(j);
                }
            }
        }
        fallen
    }

    /// The `joins` of `d` in the order of the text. One waits for every other
    /// that leads to it. Of those that wait for none, the one most edges fall
    /// into comes next; if none is fallen into, one that nothing leaves at the
    /// end; then the first in reverse postorder.
    fn sorted(&mut self, d: usize, joins: &[usize]) -> Vec<usize> {
        let mut fallen = self.read_edges(d, joins);
        // Those that nothing leaves at the end, and the others.
        let mut ready = [BTreeSet::new(), BTreeSet::new()];
        for &j in joins.iter().filter(|&&j| self.waits[j] == 0) {
            ready[usize::from(self.tail[j] > 0)].insert((self.rank[j], j));
        }
        let mut sorted = Vec::with_capacity(joins.len());
        while sorted.len() < joins.len() {
            for &j in &fallen {
                self.falling[j] += 1;
            }
            let free = fallen.iter().copied().filter(|&j| self.waits[j] == 0);
            let most = free.max_by_key(|&j| {
                let ends = self.tail[j] == 0;
                (self.falling[j], ends, Reverse(self.rank[j]))
            });
            for &j in &fallen {
                self.falling[j] = 0;
            }
            let any = || ready.iter().find_map(|set| set.first()).map(|&(_, j)| j);
            let Some(j) = most.or_else(any) else {
                unreachable!("without a cycle some join waits for none");
            };
            ready[usize::from(self.tail[j] > 0)].remove(&(self.rank[j], j));
            sorted.push(j);
            for to in std::mem::take(&mut self.leads_to[j]) {
                self.waits[to] -= 1;
                if self.waits[to] == 0 {
                    ready[usize::from(self.tail[to] > 0)].insert((self.rank[to], to));
                }
            }
            fallen = std::mem::take(&mut self.falls_into[j]);
        }
        sorted
    }

    /// `d` takes in its children: its arms and its ordered `joins`.
    fn finish(&mut self, d: usize, arms: &[usize], joins: &[usize]) {
        for &child in arms.iter().chain(joins) {
            self.within.0[child] = d;
        }
        let last = match joins.last() {
            Some(last) => std::slice::from_ref(last),
            None => {
                self.is_last[d] = true;
                self.tail[d] = self.cfg.succ(d).len() - arms.len();
                arms
            }
        };
        for &child in last {
            self.ending.0[child] = d;
            self.ends_in[child] = Some(d);
            self.tail[d] += self.tail[child];
        }
    }
}

/// Which edges leave the text of a block at its end.
struct Ends {
    /// The blocks numbered so that those under one block in the forest follow it
    /// directly: its number, and the first number past them.
    under: Vec<(usize, usize)>,
    /// For each block the numbers, ascending, of the blocks that lead to it from
    /// the end of their own text.
    into: Vec<Vec<usize>>,
}

impl Ends {
    /// Every block is finished in `order`. In `rpo` it comes after the block whose
    /// text it ends.
    fn new(cfg: &Cfg, rpo: &[usize], order: &JoinOrder) -> Ends {
        let n = cfg.n();
        let mut count = vec![1; n];
        for &b in rpo.iter().rev() {
            if let Some(parent) = order.ends_in[b] {
                count[parent] += count[b];
            }
        }
        let mut under = vec![(0, 0); n];
        let mut by_number = vec![0; n];
        let mut free = vec![0; n];
        let mut free_root = 0;
        for &b in rpo {
            let next = match order.ends_in[b] {
                Some(parent) => &mut free[parent],
                None => &mut free_root,
            };
            let number = *next;
            *next += count[b];
            free[b] = number + 1;
            under[b] = (number, number + count[b]);
            by_number[number] = b;
        }
        let mut into = vec![Vec::new(); n];
        for (number, &b) in by_number.iter().enumerate() {
            if order.is_last[b] {
                cfg.succ(b).iter().for_each(|&to| into[to].push(number));
            }
        }
        Ends { under, into }
    }

    /// Whether an edge to `to` leaves the text of `b` at its end.
    fn lead_to(&self, b: usize, to: usize) -> bool {
        let (first, past) = self.under[b];
        let from = &self.into[to];
        let at = from.partition_point(|&number| number < first);
        from.get(at).is_some_and(|&number| number < past)
    }
}

// ---- top-down: the text ----------------------------------------------------

struct Planner<'a> {
    cfg: &'a Cfg,
    named: usize,
    shape: Shape,
}

impl Planner<'_> {
    /// The text of `start` and all it dominates, in a list with `depth` lists
    /// around it. `next` is the block behind that text.
    fn list(&self, start: usize, next: Option<usize>, depth: usize) -> Vec<Rc<Region>> {
        let mut regions = Vec::new();
        let mut work = vec![(start, next)];
        while let Some((d, next)) = work.pop() {
            let nests = self.nested(d, next, depth);
            let items = self.behind(d, &nests);
            let after = items.first().copied().or(next);
            regions.push(Rc::new(self.region(d, &nests, after, depth)));
            let mut next = next;
            for item in items.into_iter().rev() {
                work.push((item, next));
                next = Some(item);
            }
        }
        regions
    }

    /// For each target of `d`, whether it is nested in `d`'s statement.
    fn nested(&self, d: usize, next: Option<usize>, depth: usize) -> Nests {
        let term = self.cfg.term(d);
        let lifted = match term {
            Term::Cond(t, f) => self.lifted(d, (t, f), next),
            _ => None,
        };
        let is_nested = |&s: &usize| {
            let has_room = depth < MAX_DEPTH || s >= self.named;
            term.is_decision() && is_arm(self.cfg, s) && Some(s) != lifted && has_room
        };
        let targets = term.targets();
        let nested = targets.iter().map(is_nested).collect();
        Nests {
            targets,
            nested,
            lifted,
        }
    }

    /// The arm of an `if` that stands behind it instead: one whose sibling does
    /// not go on to what follows both, so that no `goto` has to step over it.
    fn lifted(&self, d: usize, (t, f): (usize, usize), next: Option<usize>) -> Option<usize> {
        let first = self.shape.joins[d].first().copied().or(next);
        let falls = |s| match is_arm(self.cfg, s) {
            true => first.is_some_and(|to| self.shape.ends.lead_to(s, to)),
            false => Some(s) == first,
        };
        let may_lift = |s, sibling| is_arm(self.cfg, s) && !falls(sibling);
        match (may_lift(t, f), may_lift(f, t)) {
            (true, true) if self.shape.size[f] > self.shape.size[t] => Some(f),
            (true, _) => Some(t),
            (false, true) => Some(f),
            (false, false) => None,
        }
    }

    /// The blocks whose texts follow `d`'s statement: a lifted arm, the arms
    /// that are nested nowhere, the joins.
    fn behind(&self, d: usize, nests: &Nests) -> Vec<usize> {
        let slots = nests.targets.iter().zip(&nests.nested);
        let left =
            slots.filter(|&(&s, nested)| is_arm(self.cfg, s) && !nested && Some(s) != nests.lifted);
        let items = nests.lifted.into_iter().chain(left.map(|(&s, _)| s));
        items.chain(self.shape.joins[d].iter().copied()).collect()
    }

    /// `d` alone with what is nested in it. `after` is the block behind it.
    fn region(&self, d: usize, nests: &Nests, after: Option<usize>, depth: usize) -> Region {
        let exit = |slot: usize| {
            let edge = Edge {
                src: d,
                slot: slot as u32,
            };
            match Some(nests.targets[slot]) == after {
                true => Exit::Fallthrough(edge),
                false => Exit::Goto(edge),
            }
        };
        let arm = |slot: usize| match nests.nested[slot] {
            true => Arm::Nested(in_a_row(self.list(nests.targets[slot], after, depth + 1))),
            false => Arm::Transfer(exit(slot)),
        };
        match self.cfg.term(d) {
            Term::Br(_) => Region::Basic {
                block: d,
                exit: exit(0),
            },
            Term::Cond(..) => Region::Conditional {
                block: d,
                t: arm(0),
                f: arm(1),
            },
            Term::Switch(targets) => Region::Switch {
                block: d,
                arms: (0..targets.len()).map(arm).collect(),
            },
            Term::Ret => Region::Return(d),
        }
    }
}

/// What becomes of the targets of one block.
struct Nests {
    /// In slot order.
    targets: Vec<usize>,
    nested: Vec<bool>,
    lifted: Option<usize>,
}
