//! The one-pass planner (`docs/proposals/2026-12-25-fcs-linear-planner.md`,
//! section 2), for any graph.
//!
//! Code nests as the dominator tree does. A block whose only way in is a branch
//! of `D` stands inside that branch; a *join*, which has several, stands behind
//! `D`'s statement in the same list. So every block that jumps to a join stands
//! in or under the list that holds it, and its label is in scope. What is left
//! to choose is the order of several joins and which arm of an `if` to nest.
//! There is no search and no budget.
//!
//! A loop is one item of its list ([`loops`]). What it holds stands in its body,
//! where the head comes next, and what it has moved behind itself are its joins,
//! which follow it in the same list.
//!
//! An edge is *backward* if it does not lead on in reverse postorder. A cycle
//! with several entries needs no rule of its own: its entries are joins, and the
//! edge back is a `goto`.
//!
//! A function can be entered at more blocks than one (section 2.7, landing
//! pads). A node without text stands above all entries, so a block that several
//! of them lead to has no dominator: it is a join of the top level, and stands
//! behind block 0's text. Each further entry's text is a region of its own.
//!
//! The joins are ordered bottom-up ([`Shape::new`]), and the text is laid out
//! top-down ([`Planner::list`]). Both ask which edges leave an item at its very
//! end. The last thing in a block's text is its last join, or each of its arms
//! if it has no join, so the items form a forest, and an edge leaves the text of
//! `s` at its end iff its source is under `s` there. A loop is left at its end by
//! its last join, or by a `break` if it has none.

mod loops;

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::rc::Rc;

use super::cert::{After, Arm, Edge, Exit, LoopForm, Region};
use super::cfg::{Cfg, Decline, Term};
use crate::cfg_analysis::ImmDomTree;
use loops::Loops;

/// Lists nested deeper than this are not made for a block that can have a label,
/// nor for the body of a loop.
pub const MAX_DEPTH: usize = 64;

/// What the planner has to know of the nodes besides the graph.
#[derive(Clone, Copy)]
pub struct Nodes<'a> {
    /// Nodes `0..named` are host blocks and can have a label. The others must be
    /// leaves with one way in; none is ever jumped to.
    pub named: usize,
    /// `Tables::empty`: which bodies print nothing.
    pub empty: &'a [bool],
    /// `Tables::can_leave`: which empty pure `Ret` blocks may be copied by `Leave`.
    pub can_leave: &'a [bool],
}

/// One certificate for `cfg`, any graph whose one entry is block 0.
/// `Err(Decline::BadEntry)` for several entries; nothing else fails.
pub fn plan(cfg: &Cfg, nodes: Nodes<'_>) -> Result<Rc<Region>, Decline> {
    plan_within(cfg, nodes, MAX_DEPTH)
}

/// [`plan`] with another limit than [`MAX_DEPTH`], so that a test can reach it on
/// a small graph.
pub fn plan_within(cfg: &Cfg, nodes: Nodes<'_>, max_depth: usize) -> Result<Rc<Region>, Decline> {
    if cfg.entries().len() != 1 {
        return Err(Decline::BadEntry);
    }
    Ok(laid_out(cfg, nodes, max_depth).remove(0))
}

/// A certificate for any graph: one region for each of its entries, in their
/// order. The first one also holds what several entries lead to.
pub fn plan_entries(cfg: &Cfg, nodes: Nodes<'_>) -> Vec<Rc<Region>> {
    laid_out(cfg, nodes, MAX_DEPTH)
}

fn laid_out(cfg: &Cfg, nodes: Nodes<'_>, max_depth: usize) -> Vec<Rc<Region>> {
    debug_assert!(
        (nodes.named..cfg.n()).all(|b| cfg.succ(b).is_empty() && cfg.pred(b).len() == 1),
        "a node without a label is a leaf with one way in"
    );
    let graph = Graph::new(cfg, nodes.named, max_depth);
    let loops = Loops::new(&graph);
    let shape = Shape::new(&graph, &loops, nodes.can_leave);
    let mut entered_directly = vec![false; cfg.n()];
    for &entry in cfg.entries() {
        entered_directly[entry] = true;
    }
    let mut planner = Planner {
        graph: &graph,
        loops: &loops,
        shape: &shape,
        empty: nodes.empty,
        can_leave: nodes.can_leave,
        entered_directly,
        is_unmade: vec![false; cfg.n()],
        open: Vec::new(),
    };
    // Block 0's text, then the joins that have no dominator, each falling into
    // the next where it leads there.
    let mut first = Vec::new();
    let top: Vec<usize> = std::iter::once(0)
        .chain(shape.top.iter().copied())
        .collect();
    for (at, &b) in top.iter().enumerate() {
        let next = top.get(at + 1).copied();
        let place = Place {
            next,
            ..Place::default()
        };
        first.extend(planner.list(Item::Whole(b), place));
    }
    let mut regions = vec![in_a_row(first)];
    for &entry in &cfg.entries()[1..] {
        regions.push(in_a_row(planner.list(Item::Whole(entry), Place::default())));
    }
    regions
}

/// The regions of `items` in a row; one alone is itself.
fn in_a_row(mut items: Vec<Rc<Region>>) -> Rc<Region> {
    match items.len() {
        1 => items.remove(0),
        _ => Rc::new(Region::Sequence(items)),
    }
}

// ---- the graph and its dominator tree --------------------------------------

struct Graph<'a> {
    cfg: &'a Cfg,
    /// Nodes from here on have no label.
    named: usize,
    /// [`MAX_DEPTH`], but for tests.
    max_depth: usize,
    /// Reverse postorder, and the position of each block in it.
    rpo: Vec<usize>,
    rank: Vec<usize>,
    /// The immediate dominator, and the blocks it is that of.
    parent: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    /// The numbers of the blocks in the dominator tree.
    spans: Vec<(usize, usize)>,
    /// The ways into the block, without the edges of its own loop. If there is
    /// one, it is a branch of the block's dominator.
    ways: Vec<usize>,
}

impl Graph<'_> {
    fn new(cfg: &Cfg, named: usize, max_depth: usize) -> Graph<'_> {
        let n = cfg.n();
        let lists = |of: fn(&Cfg, usize) -> &[usize]| -> Vec<Vec<usize>> {
            (0..n).map(|b| of(cfg, b).to_vec()).collect()
        };
        let (mut succ, mut pred) = (lists(Cfg::succ), lists(Cfg::pred));
        // With several entries, a node above all of them: a block that several
        // lead to is dominated by it alone, and so has no parent.
        let root = match cfg.entries() {
            [_] => 0,
            entries => {
                succ.push(entries.to_vec());
                pred.push(Vec::new());
                entries.iter().for_each(|&b| pred[b].push(n));
                n
            }
        };
        let tree = ImmDomTree::from_entry(root, &succ, &pred);
        let above = |b| tree.immediate_dominator(b).filter(|&d| d < n);
        let parent: Vec<_> = (0..n).map(above).collect();
        let rpo = cfg.rpo();
        let mut rank = vec![0; n];
        let mut children = vec![Vec::new(); n];
        for (at, &b) in rpo.iter().enumerate() {
            rank[b] = at;
            if let Some(d) = parent[b] {
                children[d].push(b);
            }
        }
        let mut graph = Graph {
            cfg,
            named,
            max_depth,
            spans: spans(&rpo, &parent),
            rpo,
            rank,
            parent,
            children,
            ways: Vec::new(),
        };
        let enters = |b: usize| {
            let into = cfg.pred(b).iter();
            into.filter(|&&p| !graph.dominates(b, p)).count()
        };
        graph.ways = (0..n).map(enters).collect();
        graph
    }

    /// Whether every path to `b` passes `d`.
    fn dominates(&self, d: usize, b: usize) -> bool {
        contains(&self.spans, d, b)
    }

    fn is_switch(&self, b: usize) -> bool {
        matches!(self.cfg.term(b), Term::Switch(_))
    }

    fn is_backward(&self, from: usize, to: usize) -> bool {
        self.rank[from] >= self.rank[to]
    }
}

/// The nodes of a forest numbered so that those under one node follow it
/// directly: the number of each, and the first number past those under it. In
/// `order` a node comes after its parent; one that is not there has no number.
fn spans(order: &[usize], parent: &[Option<usize>]) -> Vec<(usize, usize)> {
    let mut count = vec![1; parent.len()];
    for &x in order.iter().rev() {
        if let Some(p) = parent[x] {
            count[p] += count[x];
        }
    }
    let mut spans = vec![(0, 0); parent.len()];
    let mut free = vec![0; parent.len()];
    let mut free_root = 0;
    for &x in order {
        let next = match parent[x] {
            Some(p) => &mut free[p],
            None => &mut free_root,
        };
        let number = *next;
        *next += count[x];
        free[x] = number + 1;
        spans[x] = (number, number + count[x]);
    }
    spans
}

/// Whether `x` is `over` or under it.
fn contains(spans: &[(usize, usize)], over: usize, x: usize) -> bool {
    (spans[over].0..spans[over].1).contains(&spans[x].0)
}

/// A forest that grows by linking roots, asked for the root over a node.
struct Roots(Vec<usize>);

impl Roots {
    fn of(&mut self, mut x: usize) -> usize {
        while self.0[x] != x {
            self.0[x] = self.0[self.0[x]];
            x = self.0[x];
        }
        x
    }
}

// ---- bottom-up: the order of the joins -------------------------------------

/// What stands innermost around each block in the text, as far as a `break` can
/// tell: a loop, or a `switch` or nothing (`None`).
struct Around<'a> {
    graph: &'a Graph<'a>,
    loops: &'a Loops,
    /// Around the block's item, and around the block itself, which for a head is
    /// its own loop.
    item: Vec<Option<usize>>,
    block: Vec<Option<usize>>,
}

impl<'a> Around<'a> {
    fn new(graph: &'a Graph<'a>, loops: &'a Loops) -> Around<'a> {
        let n = graph.cfg.n();
        let (mut item, mut block) = (vec![None; n], vec![None; n]);
        for &b in &graph.rpo {
            item[b] = match (loops.moved_by[b], graph.parent[b]) {
                (Some(h), _) => item[h],
                (None, Some(d)) if graph.is_switch(d) && graph.ways[b] == 1 => None,
                (None, Some(d)) => block[d],
                (None, None) => None,
            };
            block[b] = match loops.is_head[b] {
                true => Some(b),
                false => item[b],
            };
        }
        Around {
            graph,
            loops,
            item,
            block,
        }
    }

    /// The loops that a `break` for the edge leaves, from the inside: `to` is the
    /// follow of each, and no `switch` stands between two of them. More than
    /// [`MAX_DEPTH`] do not all become loops, so those further out are left out.
    fn left_by(&self, from: usize, to: usize) -> impl Iterator<Item = usize> + '_ {
        let innermost = self.block[from].filter(|_| !self.graph.is_switch(from));
        let loops = std::iter::successors(innermost, |&h| self.item[h]);
        let left = loops.take_while(move |&h| self.loops.follow[h] == Some(to));
        left.take(self.graph.max_depth)
    }
}

/// What is known of each block before any text is laid out.
struct Shape {
    /// The joins the block dominates immediately, in the order of the text,
    /// without what a loop has moved.
    joins: Vec<Vec<usize>>,
    /// Of a head: the joins of its loop, in the order of the text.
    behind: Vec<Vec<usize>>,
    /// How many blocks the block's item holds, with all that follows from it.
    size: Vec<usize>,
    ends: Ends,
    /// The joins that no block dominates, in the order of the text.
    top: Vec<usize>,
}

impl Shape {
    fn new(graph: &Graph, loops: &Loops, can_leave: &[bool]) -> Shape {
        let n = graph.cfg.n();
        let mut joins = vec![Vec::new(); n];
        let mut behind = vec![Vec::new(); n];
        let mut size = vec![1; n];
        let mut order = JoinOrder::new(graph, loops, can_leave);
        // A block stands before what it dominates.
        for &d in graph.rpo.iter().rev() {
            let children = graph.children[d].iter().copied();
            let children = children.filter(|&b| loops.moved_by[b].is_none());
            let (arms, inner): (Vec<usize>, Vec<usize>) =
                children.partition(|&b| graph.ways[b] == 1);
            joins[d] = order.behind_block(d, &arms, &inner);
            if loops.is_head[d] {
                behind[d] = order.behind_loop(d);
            }
            let held = arms.iter().chain(&joins[d]).chain(&behind[d]);
            size[d] += held.map(|&b| size[b]).sum::<usize>();
        }
        let mut is_entry = vec![false; n];
        graph.cfg.entries().iter().for_each(|&b| is_entry[b] = true);
        let unowned = |&b: &usize| graph.parent[b].is_none() && !is_entry[b];
        let top: Vec<usize> = graph.rpo.iter().copied().filter(unowned).collect();
        let top = order.behind_entries(&top);
        let ends = Ends::new(&order);
        Shape {
            joins,
            behind,
            size,
            ends,
            top,
        }
    }
}

/// The edges to the follow of a loop that a `break` of it can take, those of
/// loops inside it included.
#[derive(Clone, Copy, Default)]
struct Breaks {
    forward: usize,
    backward: usize,
}

/// Orders the joins of one block after another, dominated blocks first.
///
/// A node is a block alone (`b`) or a loop with its joins (`n + h`). The item of
/// a head is its loop, and that of any other block the block.
struct JoinOrder<'a> {
    graph: &'a Graph<'a>,
    loops: &'a Loops,
    around: Around<'a>,
    can_leave: &'a [bool],
    /// By head.
    breaks: Vec<Breaks>,
    /// The finished blocks under the block or loop that took them in: the root
    /// over a block is the one of the current children that it stands in.
    within: Roots,
    /// The same for the nodes that end a text: the root over a node is the
    /// outermost text that ends where the node's does.
    ending: Roots,
    /// The links of `ending` as they were made.
    ends_in: Vec<Option<usize>>,
    /// Whether the block has no join, so that its own edges leave its text at
    /// the end; whether the loop has none, so that its `break`s do.
    is_last: Vec<bool>,
    /// How many forward edges leave the node's text at its end.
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

impl<'a> JoinOrder<'a> {
    fn new(graph: &'a Graph<'a>, loops: &'a Loops, can_leave: &'a [bool]) -> JoinOrder<'a> {
        let n = graph.cfg.n();
        let around = Around::new(graph, loops);
        let mut breaks = vec![Breaks::default(); n];
        for from in 0..n {
            for &to in graph.cfg.succ(from) {
                for h in around.left_by(from, to) {
                    match graph.is_backward(from, to) {
                        true => breaks[h].backward += 1,
                        false => breaks[h].forward += 1,
                    }
                }
            }
        }
        JoinOrder {
            graph,
            loops,
            around,
            can_leave,
            breaks,
            within: Roots((0..n).collect()),
            ending: Roots((0..2 * n).collect()),
            ends_in: vec![None; 2 * n],
            is_last: vec![false; 2 * n],
            tail: vec![0; 2 * n],
            waits: vec![0; n],
            falling: vec![0; n],
            leads_to: vec![Vec::new(); n],
            falls_into: vec![Vec::new(); n],
        }
    }

    /// Whether the edge leaves the item of `child`, which holds `from`, at its
    /// end.
    fn falls_out_of(&mut self, child: usize, from: usize, to: usize) -> bool {
        let item = self.loops.item(child);
        let mut ends_the_item = |node| self.ending.of(node) == item;
        let mut left = self.around.left_by(from, to);
        self.is_last[from] && ends_the_item(from) || left.any(|h| ends_the_item(self.loops.item(h)))
    }

    /// Read every forward edge into the `joins` behind block or loop `d` that
    /// comes from under one of its children; the joins fallen into from its arms.
    fn read_edges(&mut self, d: usize, joins: &[usize]) -> Vec<usize> {
        let graph = self.graph;
        let mut fallen = Vec::new();
        for &j in joins {
            let into = graph.cfg.pred(j).iter();
            for &from in into.filter(|&&from| !graph.is_backward(from, j)) {
                let child = self.within.of(from);
                if child == d {
                    continue;
                }
                let falls = self.falls_out_of(child, from, j);
                if graph.ways[child] != 1 || self.loops.moved_by[child].is_some() {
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

    /// The `joins` behind one block or loop in the order of the text, where
    /// `fallen` are those fallen into from in front, once per edge. A join waits
    /// for every other that leads to it. Of those that wait for none, the one most
    /// edges fall into comes next; if none is fallen into, one that nothing leaves
    /// at the end; then the first in reverse postorder.
    fn sorted(&mut self, joins: &[usize], mut fallen: Vec<usize>) -> Vec<usize> {
        let rank = &self.graph.rank;
        // Whether something leaves the join at the end.
        let goes_on = |tail: &[usize], j: usize| tail[self.loops.item(j)] > 0;
        let bucket = |tail: &[usize], j: usize| {
            if self.can_leave[j] {
                2
            } else {
                usize::from(goes_on(tail, j))
            }
        };
        // Non-leaveable joins that nothing leaves at the end, other non-leaveable joins, then leaveable returns.
        let mut ready = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
        for &j in joins.iter().filter(|&&j| self.waits[j] == 0) {
            ready[bucket(&self.tail, j)].insert((rank[j], j));
        }
        let mut sorted = Vec::with_capacity(joins.len());
        while sorted.len() < joins.len() {
            for &j in &fallen {
                self.falling[j] += 1;
            }
            let free = fallen.iter().copied().filter(|&j| self.waits[j] == 0);
            let most = free.max_by_key(|&j| {
                let ends = !goes_on(&self.tail, j);
                (!self.can_leave[j], self.falling[j], ends, Reverse(rank[j]))
            });
            for &j in &fallen {
                self.falling[j] = 0;
            }
            let any = || ready.iter().find_map(|set| set.first()).map(|&(_, j)| j);
            let Some(j) = most.or_else(any) else {
                unreachable!("forward edges make no cycle, so some join waits for none");
            };
            ready[bucket(&self.tail, j)].remove(&(rank[j], j));
            sorted.push(j);
            for to in std::mem::take(&mut self.leads_to[j]) {
                self.waits[to] -= 1;
                if self.waits[to] == 0 {
                    ready[bucket(&self.tail, to)].insert((rank[to], to));
                }
            }
            fallen = std::mem::take(&mut self.falls_into[j]);
        }
        sorted
    }

    /// `d` takes in its children: its `arms` and its `joins`, which are given back
    /// in order.
    fn behind_block(&mut self, d: usize, arms: &[usize], joins: &[usize]) -> Vec<usize> {
        let graph = self.graph;
        let own = graph.cfg.succ(d).iter().copied();
        let own: Vec<usize> = own.filter(|&to| !self.loops.is_arm(graph, d, to)).collect();
        let mut fallen = self.read_edges(d, joins);
        let is_join = |&to: &usize| self.loops.above(graph, to) == Some(d);
        fallen.extend(own.iter().copied().filter(is_join));
        let sorted = self.sorted(joins, fallen);
        for &child in arms.iter().chain(&sorted) {
            self.within.0[child] = d;
        }
        if let Some(&last) = sorted.last() {
            self.end_with(d, last);
            return sorted;
        }
        self.is_last[d] = true;
        self.tail[d] = own.iter().filter(|&&to| !graph.is_backward(d, to)).count();
        for &arm in arms {
            self.end_with(d, arm);
        }
        sorted
    }

    /// The `joins` that no block dominates, in order. Only block 0's text stands
    /// in front of them, so only it can fall into one; a further entry's text
    /// stands behind all of them.
    fn behind_entries(&mut self, joins: &[usize]) -> Vec<usize> {
        let graph = self.graph;
        if joins.is_empty() {
            return Vec::new();
        }
        let mut is_one = vec![false; graph.cfg.n()];
        joins.iter().for_each(|&j| is_one[j] = true);
        let mut fallen = Vec::new();
        for &j in joins {
            let into = graph.cfg.pred(j).iter();
            for &from in into.filter(|&&from| !graph.is_backward(from, j)) {
                let child = self.within.of(from);
                if child != 0 && !is_one[child] {
                    continue;
                }
                let falls = self.falls_out_of(child, from, j);
                if child == 0 {
                    fallen.extend(falls.then_some(j));
                } else {
                    self.waits[j] += 1;
                    self.leads_to[child].push(j);
                    self.falls_into[child].extend(falls.then_some(j));
                }
            }
        }
        self.sorted(joins, fallen)
    }

    /// The loop of `h`, whose body is finished, takes in its joins, which are
    /// given back in order.
    fn behind_loop(&mut self, h: usize) -> Vec<usize> {
        let loops = self.loops;
        let (node, joins) = (loops.item(h), &loops.moved[h]);
        let breaks = self.breaks[h].forward;
        if joins.is_empty() {
            self.is_last[node] = true;
            self.tail[node] = breaks;
            return Vec::new();
        }
        let mut fallen = self.read_edges(h, joins);
        let follow = loops.follow[h].into_iter();
        fallen.extend(follow.flat_map(|f| std::iter::repeat_n(f, breaks)));
        let sorted = self.sorted(joins, fallen);
        for &join in &sorted {
            self.within.0[join] = h;
        }
        if let Some(&last) = sorted.last() {
            self.end_with(node, last);
        }
        sorted
    }

    /// The text of `node` ends where the item of `last` does.
    fn end_with(&mut self, node: usize, last: usize) {
        let last = self.loops.item(last);
        self.ending.0[last] = node;
        self.ends_in[last] = Some(node);
        self.tail[node] += self.tail[last];
    }
}

/// Which edges leave the text of a node at its end.
struct Ends {
    /// The nodes numbered so that those under one in the forest follow it.
    spans: Vec<(usize, usize)>,
    /// For each block the numbers, ascending, of the nodes that lead to it from
    /// the end of their own text, by forward edges and by backward ones.
    forward: Vec<Vec<usize>>,
    backward: Vec<Vec<usize>>,
}

impl Ends {
    /// Every block and loop is finished in `order`.
    fn new(order: &JoinOrder) -> Ends {
        let (graph, loops) = (order.graph, order.loops);
        let n = graph.cfg.n();
        // In reverse postorder a node comes after the one whose text it ends.
        let of_block = |&b: &usize| [Some(b), loops.is_head[b].then(|| loops.item(b))];
        let nodes: Vec<usize> = graph.rpo.iter().flat_map(of_block).flatten().collect();
        let spans = spans(&nodes, &order.ends_in);
        let mut by_number = vec![0; nodes.len()];
        nodes.iter().for_each(|&x| by_number[spans[x].0] = x);

        let (mut forward, mut backward) = (vec![Vec::new(); n], vec![Vec::new(); n]);
        for (number, &x) in by_number.iter().enumerate() {
            if !order.is_last[x] {
                continue;
            }
            if let Some(h) = x.checked_sub(n) {
                let breaks = order.breaks[h];
                if let Some(to) = loops.follow[h] {
                    forward[to].extend((breaks.forward > 0).then_some(number));
                    backward[to].extend((breaks.backward > 0).then_some(number));
                }
                continue;
            }
            for &to in graph.cfg.succ(x) {
                match graph.is_backward(x, to) {
                    true => backward[to].push(number),
                    false => forward[to].push(number),
                }
            }
        }
        Ends {
            spans,
            forward,
            backward,
        }
    }

    /// Whether one of the nodes numbered `from` stands at the end of `node`.
    fn has_one_under(&self, node: usize, from: &[usize]) -> bool {
        let (first, past) = self.spans[node];
        let at = from.partition_point(|&number| number < first);
        from.get(at).is_some_and(|&number| number < past)
    }
}

// ---- top-down: the text ----------------------------------------------------

/// What stands in a list.
#[derive(Clone, Copy)]
enum Item {
    /// A block with all that follows from it. That of a head is its loop.
    Whole(usize),
    /// A head without its loop: the first item of the loop's body.
    Head(usize),
}

/// Where a list stands.
#[derive(Clone, Copy, Default)]
struct Place {
    /// The lists around it.
    depth: usize,
    /// The block that comes next in the text.
    next: Option<usize>,
    /// Where `continue` and `break` lead, if they are legal.
    again: Option<usize>,
    broken: Option<usize>,
}

/// How an edge is written.
enum Way {
    Fallthrough,
    Continue,
    Break,
    Leave,
    Goto,
}

/// How many statements belong to a loop that is being laid out.
#[derive(Default)]
struct Jumps {
    breaks: usize,
    continues: usize,
}

struct Planner<'a> {
    graph: &'a Graph<'a>,
    loops: &'a Loops,
    shape: &'a Shape,
    empty: &'a [bool],
    can_leave: &'a [bool],
    /// Whether a block is entered directly (entry, nested arm, or fallthrough).
    entered_directly: Vec<bool>,
    /// The heads whose loops are too deep to be written as one.
    is_unmade: Vec<bool>,
    /// The loops around, the innermost last.
    open: Vec<Jumps>,
}

impl Planner<'_> {
    /// The text of `start` in a list at `place`.
    fn list(&mut self, start: Item, place: Place) -> Vec<Rc<Region>> {
        let shape = self.shape;
        let mut regions = Vec::new();
        let mut work = vec![(start, place.next)];
        while let Some((item, next)) = work.pop() {
            let place = Place { next, ..place };
            let items = match item {
                Item::Whole(h) if self.loops.is_head[h] => {
                    let joins = &shape.behind[h];
                    if place.depth < self.graph.max_depth {
                        let next = joins.first().copied().or(next);
                        regions.push(Rc::new(self.repeated(h, Place { next, ..place })));
                        whole(joins)
                    } else {
                        // What a `break` alone could reach stands where it is
                        // reached from.
                        self.is_unmade[h] = true;
                        let named = joins.iter().filter(|&&b| b < self.graph.named);
                        let joins: Vec<usize> = named.copied().collect();
                        let head = std::iter::once((Item::Head(h), h));
                        head.chain(whole(&joins)).collect()
                    }
                }
                Item::Whole(d) | Item::Head(d) => {
                    if matches!(item, Item::Whole(_))
                        && !self.loops.is_head[d]
                        && self.can_leave[d]
                        && !self.entered_directly[d]
                    {
                        continue;
                    }
                    let nests = self.nested(d, place);
                    let items = self.behind(d, &nests);
                    let next = items.first().copied().or(next);
                    regions.push(Rc::new(self.region(d, &nests, Place { next, ..place })));
                    whole(&items)
                }
            };
            let mut next = next;
            for (item, entry) in items.into_iter().rev() {
                work.push((item, next));
                next = Some(entry);
            }
        }
        regions
    }

    /// The loop of `h` alone.
    fn repeated(&mut self, h: usize, place: Place) -> Region {
        let inside = Place {
            depth: place.depth + 1,
            next: Some(h),
            again: Some(h),
            broken: self.loops.follow[h],
        };
        self.open.push(Jumps::default());
        let body = self.list(Item::Head(h), inside);
        let jumps = self.open.pop().unwrap_or_default();
        let form = if self.empty[h] && body.first().is_some_and(|r| asks_to_go_on(r)) {
            LoopForm::While
        } else if jumps.continues == 0 && body.last().is_some_and(|r| asks_to_go_on(r)) {
            LoopForm::DoWhile
        } else {
            LoopForm::Forever
        };
        let after = match self.loops.follow[h].filter(|_| jumps.breaks > 0) {
            None => After::Flow,
            Some(to) => match self.way(to, place) {
                Way::Fallthrough => After::Flow,
                Way::Continue => After::Continue,
                Way::Break => After::Break,
                Way::Leave => After::Leave(to),
                Way::Goto => After::Goto(to),
            },
        };
        let body = in_a_row(body);
        Region::Loop { form, body, after }
    }

    /// How control gets from `place` to `to`.
    fn way(&mut self, to: usize, place: Place) -> Way {
        let to_opt = Some(to);
        if to_opt == place.next {
            self.entered_directly[to] = true;
            return Way::Fallthrough;
        }
        if let Some(jumps) = self.open.last_mut() {
            if to_opt == place.again {
                jumps.continues += 1;
                return Way::Continue;
            }
            if to_opt == place.broken {
                jumps.breaks += 1;
                return Way::Break;
            }
        }
        if self.can_leave[to] {
            Way::Leave
        } else {
            Way::Goto
        }
    }

    /// Whether `s` stands where `d` leads to it and nowhere else.
    fn is_arm(&self, d: usize, s: usize) -> bool {
        let is_left_there = |h: usize| self.is_unmade[h] && s >= self.graph.named;
        self.loops.is_arm(self.graph, d, s) || self.loops.moved_by[s].is_some_and(is_left_there)
    }

    /// For each target of `d`, whether it is nested in `d`'s statement.
    fn nested(&self, d: usize, place: Place) -> Nests {
        let term = self.graph.cfg.term(d);
        let lifted = match term {
            Term::Cond(t, f) => self.lifted(d, (t, f), place.next),
            _ => None,
        };
        let is_nested = |&s: &usize| {
            let has_room = place.depth < self.graph.max_depth || s >= self.graph.named;
            term.is_decision() && self.is_arm(d, s) && Some(s) != lifted && has_room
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
    /// not go on to what follows both, so that no `goto` has to step over it. If
    /// that is either, the larger one; then one that ends in an edge to what
    /// follows, which is then a backward one.
    fn lifted(&self, d: usize, (t, f): (usize, usize), next: Option<usize>) -> Option<usize> {
        let first = self.shape.joins[d].first().copied().or(next);
        let ends = &self.shape.ends;
        let ends_in = |s, edges: &[Vec<usize>]| {
            first.is_some_and(|to| ends.has_one_under(self.loops.item(s), &edges[to]))
        };
        let falls = |s| match self.is_arm(d, s) {
            true => ends_in(s, &ends.forward),
            false => Some(s) == first,
        };
        let may_lift = |s, sibling| self.is_arm(d, s) && !falls(sibling);
        match (may_lift(t, f), may_lift(f, t)) {
            (true, true) => {
                let price = |s| (self.shape.size[s], ends_in(s, &ends.backward));
                Some(if price(f) > price(t) { f } else { t })
            }
            (true, false) => Some(t),
            (false, true) => Some(f),
            (false, false) => None,
        }
    }

    /// The blocks whose texts follow `d`'s statement: a lifted arm, the arms
    /// that are nested nowhere, the joins.
    fn behind(&self, d: usize, nests: &Nests) -> Vec<usize> {
        let slots = nests.targets.iter().zip(&nests.nested);
        let left =
            slots.filter(|&(&s, nested)| self.is_arm(d, s) && !nested && Some(s) != nests.lifted);
        let items = nests.lifted.into_iter().chain(left.map(|(&s, _)| s));
        items.chain(self.shape.joins[d].iter().copied()).collect()
    }

    /// `d` alone with what is nested in it, at `place`.
    fn region(&mut self, d: usize, nests: &Nests, place: Place) -> Region {
        match self.graph.cfg.term(d) {
            Term::Br(_) => Region::Basic {
                block: d,
                exit: self.exit((d, 0), nests, place),
            },
            Term::Cond(..) => Region::Conditional {
                block: d,
                t: self.arm((d, 0), nests, place),
                f: self.arm((d, 1), nests, place),
            },
            Term::Switch(targets) => {
                // A `break` in there would leave the `switch`.
                let broken = None;
                let inside = Place { broken, ..place };
                let arm = |slot| self.arm((d, slot), nests, inside);
                Region::Switch {
                    block: d,
                    arms: (0..targets.len()).map(arm).collect(),
                }
            }
            Term::Ret => Region::Return(d),
        }
    }

    fn arm(&mut self, (d, slot): (usize, usize), nests: &Nests, place: Place) -> Arm {
        if !nests.nested[slot] {
            return Arm::Transfer(self.exit((d, slot), nests, place));
        }
        let depth = place.depth + 1;
        let target = nests.targets[slot];
        self.entered_directly[target] = true;
        let start = Item::Whole(target);
        Arm::Nested(in_a_row(self.list(start, Place { depth, ..place })))
    }

    fn exit(&mut self, (src, slot): (usize, usize), nests: &Nests, place: Place) -> Exit {
        let edge = Edge {
            src,
            slot: slot as u32,
        };
        match self.way(nests.targets[slot], place) {
            Way::Fallthrough => Exit::Fallthrough(edge),
            Way::Continue => Exit::Continue(edge),
            Way::Break => Exit::Break(edge),
            Way::Leave => Exit::Leave(edge),
            Way::Goto => Exit::Goto(edge),
        }
    }
}

/// The items of `blocks`, each with the block it is entered at.
fn whole(blocks: &[usize]) -> Vec<(Item, usize)> {
    blocks.iter().map(|&b| (Item::Whole(b), b)).collect()
}

/// Whether `region` is a test that leaves the loop or goes on.
fn asks_to_go_on(region: &Region) -> bool {
    use Exit::{Break, Fallthrough};
    let Region::Conditional { t, f, .. } = region else {
        return false;
    };
    matches!(
        (t, f),
        (Arm::Transfer(Break(_)), Arm::Transfer(Fallthrough(_)))
            | (Arm::Transfer(Fallthrough(_)), Arm::Transfer(Break(_)))
    )
}

/// What becomes of the targets of one block.
struct Nests {
    /// In slot order.
    targets: Vec<usize>,
    nested: Vec<bool>,
    lifted: Option<usize>,
}
