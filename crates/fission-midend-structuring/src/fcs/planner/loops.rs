//! Which blocks a loop holds and what follows it (design section 2.3).
//!
//! A loop is a head `h` that dominates the source of some edge back to it, and
//! what reaches such an edge without passing `h`. Two loops are disjoint or one
//! holds the other. The *text* of `h` is what `h` dominates, without what a loop
//! around it has moved behind itself. A *tail* is a block of the text outside
//! the loop whose dominator is in it; the text is the loop and its tails, each
//! with all it dominates.
//!
//! `break` leads to the *follow* of the loop. If that is a tail, it moves behind
//! the loop with every tail reachable from it, or their labels would be out of
//! scope. The other tails stay in the loop: `if (bad) return -1;` stands where
//! it happens.
//!
//! A loop in a tail is no part of the loop in front of it, and a reader would
//! take it for one if it stood inside. So the follow is chosen to keep the fewest
//! such loops first, and the fewest `goto`s second: loops in a row that share an
//! exit stand in a row, and each jumps to the exit. That holds among the follows
//! tried, the tails that hold loops before others, and a loop has one follow: of
//! two tails that hold a loop and do not lead to one another, one stays inside.
//!
//! Only the loops around `h` take something out of its text, so all of one level are
//! decided in one walk up the dominator tree. There are at most [`super::MAX_DEPTH`]
//! such walks, since a loop nested deeper is never written as one. A walk hands
//! the edges that leave a text from block to block, always the smaller set into
//! the larger, so it does not read a tail again for each loop in front of it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use super::{Graph, Roots, contains, spans};

/// At most this many tails are tried as the follow of one loop.
const TRIED_TAILS: usize = 8;

/// The loops that may be written as one, and what stands behind each.
pub(super) struct Loops {
    pub is_head: Vec<bool>,
    /// Of a head: where `break` leads.
    pub follow: Vec<Option<usize>>,
    /// Of a head: the tails that stand behind the loop, in reverse postorder.
    pub moved: Vec<Vec<usize>>,
    /// The head of the loop that a block has been moved behind, by itself and
    /// not with a block that dominates it.
    pub moved_by: Vec<Option<usize>>,
}

impl Loops {
    pub fn new(graph: &Graph) -> Loops {
        let n = graph.cfg.n();
        let nest = Nest::new(graph);
        let mut loops = Loops {
            is_head: nest.level.iter().map(|&level| level > 0).collect(),
            follow: vec![None; n],
            moved: vec![Vec::new(); n],
            moved_by: vec![None; n],
        };
        let deepest = nest.level.iter().copied().max().unwrap_or(0);
        for level in 1..=deepest {
            // One loop's choice changes no other text of the same level.
            for (h, choice) in Walk::new(graph, &nest, &loops, level).choices() {
                for &tail in &choice.moved {
                    loops.moved_by[tail] = Some(h);
                }
                loops.follow[h] = choice.follow;
                loops.moved[h] = choice.moved;
            }
        }
        loops
    }

    /// The node of a block's item in the forest of [`super::JoinOrder`].
    pub fn item(&self, b: usize) -> usize {
        match self.is_head[b] {
            true => self.is_head.len() + b,
            false => b,
        }
    }

    /// The dominator that `b` stands in or behind; none if a loop has moved it.
    pub fn above(&self, graph: &Graph, b: usize) -> Option<usize> {
        graph.parent[b].filter(|_| self.moved_by[b].is_none())
    }

    /// Whether `b` is a branch of `d` that nothing else leads to from outside.
    pub fn is_arm(&self, graph: &Graph, d: usize, b: usize) -> bool {
        graph.ways[b] == 1 && self.above(graph, b) == Some(d)
    }
}

/// How the loops lie in one another.
struct Nest {
    /// Of a head: how many loops hold it, its own included. Else 0.
    level: Vec<usize>,
    /// The head of the innermost loop that holds the block.
    home: Vec<Option<usize>>,
    /// The heads numbered so that those of the loops in one follow it.
    spans: Vec<(usize, usize)>,
}

impl Nest {
    fn new(graph: &Graph) -> Nest {
        let (cfg, n) = (graph.cfg, graph.cfg.n());
        // The root over a block is the head of the largest loop found around it.
        let mut found = Roots((0..n).collect());
        let mut is_head = vec![false; n];
        // The loop that took the block in, or the loop it is the head of.
        let mut taken_by: Vec<Option<usize>> = vec![None; n];
        // An inner loop comes before the one around it, which reads it as its
        // head alone.
        for &h in graph.rpo.iter().rev() {
            let back = cfg.pred(h).iter().filter(|&&b| graph.dominates(h, b));
            let mut work: Vec<usize> = back.copied().collect();
            is_head[h] = !work.is_empty();
            while let Some(b) = work.pop() {
                let b = found.of(b);
                if b != h {
                    taken_by[b] = Some(h);
                    found.0[b] = h;
                    work.extend(cfg.pred(b));
                }
            }
        }

        let mut depth = vec![0; n];
        let mut nest = Nest {
            level: vec![0; n],
            home: vec![None; n],
            spans: Vec::new(),
        };
        let mut heads = Vec::new();
        let mut outer = vec![None; n];
        for &b in &graph.rpo {
            let around = taken_by[b];
            depth[b] = around.map_or(0, |h| depth[h]) + usize::from(is_head[b]);
            outer[b] = around.and_then(|h| nest.home[h]);
            nest.home[b] = outer[b];
            if is_head[b] && depth[b] <= graph.max_depth {
                nest.level[b] = depth[b];
                nest.home[b] = Some(b);
                heads.push(b);
            }
        }
        nest.spans = spans(&heads, &outer);
        nest
    }

    /// Whether the loop of `h` holds `b`.
    fn holds(&self, h: usize, b: usize) -> bool {
        self.home[b].is_some_and(|inner| contains(&self.spans, h, inner))
    }
}

/// What is known of the text of a block: its size and the edges that leave it.
#[derive(Default)]
struct Text {
    size: usize,
    /// How many loops stand in it.
    loops: usize,
    edges: usize,
    /// By the rank of the target: how many edges lead there, and how many of
    /// those from inside a `switch` of the text, where no `break` can take them.
    leads_to: BTreeMap<usize, (usize, usize)>,
    /// The same targets, by how many edges lead there.
    most: BTreeSet<(usize, Reverse<usize>)>,
    /// The rank of a node without a label that an edge leads to. A loop around has
    /// it as its follow, so there is one at most, and only a `break` leads there.
    unlabeled: Option<usize>,
}

impl Text {
    fn add(&mut self, to: usize, edges: usize, in_switch: usize) {
        let known = self.leads_to.entry(to).or_default();
        self.most.remove(&(known.0, Reverse(to)));
        known.0 += edges;
        known.1 += in_switch;
        self.most.insert((known.0, Reverse(to)));
        self.edges += edges;
    }

    /// `to` is part of the text.
    fn take_in(&mut self, to: usize) {
        if let Some((edges, _)) = self.leads_to.remove(&to) {
            self.most.remove(&(edges, Reverse(to)));
            self.edges -= edges;
        }
        self.unlabeled = self.unlabeled.filter(|&unlabeled| unlabeled != to);
    }

    fn joined(mut self, mut other: Text) -> Text {
        if self.leads_to.len() < other.leads_to.len() {
            std::mem::swap(&mut self, &mut other);
        }
        for (to, (edges, in_switch)) in other.leads_to {
            self.add(to, edges, in_switch);
        }
        self.size += other.size;
        self.loops += other.loops;
        self.unlabeled = self.unlabeled.or(other.unlabeled);
        self
    }
}

/// What the choice of a loop asks of one of its tails.
#[derive(Clone, Copy, Default)]
struct Summary {
    size: usize,
    loops: usize,
    edges: usize,
    has_unlabeled: bool,
}

struct Choice {
    follow: Option<usize>,
    moved: Vec<usize>,
}

/// What a choice costs, the most important first: the loops in the tails that
/// stay in the loop, the edges that need a `goto`, the blocks that stay in the
/// loop, the rank of the follow.
type Price = (usize, usize, usize, Option<usize>);

/// One walk over the texts of the loops of one level.
struct Walk<'a> {
    graph: &'a Graph<'a>,
    nest: &'a Nest,
    loops: &'a Loops,
    level: usize,
    /// Whether the block is in the text of a loop of this level.
    is_read: Vec<bool>,
    /// The innermost `switch` that has the block in one of its arms.
    switch: Vec<Option<usize>>,
    tails: Vec<Vec<usize>>,
    summaries: Vec<Summary>,
}

impl<'a> Walk<'a> {
    fn new(graph: &'a Graph, nest: &'a Nest, loops: &'a Loops, level: usize) -> Walk<'a> {
        let n = graph.cfg.n();
        let mut walk = Walk {
            graph,
            nest,
            loops,
            level,
            is_read: vec![false; n],
            switch: vec![None; n],
            tails: vec![Vec::new(); n],
            summaries: vec![Summary::default(); n],
        };
        // The loop of this level that holds the block.
        let mut held_by: Vec<Option<usize>> = vec![None; n];
        for &b in &graph.rpo {
            let is_head = nest.level[b] == level;
            let above = walk.above(b);
            walk.is_read[b] = is_head || above.is_some_and(|d| walk.is_read[d]);
            walk.switch[b] =
                above.and_then(|d| match loops.is_arm(graph, d, b) && graph.is_switch(d) {
                    true => Some(d),
                    false => walk.switch[d],
                });
            let around = above.and_then(|d| held_by[d]);
            held_by[b] = match is_head {
                true => Some(b),
                false => around.filter(|&h| nest.holds(h, b)),
            };
            if let Some(h) = around.filter(|_| held_by[b] != around) {
                walk.tails[h].push(b);
            }
        }
        walk
    }

    /// The block in whose text `b` stands: the head of the loop that has moved it
    /// behind itself, else its dominator.
    fn above(&self, b: usize) -> Option<usize> {
        self.loops.moved_by[b].or(self.graph.parent[b])
    }

    /// The innermost `switch` that a `break` for an edge of `b` would leave.
    fn switch_around_edges(&self, b: usize) -> Option<usize> {
        match self.graph.is_switch(b) {
            true => Some(b),
            false => self.switch[b],
        }
    }

    /// The choice of every loop of the level.
    fn choices(mut self) -> Vec<(usize, Choice)> {
        let graph = self.graph;
        let n = graph.cfg.n();
        let mut choices = Vec::new();
        // Of a block not reached yet: the texts below it, and the targets of the
        // edges that it is the innermost `switch` around.
        let mut below: Vec<Option<Text>> = (0..n).map(|_| None).collect();
        let mut in_switch: Vec<Vec<usize>> = vec![Vec::new(); n];
        for &b in graph.rpo.iter().rev().filter(|&&b| self.is_read[b]) {
            let mut text = below[b].take().unwrap_or_default();
            text.size += 1;
            text.loops += usize::from(self.nest.level[b] > 0);
            for &to in graph.cfg.succ(b) {
                text.add(graph.rank[to], 1, 0);
                if to >= graph.named {
                    text.unlabeled = Some(graph.rank[to]);
                }
                if let Some(s) = self.switch_around_edges(b) {
                    in_switch[s].push(graph.rank[to]);
                }
            }
            for to in std::mem::take(&mut in_switch[b]) {
                // Else the target is in the text.
                if text.leads_to.contains_key(&to) {
                    text.add(to, 0, 1);
                }
            }
            text.take_in(graph.rank[b]);
            for &child in graph.children[b].iter().chain(&self.loops.moved[b]) {
                if self.above(child) == Some(b) {
                    text.take_in(graph.rank[child]);
                }
            }
            self.summaries[b] = Summary {
                size: text.size,
                loops: text.loops,
                edges: text.edges,
                has_unlabeled: text.unlabeled.is_some(),
            };
            if self.nest.level[b] == self.level {
                choices.push((b, self.choice(b, &text)));
            }
            if let Some(d) = self.above(b).filter(|&d| self.is_read[d]) {
                below[d] = Some(match below[d].take() {
                    Some(other) => other.joined(text),
                    None => text,
                });
            }
        }
        choices
    }

    /// The cheapest follow of the loop of `h`, whose text is `text`.
    fn choice(&self, h: usize, text: &Text) -> Choice {
        let rank = &self.graph.rank;
        let tails = Tails::new(self, h);
        let mut options: Vec<(Price, Choice)> = Vec::new();
        let mut stays_whole = |price, follow| {
            let moved = Vec::new();
            options.push((price, Choice { follow, moved }));
        };
        if text.unlabeled.is_none() {
            stays_whole((tails.loops, text.edges, text.size, None), None);
        }
        let most = text.most.last().map(|&(_, Reverse(to))| to);
        if let Some(to) = text.unlabeled.or(most) {
            let (edges, in_switch) = text.leads_to[&to];
            let jumps = text.edges - edges + in_switch;
            stays_whole(
                (tails.loops, jumps, text.size, Some(to)),
                Some(self.graph.rpo[to]),
            );
        }

        let mut tried: Vec<usize> = (0..tails.blocks.len())
            .filter(|&t| self.may_follow(h, tails.blocks[t]))
            .collect();
        tried.sort_unstable_by_key(|&t| {
            let b = tails.blocks[t];
            let loops = self.summaries[b].loops;
            (Reverse(loops), Reverse(self.graph.ways[b]), rank[b])
        });
        tried.truncate(TRIED_TAILS);
        options.extend(tried.into_iter().filter_map(|t| tails.behind(t, text)));

        let cheapest = options.into_iter().min_by_key(|&(price, _)| price);
        cheapest.expect("a loop can be left by jumps").1
    }

    /// Whether the loop of `h` may have its tail `b` as its follow. Only a
    /// `break` of that very loop leads to a node without a label.
    fn may_follow(&self, h: usize, b: usize) -> bool {
        let from = self.graph.cfg.pred(b)[0];
        b < self.graph.named || self.nest.home[from] == Some(h)
    }
}

/// The tails of one loop as a graph with one node for each.
struct Tails<'a> {
    walk: &'a Walk<'a>,
    /// In the order of the dominator tree's numbers.
    blocks: Vec<usize>,
    /// How many loops stand in them.
    loops: usize,
    /// The edges into each tail: from which other tail, if not from the loop, and
    /// whether from inside a `switch` of the text.
    into: Vec<Vec<(Option<usize>, bool)>>,
    /// The tails that each leads to, once per edge.
    leads_to: Vec<Vec<usize>>,
}

impl<'a> Tails<'a> {
    fn new(walk: &'a Walk<'a>, h: usize) -> Tails<'a> {
        let graph = walk.graph;
        let mut blocks = walk.tails[h].clone();
        blocks.sort_unstable_by_key(|&b| graph.spans[b]);
        let over = |b: usize| {
            let past = blocks.partition_point(|&tail| graph.spans[tail].0 <= graph.spans[b].0);
            let last = past.checked_sub(1)?;
            graph.dominates(blocks[last], b).then_some(last)
        };
        let mut into = vec![Vec::new(); blocks.len()];
        let mut leads_to = vec![Vec::new(); blocks.len()];
        for (to, &b) in blocks.iter().enumerate() {
            for &from in graph.cfg.pred(b) {
                let tail = over(from);
                if tail == Some(to) {
                    continue;
                }
                let switch = walk.switch_around_edges(from);
                into[to].push((tail, switch.is_some_and(|s| graph.dominates(h, s))));
                if let Some(tail) = tail {
                    leads_to[tail].push(to);
                }
            }
        }
        Tails {
            walk,
            loops: blocks.iter().map(|&b| walk.summaries[b].loops).sum(),
            blocks,
            into,
            leads_to,
        }
    }

    /// The loop with `follow` and all it leads to behind it. `None` if a node
    /// without a label could then be reached by a `goto` only.
    fn behind(&self, follow: usize, text: &Text) -> Option<(Price, Choice)> {
        let mut is_moved = vec![false; self.blocks.len()];
        is_moved[follow] = true;
        let mut moved = vec![follow];
        let mut at = 0;
        while let Some(&tail) = moved.get(at) {
            at += 1;
            for &to in &self.leads_to[tail] {
                if !std::mem::replace(&mut is_moved[to], true) {
                    moved.push(to);
                }
            }
        }

        let (mut loops, mut size, mut jumps) = (self.loops, text.size, text.edges);
        let mut has_unlabeled = false;
        for &tail in &moved {
            let summary = self.walk.summaries[self.blocks[tail]];
            loops -= summary.loops;
            size -= summary.size;
            // The edges out of a tail that lead to no other tail leave the text.
            jumps -= summary.edges - self.leads_to[tail].len();
            has_unlabeled |= summary.has_unlabeled;
        }
        if text.unlabeled.is_some() && !has_unlabeled {
            return None;
        }
        for &tail in &moved {
            let is_jump = |&&(from, in_switch): &&(Option<usize>, bool)| {
                from.is_none_or(|from| !is_moved[from]) && (tail != follow || in_switch)
            };
            jumps += self.into[tail].iter().filter(is_jump).count();
        }

        let rank = &self.walk.graph.rank;
        let follow = self.blocks[follow];
        let mut moved: Vec<usize> = moved.into_iter().map(|t| self.blocks[t]).collect();
        moved.sort_unstable_by_key(|&b| rank[b]);
        let price = (loops, jumps, size, Some(rank[follow]));
        let follow = Some(follow);
        Some((price, Choice { follow, moved }))
    }
}
