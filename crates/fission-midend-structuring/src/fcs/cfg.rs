//! The abstract CFG FCS plans over (RFC §2: input domain and admission).
//!
//! FCS never sees `PreHirStmt` while planning. It sees one terminator per
//! block (`Br`, `Cond`, `Switch`, `Ret`) and nothing else; the host-lowered
//! bodies, conditions and case values are carried opaquely by
//! [`super::emit::Tables`].

use std::rc::Rc;

use super::cert::Edge;

/// One terminator (RFC §2, A4/A5). Targets are block indices; `Cond(t, f)`
/// carries the true and the false successor, `Switch(targets)` its distinct
/// targets in ascending order ([`Term::switch`]), whatever number of case values
/// each has.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Term {
    Br(usize),
    Cond(usize, usize),
    Switch(Rc<[usize]>),
    Ret,
}

impl Term {
    /// A `Switch` to `targets`, which may come in any order and repeat.
    pub fn switch(targets: impl IntoIterator<Item = usize>) -> Term {
        let mut targets: Vec<usize> = targets.into_iter().collect();
        targets.sort_unstable();
        targets.dedup();
        Term::Switch(targets.into())
    }

    /// The successor blocks in slot order: true edge first, `switch` targets
    /// ascending.
    pub fn targets(&self) -> Vec<usize> {
        match self {
            Term::Br(x) => vec![*x],
            Term::Cond(t, f) => vec![*t, *f],
            Term::Switch(targets) => targets.to_vec(),
            Term::Ret => vec![],
        }
    }

    /// The number of slots.
    fn ways(&self) -> usize {
        match self {
            Term::Br(_) => 1,
            Term::Cond(..) => 2,
            Term::Switch(targets) => targets.len(),
            Term::Ret => 0,
        }
    }

    /// Whether the block chooses between arms.
    pub fn is_decision(&self) -> bool {
        matches!(self, Term::Cond(..) | Term::Switch(_))
    }
}

/// Why FCS declines a function. The caller then runs the existing path
/// unchanged (RFC §2: FCS never encodes unsupported control flow
/// approximately).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decline {
    /// No blocks.
    Empty,
    /// More blocks or edges than a bit set holds.
    TooManyBlocks,
    /// A terminator names a block that does not exist, or a `Switch` does not
    /// list its targets once each and ascending.
    BadTarget,
    /// `Cond` or `Switch` with one successor (A4).
    DegenerateCond,
    /// A cycle, including a self edge (A1).
    Cyclic,
    /// A block that no entry reaches (A3).
    Unreachable,
    /// Block 0 has a predecessor (A3).
    EntryHasPredecessor,
    /// The entries are not distinct blocks of the graph with block 0 first.
    BadEntry,
    /// `h_max = 0` with a `Cond` or `Switch` block (A8).
    HeightCapZero,
    /// More blocks than the mode's limit (A7).
    TooLargeForMode { n: usize, max: usize },
}

/// An admitted CFG: every block is reachable from an entry, block 0 first.
/// [`Cfg::new`] admits only what [`Cfg::is_loop_free`] says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cfg {
    terms: Vec<Term>,
    entries: Vec<usize>,
    succ: Lists,
    pred: Lists,
    /// Every edge, by source then slot.
    edges: Vec<Edge>,
}

/// A list of blocks for each block, all in one allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lists {
    /// Where the list of each block starts, and the end of the last one.
    starts: Vec<usize>,
    blocks: Vec<usize>,
}

impl Lists {
    /// For each of `n` blocks, what the pairs that begin with it end with, in
    /// the order of `pairs`.
    fn of_pairs(n: usize, pairs: impl Iterator<Item = (usize, usize)> + Clone) -> Lists {
        let mut starts = vec![0; n + 1];
        for (b, _) in pairs.clone() {
            starts[b + 1] += 1;
        }
        for b in 0..n {
            starts[b + 1] += starts[b];
        }
        let mut free = starts.clone();
        let mut blocks = vec![0; starts[n]];
        for (b, x) in pairs {
            blocks[free[b]] = x;
            free[b] += 1;
        }
        Lists { starts, blocks }
    }

    fn of(&self, b: usize) -> &[usize] {
        &self.blocks[self.starts[b]..self.starts[b + 1]]
    }
}

/// Whether a block may lead to itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelfEdges {
    Allowed,
    Refused,
}

/// Why block `b`'s terminator (one of `n` blocks) is not admissible.
fn terminator_defect(n: usize, b: usize, t: &Term, self_edges: SelfEdges) -> Option<Decline> {
    match t {
        Term::Cond(x, y) if x == y => return Some(Decline::DegenerateCond),
        Term::Switch(targets) if targets.len() < 2 => return Some(Decline::DegenerateCond),
        Term::Switch(targets) if !targets.is_sorted_by(|x, y| x < y) => {
            return Some(Decline::BadTarget);
        }
        _ => {}
    }
    t.targets().into_iter().find_map(|x| {
        if x >= n {
            Some(Decline::BadTarget)
        } else if x == b && self_edges == SelfEdges::Refused {
            Some(Decline::Cyclic)
        } else {
            None
        }
    })
}

/// Successors and predecessors in `terms`, or why there is none or a terminator
/// is bad.
fn adjacency(terms: &[Term], self_edges: SelfEdges) -> Result<(Lists, Lists), Decline> {
    let n = terms.len();
    if n == 0 {
        return Err(Decline::Empty);
    }
    for (b, t) in terms.iter().enumerate() {
        if let Some(d) = terminator_defect(n, b, t, self_edges) {
            return Err(d);
        }
    }
    // By source, then target, so that the lists of both directions ascend.
    let mut edges = Vec::new();
    for (b, t) in terms.iter().enumerate() {
        let mut targets = t.targets();
        targets.sort_unstable();
        edges.extend(targets.into_iter().map(|x| (b, x)));
    }
    let succ = Lists::of_pairs(n, edges.iter().copied());
    let pred = Lists::of_pairs(n, edges.iter().map(|&(b, x)| (x, b)));
    Ok((succ, pred))
}

/// Kahn's algorithm: acyclic iff every block is removed.
fn is_acyclic(n: usize, succ: &Lists, pred: &Lists) -> bool {
    let mut indeg: Vec<usize> = (0..n).map(|b| pred.of(b).len()).collect();
    let mut stack: Vec<usize> = (0..n).filter(|&b| indeg[b] == 0).collect();
    let mut removed = 0;
    while let Some(b) = stack.pop() {
        removed += 1;
        for &x in succ.of(b) {
            indeg[x] -= 1;
            if indeg[x] == 0 {
                stack.push(x);
            }
        }
    }
    removed == n
}

/// Whether `entries` are distinct blocks among `n`, block 0 first.
fn are_entries(entries: &[usize], n: usize) -> bool {
    let mut seen = vec![false; n];
    let is_new = |&b: &usize| b < n && !std::mem::replace(&mut seen[b], true);
    entries.first() == Some(&0) && entries.iter().all(is_new)
}

/// Whether every one of `n` blocks is reachable from one of `entries`.
fn all_reachable(entries: &[usize], succ: &Lists, left_out: &[bool]) -> bool {
    let mut seen = left_out.to_vec();
    let mut work = entries.to_vec();
    let mut reached = seen.iter().filter(|&&out| out).count();
    while let Some(b) = work.pop() {
        if !std::mem::replace(&mut seen[b], true) {
            reached += 1;
            work.extend(succ.of(b));
        }
    }
    reached == seen.len()
}

impl Cfg {
    /// Admit `terms` as a graph without cycles whose one entry is block 0, or
    /// say why not.
    pub fn new(terms: Vec<Term>) -> Result<Cfg, Decline> {
        let (succ, pred) = adjacency(&terms, SelfEdges::Refused)?;
        if !is_acyclic(terms.len(), &succ, &pred) {
            return Err(Decline::Cyclic);
        }
        if !pred.of(0).is_empty() {
            return Err(Decline::EntryHasPredecessor);
        }
        let none = vec![false; terms.len()];
        Self::with_adjacency(terms, vec![0], (succ, pred), &none)
    }

    /// Admit any graph, cycles and self edges included, or say why not.
    /// `entries[0]` is block 0, which may have predecessors; the entries are
    /// distinct, and every block is reachable from one of them.
    pub fn whole(terms: Vec<Term>, entries: Vec<usize>) -> Result<Cfg, Decline> {
        let none = vec![false; terms.len()];
        Self::whole_but(terms, entries, &none)
    }

    /// [`Cfg::whole`], but the blocks marked in `left_out` need not be reached:
    /// they are no part of the function that runs. Each must be a `Ret`, so it
    /// leads nowhere.
    pub(super) fn whole_but(
        terms: Vec<Term>,
        entries: Vec<usize>,
        left_out: &[bool],
    ) -> Result<Cfg, Decline> {
        let adjacency = adjacency(&terms, SelfEdges::Allowed)?;
        if !are_entries(&entries, terms.len()) {
            return Err(Decline::BadEntry);
        }
        Self::with_adjacency(terms, entries, adjacency, left_out)
    }

    /// The graph of `terms`, whose successors and predecessors are given.
    fn with_adjacency(
        terms: Vec<Term>,
        entries: Vec<usize>,
        (succ, pred): (Lists, Lists),
        left_out: &[bool],
    ) -> Result<Cfg, Decline> {
        let n = terms.len();
        if !all_reachable(&entries, &succ, left_out) {
            return Err(Decline::Unreachable);
        }
        let edges: Vec<Edge> = (0..n).flat_map(|b| edges_leaving(&terms, b)).collect();
        Ok(Cfg {
            terms,
            entries,
            succ,
            pred,
            edges,
        })
    }

    pub fn n(&self) -> usize {
        self.terms.len()
    }

    /// The blocks where control comes in from outside, block 0 first.
    pub fn entries(&self) -> &[usize] {
        &self.entries
    }

    /// One entry, no predecessor of it, and no cycle: what [`Cfg::new`] admits.
    pub fn is_loop_free(&self) -> bool {
        self.entries.len() == 1
            && self.pred(0).is_empty()
            && is_acyclic(self.n(), &self.succ, &self.pred)
    }

    /// The terminator of `b`. A `Switch` shares its list of targets.
    pub fn term(&self, b: usize) -> Term {
        self.terms[b].clone()
    }

    /// Target block of an edge named by a certificate; `None` when the edge
    /// does not exist in this CFG.
    pub fn edge_target(&self, e: Edge) -> Option<usize> {
        match (self.terms.get(e.src)?, e.slot) {
            (Term::Br(x), 0) => Some(*x),
            (Term::Cond(t, _), 0) => Some(*t),
            (Term::Cond(_, f), 1) => Some(*f),
            (Term::Switch(targets), slot) => targets.get(slot as usize).copied(),
            _ => None,
        }
    }

    /// Edges leaving `b`, in slot order.
    pub fn edges_of(&self, b: usize) -> Vec<Edge> {
        edges_leaving(&self.terms, b).collect()
    }

    /// Every edge, by source then slot.
    pub fn all_edges(&self) -> &[Edge] {
        &self.edges
    }

    /// The successors of one block, each once, ascending.
    pub fn succ(&self, b: usize) -> &[usize] {
        self.succ.of(b)
    }

    /// The predecessors of one block, each once, ascending.
    pub fn pred(&self, b: usize) -> &[usize] {
        self.pred.of(b)
    }

    /// Reverse postorder of every block, visiting a block's successors true-edge
    /// first, and the entries from the last one to block 0, which so comes first.
    /// Deterministic; one valid topological order of a loop-free graph.
    pub fn rpo(&self) -> Vec<usize> {
        let mut seen = vec![false; self.n()];
        let mut post = Vec::with_capacity(self.n());
        for &entry in self.entries.iter().rev() {
            if std::mem::replace(&mut seen[entry], true) {
                continue;
            }
            // The way down from the entry: each block with the next slot to
            // follow.
            let mut path = vec![(entry, 0)];
            while let Some((b, slot)) = path.last_mut() {
                let edge = Edge {
                    src: *b,
                    slot: *slot,
                };
                *slot += 1;
                match self.edge_target(edge) {
                    Some(x) if !std::mem::replace(&mut seen[x], true) => path.push((x, 0)),
                    Some(_) => {}
                    None => {
                        post.push(edge.src);
                        path.pop();
                    }
                }
            }
        }
        post.reverse();
        post
    }
}

/// The edges leaving `b`, in slot order.
fn edges_leaving(terms: &[Term], b: usize) -> impl Iterator<Item = Edge> + use<> {
    let slots = terms[b].ways() as u32;
    (0..slots).map(move |slot| Edge { src: b, slot })
}
