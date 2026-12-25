//! The abstract CFG FCS plans over (RFC §2: input domain and admission).
//!
//! FCS never sees `PreHirStmt` while planning. It sees one terminator per
//! block (`Br`, `Cond`, `Switch`, `Ret`) and nothing else; the host-lowered
//! bodies, conditions and case values are carried opaquely by
//! [`super::emit::Tables`].

use super::cert::Edge;

/// Hard limit of the bitset representation (`u64` block sets).
pub const MAX_BLOCKS: usize = 64;

/// Hard limit of the bitset representation (`u128` edge sets).
const MAX_EDGES: usize = 128;

/// One terminator (RFC §2, A4/A5). Targets are block indices; `Cond(t, f)`
/// carries the true and the false successor, `Switch(targets)` the set of its
/// distinct targets, whatever number of case values each has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Term {
    Br(usize),
    Cond(usize, usize),
    Switch(u64),
    Ret,
}

impl Term {
    /// The successor blocks in slot order: true edge first, `switch` targets
    /// ascending.
    pub fn targets(&self) -> Vec<usize> {
        match *self {
            Term::Br(x) => vec![x],
            Term::Cond(t, f) => vec![t, f],
            Term::Switch(targets) => bits(targets).collect(),
            Term::Ret => vec![],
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
    /// More blocks or edges than the bitset representation holds.
    TooManyBlocks,
    /// A terminator names a block that does not exist.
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
    succ: Vec<u64>,
    pred: Vec<u64>,
    /// Every edge, by source then slot; an edge set is a set of positions here.
    edges: Vec<Edge>,
    /// The edges into each block, as an edge set.
    into: Vec<u128>,
}

/// Whether a block may lead to itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelfEdges {
    Allowed,
    Refused,
}

/// Why block `b`'s terminator (one of `n` blocks) is not admissible.
fn terminator_defect(n: usize, b: usize, t: &Term, self_edges: SelfEdges) -> Option<Decline> {
    let one_way = match *t {
        Term::Cond(x, y) => x == y,
        Term::Switch(targets) => targets.count_ones() < 2,
        Term::Br(_) | Term::Ret => false,
    };
    if one_way {
        return Some(Decline::DegenerateCond);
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

/// Successor and predecessor sets of `terms`, or why the size or a terminator
/// is bad.
fn adjacency(terms: &[Term], self_edges: SelfEdges) -> Result<(Vec<u64>, Vec<u64>), Decline> {
    let n = terms.len();
    if n == 0 {
        return Err(Decline::Empty);
    }
    if n > MAX_BLOCKS {
        return Err(Decline::TooManyBlocks);
    }
    for (b, t) in terms.iter().enumerate() {
        if let Some(d) = terminator_defect(n, b, t, self_edges) {
            return Err(d);
        }
    }
    let mut succ = vec![0u64; n];
    let mut pred = vec![0u64; n];
    let edges = terms
        .iter()
        .enumerate()
        .flat_map(|(b, t)| t.targets().into_iter().map(move |x| (b, x)));
    for (b, x) in edges {
        succ[b] |= 1 << x;
        pred[x] |= 1 << b;
    }
    Ok((succ, pred))
}

/// Kahn's algorithm: acyclic iff every block is removed.
fn is_acyclic(succ: &[u64], pred: &[u64]) -> bool {
    let mut indeg: Vec<u32> = pred.iter().map(|p| p.count_ones()).collect();
    let mut stack: Vec<usize> = (0..succ.len()).filter(|&b| indeg[b] == 0).collect();
    let mut removed = 0;
    while let Some(b) = stack.pop() {
        removed += 1;
        for x in bits(succ[b]) {
            indeg[x] -= 1;
            if indeg[x] == 0 {
                stack.push(x);
            }
        }
    }
    removed == succ.len()
}

/// Whether `entries` are distinct blocks among `n`, block 0 first.
fn are_entries(entries: &[usize], n: usize) -> bool {
    let distinct = |(i, b): (usize, &usize)| *b < n && !entries[..i].contains(b);
    entries.first() == Some(&0) && entries.iter().enumerate().all(distinct)
}

/// Blocks reachable from one of `entries`.
fn reachable_from(entries: &[usize], succ: &[u64]) -> u64 {
    let mut seen = entries.iter().fold(0u64, |set, b| set | 1 << b);
    let mut work = entries.to_vec();
    while let Some(b) = work.pop() {
        let fresh = succ[b] & !seen;
        seen |= fresh;
        work.extend(bits(fresh));
    }
    seen
}

impl Cfg {
    /// Admit `terms` as a graph without cycles whose one entry is block 0, or
    /// say why not.
    pub fn new(terms: Vec<Term>) -> Result<Cfg, Decline> {
        let (succ, pred) = adjacency(&terms, SelfEdges::Refused)?;
        if !is_acyclic(&succ, &pred) {
            return Err(Decline::Cyclic);
        }
        if pred[0] != 0 {
            return Err(Decline::EntryHasPredecessor);
        }
        Self::with_adjacency(terms, vec![0], (succ, pred))
    }

    /// Admit any graph, cycles and self edges included, or say why not.
    /// `entries[0]` is block 0, which may have predecessors; the entries are
    /// distinct, and every block is reachable from one of them.
    pub fn whole(terms: Vec<Term>, entries: Vec<usize>) -> Result<Cfg, Decline> {
        let adjacency = adjacency(&terms, SelfEdges::Allowed)?;
        if !are_entries(&entries, terms.len()) {
            return Err(Decline::BadEntry);
        }
        Self::with_adjacency(terms, entries, adjacency)
    }

    /// The graph of `terms`, whose successor and predecessor sets are given.
    fn with_adjacency(
        terms: Vec<Term>,
        entries: Vec<usize>,
        (succ, pred): (Vec<u64>, Vec<u64>),
    ) -> Result<Cfg, Decline> {
        let n = terms.len();
        if reachable_from(&entries, &succ) != Self::mask_of(n) {
            return Err(Decline::Unreachable);
        }
        let edges: Vec<Edge> = (0..n).flat_map(|b| edges_leaving(&terms, b)).collect();
        if edges.len() > MAX_EDGES {
            return Err(Decline::TooManyBlocks);
        }
        let mut into = vec![0u128; n];
        let targets = terms.iter().flat_map(Term::targets);
        for (at, target) in targets.enumerate() {
            into[target] |= 1 << at;
        }
        Ok(Cfg {
            terms,
            entries,
            succ,
            pred,
            edges,
            into,
        })
    }

    fn mask_of(n: usize) -> u64 {
        if n == 64 { u64::MAX } else { (1u64 << n) - 1 }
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
        self.entries.len() == 1 && self.pred[0] == 0 && is_acyclic(&self.succ, &self.pred)
    }

    /// Every block.
    pub fn all(&self) -> u64 {
        Self::mask_of(self.n())
    }

    pub fn term(&self, b: usize) -> Term {
        self.terms[b]
    }

    /// Target block of an edge named by a certificate; `None` when the edge
    /// does not exist in this CFG.
    pub fn edge_target(&self, e: Edge) -> Option<usize> {
        match (self.terms.get(e.src)?, e.slot) {
            (Term::Br(x), 0) => Some(*x),
            (Term::Cond(t, _), 0) => Some(*t),
            (Term::Cond(_, f), 1) => Some(*f),
            (Term::Switch(targets), slot) => bits(*targets).nth(slot as usize),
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

    /// The edge set holding only `e`, which must be an edge of this CFG.
    pub fn edge_bit(&self, e: Edge) -> u128 {
        let at = self.edges.binary_search(&e).expect("an edge of this CFG");
        1 << at
    }

    /// The edges of an edge set, by source then slot.
    pub fn edges_in(&self, set: u128) -> impl Iterator<Item = Edge> + '_ {
        ones(set).map(|at| self.edges[at])
    }

    /// The edges whose target is in the block set, as an edge set.
    pub fn edges_into(&self, set: u64) -> u128 {
        bits(set).fold(0, |acc, b| acc | self.into[b])
    }

    /// Successor set of one block.
    pub fn succ(&self, b: usize) -> u64 {
        self.succ[b]
    }

    /// Predecessor set of one block.
    pub fn pred(&self, b: usize) -> u64 {
        self.pred[b]
    }

    /// Union of the successor sets of a block set.
    pub fn succ_of(&self, set: u64) -> u64 {
        bits(set).fold(0, |acc, b| acc | self.succ[b])
    }

    /// Reverse postorder from block 0, visiting a block's successors true-edge
    /// first. Deterministic; one valid topological order of a loop-free graph.
    /// Blocks that only a later entry reaches are not in it.
    pub fn rpo(&self) -> Vec<usize> {
        fn dfs(cfg: &Cfg, b: usize, seen: &mut u64, post: &mut Vec<usize>) {
            *seen |= 1 << b;
            for x in cfg.terms[b].targets() {
                if *seen & (1 << x) == 0 {
                    dfs(cfg, x, seen, post);
                }
            }
            post.push(b);
        }
        let mut post = Vec::new();
        let mut seen = 0u64;
        dfs(self, 0, &mut seen, &mut post);
        post.reverse();
        post
    }
}

/// Positions of the set bits, ascending.
fn ones(mut set: u128) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        (set != 0).then(|| {
            let i = set.trailing_zeros() as usize;
            set &= set - 1;
            i
        })
    })
}

/// Set bits of a block set, ascending.
pub fn bits(set: u64) -> impl Iterator<Item = usize> {
    ones(u128::from(set))
}

/// The edges leaving `b`, in slot order.
fn edges_leaving(terms: &[Term], b: usize) -> impl Iterator<Item = Edge> + use<> {
    let slots = terms[b].targets().len() as u32;
    (0..slots).map(move |slot| Edge { src: b, slot })
}

/// Every submask of `mask`, descending, `mask` and `0` included.
pub fn submasks(mask: u64) -> impl Iterator<Item = u64> {
    std::iter::successors(Some(mask), move |&s| {
        (s != 0).then(|| s.wrapping_sub(1) & mask)
    })
}

/// The nonempty proper submasks of `mask`, descending.
pub fn proper_submasks(mask: u64) -> impl Iterator<Item = u64> {
    std::iter::successors(Some(mask.wrapping_sub(1) & mask), move |&s| {
        Some(s.wrapping_sub(1) & mask)
    })
    .take_while(|&s| s != 0)
}
