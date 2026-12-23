//! The abstract CFG FCS plans over (RFC §2: input domain and admission).
//!
//! FCS never sees `PreHirStmt` while planning. It sees one terminator per
//! block (`Br`, `Cond`, `Switch`, `Ret`) and nothing else; the host-lowered
//! bodies, conditions and case values are carried opaquely by
//! [`super::emit::Tables`].
//!
//! One type stands for two graphs. A *whole* function may have cycles; nothing
//! plans it directly. A *region* of it ([`super::partition`]) has none: a loop
//! inside is one node ([`Term::Loop`]), the ways out of the region are
//! [`Sink`]s, and an edge that would close a cycle anyway can only be jumped
//! along.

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
    /// A whole loop, planned by itself. It is left to `follow` by `break`, if
    /// it is left that way at all, and to each of `jumps` by a `goto` inside.
    Loop {
        follow: Option<usize>,
        jumps: u64,
    },
}

impl Term {
    /// The successor blocks in slot order: true edge first, `switch` targets
    /// ascending, a loop's `follow` before its `jumps`.
    pub fn targets(&self) -> Vec<usize> {
        match *self {
            Term::Br(x) => vec![x],
            Term::Cond(t, f) => vec![t, f],
            Term::Switch(targets) => bits(targets).collect(),
            Term::Ret => vec![],
            Term::Loop { follow, jumps } => follow.into_iter().chain(bits(jumps)).collect(),
        }
    }

    /// Whether the block chooses between arms.
    pub fn is_decision(&self) -> bool {
        matches!(self, Term::Cond(..) | Term::Switch(_))
    }
}

/// A target outside the region, and how control gets there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sink {
    /// The next round of the loop whose body the region is: the end of the
    /// body, or `continue`.
    Continue,
    /// What follows that loop: `break`.
    Break,
    /// Anything further out: `goto`.
    Outside,
}

/// How an edge of a region may be realized.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Way {
    /// By falling through, nesting or jumping.
    Inside,
    /// By jumping only: it closes a cycle no loop stands for, or a loop has
    /// already jumped along it.
    Jump,
    To(Sink),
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
    /// A block not reachable from block 0 (A3).
    Unreachable,
    /// Block 0 has a predecessor (A3).
    EntryHasPredecessor,
    /// `h_max = 0` with a `Cond` or `Switch` block (A8).
    HeightCapZero,
    /// More blocks than the mode's limit (A7).
    TooLargeForMode { n: usize, max: usize },
}

/// An admitted CFG with entry block 0.
#[derive(Clone, Debug)]
pub struct Cfg {
    terms: Vec<Term>,
    /// The targets numbered from `terms.len()` on.
    sinks: Vec<Sink>,
    succ: Vec<u64>,
    /// `succ` without the edges that can only be jumped along.
    flow: Vec<u64>,
    pred: Vec<u64>,
    /// Every edge, by source then slot; an edge set is a set of positions here.
    edges: Vec<Edge>,
    /// The edges that can only be jumped along.
    jumps: u128,
}

/// Why block `b`'s terminator is not admissible among `n` targets.
fn terminator_defect(n: usize, t: &Term) -> Option<Decline> {
    let one_way = match *t {
        Term::Cond(x, y) => x == y,
        Term::Switch(targets) => targets.count_ones() < 2,
        Term::Br(_) | Term::Ret | Term::Loop { .. } => false,
    };
    if one_way {
        return Some(Decline::DegenerateCond);
    }
    let out_of_range = t.targets().into_iter().any(|x| x >= n);
    out_of_range.then_some(Decline::BadTarget)
}

/// Successor and predecessor sets among the first `n` targets, from edges.
fn adjacency(n: usize, edges: impl Iterator<Item = (usize, usize)>) -> (Vec<u64>, Vec<u64>) {
    let mut succ = vec![0u64; n];
    let mut pred = vec![0u64; n];
    for (b, x) in edges {
        succ[b] |= 1 << x;
        if let Some(into) = pred.get_mut(x) {
            *into |= 1 << b;
        }
    }
    (succ, pred)
}

/// Kahn's algorithm: acyclic iff every block is removed.
fn is_acyclic(succ: &[u64], pred: &[u64]) -> bool {
    let mut indeg: Vec<u32> = pred.iter().map(|p| p.count_ones()).collect();
    let mut stack: Vec<usize> = (0..succ.len()).filter(|&b| indeg[b] == 0).collect();
    let mut removed = 0;
    while let Some(b) = stack.pop() {
        removed += 1;
        for x in bits(succ[b]).filter(|&x| x < pred.len()) {
            indeg[x] -= 1;
            if indeg[x] == 0 {
                stack.push(x);
            }
        }
    }
    removed == succ.len()
}

/// Blocks reachable from block 0.
fn reachable_from_entry(succ: &[u64]) -> u64 {
    let mut seen = 1u64;
    let mut work = vec![0usize];
    while let Some(b) = work.pop() {
        let fresh = succ[b] & !seen & Cfg::mask_of(succ.len());
        seen |= fresh;
        work.extend(bits(fresh));
    }
    seen
}

impl Cfg {
    /// Admit `terms` (block 0 is the entry) as a graph without cycles, or say
    /// why not.
    pub fn new(terms: Vec<Term>) -> Result<Cfg, Decline> {
        let cfg = Cfg::region(terms, Vec::new(), &[])?;
        match cfg.pred[0] {
            0 => Ok(cfg),
            _ => Err(Decline::EntryHasPredecessor),
        }
    }

    /// Admit the graph of a whole function, cycles and all.
    pub fn whole(terms: Vec<Term>) -> Result<Cfg, Decline> {
        Cfg::admit(terms, Vec::new(), &[])
    }

    /// Admit a region to plan. Targets from `terms.len()` on are `sinks`, the
    /// edges `(source, target)` in `jumps` can only be jumped along, and
    /// without those and the jumps of its loops it has no cycle.
    pub fn region(
        terms: Vec<Term>,
        sinks: Vec<Sink>,
        jumps: &[(usize, usize)],
    ) -> Result<Cfg, Decline> {
        let cfg = Cfg::admit(terms, sinks, jumps)?;
        let (_, into) = adjacency(
            cfg.n(),
            (0..cfg.n()).flat_map(|b| bits(cfg.flow[b]).map(move |x| (b, x))),
        );
        match is_acyclic(&cfg.flow, &into) {
            true => Ok(cfg),
            false => Err(Decline::Cyclic),
        }
    }

    fn admit(terms: Vec<Term>, sinks: Vec<Sink>, jumps: &[(usize, usize)]) -> Result<Cfg, Decline> {
        let n = terms.len();
        if n == 0 {
            return Err(Decline::Empty);
        }
        if n + sinks.len() > MAX_BLOCKS {
            return Err(Decline::TooManyBlocks);
        }
        if let Some(d) = (terms.iter()).find_map(|t| terminator_defect(n + sinks.len(), t)) {
            return Err(d);
        }
        let edges: Vec<Edge> = (0..n).flat_map(|b| edges_leaving(&terms, b)).collect();
        if edges.len() > MAX_EDGES {
            return Err(Decline::TooManyBlocks);
        }
        let ends = |e: &Edge| (e.src, terms[e.src].targets()[e.slot as usize]);
        let (succ, pred) = adjacency(n, edges.iter().map(ends));
        if reachable_from_entry(&succ) != Self::mask_of(n) {
            return Err(Decline::Unreachable);
        }
        let only_jumped = |e: &Edge| {
            let of_a_loop = match terms[e.src] {
                Term::Loop { follow, .. } => usize::from(e.slot) >= follow.iter().count(),
                _ => false,
            };
            of_a_loop || jumps.contains(&ends(e))
        };
        let along = |(at, e): (usize, &Edge)| only_jumped(e).then_some(1u128 << at);
        let jumps = (edges.iter().enumerate()).filter_map(along).sum();
        let flowing = edges.iter().filter(|e| !only_jumped(e)).map(ends);
        let (flow, _) = adjacency(n, flowing);
        Ok(Cfg {
            terms,
            sinks,
            succ,
            flow,
            pred,
            edges,
            jumps,
        })
    }

    /// How `e`, an edge of this CFG, may be realized.
    pub fn way(&self, e: Edge) -> Way {
        let target = self.edge_target(e).expect("an edge of this CFG");
        match target.checked_sub(self.n()) {
            Some(sink) => Way::To(self.sinks[sink]),
            None if self.jumps & self.edge_bit(e) != 0 => Way::Jump,
            None => Way::Inside,
        }
    }

    /// Whether `target` is the next round of the loop.
    pub fn is_next_round(&self, target: usize) -> bool {
        let sink = target.checked_sub(self.n());
        sink.is_some_and(|at| self.sinks[at] == Sink::Continue)
    }

    fn mask_of(n: usize) -> u64 {
        if n == 64 { u64::MAX } else { (1u64 << n) - 1 }
    }

    pub fn n(&self) -> usize {
        self.terms.len()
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
            (term @ Term::Loop { .. }, slot) => term.targets().get(slot as usize).copied(),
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

    /// The edge from `src` to `target`.
    pub fn edge_to(&self, src: usize, target: usize) -> Option<Edge> {
        let mut slots = self.terms[src].targets().into_iter();
        let slot = slots.position(|x| x == target)? as u8;
        Some(Edge { src, slot })
    }

    /// Successor set of one block, sinks included.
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

    /// Union of the successor sets of a block set, without the edges that can
    /// only be jumped along.
    pub fn flow_of(&self, set: u64) -> u64 {
        bits(set).fold(0, |acc, b| acc | self.flow[b])
    }

    /// Reverse postorder, visiting a block's successors true-edge first.
    /// Deterministic; a topological order when there is no cycle.
    pub fn rpo(&self) -> Vec<usize> {
        fn dfs(cfg: &Cfg, b: usize, seen: &mut u64, post: &mut Vec<usize>) {
            *seen |= 1 << b;
            for x in cfg.terms[b].targets() {
                if x < cfg.n() && *seen & (1 << x) == 0 {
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
    let slots = terms[b].targets().len() as u8;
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
