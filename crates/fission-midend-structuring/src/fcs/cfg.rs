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
    /// A block not reachable from block 0 (A3).
    Unreachable,
    /// Block 0 has a predecessor (A3).
    EntryHasPredecessor,
    /// `h_max = 0` with a `Cond` or `Switch` block (A8).
    HeightCapZero,
    /// More blocks than the mode's limit (A7).
    TooLargeForMode { n: usize, max: usize },
}

/// An admitted acyclic CFG with entry block 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cfg {
    terms: Vec<Term>,
    succ: Vec<u64>,
    pred: Vec<u64>,
    /// Every edge, by source then slot; an edge set is a set of positions here.
    edges: Vec<Edge>,
    /// The edges into each block, as an edge set.
    into: Vec<u128>,
}

/// Why block `b`'s terminator (one of `n` blocks) is not admissible.
fn terminator_defect(n: usize, b: usize, t: &Term) -> Option<Decline> {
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
        } else if x == b {
            Some(Decline::Cyclic)
        } else {
            None
        }
    })
}

/// Successor and predecessor sets of `terms`, or why the targets are bad.
fn adjacency(terms: &[Term]) -> Result<(Vec<u64>, Vec<u64>), Decline> {
    let n = terms.len();
    for (b, t) in terms.iter().enumerate() {
        if let Some(d) = terminator_defect(n, b, t) {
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

/// Blocks reachable from block 0.
fn reachable_from_entry(succ: &[u64]) -> u64 {
    let mut seen = 1u64;
    let mut work = vec![0usize];
    while let Some(b) = work.pop() {
        let fresh = succ[b] & !seen;
        seen |= fresh;
        work.extend(bits(fresh));
    }
    seen
}

impl Cfg {
    /// Admit `terms` (block 0 is the entry) or say why not.
    pub fn new(terms: Vec<Term>) -> Result<Cfg, Decline> {
        let n = terms.len();
        if n == 0 {
            return Err(Decline::Empty);
        }
        if n > MAX_BLOCKS {
            return Err(Decline::TooManyBlocks);
        }
        let (succ, pred) = adjacency(&terms)?;
        if !is_acyclic(&succ, &pred) {
            return Err(Decline::Cyclic);
        }
        if pred[0] != 0 {
            return Err(Decline::EntryHasPredecessor);
        }
        if reachable_from_entry(&succ) != Self::mask_of(n) {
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

    /// Reverse postorder, visiting a block's successors true-edge first.
    /// Deterministic; one valid topological order.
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
