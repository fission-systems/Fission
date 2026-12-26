//! A small graph with its blocks and edges as bits, for what enumerates sets of
//! blocks: the chart, the rules, the Oracle and the chart's bound. Nothing else
//! has a limit on the size of a graph.

use std::ops::Deref;

use super::cert::Edge;
use super::cfg::{Cfg, Decline};

/// The blocks a `u64` has bits for.
const MAX_BLOCKS: usize = 64;

/// The edges a `u128` has bits for.
const MAX_EDGES: usize = 128;

/// A [`Cfg`] of at most 64 blocks and 128 edges. A set of blocks is a `u64`; a
/// set of edges is a `u128` of positions in [`Cfg::all_edges`].
#[derive(Debug)]
pub struct BitCfg<'a> {
    cfg: &'a Cfg,
    succ: Vec<u64>,
    pred: Vec<u64>,
    /// The edges into each block.
    into: Vec<u128>,
}

impl Deref for BitCfg<'_> {
    type Target = Cfg;

    fn deref(&self) -> &Cfg {
        self.cfg
    }
}

fn set_of(blocks: &[usize]) -> u64 {
    blocks.iter().fold(0, |set, b| set | 1 << b)
}

impl<'a> BitCfg<'a> {
    /// `cfg` with its sets, or [`Decline::TooManyBlocks`] when it has more
    /// blocks or edges than there are bits.
    pub fn new(cfg: &'a Cfg) -> Result<BitCfg<'a>, Decline> {
        if cfg.n() > MAX_BLOCKS || cfg.all_edges().len() > MAX_EDGES {
            return Err(Decline::TooManyBlocks);
        }
        let mut into = vec![0; cfg.n()];
        for (at, e) in cfg.all_edges().iter().enumerate() {
            into[cfg.edge_target(*e).expect("an edge of this CFG")] |= 1 << at;
        }
        Ok(BitCfg {
            cfg,
            succ: (0..cfg.n()).map(|b| set_of(cfg.succ(b))).collect(),
            pred: (0..cfg.n()).map(|b| set_of(cfg.pred(b))).collect(),
            into,
        })
    }

    /// Every block.
    pub fn all(&self) -> u64 {
        u64::MAX >> (MAX_BLOCKS - self.n())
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

    /// The edges whose target is in the block set, as an edge set.
    pub fn edges_into(&self, set: u64) -> u128 {
        bits(set).fold(0, |acc, b| acc | self.into[b])
    }

    /// The edge set holding only `e`, which must be an edge of this CFG.
    pub fn edge_bit(&self, e: Edge) -> u128 {
        let at = self.all_edges().binary_search(&e);
        1 << at.expect("an edge of this CFG")
    }

    /// The edges of an edge set, by source then slot.
    pub fn edges_in(&self, set: u128) -> impl Iterator<Item = Edge> + '_ {
        ones(set).map(|at| self.all_edges()[at])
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fcs::cfg::Term;

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// `n` blocks, each leading to the next one and some to later ones too.
    fn random_cfg(state: &mut u64, n: usize) -> Cfg {
        let terms = (0..n).map(|b| {
            let mut later = || b + 1 + (xorshift(state) % (n - 1 - b) as u64) as usize;
            if b + 1 == n {
                return Term::Ret;
            }
            match (later(), later(), later() % 6) {
                (x, _, 0) if x != b + 1 => Term::Cond(x, b + 1),
                (x, y, 1) if x != b + 1 => Term::switch([b + 1, x, y]),
                _ => Term::Br(b + 1),
            }
        });
        Cfg::new(terms.collect()).expect("admitted")
    }

    fn chain(n: usize) -> Cfg {
        let next = |b| {
            if b + 1 == n {
                Term::Ret
            } else {
                Term::Br(b + 1)
            }
        };
        Cfg::new((0..n).map(next).collect()).expect("admitted")
    }

    #[test]
    fn bit_sets_say_what_the_lists_say() {
        let mut state = 0x510E_527F_ADE6_82D1;
        let mut past_64_edges = 0;
        for round in 0..500 {
            let cfg = random_cfg(&mut state, 1 + round % 64);
            past_64_edges += usize::from(cfg.all_edges().len() > 64);
            let sets = BitCfg::new(&cfg).expect("small enough");
            assert!(bits(sets.all()).eq(0..cfg.n()));
            for b in 0..cfg.n() {
                assert!(bits(sets.succ(b)).eq(cfg.succ(b).iter().copied()));
                assert!(bits(sets.pred(b)).eq(cfg.pred(b).iter().copied()));
            }
            let some = xorshift(&mut state) & sets.all();
            let lands = |e: &&Edge| some & (1 << cfg.edge_target(**e).unwrap()) != 0;
            let into: Vec<Edge> = cfg.all_edges().iter().filter(lands).copied().collect();
            assert!(sets.edges_in(sets.edges_into(some)).eq(into), "{cfg:?}");
        }
        assert!(past_64_edges >= 50, "{past_64_edges}");
    }

    #[test]
    fn a_graph_without_enough_bits_is_declined() {
        assert!(BitCfg::new(&chain(64)).is_ok());
        assert_eq!(BitCfg::new(&chain(65)).unwrap_err(), Decline::TooManyBlocks);
        // Every block leads to every later one: 120 edges, then 136.
        let full = |n: usize| {
            let term = |b| match n - 1 - b {
                0 => Term::Ret,
                1 => Term::Br(b + 1),
                _ => Term::switch(b + 1..n),
            };
            Cfg::new((0..n).map(term).collect()).expect("admitted")
        };
        assert!(BitCfg::new(&full(16)).is_ok());
        assert_eq!(BitCfg::new(&full(17)).unwrap_err(), Decline::TooManyBlocks);
    }
}
